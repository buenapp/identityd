# Design: TCP, TLS and mutual TLS listener

Status: all sections are implemented: TCP/TLS listener, handshake pool, worker data path, startup
wiring, SIGHUP reload, CRL expiry scheduling, operations and the TLS benchmark.

## Scope and fixed decisions

- TCP is always TLS with a mandatory client certificate; there is no plaintext TCP mode or option
  for one. TLS 1.3 only (min and max version `TLS1_3_VERSION`); TLS 1.2 and below fail the handshake.
- TLS uses the base system OpenSSL (`/usr/include`, `/usr/lib/libssl.so.35`) through one C-interop
  module. Build and link pin `/usr`, not `/usr/local`. Fixed cipher suites are
  `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256` (all
  offloadable on FreeBSD; no AES-CCM); fixed key exchange groups are `X25519:P-256` (X25519
  preferred, P-256 fallback). No session tickets or resumption (`SSL_OP_NO_TICKET`,
  `SSL_CTX_set_num_tickets(ctx, 0)`, `SSL_SESS_CACHE_OFF`); every TCP connection is a full handshake.
- Client trust is only `[tls] client_ca`; the system trust store is never loaded. The server
  requires a client certificate (`SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT`) with
  `X509_PURPOSE_SSL_CLIENT` and `X509_V_FLAG_PARTIAL_CHAIN`. Its Extended Key Usage extension must
  be present and contain `clientAuth` (`X509_PURPOSE_SSL_CLIENT` alone accepts a missing extension).
  SANs must contain exactly one URI SAN, equal to one configured `[client.<name>] cert_uri`
  (`identityd:client/<name>`). Anything else is closed before a single request byte is parsed.
- Every handshake thread owns one balanced TCP listener
  (`born.socket.Listener.openTcp(..., .reuse_port = .balanced)`: `SO_REUSEPORT_LB` on FreeBSD,
  `SO_REUSEPORT` on Linux). It accepts, handshakes and authorizes the connection, then chooses a
  worker, reserves its slot and hands over the finished connection. Workers never accept TCP
  connections and see only authenticated peers. The Unix socket keeps the daemon acceptor. Where
  born cannot provide `.balanced`, `[server] listen` fails startup; Unix-only unchanged. A paused
  listener resumes on a real born wake from any connection close.
- Handshakes never run on a worker event loop. Handshake threads are the bounded pool; each owns
  its listener, accepted descriptors, `SSL` objects, one deadline timer and its handovers until
  ownership transfers to a worker through its completion ring and `EvPort.wake()`.
- kTLS uses socket BIOs, `SSL_OP_ENABLE_KTLS` before `SSL_new`, and checks offload after every
  handshake. Reads always use `SSL_read`; writes copy at most 16 KiB into a pooled chunk whose
  pointer and length never change during a retry; the server bounds sent records from `SSL_write`
  results, not a callback (kTLS chooses record boundaries in the kernel). `SSL_key_update()` is
  never called. `[tls] ktls` is
  `require|prefer` with default `require`: `require` fails startup without kTLS and fails a
  connection unless both `BIO_get_ktls_send` and `BIO_get_ktls_recv` report offload; `prefer` logs
  `sw` and continues with userland TLS when offload is missing.
- SIGHUP reloads cert, key, client CA and CRL files without dropping connections; a failed reload
  keeps old state and logs an error. Established connections are not revalidated; a certificate
  revoked after handshake stays connected until it closes.
- Unix peers use `getpeereid()` and must match a configured `[client.<name>] uid`; having no `uid`
  mapping is a fatal startup error naming the missing key. Each connection stores its authenticated
  client name (or startup client index). No per-client ACL exists yet: every authenticated client
  can issue every request.

Out of scope: server-side DANE, session resumption, SNI virtual hosts, multiple certificates on one
listener, configuration-file reload of non-TLS keys, and the asynchronous client. Connections from a
client to identityd use mutual TLS with a configured private CA on both sides rather than DANE: the
client presents its client certificate, trusts only the configured CA file for server chain
verification, checks the server certificate's URI SAN against a configured expected server URI, loads
no system CA store, and refuses to connect when either the CA file setting or the expected server URI
setting is missing.

## 1. Connection state machine

| State | Owner | What happens |
|---|---|---|
| accepted | handshake thread | The thread's own balanced listener reports readable. It accepts until `EAGAIN`; `ECONNABORTED` and `EPROTO` are skipped; `EMFILE`, `ENFILE`, `ENOBUFS` or `ENOMEM` pauses that listener: the thread unmonitors it and publishes a paused flag. Every connection close anywhere increments a close counter and, while any listener is paused, wakes every paused handshake thread through its born port; a thread also resumes on its own handshake closes. On that wake event it re-registers its listener and drains accepts. For each descriptor it checks `max_tls_connections`, the daemon-wide `max_connections` total and the handshake queue; past any limit it closes the descriptor at once with no response. Otherwise it records the accept timestamp, increments counters, creates the `SSL` from the current TLS config, appends the slot to the thread's accept-order deadline list and arms the thread's single born timer for the oldest pending handshake. |
| handshaking | handshake thread | `SSL_do_handshake` is driven non-blocking on the thread's own born port. `WANT_READ` keeps persistent read interest, `WANT_WRITE` arms one-shot write interest, and the single timer fires at the oldest `accept_ns + handshake_timeout_ms` regardless of progress. All handshakes in a thread share one timeout, so deadlines expire in accept order; removing a pending slot or handing over the oldest re-arms the next deadline. On expiry the thread closes every expired slot and re-arms for the next. If the kernel refuses the timer or `addTimer` fails, the thread closes every pending handshake that would have no deadline, counts them and keeps running; listener, drain and wait errors still fail the thread. On success it verifies the chain and purpose, requires the EKU extension to contain `clientAuth`, requires exactly one URI SAN matching a configured client `cert_uri`, and checks kTLS flags. On failure, timeout, shutdown drain or abort it frees the SSL, closes the fd and releases the handshake, TLS and global counters. |
| handover | handshake thread -> worker | The thread scans accepting workers from a process-wide rotating cursor and picks the one with the fewest reserved connections (active plus handed-over-not-yet-attached); ties rotate. It locks that worker's `handover_mutex`, rechecks accepting state and `reserved < slots_per_worker`, increments `reserved`, pushes `{fd, SSL*, client, ktls_tx, ktls_rx, peer}` onto the worker completion ring, unlocks and calls `worker.ep.wake()`. If the worker refuses, it tries the next accepting worker; if none accepts, it frees the SSL and closes the fd itself. After the push the thread never touches the fd or SSL. The worker pops the completion, turns the reservation into an active slot (a free slot is guaranteed because `reserved <= slots_per_worker`), stores the client name and kTLS flags, registers read interest and immediately drives `SSL_read` once before waiting, because the client may already have sent its first request behind its Finished message. |
| open | worker | Read interest is persistent and edge-triggered. The worker calls `SSL_read` until `WANT_READ`, copies decrypted bytes into the existing read buffer and dispatches complete frames through the unchanged protocol path. A `WANT_WRITE` from `SSL_read` sets `read_want_write` and arms write interest; no data is dropped. Replies queue into the logical write budget. To flush, the worker copies at most 16 KiB into a pooled output chunk and calls `SSL_write` on the chunk with `SSL_MODE_ENABLE_PARTIAL_WRITE` (never `ACCEPT_MOVING_WRITE_BUFFER`). On `WANT_WRITE` the same chunk pointer and length are retried; the logical write buffer is free to grow and compact, and deferred replies may arrive and append to it, because the chunk copy does not move. Partial progress advances both the logical start and chunk offset; a drained chunk returns to the worker pool. The connection always drives `SSL_read` on attach, readable events, write-ready after `read_want_write`, and when a paused or waiting connection resumes. The server owns a conservative upper bound on records it encrypts: each successful `SSL_write` return (including partial progress) adds `1 + written / 16 KiB`; at 2^23 the connection enters draining so the client reconnects with fresh keys. The receive direction is the client's limit; no receive record boundary is assumed. `paused` is the existing backpressure substate. |
| draining | worker | Peer `close_notify` (`SSL_ERROR_ZERO_RETURN`), server shutdown or the sent-record threshold stops dispatching new requests. Already-received complete frames and in-flight deferred replies are answered, flushed through chunks, then one non-blocking `SSL_shutdown()` is attempted (retried only on `WANT_WRITE` events); the connection closes without waiting for the peer's close_notify. A TCP FIN without close_notify is an error, not clean peer EOF. Clients must not send KeyUpdate and `SSL_key_update` is never called; a peer KeyUpdate on a kTLS connection cannot rekey and ends the connection, and `prefer` closes it too. |
| closing | worker | End-of-batch reap removes worker-port registrations, calls `SSL_free` (the socket BIO is `BIO_NOCLOSE`, so the fd stays ours), closes the fd, returns buffers and any chunk to the pool, clears secrets and releases counters. Generation increments when the slot is reused. The abort path (second signal, worker failure, fatal TLS error) skips close_notify and flush and closes immediately. |

**Shutdown and failed workers.** The daemon closes the drain pipe, which workers and handshake
threads monitor. Handshake threads close their listeners, abort queued and active handshakes and
release counters; workers stop handovers, drain established connections and free ring completions
(a connection that served no request is closed, not drained). Abort closes everything at once. A
worker failure locks `handover_mutex`, sets `failed`/`accepting = false`, and frees ring completions
(fd, SSL, counters); a handshake finishing just after the failure takes the mutex, sees `accepting =
false`, and tries another worker or frees its own SSL and fd. Exactly one side owns each descriptor/SSL.

## 2. Ownership

- **Descriptor.** One owner at a time: handshake thread accept -> handshake thread -> worker
  completion ring -> worker slot -> reap. The handshake thread purges all port registrations before
  pushing a completion; `SSL_free` never closes the fd.
- **SSL object.** Created by the handshake thread from the current TLS config, owned through
  handshake/authorization, then by the target worker until `SSL_free`. Its OpenSSL reference to
  `SSL_CTX` keeps the old context alive across reload.
- **Buffers.** Workers own read/logical write buffers from the buffer pool; writer and crypto
  threads only return completions to the owning worker. OpenSSL owns per-SSL buffers (section 4);
  each connection holds at most one pooled 16 KiB output chunk while flushing (never moves, budgeted).
- **TLS configuration.** Mutex-protected `TlsConfig*` with a reference count: a handshake thread
  locks, takes a reference, unlocks, creates the `SSL` and copies the immutable fields the
  connection needs after creation (allocator, client table slice, kTLS policy, drain threshold and
  test flag); it then drops the config reference while the SSL keeps `SSL_CTX`. Copying the few
  fields lets the old configuration object and its paths/CRL metadata free promptly on swap instead
  of keeping the object alive for every established connection. Reload builds a config unlocked,
  then locks, swaps and releases the old reference; the configuration frees when its last
  reference drops. No bare atomic pointer plus refcount. Client name maps are immutable startup
  data valid for the life of the daemon.
- **Worker handover.** `handover_mutex` protects accepting/failed/draining state, completion ring and
  reserved count; handshake threads reserve/push under it, the worker pops, fails and drains under it.

### Reload and CRL rules

SIGHUP is ignored and, on epoll platforms, blocked in the main thread before any thread exists
(born's `blockSignals` is a documented no-op on kqueue, while `watchSignal` installs
`EVFILT_SIGNAL` and sets `SIG_IGN` on kqueue and a signalfd on epoll, where all later threads
inherit the blocked mask). The daemon event port is created and SIGHUP is watched before the
configuration and TLS files are read; `watchSignal(.hangup)` installs the watch that only wakes a
dedicated reload thread with its own born port and timers. Every SIGHUP from that point is recorded
and queued until the daemon loop runs, including one arriving during startup or config parsing; a
signal delivered between `exec` and the first statements of `main` cannot be caught by the
process. SIGTERM and SIGINT keep their default action on kqueue until watched and are blocked and
consumed as shutdown requests on epoll, so startup termination signals still stop the daemon. The
reload thread reads and validates cert, key, client_ca and crl from startup paths, builds a new TLS
config without holding the configuration mutex and swaps it under the mutex; any read, PEM,
key-match, purpose, EKU or CRL error frees new state, logs path/reason (the startup messages) and
keeps old config. Private keys must not be encrypted. Every server and client `SSL_CTX` installs a
passphrase callback that fails immediately, so startup and reload never prompt or read standard
input; an encrypted key is reported as `the key is encrypted, a key without a passphrase is
needed`. File-access failures report `no such file`, `permission denied` or `is a directory` with
the affected path. A successful TLS reload logs one line; the TLS reload thread changes no non-TLS
key. `audit_read` and `audit_expunge` are reloaded by the separate audit permission thread.
Several SIGHUPs during one reload coalesce into at least one more complete reload afterwards. No
connection drops; the reload thread never touches a connection. Established connections keep old
SSL/`SSL_CTX` until `SSL_free` (revoked cert stays until close); later handshakes refuse it;
handshakes accepted before the swap may finish on the old snapshot. On a Unix-only daemon SIGHUP
logs that there is nothing to reload and the daemon keeps running. The reload thread is stopped and
joined on shutdown and every failed startup path; SIGHUP during drain is ignored and does not
restart work. If the reload thread's event loop fails, it logs an error and the daemon shuts down
with `ReloadThreadFailed` rather than silently losing reload and CRL warnings.

`[tls] crl` is optional. When set, verification enables `X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL`:
`CRL_CHECK_ALL` covers every certificate in the verified chain; a verify callback exempts the anchor
at the last chain depth (the `PARTIAL_CHAIN` trust anchor) from CRL lookup and validity errors, and
never exempts `X509_V_ERR_CERT_REVOKED` or any error at a lower depth. Every non-anchor certificate
in the client chain is checked and needs a CRL from every issuer; a missing or expired intermediate
CRL fails closed. Startup/reload parse the file and require every CRL `lastUpdate <= now < nextUpdate`;
malformed, expired or not-yet-valid CRLs fail startup or fail reload (keeping old state), naming
issuer and time. Each CRL's issuer and `nextUpdate` are logged with remaining time at startup and
after each successful reload. A reload-thread born timer logs a warning 7 days before the earliest
`nextUpdate` (immediately if less remains) and an error at expiry; firing compares the wall clock
again and re-arms when early, and long intervals clamp to born's maximum arm and re-arm. A reload
cancels the old timer and replaces the schedule. If the timer cannot be armed, that is logged and
serving continues; OpenSSL still refuses expired CRLs. After expiry OpenSSL fails new handshakes
until a fresh CRL is loaded; established connections continue; a fresh reload clears the warning
and re-arms the timer. CRL messages do not use the handshake failure warning limiter.

## 3. Configuration keys

Existing keys become active: `[server] listen = host:port`; `[tls] cert`, `key`, `client_ca`,
`crl`; `[client.<name>] cert_uri`, `uid`.

| Key | Values | Default | Validation and startup errors |
|---|---|---|---|
| `[tls] ktls` | `require`, `prefer` | `require` | Invalid value fails parse. `require` fails startup when the platform has no kTLS or (FreeBSD) `kern.ipc.tls.enable` is 0. `prefer` warns and logs `sw` when unavailable. |
| `[tls] handshake_threads` | 1..64 | `clamp(cpus / 8, 1, 8)` | Outside range fails parse. Each thread owns one listener. With `listen` set, workers default becomes `cpus - crypto_threads - handshake_threads` and the descriptor reserve adds two per handshake thread (its listener and its kqueue); without `listen`, no handshake threads or reserve are counted and workers default to `cpus - crypto_threads`. With the default 2 threads on 20 cores (~866 handshakes/s), 65536 clients take about 75 s to reconnect after a restart; raise it on hosts with many clients. |
| `[tls] handshake_queue` | 16..8192 | 2048 | Total accepted, unfinished handshakes across all handshake threads; each thread holds `ceil(queue / threads)`. Derived from measured unfinished-handshake memory (section 4). Full: new accepts close immediately. |
| `[tls] handshake_timeout_ms` | 100..60000 | 5000 | Deadline starts at accept, never restarted; one born timer per handshake thread fires at the oldest pending deadline, closes every expired handshake and re-arms for the next. |
| `[tls] max_tls_connections` | 1..1048576, at most resolved `max_connections` | `min(max_connections, max(256, floor((physmem / 16) / 64 KiB)))` | Counts unfinished handshakes plus established TLS connections. `hw.physmem` is used on FreeBSD (1 GiB fallback budget if unreadable). Explicit values above `max_connections` fail startup. Full: new TCP accepts close immediately. |

Post-parse validation: `[server] listen` requires `cert`, `key`, `client_ca` and at least one
`[client.<name>]` with `cert_uri`; any `[tls]` key requires `listen`. A partial `[tls]` section or
missing required key is a startup error naming the key; no TLS key is silently ignored. `listen`
accepts an IPv4 literal, bracketed IPv6 literal or `localhost` plus port 1..65535. Every `cert_uri`
and every `uid` must be unique across `[client.*]`; a `[client.*]` without either key is a startup
error. Certificate/key mismatch, unreadable or invalid PEM, a server leaf without an EKU extension
or without `serverAuth`, an unreadable client CA or a malformed or expired CRL also fail startup.
Because every certificate in `client_ca` is a trust anchor under `PARTIAL_CHAIN` and the verify
callback exempts the anchor (the last chain certificate) from CRL errors while `CRL_CHECK_ALL`
covers every other certificate, operators put only the issuing CA there, never a root plus
intermediates expected to be revocable. The Unix socket is always enabled, so startup also fails
unless at least one `[client.<name>] uid` is configured; the error names the missing key. If no
`[client.*] uid` exists no daemon starts, so an unconfigured Unix peer is never silently accepted.

## 4. Limits and measured memory

| Limit | Value | Where |
|---|---|---|
| TCP handshake queue | `handshake_queue` (default 2048), unfinished across all handshake threads | Handshake threads |
| Handshake threads (each owns one listener and one kqueue) | `handshake_threads` (default clamp(cpus/8, 1, 8)) | Handshake pool |
| Handshake deadline | `handshake_timeout_ms` (default 5000 ms), one born timer per thread from the oldest accept | Handshake thread born port |
| TLS connections | `max_tls_connections` (memory-derived default, capped by `max_connections`) | Handshake threads and workers |
| TLS memory budget per connection | 64 KiB: measured SSL state up to 39.9 KiB, plus 16 KiB output chunk and 8 KiB kernel socket/kTLS allowance | OpenSSL SSL + chunk + kernel |
| TLS record drain threshold | Server-owned upper bound from `SSL_write` results (`1 + written / 16 KiB` per successful return); drain at 2^23 sent records (RFC 8446 5.5 AES-GCM limit: 2^24.5 full-size records); receive direction is the client's limit | Per connection |
| Output chunk | at most 16 KiB, pooled per worker, one per connection while flushing | Worker chunk pool |
| Existing connection slot | 144 bytes, allocated at startup | Worker slot table |
| Max connections | existing `max_connections` total, also enforced for TCP accepts | Daemon and workers |

Idle memory method: scratch prototype (base OpenSSL 3.5.6, TLS 1.3 AES-256-GCM, P-256 mTLS), 1000
idle connections, server RSS via `ps` before/after, 3 runs. Without kTLS 40673-40681 bytes (39.7
KiB)/connection; with server-side kTLS only (client userland) 38092-38100 bytes (37.2 KiB), all 1000
`ktls_tx=1 ktls_rx=1`; `SSL_MODE_RELEASE_BUFFERS` no saving (38088/38100, 1 run). Excludes kernel/slot.

Unfinished handshake method: the same prototype accepted 1000 TCP peers that sent nothing; each
server connection created SSL and called `SSL_accept` once on a non-blocking fd, got
`SSL_ERROR_WANT_READ`, then stayed open. Server RSS delta: 40869-40886 bytes (~39.9 KiB) per
unfinished handshake with kTLS off and 40828-40857 bytes (~39.9 KiB) with kTLS on, 3 runs each. The
64 KiB budget covers worst measured SSL state (39.9 KiB), the 16 KiB chunk and 8 KiB kernel
allowance. Default queue 2048 bounds stalled memory at ~80 MiB (2048 x 39.9 KiB); at the 5 s
deadline an attacker must sustain ~410 silent connections/s to keep it full. Volumetric SYN floods,
per-source limits and sustained floods above that rate remain the firewall's or load balancer's
job; identityd does not inspect peer IPs or rate-limit per source, and the queue only bounds
resources and isolates established workers.

## 5. Handshake cost

Measured on this host (Xeon E5-2620 v4, 20 cores, 2.1 GHz, FreeBSD 15.1, base OpenSSL 3.5.6,
shared load average 10.8-13.2 during runs). Scratch C prototype, server pinned to CPU 0, client to
CPU 1, 1000 sequential full mTLS handshakes per run, 3 runs, server CPU from
`CLOCK_PROCESS_CPUTIME_ID`, P-256 ECDSA certificate chain (root -> issuing -> leaf), client chain
verified, no resumption, TLS 1.3 AES-256-GCM.

- With the configured group list `X25519:P-256` (X25519 selected by both peers): server CPU 2.307,
  2.309, 2.311 ms per handshake, median 2.309 ms (~433 handshakes/s per core).
- With OpenSSL's default groups: 2.454-2.662 ms per handshake, median 2.601 ms (~384/s per core);
  preferring X25519 saves about 11 percent of handshake CPU.
- A 20-core host can accept at most ~433 x threads handshakes/s: ~866/s with the default 2
  handshake threads, ~3,460/s with 8, ~8,660/s with all 20 cores. Established requests keep the
  remaining cores; the pool formula leaves headroom. At ~866/s, 65536 clients reconnect in about
  75 s. The queue and timer bound memory and wall time, so a flood cannot grow memory or block workers.
- Every completed handshake logs protocol, cipher and both offload flags as one `ktls`, `ktls-tx`,
  `ktls-rx` or `sw` token; counters record handshakes, refusals, timeouts, CRL failures,
  EOF/KeyUpdate failures and offload failures. Failed-handshake and other pre-authorization
  warnings are limited to 16 per handshake thread in each 60-second window; suppressed counts are
  logged when the next window starts and at thread exit, while the stats totals stay exact.

## 6. Scale questions where TLS changes the answer

1. **Execution model:** thread per core stays; handshake threads own balanced TCP listeners and do
   accept, handshake and authorization; workers have no TCP listener; Unix keeps the daemon acceptor.
2. **Linear scaling:** established request paths have no locks or shared mutable state. Shared items
   are handover-only (`handover_mutex`, completion rings), the TLS config mutex once per handshake,
   and daemon-wide connection counters; sent-record bounds and chunks are per connection and worker.
3. **Shared resources:** TLS config is mutex-protected and refcounted; handshake threads own
   listeners, SSLs and one deadline timer each; workers own rings, slot reservations and
   connections; per-worker chunk pools; no writer changes.
4. **Nothing blocks a loop:** accepts and handshakes run on handshake threads; reload and CRL timers
   on the reload thread. Worker `SSL_read`/`SSL_write` are non-blocking but run userland record
   crypto under `ktls=prefer` (or userland test clients); `require` keeps crypto in the kernel.
   Timers are born deadlines, never polling.
5. **Connection economics:** measured 37.2 KiB kTLS / 39.7 KiB userland RSS per idle connection;
   64 KiB budget (16 KiB chunk + 8 KiB kernel allowance); default cap depends on host `physmem`,
   not core count. On a host with 64 GiB RAM the default cap is 65536 (4 GiB budget = 65536 x
   64 KiB), expected RSS 2.3-2.5 GiB; 100k idle costs 3.5-3.8 GiB RSS, vs 0.3-0.8 MiB for 100k Unix.
6. **Many requests per connection:** unchanged pipelining, request ids and batching; `SSL_read`
   drains to `WANT_READ`; replies coalesce per batch through a stable chunk; the server bounds its
   encrypted records and drains before the AES-GCM limit so clients reconnect.
7. **Beyond one host:** any bound listener address; instances are stateless except the local LMDB
   writer. Load balancers must pass TCP through (L4) for end-to-end mTLS; no PROXY, SNI or resumption.
8. **Expensive operations priced:** 2.31 ms server CPU per `X25519:P-256` mTLS handshake (~433/s per
   core); pool, ~80 MiB queue and timer bound it; Argon2/SCRAM unchanged. Volumetric and per-source
   connection limits remain the firewall's job.
9. **Overload:** queue full, `max_tls_connections` or `max_connections` exhausted closes new TCP
   accepts at once; deadline reclaims stalls; paused listeners resume on any close wake; drain
   finishes established replies; abort closes all; reload never drops; failed workers free ring
   completions under `handover_mutex`, and handshake threads free connections if no worker accepts.
10. **Measured, not claimed:** memory and handshake cost above are measured; TLS request throughput
    is a gate for the listener PR against the targets in section 7.

## 7. `identityd-bench` TLS mode and targets

Add `--tls HOST:PORT` (mutually exclusive with `--socket`) plus `--tls-cert PATH`, `--tls-key
PATH`, `--tls-ca PATH` (all required with `--tls`). The bench acts as a TCP client with TLS 1.3
only, the configured cipher suites and group list, client cert chain and server verification (CA
plus IP/DNS hostname), no session tickets, and never enables kTLS on the client
(`SSL_OP_ENABLE_KTLS` off). That userland-TLS client is also the test workaround for FreeBSD PR
296498 (both-ended kTLS over lo0/epair/bridge), while the server keeps `ktls = require`. The bench
drives `SSL_connect`/`SSL_read`/`SSL_write` on its born ports with one stable read buffer and one
stable output chunk per connection, handles WANT_READ/WANT_WRITE and half-close, supports
`--preload`, `--idle` and mix workloads, and reports TLS handshake errors, handshake time and bench
CPU. Targets against `doc/BENCHMARKS.md` (ReleaseSafe, same host, server `ktls=require`, 4 workers
for depth 32, 2 workers for depth 1, bench userland TLS over loopback). Pin the daemon and bench to
disjoint CPU sets and report bench CPU per request beside each result, so a missed target is
attributed to the daemon or the userland-TLS bench.

- `get` depth 32: at least 2,300,000 rps (60% of the 0.2.6 Unix 3,821,711 rps) and p99 at most
  twice the Unix p99.
- `get` depth 1: at least 188,000 rps (60% of the 0.2.5 2-worker Unix 313,329 rps) and p99 at most
  1 ms.
- `create_delete` depth 32: at least 24,000 writes/s (60% of the Unix 39,725) and read p99 while
  writes run at most 2 ms.
- Idle TLS connections: at most 45 KiB server RSS per connection (measured 37-40 KiB) and no
  idle-connection throughput loss beyond the Unix run spread.
- Handshake flood: with the default 2 handshake threads and queue full, established `get`
  throughput at depth 1 stays within 10% of its unflooded rate, stalled handshakes close at the
  deadline, and past-capacity accepts are refused on handshake threads without touching worker
  loops.

## 8. Test list

Refusals (each TCP connection with the test PKI closes before any request is parsed and increments a
refusal counter): no client certificate; untrusted CA or wrong `client_ca`; expired certificate;
certificate on the CRL; `serverAuth` instead of `clientAuth`; no Extended Key Usage extension; EKU
present without `clientAuth`; no URI SAN; two `identityd:client/` URI SANs; URI SAN naming an
unconfigured client; TLS 1.2 and lower; session ticket offered then reconnect (full handshake, no
ticket issued); peer KeyUpdate ends a kTLS connection and is refused under `prefer`. Startup:
partial `[tls]`, missing files, duplicate `cert_uri`/`uid`, missing `uid` mapping (fatal, names
key), bad `listen`, invalid `ktls`, `require` with sysctl 0, malformed/expired/not-yet-valid CRL,
invalid `max_tls_connections`, server leaf without an EKU extension or without `serverAuth`;
balanced listener unsupported platform refuses `listen`.

Connection and data path: valid mTLS handshake for each configured URI plus full round trip; EKU
containing `clientAuth` accepted; `require` refuses when either offload flag missing; `prefer` logs
`sw` and continues; `SSL_read` WANT_WRITE; half-close and server close_notify; abort closes
immediately; worker failure handover frees ring completions, a handshake completing after failure
frees itself or uses another worker with no fd/SSL leak; worker attach drives `SSL_read` for
Finished and first request sent together; paused resume drives `SSL_read`; deferred reply during
pending `SSL_write` retry is delivered without moving the 16 KiB chunk and logical buffer
growth/compaction is safe; kTLS TX backpressure retries with identical pointer and length; the
sent-record threshold test runs with server kTLS on and checks the counter against
`kern.ipc.tls.stats` or packet count, besides the lowered-threshold drain seam (stops new
requests, flushes replies, sends close_notify, reconnects); connection totals, `max_tls_connections`
and per-worker slot refusal; listener accept drain and resource-exhaustion pause/resume per handshake
thread, including only worker connections holding descriptors so only a worker close resumes it.

Pool, deadline, CRL and reload: stalled handshake closes at `handshake_timeout_ms` measured with a
monotonic clock; handshake flood fills the queue, extra accepts close, established `get` latency
stays within target; drain with queued handshakes and pending replies; SIGHUP reload of new cert
and CRL affects new connections while established stay; failed reload (corrupt PEM or expired CRL)
keeps old state and logs; reloaded CRL revokes new clients while established stay; missing/expired
intermediate CRL fails closed; CRL expiry while running logs warning before and error at expiry,
refuses new handshakes until fresh reload; fresh reload clears failure; 7-day timer and re-arm.

Unix: configured uid maps to client name; unknown peer uid is closed; no uid mapping fails startup
naming missing key; duplicate uid rejected.

## 9. Pull request split

Each PR leaves master releasable (existing Unix path and tests stay green):

1. **Config and Unix client identity.** New `[tls]` keys/validation including `max_tls_connections`
   and CRL time validation; `getpeereid()` uid mapping and fatal missing-uid startup error; unique
   `cert_uri`/`uid` checks; tests. Add one line to the security section of `doc/ARCHITECTURE.md`
   mentioning the randomized stack-protector guard. `[server] listen` stays a startup error until PR 3.
2. **TLS connection core.** OpenSSL C-interop, context loading, cert/EKU/SAN/client-name
   authorization, CRL flags, kTLS policy, stable 16 KiB chunk writes, server-owned sent-record
   bound/drain threshold, KeyUpdate handling, half-close state machine and unit/socketpair tests.
3. **TCP listeners, handshake pool and bench.** Balanced listener per handshake thread with accept,
   handshake and authorization there; worker selection/reservation/handover and worker initial read;
   queue/deadline limits; pause/wake resume, drain/abort/failed-worker handling; kTLS record-bound
   counter test; `identityd-bench --tls`, integration/refusal/flood tests and section 7 benchmark run.
4. **Reload and operations.** SIGHUP reload thread with born port and CRL warning/expiry timers,
   established-connection docs, config sample, ARCHITECTURE/PROTOCOL/BENCHMARKS updates, reload tests.
