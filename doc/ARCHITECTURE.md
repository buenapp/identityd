# identityd architecture

How identityd is built and how a request moves through it. This document describes the code;
anything not implemented yet is in [section 9](#9-planned-evolution) and marked as
planned. [Section 10](#10-scale-model) states the scale design and what the measurements
answer. Companion
documents: [PROTOCOL.md](PROTOCOL.md) (wire format) and
[SCHEMA.md](SCHEMA.md) (how consumers model their data).

## 1. Components and layering

identityd is one Zig code base that builds two executables, `identityd` (the daemon) and `idctl`
(an administrative command line client), from a set of modules arranged in layers. Dependencies
only point downward; the programs also use lower layers directly (the daemon opens the LMDB
backend and reads the configuration, idctl uses the client):

```mermaid
flowchart TD
    programs[Programs] --> server[Server]
    server --> mid[Core and Protocol]
    server --> stores[Stores]
    mid --> engine[Engine]
    stores --> engine
```

| Layer | Modules | Role |
|---|---|---|
| Engine | `backend`, `lmdb`, `cbor`, `crypto`, `credential_crypto` | Storage interface and its LMDB implementation, the CBOR codec used for documents, password and token primitives (SCRAM-SHA-256, Argon2id, TOTP, base32, secure zeroing), and authenticated credential record sealing |
| Stores | `identity_store`, `group_store`, `edge_store`, `credential_store`, `audit_store` | Typed records on top of the storage interface: documents with secondary indexes, a directed labeled graph, encrypted credentials per identity, and audit records with lookup metadata |
| Core (credential key) | `credential_key` | Key-file parser and descriptor checks, locked process key-ring allocation, check-record encode, verify and scan |
| Protocol | `protocol`, `validate`, `client` | Frame layout and field codecs, input validation, a blocking client |
| Core | `connection`, `buffer_pool`, `crypto_pool`, `writer`, `audit_retention`, `backup`, `backup_file`, `backup_manifest`, `backup_validate`, `backup_service`, `restore_guard`, `restore_trace`, `restore`, `config`, `openssl`, `tls`, `tls_listener`, `tls_reload` | Per-connection state, the per-worker connection buffer pool, the password worker pool, the group-commit writer thread, backup job state machine, file sink and coordinator, manifest parser, offline backup validation, restore guard lock file, restore sidecar codec and startup restore consumption, offline restore engine, copy/growth gate, the configuration parser, OpenSSL C interop, the TLS connection core, the TCP listener and handshake pool, and the TLS reload/CRL runtime |
| Server | `server`, `worker` | The daemon (acceptor, signals, shutdown, TLS runtime ownership) and the per-core worker event loops with dispatch |
| Programs | `daemon/main`, `ctl/main` | Process startup and shutdown; the administrative client |

### 1.1 Request handling

What a worker uses to turn a frame into a reply:

```mermaid
flowchart LR
    server[server: daemon] --> worker[worker: one event loop per core]
    worker --> connection[connection: buffers, backpressure]
    worker --> protocol[protocol: framing, field codecs]
    worker --> validate[validate: field checks]
    worker --> stores[stores]
    worker --> pool[crypto_pool: password threads]
    worker --> writer[writer: group commit]
    worker --> born[(born event port)]
    pool --> born
    writer --> born
```

### 1.2 Storage stack

How the stores reach LMDB:

```mermaid
flowchart TD
    identity[identity_store] --> backend[backend: storage interface]
    group[group_store] --> backend
    edge[edge_store] --> backend
    credential[credential_store] --> backend
    identity --> cbor[cbor]
    group --> cbor
    credential --> crypto[crypto]
    lmdb[lmdb backend] -. implements .-> backend
    lmdb --> zlmdb[(zig-lmdb, liblmdb)]
```

idctl is a short chain: `ctl/main` uses `client`, which uses `protocol`.

The stores are generic over the backend type (`Store(Backend)`), so the same code runs on LMDB in
the daemon and on an in-memory backend in tests, with no runtime dispatch. Modules `crypto`,
`protocol` and `client` are exported to other Zig packages; everything else is internal.

The only external dependencies are LMDB (through `zig-lmdb`), born (a portable event port over
kqueue, epoll and IOCP) and the C library.

## 2. Process model

- **One process.** `identityd --config <path>` reads the configuration, validates and loads the
  credential key file, opens the database, verifies or creates the credential check records and
  serves until it is told to stop. Without a valid key file it exits before creating or opening
  the database. It does not fork or daemonize itself; a service manager does
  that. The shipped `rc.d` script runs it under `daemon(8)` as an unprivileged user and creates
  the runtime directory with mode 0750 and the database directory with mode 0700.
- **Threads.** Thread per core: 1 daemon thread, 1 writer thread, `server.workers` worker threads,
  `server.crypto_threads` crypto threads, plus `[tls] handshake_threads` and one TLS reload thread
  when `[server] listen` is set, and one audit permission reload thread when the daemon starts
  with a configuration file path. An enabled backup service adds one coordinator thread, and
  each active backup job adds one copy thread and one file-sink thread:

  | Thread | Count | Does | Never does |
  |---|---|---|---|
  | Daemon (main) thread | 1 | Accepts Unix connections and hands each to a worker, watches SIGTERM/SIGINT/SIGHUP, wakes reload threads, shutdown broadcast, closes the backup manager and cancels its active job on shutdown, owns the `--pid-file` and shared restore guard, closes the database, releases the restore guard and removes its pid file before returning, joins the others | Request parsing, database access, TLS or permission file reads |
  | Workers | `server.workers` (1 to 256; default: CPUs of the process cpuset minus crypto threads and handshake threads when TCP is enabled) | Every socket operation of their connections, every database read (including bounded `audit_query` pages), dispatch, encoding replies, TLS record crypto under `ktls = prefer` | Write transactions and their disk sync, password hashing or verification, TCP accepts or handshakes, permission or TLS file reloads, filesystem status calls |
  | Handshake threads | `[tls] handshake_threads` (1 to 64; default clamp(CPUs / 8, 1, 8); only with `listen`) | Each owns one balanced TCP listener, non-blocking TLS 1.3 handshakes, client authorization, kTLS checks and worker handover | Request parsing, database access, file reloads |
  | TLS reload thread | 1 when `listen` is set | Reads and validates cert, key, client_ca and crl files on SIGHUP, builds and swaps the TLS configuration, runs CRL warning/expiry timers | Connections, sockets, database access |
  | Audit permission reload thread | 1 when the daemon starts with a config path | Wakes on SIGHUP, reads the startup config file (regular files only, nonblocking open), parses and validates it and publishes per-client `audit_read` and `audit_expunge` booleans to atomic bits | Connections, sockets, LMDB, TLS files, daemon or worker event loops |
  | Writer thread | 1 | Applies queued writes in group commits (one nested transaction per write), takes the backup copy gate and cancels an active copy before growing the map behind the quiesce barrier | Sockets |
  | Crypto threads | `server.crypto_threads` (1 to 64; default CPUs / 4 clamped to 1..64) | Argon2id and PBKDF2 (SCRAM) work handed to them as jobs | Sockets, database access, anything that blocks on I/O |
  | Backup coordinator, copy and sink threads | One coordinator thread while backup is enabled; one copy thread and one file-sink thread per active job | Coordinator starts one backup job at a time and routes one completion to the originating worker event loop; copy thread runs compacting `mdb_env_copyfd2` into a socketpair and stores its result before closing its endpoint; sink thread owns staging creation, paced writes, SHA-256, fsyncs, manifest, atomic rename and cleanup | Database writes, worker event loops, writer time; storage calls run only on the sink thread, and a blocked sink is never joined by cancellation or shutdown |

  Each worker owns its born event port, slot table, connections, pending-job map, LMDB read
  transaction and counters. Cross-thread shared state is explicit process state: completion
  rings, immutable startup tables and the atomic audit permission bits. Each handshake thread owns its
  born event port, balanced listener, accepted descriptors, `SSL` objects and one deadline timer;
  the reload thread owns its born event port, CRL timer and schedule. The writer and the crypto
  threads push results onto the submitting worker's own completion ring and wake that worker's
  event port. The CPU count comes from the process cpuset (`cpuset_getaffinity`), so a daemon
  started under `cpuset -l` sizes itself to that set.
- **Files and descriptors.**
  - the configuration file, read at startup and reread on SIGHUP only to extract `audit_read`
    and `audit_expunge` booleans (a non-regular file at the path is refused without blocking);
    non-TLS keys other than those two booleans are never reloaded;
  - the mandatory credential key file (`[credentials] key_file`), read once at startup; it must
    be an absolute path outside the database directory, owned by the daemon user with mode 0400
    or 0600;
  - the TLS certificate chain, private key, client CA bundle and optional CRL, read at startup
    and again by SIGHUP; they must be readable by the daemon's user at reload time;
  - the LMDB environment directory (`database.path`);
  - the restore guard file `<database.path>/.identityd-restore.lock`, opened/created once with mode 0600 and held shared by the daemon for its lifetime;
  - the Unix socket (`server.socket`), created with mode 0660 and removed at shutdown;
  - one balanced TCP listener per handshake thread when `listen` is set;
  - one descriptor per client connection;
  - one event port per worker, handshake thread, TLS reload thread and audit permission reload
    thread, and one for the daemon;
  - two broadcast pipes (drain and abort). Signal watches use the built-in event ports, not a
    separate signal pipe;
  - one local socketpair per active backup job between the copy thread and the sink thread.
- **Signals.** From the first statements of `main`, SIGHUP is ignored and on epoll platforms
  blocked in the main thread before any thread exists; born's `blockSignals` is a documented
  no-op on kqueue and uses `pthread_sigmask` on epoll. The daemon event port is created and
  SIGHUP is watched before the configuration and TLS files are read. On kqueue, `watchSignal`
  installs `EVFILT_SIGNAL` and sets the disposition to `SIG_IGN`, so the kernel records every
  later delivery even while the signal is ignored. On epoll, SIGHUP stays blocked in the main
  thread and all later threads inherit the mask, and a signalfd on the daemon port receives the
  blocked signal. SIGHUP arriving during startup is queued and handled once the daemon loop runs:
  it requests the audit permission reload and, when a TLS listener is configured, wakes the TLS
  reload thread for one complete reload; a Unix-only daemon logs that TLS is not reloaded and
  still reloads audit permissions. SIGTERM and SIGINT still stop the process during startup: on
  kqueue their default action applies until `installSignalHandlers` watches them, and on epoll
  they are blocked before threads and consumed as shutdown requests once watched.
  `installSignalHandlers` installs an empty SIGPIPE handler before the listener starts any
  thread: a closed peer produces a write error on that connection instead of killing the
  process, and LMDB's copy writer, which blocks SIGPIPE and waits for it with `sigwait` on
  `EPIPE`, returns instead of hanging. Unix writes use `MSG_NOSIGNAL`; the OpenSSL handshake,
  write and shutdown error paths close or fail the connection on the resulting syscall error.
  A signal delivered between `exec` and the first statements of `main` cannot be caught by the
  process. A reload thread event-loop failure logs an error and shuts the daemon down with
  `ReloadThreadFailed`.
- **Configuration.** `[server]` (`socket`, `listen`, `workers`, `max_connections`,
  `crypto_threads`), `[database]`, `[credentials]` (`key_file`), `[backup]`
  (`directory`, `max_write_rate`), `[audit]` (`retention_days`), `[tls]` (`cert`, `key`,
  `client_ca`, `crl`, `ktls`, `handshake_threads`, `handshake_queue`, `handshake_timeout_ms`,
  `max_tls_connections`), `[client.<name>]` (`cert_uri`, `uid`, `backup`, `audit_read`,
  `audit_expunge`), `[argon2]` and `[scram]` are used. SIGHUP reloads the four TLS files and the
  `audit_read` and `audit_expunge` booleans;
  `uid`, `cert_uri`, client names/indices and every other key keep their startup value until the
  daemon restarts.

### Startup and shutdown order

```mermaid
sequenceDiagram
    participant M as main
    participant D as LMDB
    participant S as Daemon
    participant K as Workers
    participant W as Writer
    participant P as Crypto pool
    participant R as TLS reload thread
    M->>M: parse --config, read and parse identityd.conf
    M->>M: resolve workers, crypto_threads, max_readers from the cpuset
    M->>M: check key path, open and parse [credentials] key_file into a temporary ring
    M->>M: create missing database directory mode 0700 (existing mode preserved; failure names path and error)
    M->>M: open or create restore guard once, take shared non-blocking lock; read-only directory and restore conflict fail here
    M->>D: open environment (map_size, max_readers), open every namespace in one transaction
    M->>D: credential startup: verify or create check, write marker; abort plaintext
    M->>D: audit startup and restore sidecar consume/discard: validate or create state and prune control; consume matching restore sidecar (restore record op 11 + new log id + consumed id in one transaction) or discard mismatched sidecar before listen
    M->>M: build and lock the one-page process key ring from database-listed keys; wipe temp ring
    M->>S: init (event port, broadcast pipes, N workers with slot tables, key ring pointer)
    M->>S: install SIGTERM/SIGINT/SIGHUP watches and empty SIGPIPE handler
    M->>S: listen: bind Unix socket, start writer, crypto pool, handshake pool and TLS reload thread
    M->>S: serve: spawn N worker threads, run the daemon loop
    Note over S: first signal: close and unlink the listener, close backup manager (reject new jobs, cancel active job, wait copy thread only), close the drain pipe, ask the reload thread to stop
    Note over K: each worker stops reading requests; a connection closes once its pending replies are written
    Note over S: a second signal closes the abort pipe: every worker closes its connections at once
    K->>S: each finished worker detaches from the barrier and wakes the daemon
    S->>S: stop handshake pool and reload thread, join all workers
    S->>W: stop (applies queued writes, joins)
    S->>P: stop (join threads, zero queued jobs)
    S->>S: stop backup coordinator (active sink may be abandoned)
    M->>S: deinit (closes service resources when no sink is alive)
    M->>D: close environment
    M->>M: close restore guard descriptor (release shared lock)
    M->>M: unlink and close own pid file if it is still the same inode
    Note over S,R: SIGHUP during service wakes the reload thread; failed TLS reloads keep old state
    Note over S: an abandoned sink keeps only process-lifetime service memory, its descriptors and the backup directory lock; it cleans its staging directory when storage returns
```

If listening or a later `listen` step fails, the daemon exits non-zero and removes its pid file. A
live Unix socket conflict logs `another instance is listening on <socket>` and other Unix socket
open errors log `listening on <socket> failed: <error>`. A TLS listener error names the
configured TLS address: `TLS address <addr> is already in use` on address in use (without
assuming another identityd), otherwise `listening on TLS address <addr> failed: <error>`.
Failures in other steps (`writer`, crypto pool, backup coordinator, TLS reload thread, audit
reload thread, Unix socket registration) name the step and error without an address.

## 3. Execution model

### 3.1 The event loops

**Daemon.** The main thread runs `Daemon.step` until shutdown completes. Its event port holds
the Unix listener, the SIGTERM/SIGINT/SIGHUP watches and a wake. On a listener event it accepts
until `EAGAIN` and gives each connection to the worker with the fewest connections (ties rotate)
through that worker's handoff ring and a `wake()`. `ECONNABORTED` and `EPROTO` (the peer left
before the accept) are skipped; any other error is logged. SIGHUP requests the audit permission
reload and wakes the TLS reload thread when one is configured; a Unix-only daemon logs that TLS
is not reloaded and keeps running while the permission reload runs on its own thread. During
shutdown or drain SIGHUP is ignored. On `EMFILE`, `ENFILE`, `ENOBUFS` or `ENOMEM` the daemon stops monitoring the
listener. A worker that closes a connection while the listener is paused wakes the daemon, which
resumes it. The handshake is a sequentially consistent store-load on `listener_paused` and the
workers' close counters, so no close is missed and the daemon never spins.

The listener's backlog is the kernel's maximum: born calls `listen` with the largest backlog
and FreeBSD caps it at `kern.ipc.soacceptqueue` (4096 by default), refusing connects once 1.5
times that many wait in the queue. A connection storm faster than the acceptor (measured 73000
to 115000 accepts per second on the benchmark host) is therefore refused by the kernel until
the queue drains, and a client or load generator must retry. Deployments that expect large
reconnect storms raise `kern.ipc.soacceptqueue`.

**Handshake threads.** Each handshake thread runs its own born event port with one balanced TCP
listener (`SO_REUSEPORT_LB`) and one deadline timer for its oldest pending handshake. Before any
of these listeners bind, `Pool.init` claims the configured address with a guard TCP socket
(`PortClaim`): it binds the guard with `SO_REUSEADDR` only, sets `SO_REUSEPORT_LB` on the bound
guard (which never listens), binds and listens every thread listener on the guard's bound
address (settling one port when port 0 is configured), and closes the guard after all thread
listeners are bound and on every error path. A second guard for the same address and port fails
`bind` with `AddressInUse` whether the address is held by another guard or by bound listeners,
so a second pool or daemon cannot join a running pool's `SO_REUSEPORT_LB` group. `SO_REUSEADDR`
on the guard lets a restart bind while old connections are closing. This holds for IPv4 and IPv6.
A guard bind for an address not assigned to the host returns `AddressNotAvailable`. Once bound,
the thread listeners are unaffected by closing the guard. A readable
listener drains accepts to `EAGAIN`; each descriptor gets a slot from the thread's share of
`handshake_queue`, reserves the daemon-wide TLS and total connection counters, locks the shared
TLS configuration for one reference, creates the `SSL` and copies the immutable fields into the
`ServerConn`, then releases the configuration reference. The handshake is driven non-blocking on
the same port; on success the thread verifies the chain, clientAuth EKU, URI SAN, kTLS policy and
hands the connection to the least loaded accepting worker. Resource exhaustion pauses the
listener; a later connection close wakes and resumes it. A handshake thread error marks the pool
failed and wakes the daemon to shut down with `HandshakeThreadFailed`.

**TLS reload thread.** When `[server] listen` is set, one reload thread owns its own born event
port and CRL timer. It wakes only for reload requests or the CRL timer. A reload reads and
validates cert, key, client_ca and crl from the startup paths into a new configuration without
holding the configuration mutex, then swaps it under the mutex and releases the old store
reference; failed reloads free the new state and keep the old configuration. The reload thread
never touches a connection. Its event-loop failure logs an error and wakes the daemon to shut
down with `ReloadThreadFailed`. The thread is stopped and joined on shutdown and every failed
startup path.

**Audit permission reload thread.** When `Daemon.Options.config_path` is set (always set by
`identityd` main), one background thread owns its own born event port and wakes only on wake
events. A reload request sets an atomic request flag and wakes the port, so SIGHUP never reads a
file on the daemon thread and repeated SIGHUPs coalesce into at least one complete reload. The
thread opens the startup config path with `O_NONBLOCK`, checks `fstat` for a regular file, reads
at most 1 MiB, and runs the normal configuration parser and `validate`. It matches each startup
client name to one section in the new file and writes the `audit_read` and `audit_expunge`
booleans to that client's `std.atomic.Value(u8)` slots (`0` or `1`). Every startup client name
must be present; new client sections are ignored because they have no running client index. A
read, parse, validation or name-match failure keeps every old bit and increments a failure
counter. Publishing updates already open connections because workers check the atomic bits on
every `audit_query` (before opening a read transaction) and `audit_expunge` request. The thread is stopped and joined before workers and their slots are
freed. Its failure does not stop the daemon; only its own event-port failure ends the thread
after recording a failure.

A worker whose event port fails records the failure, stops taking connections, closes its
connections and wakes the daemon, which then shuts the whole process down and exits with an
error. The daemon skips a stopped worker, and a handoff that races with the stop is refused
and given to another worker.

**Workers.** Each worker thread runs `Worker.step` until it has finished. One step is one call
to its event port's `wait` with no timeout (on kqueue a single `kevent()` call that also submits
every staged registration change), followed by handling the whole batch in a fixed order:

1. the drain and abort broadcast pipes (shutdown);
2. a wake: attach handed-off connections, pop every finished crypto job and writer op of this
   worker and queue their replies;
3. connection readiness: write first if writable, then read and dispatch if readable;
4. the resume ring: connections that used their dispatch budget in an earlier batch dispatch
   once more;
5. end of batch, in this order:
   - flush every connection that queued replies once (a connection paused by backpressure
     resumes here and may dispatch more requests);
   - reset the batch's read transaction;
   - reap connections marked for closing: they are removed from the port and closed here, so a
     slot is never reused while events for its old descriptor can still appear in the same
     batch;
   - acknowledge the quiesce barrier if the writer has raised one.

Reads run inside one LMDB read transaction per batch. It is renewed by the batch's first read
and reset at the batch's end, after the flush, which is the last point that can dispatch a
read. It is also reset before each pop of writer completions, so a read resumed by a completion
sees that write. No batch ends with the transaction active, so a read sees every write
acknowledged before its batch began, on any worker.

One connection dispatches at most 256 frames per batch, whichever path resumes its parsing. A
connection that uses its budget is queued on the resume ring and runs once in each later batch,
so one pipeline cannot starve its worker's other connections; while the ring is not empty the
event port's wait is a non-blocking poll, because input work is already pending.

Timers are born deadlines, never I/O drivers: one per handshake thread for its oldest handshake
deadline and one on the reload thread for the next CRL warning or expiry boundary. Every loop
otherwise sleeps until a descriptor is ready, the writer or a crypto thread finishes work, the
daemon hands over a connection, or a signal arrives.

### 3.2 Connections

`server.max_connections` is the daemon-wide connection total, split across the workers: each
worker's slot table holds `ceil(max_connections / workers)` slots, allocated at startup. An
explicit value ranges from 1 to 1048576 and is refused at startup when the descriptors
available do not cover it; unset, it defaults to `min(65536, descriptors available)` after a
reserve of 64 descriptors plus 4 per worker and 2 per handshake thread when TCP is enabled
(the daemon raises the soft `RLIMIT_NOFILE` to the
hard limit first). One slot costs 144 bytes of bookkeeping, written once at startup; a
connection costs nothing more until it holds bytes. A connection accepted when the total is
reached, or when no accepting worker has a free slot, is closed at once without a response
frame. The slot index travels as the event's user data; a per-slot
generation counter changes every time the slot is reused, so work addressed to a previous
connection in the same slot is recognized and dropped.

Buffers come from the worker's `BufferPool` and only while they hold bytes: an idle connection
holds none. The pool has six fixed size classes, 4 KiB up to one and two maximal frames, and a
buffer grows to the next class when bytes no longer fit; the class a buffer reached becomes the
hint at which the next acquisition starts, so a connection that regularly moves large frames
does not climb the classes again. Each class retains at most 4 MiB of free buffers for reuse;
anything beyond that returns to the backing allocator. A read or write allocation failure
closes that connection. Consumed input bytes are zeroed as parsing advances, unconsumed input
is zeroed when the connection closes, and the write buffer of a connection whose replies
carried a secret (a TOTP secret or SCRAM credential) is zeroed before it returns to the pool.

```mermaid
stateDiagram-v2
    [*] --> open: accepted into a free slot
    open --> paused: write buffer cannot hold another reply
    paused --> open: buffered replies written
    open --> draining: peer closed its side, or server shutting down
    paused --> draining: server shutting down
    draining --> closing: no pending replies and nothing left to write
    open --> closing: framing error, write error, or second signal
    paused --> closing: write error or second signal
    closing --> [*]: reaped at end of batch, slot freed
```

- **Reading.** Read interest is persistent and edge-triggered, so the worker reads until `EAGAIN`
  and parses every complete frame in the buffer, dispatching them in order. The read buffer
  grows within one maximal frame.
- **Backpressure.** The logical write budget is two maximal frames, whatever the physical
  buffer's size. A request is dispatched only if its reply is guaranteed to fit: free space,
  minus what pending deferred replies have reserved (1 KiB each), must hold one maximal frame.
  Otherwise the connection is paused; its unparsed input stays in the
  read buffer and parsing resumes when writes free space. Other connections are unaffected.
- **Writing.** Replies queued during a batch are written once per connection at the end of the
  batch (earlier only when the write buffer cannot take another maximal reply). Write interest is
  armed only when a write returns `EAGAIN` and dropped again once the buffer is empty.
- **Ordering.** Replies that are computed on the worker thread are written in request order.
  Replies computed by the crypto pool or the writer (deferred replies) may overtake or trail
  them; every reply carries the `request_id` of its request, which is how clients match them.
  Requests are still applied to the database in dispatch order per connection (3.4).

### 3.2.1 TLS connections and reload

When `[server] listen` is set, TCP accepts only TLS 1.3 with a mandatory client certificate.
Cipher suites are fixed to `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` and
`TLS_AES_128_GCM_SHA256`, groups to `X25519:P-256`, and tickets, session resumption and
renegotiation are disabled. Client trust is only `[tls] client_ca` under `PARTIAL_CHAIN`; the
system trust store is never loaded. A client certificate must have the `clientAuth` Extended Key
Usage and exactly one URI SAN matching a configured `[client.<name>] cert_uri`. The handshake
threads own the balanced TCP listeners, handshakes, authorization and worker handover; workers
never accept TCP.

The current TLS configuration is a `TlsConfig*` protected by a mutex and reference count. A
handshake thread locks the mutex, takes one reference, creates the `SSL` object and copies the
immutable fields the connection needs after creation (allocator, client table slice, kTLS policy,
drain threshold) into `ServerConn`; it then releases the reference. The `SSL` keeps its
`SSL_CTX` alive for as long as the connection exists. Reload builds a new configuration without
holding the mutex and replaces the current one under the mutex; the old configuration is freed
when its last reference drops, so an established connection can keep using the old `SSL_CTX`
while the configuration object itself is already freed. The client table is immutable startup
data valid for all connections. Handshakes accepted before a swap may finish on the old snapshot;
handshakes starting after the swap use the new snapshot.

On the data path, a worker reads through `SSL_read` and writes through one pooled 16 KiB output
chunk whose pointer and length never move during a retry (`SSL_MODE_ENABLE_PARTIAL_WRITE`, never
`ACCEPT_MOVING_WRITE_BUFFER`). `[tls] ktls = require` refuses a connection unless both directions
are offloaded; `prefer` logs `sw` and continues in user space. The server bounds its encrypted
records from `SSL_write` results and drains a connection at 2^23 records so the client reconnects
with fresh keys; peer KeyUpdate ends the connection.

SIGHUP on the daemon port wakes the reload thread, which reads and validates cert, key,
client_ca and crl from startup paths, builds the new configuration and swaps it. Any read, PEM,
key-match, purpose, EKU or CRL error frees new state, logs the file and reason (the startup
messages) and keeps the old configuration; success logs one line. Multiple SIGHUPs during one
reload lead to at least one more complete reload. Only those four TLS files are reloaded into the
TLS configuration; every other TLS key keeps its startup value (audit permissions reload
separately on their own thread). A failed reload never drops connections, and an
established connection is never revalidated: a client certificate revoked by a later CRL stays
connected until its connection closes, while new handshakes are refused.

Optional CRL checking uses `X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL` with a verify
callback that exempts only the last chain certificate (the `PARTIAL_CHAIN` trust anchor) from CRL
lookup and validity errors and never exempts `X509_V_ERR_CERT_REVOKED` or errors at a lower
depth. Startup and reload require each CRL `lastUpdate <= now < nextUpdate` and log each CRL's
issuer, `nextUpdate` and remaining time. The reload thread's born timer logs a warning 7 days
before the earliest `nextUpdate` (immediately if less remains) and an error at expiry; every
firing compares the wall clock again and re-arms when early, and multi-year intervals clamp to
born's maximum arm and re-arm. A reload cancels the old timer and replaces the schedule. If the
timer cannot be armed the failure is logged and serving continues; OpenSSL still refuses an
expired CRL. These messages do not pass through the handshake failure warning limiter.

### 3.3 Deferred work (crypto pool)

Work that must not block a worker is deferred: the handler submits it and reserves reply space,
and the reply is written when its completion arrives on `Event.wake`. Writes use this mechanism
through the writer (3.4); so does password work. Password hashing and verification take
milliseconds to seconds by design, so they never run on a worker thread:

1. A handler builds a job (the password is copied into a fixed buffer inside the job), submits it
   to the pool and records `job id -> (slot, generation, request_id)`. The connection reserves
   1 KiB of write space for the coming reply.
2. A crypto thread takes the job from a bounded queue (256 jobs across all workers), computes,
   zeroes the job, pushes a completion onto the submitting worker's own ring, and wakes that
   worker's event port. Wakeups coalesce, so the worker always drains its whole ring.
3. The worker pops completions, looks up the destination in its own pending map, and queues the
   reply only if the slot still has the same generation; otherwise the result is discarded.

The password requests are the pool's users: `set_password` submits a `password_set` job and
`verify_password` a `password_verify` or `scram_verify` job, or an `argon2_hash` job of the
same cost when the id is unknown or has no credential (the equal-cost path, section 7). One
connection may have at most 16 password jobs in flight; beyond that parsing of the connection
waits for a completion. The pool queue holds 256 jobs across all workers, and a full queue
answers `busy` `CryptoQueueFull`.

`set_password` is staged: its hash runs in the pool, and its database write is submitted only
when the hash completes. The write keeps the request's reply reservation and its place among
the connection's writes, so requests of that connection dispatched later still apply after it;
while a staged write is pending, parsing of the connection waits. When a `verify_password`
succeeds for an identity that has no SCRAM credential, the job also derives one with the
configured iterations and the worker submits an `upgrade_scram` write before answering true,
so the credential appears on the first login.

### 3.4 Writes

Every mutating request goes to the writer thread (`Worker.submitWrite`) and completes like a
crypto job (3.3): create and delete for identities and groups, `set_handle`, add and
remove for edges, and the credential writes `set_totp`, `verify_totp` and `remove_credential`
straight from their handlers, `set_password` and `upgrade_scram` after their crypto stage.
`verify_totp` is a write because accepting a code stores its step, so a code cannot be
redeemed twice. The handler reserves reply space (1 KiB), and the reply is written when the
completion arrives, only if the slot still holds the same generation. A full writer queue (its
capacity is shared by all workers) is answered with `busy`.

- **Group commit.** The writer takes up to `database.writer_batch` (default 1024) queued ops,
  opens one write transaction and applies each op in a nested child transaction: a failing op
  rolls back alone and sibling ops still commit. It then commits and syncs once for the whole
  group.
- **Audit write path.** Recorded operations build their CBOR record into a reused 16 MiB
  writer-owned group buffer before the child commits, using no general allocation per
  operation. A child commits or aborts with its record bytes; after the child loop one parent
  append pass assigns sequences from `0x00state`, calls `MDB_APPEND` on `audit`, updates the
  open-block Bloom accumulator and wall-time range, writes closed-block filters and block state
  at the 4096-record boundary, and updates `0x00state.next_seq` before the single parent commit.
  The first recorded op reserves the state key; every recorded op reserves its worst-case
  record, closed-block and state keys and pending bytes before admission, and failed or no-op
  children release their reservations. `MapFull` during append or commit restores the group
  snapshot of `next_seq` and the open-block accumulator and uses the grow-and-retry path; other
  append errors fail the group with `Storage`.
- **Client context.** The writer copies the client name, transport, Unix peer uid or TLS
  numeric peer address and port into each op at creation. The context is fixed at accept or TLS
  authorization and survives connection close and slot reuse.
- **Dirty-key budget.** LMDB cannot spill a parent transaction's dirty pages while a child runs,
  so a group closes early once the parent writes, reserved audit keys and the next op's store
  and audit maxima would exceed `database.writer_dirty_keys` (default 16384) or the pending
  byte cap; an op whose maximum alone exceeds the key budget runs alone.
- **Read-your-writes.** Writes of one connection apply in submission order, and a read is not
  dispatched while its connection has writes in flight: parsing stops there and resumes when the
  last write completion arrives. Password requests order the same way: a staged `set_password`
  holds the parsing of its connection from its crypto stage on, so a later write or read of the
  same connection never overtakes it. Other connections are unaffected.
- **Map growth: gate and barrier.** On `MDB_MAP_FULL` the writer first takes the backup
  copy/growth gate (`backup.Manager`, states idle, copying, grow-waiting/growing). If a
  compacting copy holds the gate, the writer cancels it by shutting down the socketpair and
  waits only for the copy thread to release the gate; workers keep serving reads while that
  copy unwinds. The writer then raises the quiesce barrier: it wakes every worker, waits until
  each has acknowledged at the end of a batch (its read transaction reset), calls
  `mdb_env_set_mapsize`, releases the gate and workers and retries, up to 8 attempts. A
  finished worker detaches and is not waited for. The workers are parked while the barrier is
  up; section 6 states this exception. A new backup job cannot start while the gate is
  grow-waiting or after the manager is closed. The compacting copy writes through LMDB's
  output-writer thread in double-buffered `MDB_WBUF` chunks and observes the cancelled socket
  only at a buffer handoff, so a cancel waits for up to two buffer fills. `build.zig` sets
  `MDB_WBUF` to 65536 for every binary and test that links LMDB. At 1,000,000 identities and
  default 512M pacing on freshly copied source with an active copy, 64 KiB measured
  `Job.cancel` 1.00 to 6.25 ms (median 3.05) and client growth wait 21.0 to 24.5 ms (median
  22.9) across 10 growths; 1 MiB measured `Job.cancel` 22.37 to 138.59 ms (median 78.73) and
  client wait 41.3 to 160.4 ms (median 98.9) across 30 growths. Complete copy time with cold
  and resident source pages showed no reliable difference across 16, 64, 256 KiB and 1 MiB
  (64 KiB median `copy_ms` 5268.9 ms cold and 2612.8 ms resident; 1 MiB 5164.8 ms cold and
  2694.6 ms resident); design section 3.4 has the ranges. A stalled sink cancels in the
  sub-millisecond measurements above.
- **Backup manager lifetime and close.** `backup.Manager` owns the active job slot, the
  copy/growth gate, job pin counts and the closed flag under its mutex. `beginGrowth` pins the
  active job until the writer's matching `endGrowth`; `cancelActive` and `close` pin the active
  job until `Job.cancel` returns, including its wait for the copy thread and the condition and
  mutex unlock. `Job.deinit` joins the copy and sink threads, closes any endpoints they left,
  releases the active slot and waits on the manager condition for every pin to reach zero, so
  no canceller can touch a freed job. The backup service calls `Job.deinit` only on the sink
  thread after the coordinator sets `coordinator_released`, then clears the active job and frees
  the `ServiceJob`; the coordinator never frees jobs and never waits for pins or a blocked sink.
  Lock order is job mutex then manager mutex; no manager
  method calls into a job while holding the manager mutex. The backup service takes its mutex
  before `Job.snapshot` in `activeSnapshot`, and job paths enter the service mutex only after
  releasing the job mutex (observer notification and `on_sink_exit`). Manager close sets the closed flag
  under the mutex and cancels the job that already holds the slot; afterwards `Job.start` and
  `Job.coordinatorStartCopy` return `error.ManagerClosed` and start no copy thread. Close waits
  only for the active copy thread, never for a blocked sink, and no compacting copy is active
  when the database closes. `Sink.receive` succeeds only at end of file; the job checks the
  socket after a successful receive and fails the job with `SinkReceiveIncomplete` if bytes
  remain or the copy endpoint is still open.
- **Hot backup service.** `backup.Service` owns the manager, backup directory descriptor and
  `.identityd-backup.lock`, coordinator thread, worker completion rings and all allocated
  backup jobs. `[backup] directory` is checked at startup for ownership, mode 0700, not being
  or lying inside the database directory, and not containing the credential key file; backup
  is disabled when it is unset or the lock is held by another process (the daemon logs
  `BackupDirectoryInUse` and does not remove `.tmp-*`). Only while holding the lock does
  startup remove owner-owned `.tmp-*` entries. The coordinator starts at most one file-sink job
  at a time; second requests get `busy` `BackupBusy`, a disabled daemon answers `internal`
  `BackupDisabled`. The file sink creates mode 0700 staging, a mode 0600 `data.mdb` and
  `manifest`, paces output with a token bucket at `max_write_rate` (default 512M), hashes the
  closed data file with SHA-256, fsyncs data, manifest, staging directory, renames the complete
  staging directory to `backup-<UTC>-<counter>`, and fsyncs the backup directory. For each
  candidate counter starting at the job's `next_backup_id` value (1 at daemon start), the sink
  checks `fstatat` (`AT.SYMLINK_NOFOLLOW`) and then calls `renameat`, advancing the counter by 1
  in the same UTC second (without sleeping or waiting for the next second) when an entry exists
  or `renameat` returns `PathAlreadyExists` or `NotDir`, and failing with
  `BackupNameCollisionLimit` after `PUBLISH_MAX_ATTEMPTS` (64) candidates. The exclusive backup
  directory lock bars other daemons from publishing and a directory `renameat` never replaces a
  file, symlink or non-empty directory; cleanup removes only unpublished `.tmp-*` staging. The
  client reply path, `resultPath` and `backup complete` log line use the published name. The manifest
  is the strict format 1 text with exact data size and digest. Every storage syscall runs on
  the sink thread; the coordinator never holds the manager mutex across one. The sink leaves
  its starting wait for both `copying` and `copied`, and its exit path asserts a terminal job
  state. The coordinator does not free jobs: it sets `coordinator_released`, then the sink
  thread waits for that, calls `Job.deinit` to wait for every writer pin, clears the active
  slot and frees the `ServiceJob`. The service, jobs and file-sink contexts live in
  process-lifetime `smp_allocator` memory: after daemon shutdown, `Daemon.deinit` detaches the
  owner but a blocked sink retains the service, backup lock, directory descriptor and job
  memory; the sink removes staging, releases the service resources last, closes the lock and
  directory descriptors while the `Service` allocation stays valid for process lifetime.
  Shutdown never waits for a blocked sink or for pins. This is the one resource a predecessor
  stuck in kernel exit retains.
- **Offline backup verification.** `backup_validate` checks an open backup or staging directory
  without touching the target or opening the daemon socket. It checks directory and entry
  metadata, parses the strict manifest, hashes `data.mdb`, then forks a child with core dumps
  disabled and output redirected. The child ties itself to the parent with procctl
  `PROC_PDEATHSIG_CTL` and a `getppid` race check, checks the metadata page count against the file
  length, reads every page header from the hashed descriptor in constant memory and requires the
  stored page number to match the page position while skipping overflow continuation pages, opens
  the backup with LMDB `MDB_RDONLY|MDB_NOLOCK` on the validated directory, compares
  the LMDB descriptor device and inode with the hashed descriptor, checks the exact namespace
  set (pre-audit seven namespaces without marker, or nine namespaces with both audit
  namespaces, credential schema marker and schema version 1; any other set is
  `NamespaceMissing` or `NamespaceExtra`) and that every main database namespace entry has the
  LMDB database record size, then scans each namespace through one shared helper: keys strictly
  ascending, walked count equal to `mdb_stat`, per-key lookup returning the same mapped record
  address and length, and schema/record decode. It checks references between namespaces with one
  lookup per row: identity and group index rows match rows the record demands using the stores'
  shared row iterators and the walked row counts match the expected counts, each forward edge
  has a reverse edge with the same value and equal namespace counts, and each credential names
  an existing non-deleted identity; any break is `BrokenReference` naming namespace and record
  kind. Edge endpoints are not checked because the daemon allows them to name missing records.
  In the nine-namespace schema it also validates `0x00state` above the highest record,
  `0x00prune` (sorted non-adjacent ranges below `next_seq`, exact `removed_records` equal to
  `next_seq - 1` minus present logical sequence count, no listed range containing a present
  sequence), every audit record key/part/CBOR field, sequence gaps covered by listed prune
  ranges, closed-block filter and block time state against the records (exact filter and min/max
  when `dirty` is 0; superset filter bits and containing min/max when `dirty` is 1; filter and
  state required when a closed block still has records and forbidden when it has none), and
  the credential schema marker. With `ranges_evicted > 0`, missing sequences outside listed
  ranges are reported as `UnverifiedGap` warning ranges (up to 64 listed plus exact range total)
  without failing validation while all other checks still apply. It runs the shared startup key checks
  and authenticates every credential, then rechecks file and directory metadata. The
  child returns a defined binary result message that the parent decodes with range checks; the
  parent waits for the pipe through a born event port on every supported platform with an
  absolute deadline derived from data size, monitors restore's self-pipe in the same wait to
  kill and reap the child and return `RestoreInterrupted`, maps child death or a malformed
  message to named `BackupDamaged` or `ScanTimeout`, and reports no raw child output. `idctl
  restore --check`
  escapes every printed field, prints a named failure with file, namespace and record kind and
  prints `warning: UnverifiedGap sequences <first>..<last>` lines for unverified gap ranges,
  exits 0 only for full verification (including verified backups with `UnverifiedGap` warnings),
  1 for a failure or `CredentialChecksNotRun` when the key
  file is absent or unconfigured, and 2 for usage. The usage text refers to design section 10 for
  failure names. The backup directory remains unchanged and no lock file is created, so the check
  works while the daemon runs and takes another backup.
- **Offline restore.** `idctl restore --config <conf> --backup <dir> [--replace]` runs offline
  with the daemon stopped and loads only the config's database path, key file and map size. It
  works relative to one open target directory descriptor.
  - **Target and guard.** Target directory symlink is a named failure; a missing directory is
    created mode 0700 owned by the effective uid and its parent directory is fsynced; an
    existing directory keeps its mode and owner after an ownership check. Restore opens or
    creates the restore guard once (a concurrent creation loser reopens the existing guard with
    the same checks), takes a non-blocking exclusive `F_WRLCK`, fails `DatabaseInUse` when a
    daemon holds the shared lock or `RestoreInProgress` when another restore holds it, and
    cleans stale `.restore-<pid>-<counter>` entries only while holding the guard. Only a
    directory owned by effective uid, mode 0700, link count 2, containing nothing or a regular
    mode 0600 single-link effective-uid `data.mdb` is removed, checked through descriptors
    relative to the target directory; staging and `data.mdb` opens use `O_NONBLOCK` before
    type checks, and other entries including named pipes are left with a warning naming them.
    It checks an existing target `lock.mdb` with `O_RDWR|O_NOFOLLOW`, owner, single-link and a
    non-blocking exclusive LMDB byte-0 lock, holding that descriptor through rename and
    removal; a missing lock is allowed after a prior restore.
  - **Staging and validation.** The backup source directory, manifest and data file are opened
    read-only and checked without links; the data is streamed into a staging directory relative
    to the target fd while hashing and counting, compared with the manifest, fsynced, and
    validated only through `validateStagingDirectory`, so credential checks must be verified
    before any target change (`CredentialChecksNotRun` otherwise). Pre-audit seven-namespace
    backups validate and restore; the next daemon start opens the nine namespaces, adds the
    schema marker, and creates audit state and prune control.
  - **Replacement.** On `--replace` an existing `data.mdb` is hard-linked to
    `data.mdb.replaced-<UTC>` (with a counter in the same second), the target directory is
    fsynced, and the staged inode is rechecked for device, inode, size and modification time
    right before the atomic rename. The target directory is fsynced after rename, the old
    `lock.mdb` is unlinked and the directory fsynced again, staging is removed and the guard
    released.
  - **Signals and output.** SIGINT/SIGTERM set a flag and write a non-blocking self-pipe; the
    validation wait monitors it with the child pipe, kills and reaps the validation child, and
    returns `RestoreInterrupted` before staging cleanup; after rename the remaining steps
    finish. Success prints restored backup, creation time, target, counts, preserved file and
    the section 9 operator warnings; if writing or flushing that report fails, standard error
    says the restore completed and names the preserved old database, and the exit code remains
    0. Failure prints the same escaped named line as `--check` plus one target-changed
    sentence; exit codes are 0, 1 and 2. The design details and failure names are in
    `doc/design/backup-restore.md` section 8.
- **Backup authority and protocol.** Tag `0x50` takes no payload. Only a Unix connection
  mapped to a `[client.<name>]` with `backup = true` and `uid` may request it; TLS connections
  get `invalid_request` `BackupUnixOnly`, Unix clients without the permission get
  `invalid_request` `BackupForbidden`. The request never chooses a path. Coordinated completion
  is posted to the originating worker's completion ring and wakes its event port; the worker
  answers `ok` with the absolute completed path, `busy` `BackupBusy`, `canceled`
  `BackupCanceled`, or `internal` (`BackupDisabled`, `BackupFailed` or the I/O error name).
  A client disconnect drops only the reply; the job continues to a complete backup or none.
  Map growth cancels only a copying job; shutdown cancels before the publish commit, and a job
  already in `publishing` finishes its complete final directory. `idctl backup` sends one
  request, prints the returned path and exits 0, or prints the daemon error and exits 1.
- **Audit read authority and execution.** Tag `0x51` (`audit_query`) is served by workers on both
  Unix and mutually authenticated TLS connections, gated by the per-client `audit_read` atomic
  bit (default false). Refusal is `invalid_request` `AuditForbidden` before a read transaction
  opens. Each request validates kind, value length, range order, limit and cursor fields, then
  uses one snapshot that is reset before returning. Page budgets are 16 records and 32 KiB
  encoded; scans decode at most 16 parts, by-id lookups probe at most 16 Bloom filters and read
  at most 256 block states per request. Status reads control records and stored counters and
  never makes filesystem calls on the worker. Stored record/filter/block-state damage answers
  `internal` naming the sequence/part or block. Full layouts are in
  [PROTOCOL.md](PROTOCOL.md#audit-queries).
- **Audit expunge authority and execution.** Tag `0x52` (`audit_expunge`) is accepted only from
  Unix connections with per-client `audit_expunge = true` and `uid`; TLS and unauthorized Unix
  requests get `invalid_request` `AuditExpungeForbidden` before decode. Workers only submit an
  unrecorded writer op and never open write transactions. The writer runs job creation alone in
  one top-level write transaction: entity/tombstone row checks in `identities` and `groups`,
  bounded two-direction edge existence checks via `<target>\0` prefix seeks on `edges` and
  `edges_rev` (no table scans), one-at-a-time check and `0x00expunge` job write all commit or
  abort together. After commit the writer activates the in-memory job (`self.expunge_job`) and
  publishes live counters in `published_expunge` atomics; on startup `initAuditState` loads the
  job before listeners accept connections, so writer target-naming writes get `busy`
  `AuditExpungeBusy` from the first request after restart (`set_password` answers `not_found`
  from the worker identity lookup before submission). `apply` checks the active target against op ids before
  store calls so refused ops write nothing and append no audit record. Job creation also runs
  isolated from sibling ops in `commitGroup` so its in-memory activation follows only its own
  committed transaction.
- **Writer maintenance schedules and expunge steps.** Cleanup has the record sweep and block
  scan schedules, and a running expunge job is a third independent schedule with due time
  `next_expunge_mono_ns` and its own write-transaction counter. An active open-block
  accumulator rebuild after open-block cleanup removal has its own fourth read-only due time
  `next_open_rebuild_mono_ns` (no write budget, at most 1,024 decoded records per step; it
  never changes record cleanup timers). `next_cleanup_mono_ns` is the minimum of the due
  times and feeds the writer's condition-variable timeout together
  with guard-persist and disk-check deadlines. Every writer loop turn drains and commits queued
  writes first and then runs at most one maintenance unit from a schedule whose own due time
  has passed; when several are due they take round-robin turns so no schedule runs during its
  own 1 s or 60 s pause and none delays another past its turn. Expunge steps read and stage in a
  read transaction and apply rewrites, block filter updates, marker appends and cursor/job
  writes in one write batch on the single writer thread (so no other writer can append between
  planning and commit). Read-only expunge steps commit no write transaction and do not count
  against the 16 write transactions per burst budget (16 write txns then 1 s expunge-only pause).
  Each step is bounded at 1,024 record parts examined (and decoded), 16 filter probes, and 256
  parts or 64 KiB rewritten; no maintenance step decodes more than 1,024 records for open or
  closed filter rebuilds (rebuilds run incrementally during the planner scan or in bounded
  rebuild chunks). Rewrites and their proof markers commit together; summary marker,
  `0x00explast` write and `0x00expunge` deletion commit atomically once the cursor has reached
  `next_seq` inside the finishing transaction and the open accumulator is exact. Open-block
  change tracking (`job.block_changed`) stays set until the exact open accumulator is
  installed or the exact closed filter is written, so a job never finishes with a dirty
  closed filter holding removed target bits. Failed write
  steps keep the job and pause expunge 1 s (`last_error = write`); `MapFull` grows the map via
  `quiesceAndGrow` and retries; metadata/filter errors set `last_error = meta` and retry after
  60 s; undecodable records block the cursor at that sequence with 60 s retries and live status
  flags.
- **Pid file and shutdown.** `--pid-file` makes identityd write `<pid>\n` with mode 0644 and
  keep the descriptor for its lifetime; the rc.d script passes this option instead of
  `daemon(8) -p`. Startup opens the path and checks the descriptor with `fstat`: a zero link
  count (path unlinked between open and `fstat`) retries, and a link count above one fails with
  `MultipleLinks`. It locks the descriptor and compares the path inode with the descriptor
  inode; if a predecessor unlinked and closed the path between open and lock, the open/lock
  sequence retries up to eight times and fails with `PidFileRace` if the path keeps changing.
  If the predecessor still holds the lock during that window, startup exits 1 printing
  `identityd: pid file <path>: PidFileInUse`, and the operator retries the start command after
  the predecessor releases it. Shutdown releases listeners and socket, cancels
  the copy and waits only for the copy thread, drains workers, stops handshake/reload threads,
  writer, crypto pool and backup coordinator, closes the LMDB environment, releases the restore
  guard, removes the pid file only when the path still names its own inode, and closes its
  descriptor before returning. After the key-file checks and before opening the database, backup
  directory or guard, startup creates a missing database directory mode 0700 with parents as
  before (an existing directory keeps its mode, and a missing or invalid key file creates
  nothing); creation failure reports the path and error. Startup then opens or creates
  `<database.path>/.identityd-restore.lock` once, checks owner, mode 0600 and single link, and
  takes a non-blocking shared lock; a restore guard conflict fails immediately with
  `RestoreInProgress`, and a read-only database directory reports the guard path and reason.
  The guard descriptor closes after the database and backup copy thread are finished and before
  pid-file cleanup. A replacement can bind the socket, open the database, write its own
  pid file and serve while a predecessor is stuck in kernel exit with only the backup directory
  lock and sink descriptors. `rc.subr stop` and `restart` wait in `wait_for_pids` for a PID captured
  from the pid file before signaling; if a predecessor is already stuck in exit and has
  removed its pid file, operators run `service identityd start` (after confirming the old pid
  file is gone), not `stop` or `restart` against the old PID. The design's operator note is in
  `doc/design/backup-restore.md` section 5.2.
- **Map growth: readers, copies and failures.** A read-write open reserves a larger address-space
  map (see Map size in section 5), so configured `map_size` crossings do not reach `MapFull`, do
  not call `growMap` and do not raise the quiesce barrier; the interlock below remains the
  fallback when the reservation is refused or exhausted. Crossing and fallback results are in
  [BENCHMARKS.md](BENCHMARKS.md). The backend interlocks the resize with its
  readers and copies. Every read transaction counts itself in `active_readers` before
  `mdb_txn_begin` or `mdb_txn_renew` touches the map, every compacting copy counts itself in
  `active_copies`, and `growMap` raises a `resizing` flag before it loads both counts (both
  sides sequentially consistent). The outcomes:
  - A reader that slips past the count sees the flag and backs off with `Resizing`, answered
    `busy` to the client (retryable, see PROTOCOL.md).
  - `growMap` refuses with `ReadersActive` when the reader count is nonzero and `CopyActive`
    when the copy count is nonzero, so a barrier or gate violation fails the write group or
    the read instead of remapping the file under a live reader or copy. Every read transaction
    in the process must belong to a barrier participant (a registered worker loop, which resets
    and parks it): one left open by anything else fails the group with `internal`
    `ReadersActive`, not `MapFull`, and does not set the sticky growth failure; a copy active
    without the gate fails the group with `internal` `CopyActive` the same way.
  - If growth fails, every op of the group fails with `internal` "MapFull", and later groups
    that meet a full map fail at once until a group commits again.
- **Core dumps.** The LMDB map is marked `MADV_NOCORE` when the environment opens and again
  after every `mdb_env_set_mapsize` (a resize remaps), so a crash dump does not carry the map's
  credential and document pages. A reserved read-write map does not remap at configured-size
  crossings, so the `kern.proc.vmmap` scan (LMDB exposes `me_mapaddr` only with `MDB_FIXEDMAP`)
  and `madvise` run at open while few pages are resident (see [BENCHMARKS.md](BENCHMARKS.md)).
  A failure to advise is logged and not fatal.
- **Delete cascade.** Deleting an identity or a group removes its edges (forward and reverse) in
  the same transaction when it has at most `database.delete_edges_max` (default 1024) edge
  entries; above that the request fails with `has_edges` and nothing is deleted. Deleting an
  identity also removes its credentials in the same transaction, and the store's document
  update removes them too when the status changes to `deleted`.
- **Store wrappers.** The stores also offer self-contained write methods (`create`, `update`,
  `remove`, and all of `CredentialStore`'s writes) that open their own single batch. They are for
  tools and tests; nothing on the wire path may call them, because they would block a worker on
  LMDB's writer lock and sit outside the barrier.

## 4. Dataflow

### 4.1 A read request

```mermaid
sequenceDiagram
    participant C as Client
    participant L as Worker thread
    participant St as Store
    participant DB as LMDB
    C->>L: frame (request_id, get_identity, id)
    L->>L: parse frame, decode fields, validate id
    L->>DB: first read of the batch: renew the worker's read transaction
    L->>St: lookupIn(txn, id)
    St->>DB: get identities[id] (a slice of the memory map)
    St-->>L: IdentityView (slices of the mapped document, no allocation)
    L->>L: encode identity_result into the worker's scratch buffer, copy it into the write buffer (same request_id)
    L->>DB: end of batch: reset the read transaction
    L-->>C: one send per connection with every reply of the batch
```

A read request allocates nothing once the worker's pool holds its buffers (the first reads of
a worker allocate them): the document is decoded by a pull CBOR reader over the
mapped bytes, the reply is encoded in the worker's scratch buffer and copied once into the
connection's pool-backed write buffer. Traversals
reuse one cached cursor per namespace of the worker's read transaction. Each worker counts the
allocations made while handling reads (`read_allocations`, logged at shutdown); the benchmarks
record it as zero past the pool warmup.

### 4.2 A write request

```mermaid
sequenceDiagram
    participant C as Client
    participant L as Worker thread
    participant W as Writer thread
    participant St as Store
    participant DB as LMDB
    C->>L: frame (request_id, create_identity, fields)
    L->>L: decode fields, validate; for user and bot types generate the opaque id, normalize the optional handle
    L->>W: submit op to the bounded queue, reserve reply space
    Note over L: worker keeps serving other events
    W->>W: take a group of queued ops, open one write transaction
    W->>St: createIn inside this op's child transaction
    St->>DB: id exists? email or handle taken? other entity kind holds the id?
    St->>DB: put document + index entries
    W->>DB: commit once for the group (synced to disk)
    W-->>L: op pushed to this worker's completion ring, its event port woken
    L->>L: generation still matches? queue reply
    L-->>C: ok carrying the assigned id, or err with error code and name
```

### 4.3 A request with password work

`set_password` crosses the pool and the writer before it replies:

```mermaid
sequenceDiagram
    participant C as Client
    participant L as Worker thread
    participant P as Crypto thread
    participant W as Writer thread
    C->>L: frame (request_id, set_password, id, password)
    L->>L: decode, validate; look the id up in the batch's read transaction (exists and not deleted?)
    L->>P: submit password_set job (password copied, caller copy zeroed)
    Note over L: worker keeps serving other events; parsing of this connection waits
    P->>P: Argon2id hash plus SCRAM material, zero the job
    P-->>L: completion on this worker's ring, its event port woken
    L->>W: submit the set_password write (PHC string and SCRAM credential), keeping the reply reservation
    W->>W: apply in the group commit, sync once for the group
    W-->>L: write completion on this worker's ring
    L-->>C: ok or err with the original request_id
```

`verify_password` reads the credential rows in the read transaction, decrypts only the row it
uses (a PHC row when present, or the SCRAM row when PHC is absent), verifies in the pool and
answers true or false; a present SCRAM row is detected by raw presence so a damaged SCRAM row
does not block a valid Argon2id login or get overwritten. A damaged row that is used answers
`internal` `CredentialDamaged` immediately with no dummy job. When the verification succeeds
and no SCRAM credential exists, the derived material is stored through an `upgrade_scram` write
before the reply. For an unknown id, an inactive or deleted identity, or one without
credentials, the worker does not decrypt and submits a dummy `argon2_hash` job of equal cost
instead, always answering false, so a caller cannot tell nonexistence from a wrong password by
timing (section 7).

### 4.4 Errors

- A request that cannot be decoded or fails validation is answered with `err` and
  `invalid_request`; that includes the credential field checks (password length, TOTP secret
  and code shape, a credential kind byte outside the enum).
- Store errors map to `not_found`, `already_exists`, `key_too_long` or `internal` (see
  PROTOCOL.md). `CredentialNotFound` is a `not_found`: the identity has no credential of the
  requested kind (or none a caller may see, section 7). A present credential record that fails
  decryption or format validation is `internal` with message `CredentialDamaged`, never
  `CredentialNotFound` and never false. One scoped log line records namespace, identity, type,
  key id, version, reason and worker or writer context, never secrets, ciphertext, nonce or key
  bytes; repeated damage lines use one limiter implementation, at most 16 per 60-second monotonic
  window per worker or for the writer, with suppressed lines reported at the next window.
- A full writer or crypto queue answers `busy`, which is retryable.
- A delete refused because the entity has too many edges answers `has_edges`; the client
  removes edges in pages and retries the delete.
- A framing error (length below 5 or above the maximum) or a failed write closes the
  connection, because the byte stream can no longer be trusted.

## 5. Storage model

identityd stores everything in one LMDB environment (a memory-mapped B+tree file with
multi-version concurrency control). LMDB named databases are called namespaces here:

| Namespace | Key | Value |
|---|---|---|
| `identities` | identity id | CBOR document: display name, email, type, status, timestamps, attributes, handle |
| `identity_idx` | `email\0<email>` (unique) | identity id |
| | `handle\0<normalized handle>` (unique) | identity id |
| | `type\0<byte>\0<id>`, `status\0<byte>\0<id>` (non-unique) | empty |
| `groups` | group id | CBOR document: name, description, type, timestamps, attributes |
| `group_idx` | `name\0<name>` (unique) | group id |
| | `type\0<byte>\0<id>` (non-unique) | empty |
| `edges` | `<from>\0<edge type>\0<to>` | edge data (optional bytes) |
| `edges_rev` | `<to>\0<edge type>\0<from>` | edge data |
| `credentials` | `<identity id>\0<type byte>` | type-specific bytes: SCRAM-SHA-256 (0x01), TOTP (0x02), WebAuthn (0x03), Argon2id PHC string (0x04) |
| `audit` | `0x01\|\|be64(seq)\|\|be16(part)` | CBOR audit record |
| `audit_meta` | `0x00` control keys, prefixes `0x10`, `0x11` | Control and job metadata, Bloom filters, block states |

- **Composite keys** use a NUL byte as separator, which is why ids may not contain NUL.
- **Schema marker.** The reserved credential key `\x00identityd-schema-v1` holds `1` from
  the first startup transaction that writes it, so older binaries fail closed on new databases.
- **Audit records.** Recorded operations are credential, edge, create and delete changes on
  identities and groups; failed and no-op operations record nothing. Records hold ids, client
  name, transport, Unix uid or TLS numeric peer bytes, time, log id and credential kind bitmask
  or delete edges, never names, emails, handles, attributes, edge data or secrets.
  `0x00state` holds schema version, log id, consumed restore id and `next_seq`; `0x00prune`
  holds guard time, cleanup cursor, removed counts and ranges, and the reserved chain anchor.
  `0x00expunge` holds the running expunge job (target id, client, peer uid, receipt id, cursor,
  `block_started`/`block_changed`, counters, blocked and failure fields) only while a job is
  running and is deleted by the summary-writing transaction; it is the only persistent record
  holding the target id after redaction. `0x00explast` holds the last finished receipt id and
  totals and never holds the target id.
  Multi-part delete parts share one sequence. A closed block of 4096 sequences stores its 16
  KiB Bloom filter and min/max wall time at `0x10` and `0x11` with that block number in the
  same parent transaction as the 4096th record. Startup creates state and prune control for a
  new or old database, and rebuilds the open-block accumulator from stored records.
- **Key order.** Keys sort bytewise, a shorter key first on a common prefix: LMDB's default
  order. identityd installs its own comparator with that order on every namespace when it opens
  the environment; it compares eight bytes at a time and does not depend on the `memcmp` the
  binary links.
- **Atomicity.** A document and its index entries, or an edge and its reverse entry, are written
  in one write transaction (`WriteBatch`): either all of them are committed or none. On the wire
  path each request's `WriteBatch` is a child of the group commit's top-level transaction
  (3.4).
- **One id space for entities.** Identities and groups may not share an id: edges are keyed by
  bare id, so `createIn` of each store checks the other kind's namespace inside the same
  transaction and refuses a collision.
- **Deletes cascade edges** (3.4), so recreating an id never inherits orphaned edges.
- **Read transactions.** Each worker holds one read transaction per event batch (3.1), so every
  read and every graph traversal of a batch sees one snapshot; requests of later batches see
  later commits. The environment forbids a second read transaction per thread (no
  `MDB_NOTLS`), which is why each worker keeps exactly one. `database.max_readers` (default
  `2 * workers + 8`) sizes LMDB's reader table at open; it must be at least `workers + 1`.
- **Durability.** The environment uses LMDB's default flags: a commit returns after the data is
  synced to disk. Group commit changes batching only: one sync still covers every write in the
  group.
- **Map size.** `database.map_size` (default 64 GiB) is the logical map size: a read-write open
  reserves 256 times it (16 TiB cap on 64-bit, 1 GiB on 32-bit; sizes at or above the cap use
  the configured size), so writes cross it without `MapFull`, remap or barrier while the file
  stays sparse and grows with the data. If the platform refuses the reservation (for example
  under a lower `RLIMIT_AS`) the open falls back to the configured size with a warning, and
  `growMap` remains for a refused or exhausted reservation (see [BENCHMARKS.md](BENCHMARKS.md)).
- **Namespaces** are all opened by `LmdbBackend.open` in one write transaction, before any
  other thread starts. They fill a fixed table (16 entries) that is immutable afterwards and
  read without synchronization by every thread. Using a namespace that was not opened is a
  programmer error and panics.

## 6. Concurrency and consistency

- **Single writer.** LMDB permits one write transaction at a time, and identityd only ever opens
  them from the writer thread. Requests are applied in the order they were queued, several per
  group commit, and each request is atomic on its own.
- **Readers never block.** LMDB readers see a consistent snapshot without locks, so reads on
  every worker proceed in parallel while the writer commits; they only observe writes from
  already committed groups. The one exception is the map-growth quiesce barrier (3.4), which
  parks every worker for a few milliseconds while the map is resized. It is the accepted
  exception to "nothing blocks a loop": a growth doubles a sparse reservation, so it is rare
  and quick.
- **Read-your-writes.** A client sees its own writes (3.4). A read may observe another
  connection's committed writes at any time.
- **Across requests there are no transactions.** A client cannot group several requests into one
  atomic unit, and an update replaces the whole document (last writer wins). Consumers that need
  compare-and-set semantics, for example several identity provider instances redeeming the same
  one-time code, depend on the conditional writes described in SCHEMA.md section 9 (F5).
- **Shared between threads** are only:
  - the writer's submission queue and its `outstanding` count;
  - the crypto pool's job queue and its `outstanding` count;
  - each worker's completion rings (one per producer, each behind its own mutex, touched once
    per batch);
  - each worker's handoff ring and its `connections` and `closes_total` counters (touched per
    connection, not per request);
  - the daemon's `listener_paused`, connection and close counters;
  - the mutex-protected TLS configuration and its reference count (locked once per handshake and
    on reload swap);
  - the reload thread's request/stop atomics and the wake of its own event port;
  - the backup manager's copy/growth gate, active job slot, job pins and closed flag; the
    backup service's coordinator state, completion rings and backup-directory lock; and each
    backup job's state mutex, condition and socketpair endpoints;
  - the LMDB environment.

  Every other piece of state, including all counters on the request path, belongs to one
  worker. The writer owns all write transactions; a worker owns each op until it is submitted
  and again after its completion is popped.

## 7. Security model

- **Trust boundary.** There are two transports. The Unix socket is created with mode 0660: a
  local process running as the daemon's user or group can connect, and the daemon reads the peer's
  effective uid with `getpeereid`, maps it to a `[client.<name>]` section and stores that client
  on the connection; a peer whose uid matches no section is closed before parsing. The optional
  TCP listener accepts only TLS 1.3 with a mandatory client certificate verified against
  `[tls] client_ca` (only that file; never the system store), `clientAuth` EKU and exactly one
  URI SAN matching a configured `cert_uri`; a connection that fails any check is closed before a
  request byte is parsed. The reloaded CRL, when configured, is checked for every non-anchor
  chain certificate and fails closed for a missing, expired or revoked issuer CRL. Both transports
  map the authenticated peer to its client index. Per-client operational permissions exist for
  `backup`, `audit_read` and `audit_expunge`; there is no per-entity or general operation ACL yet (section 9), so
  an authorized client can issue ordinary data requests across entities.
- **TLS operations.** The server certificate/key, client CA and optional CRL are configured by
  startup paths. They must be readable by the daemon's user (the `identityd` user in the shipped
  rc script) when a reload happens. To rotate the server certificate and key, write a matching
  pair with `serverAuth` EKU and the URI SAN clients expect (such as `identityd:server/main`)
  into the configured `cert` and `key`
  paths, then run `service identityd reload` (or send SIGHUP to identityd). To rotate a CRL, write
  a fresh CRL whose `lastUpdate <= now < nextUpdate` into the configured `crl` path and reload.
  Reload is atomic at the configuration level: a failed reload keeps the old files and state and
  logs the path and reason, while success logs one line. Only the four TLS files are reloaded
  into TLS state, plus `audit_read` and `audit_expunge` booleans on the separate permission reload thread; changing
  any other configuration key requires restarting the daemon. Established TLS
  connections are not revalidated: they keep the server certificate, client verification result
  and CRL state from handshake time until the connection closes, so a client revoked by a later
  CRL stays connected on its existing connection while new handshakes are refused.
- **Stack-protector guard.** compiler_rt links a fixed `__stack_chk_guard` constant, so an
  `.init_array` constructor replaces it with `arc4random_buf` output before `main`, keeping one
  zero byte at the lowest address for string-overflow detection; a libc-owned guard is already
  randomized and is left untouched.
- **Secrets in memory.** Passwords travel inside crypto jobs in fixed buffers. The pool zeroes a
  job after computing it, zeroes queue and completion slots when they are consumed, zeroes its
  local output and result copies, and zeroes any queued jobs when it stops. On the worker,
  decrypted credential plaintext lives in the worker's fixed `Work` scratch and is wiped before
  the handler returns on success or failure; consumed request bytes are zeroed as parsing
  advances, unconsumed input is zeroed when a connection closes, and the write buffer of a
  connection whose replies carried a TOTP secret or SCRAM material is zeroed before the buffer
  returns to the pool. The writer holds one unlocked `Work` scratch and wipes it after every
  credential operation and on deinit. The client library and idctl encode secrets into fixed
  stack buffers and wipe them after use. Credential bytes read from the database are zeroed
  before they are freed. The only locked allocation is the single 4096-byte process key-ring
  page; it is filled before any thread starts and wiped and unlocked after every reader thread
  is joined, including failed-startup paths.
- **Credentials at rest** are encrypted per record with XChaCha20-Poly1305 using a 32-byte key
  from the key file; associated data binds the namespace, full LMDB key and record header. The
  `credentials` namespace also holds one 82-byte check record per admitted key id. Key files
  are strict ASCII, mandatory, and validated before the database opens; plaintext databases and
  missing or failed check records are refused before listening, with no plaintext fallback.
  SCRAM-SHA-256 stored keys (for protocols that need SCRAM), TOTP records (28 bytes), WebAuthn
  records and Argon2id PHC strings (19 MiB, 2 passes, 1 lane by default) are all sealed before
  storage. A stored hash is verified only if its parameters are within bounds (at most 1 GiB and
  16 passes), so a hostile record cannot demand unbounded work. A present record that fails
  format validation or authentication answers `internal` `CredentialDamaged` immediately.
- **Verification is active-only and equal-cost.** `verify_password` verifies only identities in
  the `active` status. An unknown id, a non-active identity and one without credentials all run
  a dummy Argon2id hash of the same cost and answer false, so existence is not visible by
  timing. An identity with only a SCRAM credential verifies through PBKDF2 alone, which is
  faster than Argon2id: the credential type is visible by timing, existence is not.
- **TOTP codes are accepted once.** A successful `verify_totp` stores the code's step in the
  same transaction, so the same code cannot be redeemed again.
- **Input handling.** Every field is length-checked and validated (UTF-8 and no NUL bytes, email
  shape, well-formed CBOR attributes) before it reaches a store. Unknown request tags are answered
  with `invalid_request`; frames above 64 KiB close the connection.
- **No unbounded allocation per request.** Frame, buffer, queue and traversal sizes are fixed
  (section 8).

## 8. Limits

| Limit | Value | Where |
|---|---|---|
| Frame length (`len`) | 5 to 65536 bytes | `protocol.MAX_FRAME_LEN` |
| Workers | 1 to 256 (default: cpuset CPUs minus crypto threads, and minus handshake threads when TCP is enabled) | `server.workers` |
| Connections, daemon total | 1 to 1048576 (default `min(65536, descriptors available)` after a reserve of 64 plus 4 per worker and 2 per handshake thread when TCP is enabled); slot tables of `ceil(max_connections / workers)` per worker, 144 bytes per slot at startup | `server.max_connections` |
| Handshake threads | 1 to 64, default `clamp(CPUs / 8, 1, 8)`; each owns one balanced TCP listener and one deadline timer | `[tls] handshake_threads` |
| Unfinished handshakes pool sizing | 16 to 8192, default 2048; each thread allocates `ceil(handshake_queue / threads)` slots and closes a new accept at once when its own slots are full | `[tls] handshake_queue` |
| Handshake deadline | 100 to 60000 ms from accept, default 5000; oldest pending per thread; one born timer per thread; refused timer closes pending handshakes and keeps the thread running | `[tls] handshake_timeout_ms` |
| TLS connections | 1 to 1048576, default `min(max_connections, max(256, floor((physmem / 16) / 64 KiB)))`, never above `max_connections` | `[tls] max_tls_connections` |
| TLS per-connection budget | 64 KiB: measured SSL state up to 39.9 KiB, 16 KiB output chunk, 8 KiB kernel/kTLS allowance | design section 4 |
| TLS record drain threshold | `1 + written / 16 KiB` records per successful `SSL_write`; drain at 2^23 sent records | `tls.DRAIN_THRESHOLD_DEFAULT` |
| TLS output chunk | at most 16 KiB, pooled per worker, one per connection while flushing; pointer and length fixed during retry | `tls.CHUNK_SIZE` |
| CRL expiry warning | 7 days before earliest `nextUpdate`, immediate when less remains, error at expiry; refreshed and re-armed by reload | `tls_reload.CRL_WARNING_SECS` |
| Unix listen backlog | the kernel maximum, capped by `kern.ipc.soacceptqueue` (4096 by default); connects are refused once 1.5 times as many wait | born `unix_posix.listen` |
| TCP listen backlog | 511 requested per handshake listener (born default), capped by `kern.ipc.soacceptqueue` | `tls_listener` `openTcp` |
| LMDB reader slots | explicit values 2 to 65536 and at least `workers + 1` (default `2 * workers + 8`) | `database.max_readers` |
| Buffer size classes per connection | 4 KiB, 8 KiB, 16 KiB, 32 KiB, one maximal frame, two maximal frames; acquired only while holding bytes | `buffer_pool.CLASS_SIZES` |
| Retained free buffers per class and worker | 4 MiB | `buffer_pool.RETAIN_BYTES_PER_CLASS` |
| Logical write budget per connection | two maximal frames | `connection.WRITE_BUF_LEN` |
| Write space reserved per pending deferred reply | 1 KiB | `connection.DEFERRED_REPLY_MAX` |
| Frames dispatched per connection per batch | 256 | `worker.DISPATCH_BUDGET` |
| Password jobs per connection | 16; beyond it parsing waits | `worker.CRYPTO_JOBS_PER_CONNECTION_MAX` |
| Crypto threads | 1 to 64 (default CPUs / 4 clamped to 1..64) | `server.crypto_threads` |
| Queued plus unread crypto jobs, all workers | 256 | `crypto_pool.MAX_JOBS` |
| Password length | 1024 bytes | `crypto_pool.MAX_PASSWORD_LEN` |
| `[argon2]` memory / iterations / parallelism | 8 to 1048576 KiB and at least 8 x parallelism / 1 to 16 / 1 to 8 | `config` |
| `[scram] iterations` | 0 (disabled) or 4096 to 10000000 | `config` |
| TOTP secret / code | 20 bytes / 6 digits, a code accepted once | `crypto`, `protocol` |
| Id length | 200 bytes | `validate.MAX_ID_LEN` |
| Edge type length | 64 bytes | `validate.MAX_EDGE_TYPE_LEN` |
| Display name / email / handle / attributes | 1024 / 320 / 64 / 16384 bytes | `validate` |
| Graph traversal | depth 16, 256 visited nodes (over the limit: `TraversalLimit`) | `edge_store` |
| Writer ops per group commit | 1024 (1 to 65536) | `database.writer_batch` |
| Writer ops queued, running or awaiting completion pop, all workers | 4 * `writer_batch` (4096 by default); full: `busy` | `writer.zig`, `daemon/main.zig` |
| Written keys per group | 16384 (64 to 32768); over it the op runs alone | `database.writer_dirty_keys` |
| Edges deleted with an entity | 1024 (0 to 16384); over it: `has_edges` | `database.delete_edges_max` |
| Map growth attempts before failing the op | 8 | `writer.GROW_ATTEMPTS_MAX` |
| LMDB namespaces | 16 | `engine/lmdb.zig` |
| LMDB map size | `database.map_size` (default 64 GiB, sparse) | `config` |

## 9. Planned evolution

Each item below is planned, not implemented. The note says which part of the current design it
changes.

| Planned | Changes |
|---|---|
| Engine features from SCHEMA.md section 9: identity types 3-14, credential type 0x05, bounded type-filtered listing and the remaining list/update requests, conditional update and delete | Store and protocol surface; conditional writes run inside one write transaction, which also makes 3.4's read-check-write explicit |
| Credential key rotation and KEK/OpenBao key wrapping | Storage model in section 5 and [doc/design/credential-encryption.md](design/credential-encryption.md) |
| Asynchronous client library for services (non-blocking connect and request multiplexing) | Client side only; the blocking `Client` stays for `idctl` |
| Per-client access control and rate limits | Dispatch checks per connection |

Client connections to identityd authenticate with mutual TLS and a configured private CA on both sides,
not DANE. The client library presents its client certificate, trusts only the CA certificates in the
configured CA file for server chain verification, and checks that the server certificate's URI SAN
equals the configured expected server URI. It never loads the system CA store and refuses to connect
if either the CA file setting or the expected server URI setting is missing. This is the private mTLS
pattern between services we configure at both ends (server verification of clients is specified in
[design/tls-listener.md](design/tls-listener.md)).

## 10. Scale model

identityd is built for high-traffic deployments: hundreds of thousands of requests per second per
host over pooled, long-lived connections. The execution model is thread per core (sections 2 to
4). This section states the design and answers the scale questions for the current code with the
measured numbers. Measurements are in [BENCHMARKS.md](BENCHMARKS.md); the numbers below are
from its [version 0.2.5](BENCHMARKS.md#version-025) section.

### 10.1 Design

```
daemon thread: signals, Unix acceptor, reload wake, shutdown broadcast
   | Unix descriptors (per-worker handoff ring + event port wake)
   |                                     | SIGHUP wake
   |                                     v
   |                         TLS reload thread: own port, CRL timer, TLS config swap
   |                         audit permission reload thread: own port, reloads audit_read and audit_expunge bits
   | TCP (when listen set)
   v
handshake threads 0..H-1: own balanced listener, own port, handshake/authorize, one deadline timer
   | authorized TLS connections (worker handoff ring + wake)
   v
worker 0..N-1: own event port, connections, buffers, one LMDB read transaction per event batch
   | writes (bounded queue)                 | password work (bounded queue)
   v                                        v
writer thread: group commit             crypto pool: M threads
   | completions to the submitting worker's ring + wake of that worker's event port
   | copy/growth gate (writer cancels active copy before the map-growth barrier)
   v
backup coordinator -> job slot + worker completion ring
backup copy thread -> socketpair -> backup file-sink thread -> backup directory
```

- **Reads** run on the worker that owns the connection, inside one read transaction per event
  batch, and allocate nothing. `audit_query` resets any prior batch snapshot first, uses one
  read transaction for the page and resets it before returning, so each page is a bounded
  snapshot that ends with the request; it also allocates nothing on the LMDB read path and never
  calls filesystem APIs on the worker. LMDB readers take no locks, so read throughput grows with
  the number of workers.
- **Writes** go to the writer thread. It takes everything queued up to a batch limit, applies each
  operation in a nested transaction (a failing operation rolls back alone), commits once, and
  routes each result to the worker that submitted it. One disk sync covers the whole batch.
  Existence checks run inside the write transaction.
- **Retention maintenance on the writer:** record sweep and block scan are two independent
  schedules on the writer, each with its own due time, its own 16-write-transaction budget
  (1 s pause per schedule after 16 write attempts; failed rebuilds count) and its own 60 s
  idle timer set when that schedule ends. `next_cleanup_mono_ns` is the minimum of all active
  maintenance due times (including any expunge or open-block rebuild due time). Every writer
  loop turn serves queued writes first and runs at most one maintenance unit from an active
  schedule whose due time has passed, taking turns when several are due (other
  units are guard persist or disk refresh). Neither schedule waits for the other's backlog.
  An eligible record is removed within 60 s of eligibility plus eligible records in front and
  the rest of a running sweep; a due block rebuilds within 60 s of due plus one full scan with
  due blocks in front. Write load is bounded to at most 16 record transactions and 16 rebuild
  transactions per second. `forever` runs only the block scan schedule. Record pass summary lines
  log record totals before record counters reset (rebuilds never touch them); rebuild failure
  warnings log at most once per 16 attempts. Full rules in `doc/design/audit-log.md`. Disk
  `statvfs` snapshots are published only
  on FreeBSD (the defined `Statvfs` layout); on other targets disk status fields report
  `not_available`. When idle, the writer parks on its existing condition variable with a relative
  deadline to the next maintenance timer and wakes on submit or stop signals, never on a polling
  thread or sleep loop. Retention cleanup never runs on worker or daemon event loops, so its LMDB
  commits never block a worker loop.
- **Order:** writes from one connection apply in submission order, and a read waits while its
  connection has writes in flight, so a client always reads its own writes. Other connections are
  not delayed.
- **Overload:** every queue is bounded. A full writer or crypto queue answers with the error
  `busy`, and the client retries.
- **Map growth:** on `MDB_MAP_FULL` the writer takes the backup copy/growth gate, cancels an
  active compacting copy and waits only for its copy thread (workers keep serving reads while
  the copy unwinds), then asks every worker to release its read transaction, grows the map once
  all have acknowledged, releases the gate and retries the batch. Workers are parked for the few
  milliseconds the barrier takes: every request in flight waits, and nothing else is served
  during it by design. Growth doubles a sparse map from 64 GiB, so it is rare.

### 10.2 Scale questions

| Question | Answer |
|---|---|
| Execution model | Thread per core: a daemon thread (Unix acceptor, signals), `server.workers` worker event loops each owning their connections, one writer thread, a crypto pool, one audit permission reload thread (config path set), and when TCP is enabled `handshake_threads` each owning a balanced `SO_REUSEPORT_LB` TCP listener plus one TLS reload thread. The daemon gives each Unix connection to the worker with the fewest connections; handshake threads give authorized TLS connections to the least loaded accepting worker. TLS accepts take the configuration mutex once per handshake for a reference and copy |
| Does throughput grow with cores? | Reads: yes. Each worker reads through its own read transaction without locks or allocation; counters are per worker. `get` at depth 1 scales from 132678 rps with 1 worker to 948358 with 8 (ReleaseFast), 125072 to 903017 in ReleaseSafe. Audit pages also run independently per worker under per-request budgets. Writes: no, the single writer bounds them; group commit amortizes the disk sync |
| Shared resources: owner, queue, batching | LMDB writer: writer thread, bounded queue of 4 groups (4096 ops by default) shared by all workers, group commit, completions to the submitting worker's ring. Backup manager: copy/growth gate, one active job slot, job pins and closed flag; service coordinator state and completion rings, touched on map growth, job transitions, backup requests, cancellation or shutdown; job state mutex and socketpair per active job. Crypto pool: bounded queue of 256 jobs, completions per worker. Handoff rings: one per worker, per connection, not per request. TLS: mutex-protected configuration and reference count locked once per handshake and on reload swap; handshake pool counters and listener pause flag; reload request/stop atomics. Audit permission (`audit_read`, `audit_expunge`) bits: fixed startup arrays of atomic u8 slots, read with acquire by workers and written with release only by the audit permission reload thread (no mutex) |
| Nothing blocks a loop | Commits and their disk sync run on the writer; password work on the pool; TLS file reads, PEM parsing and key checks run on the reload thread; audit permission config file read and parse run on the audit permission reload thread; status never calls filesystem APIs on workers; retention cleanup, filter rebuilds, expunge steps and `statvfs` disk reads run on the writer thread in bounded steps between queued write batches; TCP accepts and handshakes run on handshake threads; workers never take the LMDB write lock. With the reserved map, writes crossing the configured `map_size` do not reach `MapFull`, grow or raise a barrier. On fallback map growth the writer cancels an active backup copy and waits only for the copy thread before raising the barrier; workers park only for the fallback barrier and growth (3.4), not while the copy unwinds. Measurements are in [BENCHMARKS.md](BENCHMARKS.md) |
| Memory per connection | 144 bytes of slot-table bookkeeping per configured connection, allocated at startup. Buffers come from the worker's pool only while they hold bytes, so idle connections hold none: 100000 idle connections added 0.6 to 0.8 MiB (ReleaseFast) and 0.3 to 0.5 MiB (ReleaseSafe) of resident memory, and reads kept their throughput within the run-to-run spread. TLS budgets 64 KiB per connection (measured 37.2 to 39.9 KiB plus chunk and kernel allowance) and caps TLS connections by physical memory. Audit pages encode into the existing per-worker scratch buffer, not per-connection up-front buffers |
| Requests in flight per connection | Yes: requests are pipelined and matched by `request_id`; one read parses every complete frame; replies are written once per connection per batch |
| Beyond one host | Single host through the 1.x releases: capacity grows with cores, and larger deployments run separate instances per tenant or shard. Replication across hosts is planned for 2.0. Load balancers for TCP must pass TCP through (L4) for end-to-end mTLS |
| Expensive operations | Password hashing and verification run on the bounded crypto pool, which answers `busy` past capacity. One core computes about 14 Argon2id hashes or verifications per second at the defaults (about 70 ms each); the cost of every primitive is in BENCHMARKS.md. While the pool is saturated, reads keep 73 to 82 percent of their throughput. Services validate tokens locally instead of calling identityd per request. TLS handshake CPU is bounded by handshake threads, queue and deadline. Audit CPU per page on a worker is bounded by 64 exported parts (unbounded export) or 16 decoded parts plus 16 filter probes or 256 block state reads on filtered/time pages; cursor limits prevent unbounded single-request scans |
| Overload and reload | Full writer or crypto queue answers `busy`; a connection accepted when the daemon-wide `max_connections` is reached is closed at once; `EMFILE`, `ENFILE`, `ENOBUFS` and `ENOMEM` pause the listener until a worker closes a connection; first signal drains every worker, then the writer, then the pool; second closes at once; a worker, handshake thread or TLS reload thread whose event port fails shuts the process down with an error. SIGHUP reloads the four TLS files on the TLS reload thread and `audit_read`/`audit_expunge` booleans on the audit permission reload thread without dropping connections; failed reloads keep the old state; established TLS connections are not revalidated. A binary upgrade still stops and starts the daemon |
| Load generator and targets | `identityd-bench`; results in BENCHMARKS.md for both ReleaseFast and ReleaseSafe. Reads: met, at least 250000 reads per second with p99 at most 1 ms from 2 workers at depth 1. Writes: met at depth 32 (41718 and 39725 writes/s), not at depth 1, where each connection waits for its group's commit and sync. Read p99 while writes run: not unchanged; while 40676 to 45274 writes/s run, `get` p99 rises from 0.52 to 0.90 and 0.97 ms and stays under 1 ms, with throughput falling 7 and 15 percent |
