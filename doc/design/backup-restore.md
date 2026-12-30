# Design: Hot backup and offline restore

Status: implemented for format 1; acceptance results are in
[BENCHMARKS.md](../BENCHMARKS.md#backup-and-restore-acceptance).

## Scope and fixed decisions

- `idctl backup` takes a hot backup while `identityd` runs. `idctl restore` restores a backup
  offline, with the daemon stopped. Scheduling and retention stay outside the daemon, for example
  a cron job that runs `idctl backup` and copies completed backup directories off the host.
- A backup is one consistent LMDB snapshot of the database plus a small manifest. It contains the
  identity, group, edge and index records in clear, credential records as ciphertext, and the
  per-key credential check records. It never contains the key file or any key bytes.
- Restore requires that database's key file. The key file is checked separately, outside the
  database and backup, as required by
  [doc/design/credential-encryption.md](credential-encryption.md) section 10. Credential encryption
  stays mandatory; there is no unencrypted or keyless mode.
- The backup format, manifest, verification and restore checks are versioned together as format
  1. A future format change gets a new format number, not a reinterpretation of format 1.
- Out of scope: point-in-time recovery, replication, incremental backup, an audit log, key rotation
  or key wrapping, restoring while the daemon runs, and restoring an old plaintext database.
- No operation on backup storage may block a write transaction, map growth, event loops or daemon
  shutdown. Backup output is rate limited, and an in-progress copy is cancelled when growth or
  shutdown needs it.

Evidence labels used below: **Source-read** means a statement checked in the repository or in the
bundled LMDB 0.9.31 source (with line references); **Measured** means an experiment run for this
design on the test host; **Inferred** means a consequence of the design and source that was not
separately measured. LMDB's documented or source guarantees are stated separately from what a
particular experiment happened to observe.

## 1. Threat model

Protected:

- **Confidentiality of copies.** A stolen backup directory, database file or manifest exposes
  identity, group, edge and index metadata, credential ciphertext, record lengths, check records
  and key ids, but no credential plaintext and no key bytes. The key file is never read by backup
  and never written into a backup. Backup files are created mode 0600 inside a mode 0700 directory
  owned by the daemon's effective user.
- **Integrity against accident.** The manifest records the exact `data.mdb` size and a SHA-256
  digest. Truncation, a partial write, a short copy or an accidental byte change is rejected
  before restore touches the target. LMDB has no page checksums (section 7).
- **Availability and cancellation.** Writes and daemon shutdown logic never wait for backup
  storage. Map growth cancels an active copy without waiting for the file-writing thread. A backup
  path is published only after the copy returns 0, the complete `data.mdb` is written, hashed and
  synced, the manifest is synced and the complete staging directory is renamed into place. A
  failed, cancelled or interrupted backup never leaves a final backup directory with partial
  contents. Shutdown releases service resources before attempting exit; only a kernel
  uninterruptible sink wait can delay actual process exit (section 5.2).
- **Authority.** Only a local Unix peer mapped to a configured `[client.<name>]` with
  `backup = true` and a `uid` may request a backup. The request names no path: the daemon writes
  only below its configured backup directory, with a daemon-generated name. TCP/TLS is refused for
  backup.
- **Exclusive use and restore safety.** A daemon holds an exclusive lock on the backup directory
  while backup is enabled; startup cleanup cannot touch another daemon's live temporary backup. If
  another process holds that lock, the daemon starts with backup disabled rather than refusing
  service. Restore proves that no daemon or other LMDB environment is using the target, fails a
  concurrent daemon start immediately with a clear error, refuses to overwrite an existing
  database without `--replace`, verifies the backup and key checks before replacement, and
  preserves the replaced `data.mdb` as a hard link when `--replace` is used.

Not protected:

- Root, the daemon's user, or access to the running process's memory or the key file can read
  everything and can forge a backup manifest because the digest is unkeyed. The manifest detects
  accidental damage, not a malicious writer with access to both backup files. Credential AEAD still
  detects forged or altered credential ciphertext unless the attacker also has the key file.
- An attacker with write access to the database file has the same full compromise described in
  [doc/design/credential-encryption.md](credential-encryption.md) section 1. Backups are copies of
  that file.
- Deletion and rollback are not protected by anti-rollback state. A restored backup brings back old
  identities, groups, edges, passwords and TOTP steps; section 9 lists the operator actions.
- The key file must be backed up separately under a separate policy. Losing it makes every
  credential in the backup and live database unrecoverable.
- The write rate limit protects the daemon's sync latency; it is not a confidentiality boundary and
  does not make the backup storage reliable.

## 2. Chosen design

- Add `[backup] directory = <absolute path>` and `[backup] max_write_rate = <size>` to the daemon
  configuration. Backup is disabled when `directory` is absent. The default write rate is `512M`
  (512 MiB per second, parsed as bytes per second using the existing `parseSize` grammar,
  `src/core/config.zig:312-333`; accepted range 1M to 4G). The daemon checks the directory at
  startup: existing directory, not a symlink, owned by its effective uid, mode 0700, outside the
  database directory, and not containing the key file path.
- Hold an exclusive `F_WRLCK` on `<backup directory>/.identityd-backup.lock` for the daemon's
  lifetime while backup is enabled. The lock file is opened once with
  `O_RDWR|O_CREAT|O_NOFOLLOW`, mode 0600, owner and mode checked. If another process holds the
  lock, the daemon logs a clear `BackupDirectoryInUse` error naming the directory and starts with
  backup disabled (section 6); it does not fail service startup and does not remove `.tmp-*`
  entries. Only while holding this lock does startup remove leftover `.tmp-*` directories. No
  second daemon can be writing a live `.tmp-*` entry under the same lock.
- Add `backup = true` to `[client.<name>]`, default false. The combination `backup = true` without
  `uid` is a configuration error naming the section, because backup is a Unix-only permission and
  a certificate-only client could never use it. A backup request is accepted only over the Unix
  socket from a peer whose configured client has `backup = true`.
- `idctl backup` sends one backup request, waits for the response, prints the completed backup
  directory path, and exits 0; errors print the daemon error and exit 1. The daemon generates a
  unique name `backup-<UTC timestamp>-<counter>` and returns the absolute path of the completed
  directory.
- **Copy path and cancellation.** A backup job has a coordinator, a copy thread and a file-sink
  thread. The coordinator creates a local `AF_UNIX` `SOCK_STREAM` socketpair. The file-sink thread
  creates a mode 0700 staging directory `.tmp-<pid>-<counter>` below the backup directory, creates
  and opens the mode 0600 temporary `data.mdb`, and signals ready. Only then does the coordinator
  start the copy thread, which calls `mdb_env_copyfd2` with `MDB_CP_COMPACT` into one socket end.
  The file-sink thread reads the other socket end and writes the temporary file at the configured
  `max_write_rate`. Every filesystem operation on backup storage (directory create, file
  open/write, hash read, fsync, manifest, rename, unlink) runs on the file-sink thread, never on a
  worker, writer, daemon thread or the coordinator; no manager mutex is held across a sink storage
  call, so the cancel routine never waits behind a blocked storage operation. The copy gate is
  taken only when the copy thread starts after the sink is ready; a stalled directory create or
  temp open holds no LMDB transaction and no copy gate. The sink leaves its starting wait when the
  job is `copying` or `copied`: a small database can finish copying and move to `copied` before
  the sink thread is scheduled, and the sink continues through receive, EOF check and handoff in
  both states. `finishSink` asserts the job is terminal before the sink exits.
- **Copy result handoff.** The copy thread stores its `mdb_env_copyfd2` return code under the job
  mutex before closing its socket end, closes the socket end, then sets `copy_finished`, releases
  the copy gate and broadcasts the job condition (section 5.1). The sink sees EOF only after the
  close. It continues past EOF only when `copy_finished` is set, the stored return code is 0, the
  job state is `copied` and no cancel was requested; any other result discards the staging
  directory without hashing, manifest creation or publication.
- **Integrity phase after the read transaction.** `mdb_env_copyfd2` returns and aborts its read
  transaction before the copy thread stores the result and closes the socket (`mdb.c:9480-9482`,
  `mdb.c:9594`). The sink closes the temporary data file at EOF, waits for `copy_finished` and
  checks the handoff above. It then computes SHA-256 over the closed temporary file, fsyncs the
  data file, writes a strict manifest, fsyncs the manifest, fsyncs the staging directory, and
  under the job mutex moves `hashing -> publishing` only if no cancel was requested. The final
  rename and backup-directory fsync happen after that publish commit point; a cancel that arrives
  after the commit does not undo publication. The copy gate is released as soon as the copy thread
  finishes; hash, fsync and manifest run after the LMDB read transaction is gone and do not extend
  source-page pinning.
- **Cancellation and job states.** The backup manager exposes a cancel routine callable by the
  writer thread on `MapFull` and by shutdown. Job states, transitions and synchronization are
  specified in section 5.1. The cancel routine sets the cancel flag under the job mutex, calls
  `shutdown(sink_fd, SHUT_RDWR)` under that mutex only while a copy may still be running (no close
  and no descriptor reuse), and waits only for the copy thread's `copy_finished` condition when the
  copy is active. The copy sees an empty handler for SIGPIPE and LMDB's copy writer returns
  `EPIPE` (`mdb.c:9120-9128`, `mdb.c:9141-9153`, `mdb.c:9480-9495`); the copy thread ends its read
  transaction and releases the copy gate without touching backup storage. The cancel routine
  performs no filesystem operation on backup storage and does not wait for the file-sink thread.
  Growth only cancels while the copy gate is held: a job in `starting` holds no gate, `copying`
  holds it, and after the copy finishes (`copied`, `hashing`, `publishing`) map growth proceeds
  without cancelling the backup. Shutdown cancels before the publish commit and does not wait for
  sink storage; in `publishing` the commit has passed, so the sink finishes publishing a complete
  backup while shutdown returns.
- If the file-sink thread itself is blocked in disk I/O (create, write, hash read, fsync, manifest
  or unlink), it is abandoned rather than waited for. Its job memory stays allocated until it
  returns; it sees the cancel flag, closes descriptors and removes its staging directory if storage
  recovers. The staging path remains a `.tmp-*` entry if storage never recovers and is removed by
  startup cleanup under the backup-directory lock. New backup requests get `busy` `BackupBusy`
  until the abandoned sink exits. The sink thread never touches the database, LMDB environment,
  restore guard or credential key ring.
- **Shutdown limit and replacement.** Daemon shutdown cancels the copy, waits only for the copy
  thread, closes the database, releases the restore guard and removes its pid file before
  attempting exit (section 5.2). It does not join a blocked sink thread. FreeBSD `exit1` waits for
  every other thread through `thread_single(p, SINGLE_EXIT)` (`sys/kern/kern_exit.c:286`), and a
  thread in an uninterruptible storage wait cannot be aborted or suspended to user mode
  (`sys/kern/kern_thread.c:1157-1167`, `1277-1310`), so the process can stay alive with only the
  backup directory lock and stuck sink descriptors after releasing the service. A new daemon
  started while the old process still holds the backup directory lock starts normally with backup
  disabled and logs the lock error; it does not fail startup. The kernel releases the old lock when
  the sink eventually returns and the process exits.
- **Error visible to the client.** A growth cancellation replies with a new protocol error code
  `canceled = 8`, message `BackupCanceled`. Nothing was published and the partial staging path is
  discarded; retrying `idctl backup` is safe. Shutdown cancellation closes the connection if the
  worker has already drained; otherwise it sends the same `canceled` error. A job whose publish
  commit has passed may still finish and log a complete backup after the client reply is dropped.
  A daemon that started with backup disabled answers `internal` message `BackupDisabled`. No
  automatic retry is done after cancellation.
- **SIGPIPE disposition.** Replace `setSignalHandler(posix.SIG.PIPE, posix.SIG.IGN)` at
  `src/proto/server.zig:478` with an empty handler installed by `installSignalHandlers` before the
  listener starts any threads (`src/daemon/main.zig:635-639`, `src/proto/server.zig:408-467`). The
  handler does nothing and does not change errno. Section 3 lists every write path affected.
- **Restore.** `idctl restore --config <identityd.conf> --backup <dir>` is an offline command.
  It verifies the backup, manifest, LMDB structure, exact namespace set, manifest format and record
  formats, key check records against the key file, and every credential record before replacing the
  target. It uses a non-blocking guard file `.identityd-restore.lock`: daemon startup takes a shared
  lock and fails immediately with a clear message if a restore holds it; restore takes an exclusive
  lock and fails immediately if a daemon or another restore holds it. With the guard held
  exclusively, a missing target `lock.mdb` is allowed, so restoring twice before a daemon starts
  works. `--replace` hard-links the old target `data.mdb` to a timestamped preserved name before
  the atomic data rename and reports that name; nothing is destroyed silently.
- `idctl restore --check --config <identityd.conf> --backup <dir>` runs the same verification
  without touching the target (section 10).

## 3. Map growth, cancellation and SIGPIPE

### 3.1 LMDB copy and resize rules

Source-read: `zig-lmdb v0.3.2` (`build.zig.zon:5-7`) vendors LMDB 0.9.31 and compiles its
`libraries/liblmdb/mdb.c`. Line numbers below are for that LMDB 0.9.31 `mdb.c`. The project's own
reader interlock and quiesce barrier are in `src/engine/lmdb.zig:371-381` and
`src/engine/lmdb.zig:468-490` and `src/core/writer.zig:1000-1026`.

- `mdb_env_copyfd0` (non-compacting copy) starts its own read-only transaction at
  `mdb.c:9519-9537`, resets and renews it while holding the writer mutex so the two meta pages and
  snapshot txnid match (`mdb.c:9525-9559`), then copies pages from the mapping while that read
  transaction stays open (`mdb.c:9564-9594`). It holds the writer mutex while writing the two meta
  pages (`mdb.c:9527-9559`).
- `mdb_env_copyfd1` (compacting copy) starts its own read-only transaction at `mdb.c:9420`, starts
  a dedicated output-writer thread at `mdb.c:9416` (`mdb_env_copythr`, `mdb.c:9111-9183`), walks
  the tree (`mdb.c:9472`), rejects a page leak or corrupt tree with `MDB_INCOMPATIBLE`
  (`mdb.c:9473-9475`), and aborts the read transaction after the writer thread finishes
  (`mdb.c:9480-9482`). `mdb_env_copyfd2` selects that path with `MDB_CP_COMPACT`
  (`mdb.c:9599-9605`).
- Neither copy function accepts a caller-provided transaction, and neither increments the
  backend's `active_readers` count. `LmdbBackend.growMap` refuses only when its own
  `active_readers` is nonzero (`src/engine/lmdb.zig:468-490`), so an LMDB copy transaction is
  invisible to it.
- `mdb_env_set_mapsize` unmaps and remaps the process's mapping (`mdb.c:4088-4119`, `munmap` at
  `mdb.c:4108`). It checks only `env->me_txn`, the process's active write transaction
  (`mdb.c:4097-4098`); its comment makes the caller responsible for ensuring there are no active
  transactions (`mdb.c:4090-4092`; header `lmdb.h:813-845`, especially 819-822). Remapping while
  the copy thread reads from the old mapping is undefined behavior.
- For a separate process, `lmdb.h:824-832` says a mapsize increase takes effect immediately in the
  process that sets it and is persisted to other processes on the next write commit; a process
  whose map is too small gets `MDB_MAP_RESIZED` from `mdb_txn_begin` and may call
  `mdb_env_set_mapsize(env, 0)` to adopt the persisted size (`mdb.c:2825-2826`). Mapsize increases
  are written into the next meta page at commit (`mdb.c:3861-3863`).
- A read transaction pins pages freed by later commits until it ends. `mdb_find_oldest` takes the
  oldest reader txnid (`mdb.c:2122-2139`), `mdb_page_alloc` refuses freeDB records at or above that
  txnid (`mdb.c:2254-2280`), and the freeDB record key is the freeing transaction id
  (`mdb.c:3190-3212`). `lmdb.h` states the copy growth caveat at `lmdb.h:649-655`, `lmdb.h:664-670`,
  `lmdb.h:689-697`, and the long-lived-transaction caveat at `lmdb.h:106-109`.

### 3.2 Options and recommendation

Recommendation: keep compacting copy inside the daemon, exclude it from map growth with a gate,
and give map growth and shutdown an explicit cancellation path that does not depend on backup
storage.

| Option | Mechanism | Write/growth behavior | Kill/lock/authority result | Evidence |
|---|---|---|---|---|
| Chosen: inside daemon with copy/growth gate and cancellation | Copy thread copies into a socketpair; sink thread owns file I/O; writer or shutdown cancels by `shutdown` and waits only for the copy thread; copy gate covers the LMDB read transaction. | Reads continue. On `MapFull`, the writer cancels the copy, waits for the copy transaction to end (bounded by copy cancellation, not storage), grows the map and retries its group. A stalled file sink never holds the writer. | One process lifecycle; no lock-file sharing issue; no client path reaches the filesystem. | Source-read above. Forced resize of a running non-compacting copy returned `EFAULT` (rc 14, 65536 bytes copied) and forced resize of a compacting copy died SIGSEGV (exit 139), proving exclusion is required. With a socketpair cancel and a sink thread blocked in `write(2)` at 1,000,000 identities, the copy returned `EPIPE` in 0.59 to 0.84 ms and growth plus retry took 1.99 to 4.87 ms over five runs (section 3.4). |
| Separate process opening the environment | `idctl` or a helper opens the database read-only and calls `mdb_env_copy2`. | Daemon growth does not remap the copy process's mapping; a pre-existing environment gets `MDB_MAP_RESIZED` when it next starts a transaction and can adopt with `set_mapsize(0)`. | Requires write access to `lock.mdb` (`mdb.c:4249`, `mdb.c:4777`, `lmdb.h:76-78`); the database directory is mode 0700 (`doc/ARCHITECTURE.md:86-87`), so it must run as the daemon's user. A killed copy leaves a stale reader slot (lmdb.h caveat `lmdb.h:48-61`, `lmdb.h:117-127`). | Measured: an 8 MiB database grew to 16 MiB while a separate slow copy held its read transaction; the copy completed and its 4041-entry backup scanned cleanly. A separate environment opened before growth got `MDB_MAP_RESIZED` (-30785) and recovered with `set_mapsize(0)`. After `SIGKILL` of a copy process, `mdb_reader_list` showed its stale slot (txnid 1001); 1250 overwrite commits then grew the file from 8,278,016 to 43,982,848 bytes versus 8,302,592 clean. |
| Owned read transaction copy | Use a caller-owned `ReadTxn` and copy LMDB pages ourselves or dump records logically into a new environment; abort and restart on growth. | The backend already refuses `growMap` with `ReadersActive` while an application `ReadTxn` is open (`src/engine/lmdb.zig:478-490`); every growth would require aborting and restarting the copy. | Duplicates LMDB's private page layout or produces a logical copy instead of the `mdb_env_copy2` snapshot-copy semantics required by credential design section 10. | Source-read: copy functions have no txn parameter (`mdb.c:9369-9631`). Rejected. |

The gate has three states: idle, copying, and grow-waiting/growing. It is held only in the job
state `copying`; the copy thread releases it after `mdb_env_copyfd2` returns and the copy
transaction ends, before hashing. A writer that needs growth while the gate is held sets
grow-waiting before cancelling and waits for copy-done; a new backup request arriving while the
gate is grow-waiting or growing gets `busy` `BackupBusy`. If the copy has already finished and the
sink is in `copied`, `hashing` or `publishing`, the gate is idle and the writer grows the map
without cancelling the backup. The writer acquires the gate before raising the quiesce barrier, so
the loops are not parked while a copy runs and reads continue. The writer's wait on the gate is
bounded by copy cancellation, which does not touch backup storage. `LmdbBackend.growMap` gains a
defensive `active_copies` check that returns `CopyActive` if the gate is bypassed, turning an
invariant bug into a failed group rather than a remap under a live copy.

### 3.3 Cancellation mechanism and SIGPIPE

Why a socketpair and `shutdown`: closing the only read end of a pipe while the sink thread may
still use that descriptor risks descriptor reuse and a race with a blocked reader. A local
`AF_UNIX` `SOCK_STREAM` pair is still a blocking byte stream for LMDB's `write(2)`, but
`shutdown(sink_fd, SHUT_RDWR)` changes the socket state without closing the descriptor. It wakes a
copy thread blocked in the socket write with `EPIPE`; it also makes the sink's reads return EOF,
which is why the copy return code and not EOF alone decides success (section 5.1). The descriptor
remains valid until its owner closes it, so the writer/shutdown cancel path never calls `close` on
a descriptor another thread may use and never touches backup storage.

Why the SIGPIPE handler changes: `mdb_env_copythr` blocks SIGPIPE on its own thread
(`pthread_sigmask`, `mdb.c:9120-9128`) and on an `EPIPE` write calls `sigwait` for SIGPIPE
(`mdb.c:9141-9153`). With the process disposition `SIG_IGN`, the signal is discarded and the
blocked copy thread hangs in `sigwait`. With an empty handler, the blocked/pending SIGPIPE is
delivered to `sigwait` and the copy returns `EPIPE`. Measured with LMDB 0.9.31, 200,000 records and
a one-second stalled reader:

| SIGPIPE disposition | Cancel by | Result |
|---|---|---|
| ignored | close read end | copy still blocked after 5,000.2 ms (HUNG) |
| empty handler | close read end | returned in 0.6 ms, `EPIPE` (rc 32) |
| ignored | drain pipe | full copy finished in 374.0 ms |
| empty handler | drain pipe | full copy finished in 283.3 ms |

The empty handler applies process-wide, so every daemon socket write path was audited. None relies
on SIGPIPE being ignored; all map write errors to closing or failing the operation. The Unix
client path already uses `MSG_NOSIGNAL`. The OpenSSL paths write through OpenSSL's socket BIO,
so they do generate SIGPIPE on a closed peer when the handler is not `SIG_IGN`:

| Daemon write path | Code | How a failed write is handled |
|---|---|---|
| Unix client replies | `Connection.flush`, `src/core/connection.zig:449-460`; `posix.send(..., MSG.NOSIGNAL)` | No SIGPIPE generated; `WouldBlock` returns `.again`, other errors (including `EPIPE`) return to the worker and close the connection. |
| Blocking frame writes used by idctl/tools | `protocol.writeFrameFd`, `src/proto/protocol.zig:229-270`; `sendAll` uses `MSG.NOSIGNAL`; client call at `src/proto/client.zig:510` | No SIGPIPE generated; closed peer returns `error.BrokenPipe`; these are client processes or test helpers, not daemon server socket writes. |
| TLS handshake (handshake threads) | `ServerConn.handshake` -> `ossl.sslAccept` (`src/core/tls.zig:926-946`, `src/core/openssl.zig:516-520`), called from `src/core/tls_listener.zig:674-724` | OpenSSL writes handshake records through the socket BIO. With the empty handler the write returns `EPIPE`, OpenSSL reports `SSL_ERROR_SYSCALL`, `recordFailure` captures errno and reason, and the handshake thread closes the slot as `HandshakeFailed`. The error path is the same as with SIG_IGN; only signal delivery changes. |
| TLS replies (workers) | `ServerConn.writeChunk` -> `ossl.sslWrite` (`src/core/tls.zig:1114-1151`, `src/core/openssl.zig:554-557`), called by `flushTlsConn` at `src/proto/worker.zig:1271-1325`; kernel TLS TX uses the same OpenSSL write path | A closed peer makes the write fail; the handler runs, write returns `EPIPE`, `SSL_get_error` reports a syscall error, `WriteFailed` is returned, worker `tlsWriteFailed` logs and closes the slot. `WANT_WRITE`/`WANT_READ` handling is unchanged. |
| TLS close_notify (workers) | `ServerConn.shutdown` -> `ossl.sslShutdown` (`src/core/tls.zig:1153-1169`, `src/core/openssl.zig:559-561`), called by `retryTlsShutdown` (`src/proto/worker.zig:1010-1030`, `1271-1276`) | `EPIPE`/`SSL_ERROR_SYSCALL` maps to `ShutdownFailed`; worker counts `tls_shutdown_failures` and closes the slot. |
| Backup copy output | `mdb_env_copythr` write to the socketpair (`mdb.c:9120-9128`, `9141-9153`) | Cancellation intentionally produces `EPIPE`; the empty handler lets LMDB's `sigwait` consume the blocked signal and return `EPIPE` immediately. |
| Regular files | Key file creation (`src/core/credential_key.zig:619-683`), LMDB `data.mdb`/`lock.mdb`/meta writes (`mdb.c`), backup data and manifest writes | Regular file writes do not generate SIGPIPE. |
| stderr logging | `std.log`/startup diagnostics | If stderr is a closed pipe, the write can raise SIGPIPE; the empty handler prevents process termination, and `std.log` ignores the failed write. This is not a protocol path. |
| Event port wake | born `EvPort.wake` (`EVFILT_USER` on FreeBSD, eventfd on Linux, nonblocking pipe fallback) | No daemon protocol reliance on SIG_IGN; fallback write errors are ignored. |

`installSignalHandlers` installs the empty SIGPIPE handler with an empty mask and no special flags
before `srv.listen()` starts the writer, crypto pool, handshake threads and listeners. The handler
does nothing and is never reset. Tests cover closed-peer Unix replies and each OpenSSL path
(`SSL_accept`, `SSL_write`, `SSL_shutdown`) with the handler installed, asserting immediate error
completion and no process termination.

### 3.4 Growth wait at 1,000,000 identities

Measured with a scratch LMDB 0.9.31 harness against a real database preloaded with 1,000,000
identities via `identityd-bench` (about 640 MB `data.mdb`). The harness opened the environment
write-capable, set its map to the used size, filled it until `MDB_MAP_FULL`, started a compacting
copy into a socketpair, and made the sink thread block in `write(2)` to a full pipe (so the file-
writing thread itself was stuck, not merely slow). The writer then hit `MDB_MAP_FULL`, called the
cancel routine (`shutdown(sink_fd, SHUT_RDWR)`), waited for the copy thread, called
`mdb_env_set_mapsize` to double the map, and retried the write transaction. Five runs:

| Run | Copy result | Cancel to copy exit (ms) | Grow call (ms) | MapFull to retried commit (ms) |
|---|---|---|---|---|
| 1 | `EPIPE` (32) | 0.839 | 3.853 | 4.873 |
| 2 | `EPIPE` (32) | 0.739 | 1.411 | 2.294 |
| 3 | `EPIPE` (32) | 0.588 | 1.256 | 1.991 |
| 4 | `EPIPE` (32) | 0.590 | 1.425 | 2.174 |
| 5 | `EPIPE` (32) | 0.654 | 1.984 | 2.786 |

Median cancel-to-copy-exit was 0.654 ms; median total MapFull-to-retry was 2.294 ms (maximum
4.873 ms). The harness excludes the daemon's quiesce barrier ack and writer-loop wakeup; inferred
daemon wait is the copy cancel time plus a loop quiesce wake/ack and `growMap`, independent of
the sink thread and bounded by the copy thread. The design acceptance target is 50 ms or less at
1,000,000 identities with a stalled sink (measured maximum 4.873 ms in the harness). The daemon
growth target is missed when the whole map is resident on the fallback path (section 12); this
harness isolates copy cancellation and fresh-map growth only.

Address-space reservation: a read-write `LmdbBackend.open` asks LMDB for
`min(map_size * 256, cap)` bytes of address space (16 TiB cap on 64-bit, 1 GiB on 32-bit; a
configured size at or above the cap uses the configured size). Writes crossing the configured
`map_size` do not reach `MapFull`, do not remap, do not raise the quiesce barrier and do not
re-scan core-dump exclusion; if the platform refuses the reservation (for example a lower
`RLIMIT_AS`), the open logs a warning and falls back to the configured map size, and `growMap`
remains when the reservation is refused or exhausted. Crossing and fallback results are in
[BENCHMARKS.md](../BENCHMARKS.md).

Growth wait during an active copy: the compacting copy writes to its socketpair through LMDB's
output-writer thread in double-buffered chunks of `MDB_WBUF` (`mdb.c:9385-9412`,
`mdb.c:9111-9183`, `mdb.c:9277`, `mdb.c:9341`). `shutdown(sink_fd, SHUT_RDWR)` makes the next
socket write fail with `EPIPE`, but the page walker checks the copy error only when it hands off
a buffer (`mdb_env_cthr_toggle`, `mdb.c:9188-9208`); a cancel therefore waits for up to two
buffer fills before the copy thread returns. `build.zig` sets `MDB_WBUF` to 65536 for every
binary and test that links LMDB.

Measured in the daemon at 1,000,000 identities (`data.mdb` 640,847,872 bytes), a template
database just below the map limit (`map_size = 640,860,160`), a freshly copied source per run,
ReleaseSafe, 4 workers, 1 crypto thread and default 512M pacing, with one map growth per run
during an active backup copy. All backups returned `canceled` `BackupCanceled` with daemon
source `growth` and published no final backup. Ten growths each for 16, 64 and 256 KiB and 30
for 1 MiB, alternating each smaller buffer size with 1 MiB:

| `MDB_WBUF` | Growths | `Job.cancel` ms min/median/max | Client write wait ms min/median/max | Growth phase ms min/median/max |
|---|---|---|---|---|
| 16 KiB | 10 | 0.24/0.67/1.09 | 14.5/20.6/28.4 | 10.1/11.7/14.1 |
| 64 KiB | 10 | 1.00/3.05/6.25 | 21.0/22.9/24.5 | 12.6/14.9/17.9 |
| 256 KiB | 10 | 6.58/8.52/27.69 | 22.8/29.3/46.6 | 15.7/20.5/39.7 |
| 1 MiB | 30 | 22.37/78.73/138.59 | 41.3/98.9/160.4 | 33.7/91.1/152.2 |

The growth phase is the writer's quiesce-and-grow interval (`Job.cancel`, gate, worker barrier
and `growMap`); client write wait adds request round trip. The stalled-sink harness above
isolates copy cancellation when storage blocks; the active-copy measurements include source
walking up to the buffer fills and the quiesce barrier.

Complete copy time: 10 complete backups per buffer size and source state on the same database,
one fresh source copy per run. Cold runs synced then evicted the copied source with
`posix_fadvise(..., POSIX_FADV_DONTNEED)`; resident runs synced then read the whole copied
source. `copy_ms` is the copy thread interval; duration includes copy, SHA-256, fsync, manifest
and publish. All 80 runs returned 0 and copied 640,729,088 bytes.

| `MDB_WBUF` | Source | `copy_ms` ms min/median/max | Duration ms min/median/max |
|---|---|---|---|
| 16 KiB | cold | 4090.6/5408.8/7302.0 | 7856.7/9096.6/10820.7 |
| 16 KiB | resident | 1768.5/3210.2/4591.0 | 5083.1/7161.6/8659.6 |
| 64 KiB | cold | 2474.8/5268.9/6822.5 | 6112.7/9486.6/10337.1 |
| 64 KiB | resident | 1515.2/2612.8/4411.0 | 5104.1/6279.8/7996.3 |
| 256 KiB | cold | 3288.1/5114.6/6640.0 | 7326.4/8963.3/10259.3 |
| 256 KiB | resident | 1530.7/2671.9/4042.2 | 4782.5/6161.4/7935.0 |
| 1 MiB | cold | 3483.1/5164.8/6752.3 | 7253.9/8749.7/10286.4 |
| 1 MiB | resident | 1574.0/2694.6/4083.5 | 4887.8/6634.6/7847.1 |

Cold source pages were slower than resident source pages, but the spreads overlap across buffer
sizes and no size showed a reliable complete-copy difference. 64 KiB is kept: it bounds
`Job.cancel` to 1.00 to 6.25 ms (median 3.05) against 22.37 to 138.59 ms (median 78.73) at
1 MiB; 16 KiB showed a lower cancel median but no clear client-wait gain (14.5 to 28.4 ms
against 21.0 to 24.5 ms) and slightly higher resident copy medians, while 256 KiB and 1 MiB
were slower to cancel.

## 4. Long read transaction, output I/O and the write tail

Source-read: the copy read transaction is held for the whole copy (`mdb.c:9420`, `mdb.c:9472`,
`mdb.c:9480-9482`; non-compacting `mdb.c:9519-9594`). Pages freed after the snapshot cannot be
reused until it ends (`mdb.c:2122-2139`, `mdb.c:2254-2280`, `mdb.c:3190-3212`). This is an LMDB
guarantee. A throwaway LMDB 0.9.31 overwrite test with one long read transaction grew the file
from 864,256 to 47,439,872 bytes in 2 seconds at about 950 commits/s; the file stayed at
47,439,872 bytes for 2 seconds after the reader ended, and a 64 MiB-map run reached
`MDB_MAP_FULL` after 2.7 seconds and 66.2 MiB of growth. A backup lasting longer therefore allows
up to about write-allocation-rate times copy-duration of source growth; map size and disk free
space remain the absolute limits.

The write tail observed during backup was not caused by page pinning or by SHA-256 CPU. It was
caused by the burst of backup output writes to the backup filesystem competing with the daemon's
write-transaction syncs. The discriminating experiment used 1,000,000 identities, ReleaseSafe
`identityd` with 4 workers and 2 crypto threads pinned to CPUs 0-7, `identityd-bench` pinned to
CPUs 12-19 (4 threads, 16 connections, depth 1, `create_delete`, 5,000 requests, about 0.8 to 0.95
seconds per run), and a backup helper pinned to CPUs 0-7. Each case had five alternating runs;
every disk case included the final `fsync`, SHA-256 hash and manifest. All runs reported
`errors=0` and `err_internal=0`.

| Case (5 alternating runs) | What runs | p99 us min / median / max | Writes/s median | Copy read txn ms median | Full backup ms median |
|---|---|---|---|---|---|
| Baseline | no backup | 13,999 / 15,622 / 19,532 | 11,780 | n/a | n/a |
| `/dev/null` copy | compacting copy to `/dev/null` (page pinning only) | 13,999 / 14,896 / 18,870 | 11,749 | 445.7 (total) | 445.7 |
| Hash-only control | copy -> socketpair -> sink hashes and discards, no file output, no fsync/manifest | 14,402 / 15,480 / 35,905 | 11,482 | 3,275.2 | 3,275.9 |
| Disk, hash before write control | copy -> sink hashes+writes inline, then fsync + manifest + publish | 14,544 / 15,999 / 32,999 | 11,278 | 3,484.4 | 3,905.2 |
| Disk, hash/fsync after copy, unlimited output | copy -> sink writes without limit; then hash + fsync + manifest + publish | 158,712 / 219,999 / 294,093 | 9,010 | 782.7 | 4,403.4 |
| Disk, hash/fsync after copy, `max_write_rate = 256M` | same with output writes capped at 256 MiB/s | 13,750 / 14,999 / 38,999 | 11,610 | 2,385.7 | 6,058.5 |
| Disk, hash/fsync after copy, `max_write_rate = 512M` | same with output writes capped at 512 MiB/s (chosen default) | 14,471 / 16,999 / 23,999 | 11,097 | 1,193.0 | 4,451.1 |

The hash-only and disk hash-before-write controls were measured in a separate five-run
alternating series with the same setup and full disk controls; the other rows are one five-run
alternating series.

The diagnostic controls separate the candidates:

- `/dev/null` (page pinning and copy traversal only) had p99 within the baseline spread. Pinning
  pages alone did not create the write tail.
- Hash-only held the read transaction open for 3.2 to 3.6 seconds and spent 2.99 to 3.42 seconds
  hashing 640 MB, yet p99 stayed near baseline. Long read transaction and SHA-256 CPU alone did not
  create the tail.
- The unlimited after-copy disk case wrote 640 MB quickly (write phase 0.37 to 0.44 seconds),
  then hashed and synced; p99 was 159 to 294 ms in all five runs and throughput fell from 11,780 to
  9,010 writes/s. The inline hash-before-write case produced the same output bytes but hash CPU
  backpressure spread writes over about 3.5 seconds and p99 stayed low (14.5 to 33.0 ms). The
  difference is the output write burst rate, not the presence of hash/fsync/manifest.
- Capping output writes at 512 MiB/s restored p99 median to 17.0 ms (max 24.0 ms) and throughput to
  11,097 writes/s (94 percent of baseline median). Capping at 256 MiB/s also removed the median
  tail (15.0 ms) but extended the backup to 6.06 seconds median and still had one 39.0 ms run;
  512M is the better default. A supplementary 30,000-request run at 1,000,000 identities (about 5
  seconds, base p99 13.0 ms, 12,856 pairs/s) with the 512M limit had p99 17.0 ms, 11,212 pairs/s
  and grew the source file by 25.2 MB during the overlap; the limit held when the whole 4.97 second
  backup overlapped a longer write run.

Chosen output limit:

- `[backup] max_write_rate` is a byte rate parsed with `parseSize` (`K`, `M`, `G` powers of 1024),
  default `512M`, accepted range 1M to 4G. It caps the rate at which the file-sink thread writes
  bytes to the temporary backup file using a token-bucket/elapsed-time pacer over at most 1 MiB
  cycles. It does not cap LMDB reading or CPU hashing; hashing runs after the copy read
  transaction ends. A smaller rate lengthens the copy and pinning window; a larger rate reopens the
  write-tail risk. The default is the measured safe point on this host and is configurable for
  slower or separate backup storage.
- The sink fsyncs the staging data file after every 8 MiB of received data on the sink thread
  only (a fixed constant, not a configuration key). Cancel is checked around each sync, a sync
  error fails the job and leaves no final backup, and the final hash pass still fsyncs the
  complete data file. This bounds unsynced backup output between syncs. On ZFS, pending bytes
  are multiplied by `vfs.zfs.spa.asize_inflation` (24) and compared with remaining space; when
  they do not fit the transaction waits for a txg sync, so bounding dirty output reduces quota
  waits when free space is small.
- The backup directory should preferably be on storage with capacity for the database plus one
  compact backup and separate from the live database sync path where the operator can arrange it;
  the default rate limit still protects the shared path.
- The SHA-256 pass is the dominant cost of a full backup on this host (OpenSSL 3.5.6 software
  SHA-256 measured about 226 MB/s); it runs after the copy read transaction ends. The slowest
  single client write on a shared host is recorded for information and is not a target.
- Full-path backup time, write-tail p99 and slowest-write measurements, ZFS quota counter changes
  and target status are recorded in [BENCHMARKS.md](../BENCHMARKS.md).

## 5. Threads, job states, completion and shutdown

- `identityd` adds one backup coordinator thread, plus one copy thread and one file-sink thread per
  active job. None of them is a daemon event loop, worker, writer or crypto thread. The
  coordinator owns job allocation, the transitions listed for it below and completion routing; it
  performs no backup filesystem operation and no blocking storage wait. All backup storage
  operations are on the sink thread and can be abandoned.
- A job has a mutex `job.mu` and condition `job.cond` protecting its state, cancel/failure flags,
  `copy_rc`, `copy_finished`, descriptor close state and outcome. No thread holds `job.mu` across a
  backup filesystem call; critical sections under it are bounded and perform no storage I/O.
  The backup service takes its mutex before `Job.snapshot` in `activeSnapshot` (service mutex
  then job mutex, never the reverse); job paths enter the service mutex only after releasing
  `job.mu` (observer notification and `on_sink_exit`).
- The copy thread owns the copy socket end `copy_fd`; the sink thread owns `sink_fd`.

### 5.1 Copy result handoff and job states

The copy thread runs only `mdb_env_copyfd2(env, copy_fd, MDB_CP_COMPACT)`, which starts LMDB's
own output writer thread (`mdb.c:9416`, `mdb.c:9111-9183`) and ends its read transaction before
returning (`mdb.c:9480-9482`). On return the copy thread performs these steps in this order:

1. Lock `job.mu`, store the return code in `job.copy_rc`, unlock. The result is stored before the
   socket is closed.
2. Close `copy_fd`. This is the only close of that endpoint and is what makes the sink see EOF.
3. Lock `job.mu`; release the copy gate (the LMDB read transaction is already gone); set
   `job.copy_finished = true`; move the job from `copying` to `copied` (return 0 and no cancel or
   sink error), `failed` (nonzero return or sink error requested) or `cancelled` (cancel requested
   while copying); broadcast `job.cond`; unlock; return. The coordinator joins the copy thread;
   growth and shutdown cancel wait on `copy_finished` under the same mutex rather than attempting
   a second join.

The sink reads the socket until EOF. EOF alone is not success: it closes the temporary data file,
locks `job.mu`, waits on `job.cond` while `!copy_finished`, and then reads `job.copy_rc` and the
state. It continues to hashing only when `state == copied`, `copy_rc == 0` and no cancel was
requested; otherwise it removes the staging directory and does not hash, write a manifest or
rename. Both the result store and the state change happen under `job.mu`, and the close happens
between the result store and `copy_finished`, so the sink cannot observe EOF as permission to
publish before the result is visible. Cancellation also takes `job.mu`, so a cancel that wins the
move to `cancelled` prevents hashing and publishing even if the copy returned 0 and closed the
socket.

Measured with LMDB 0.9.31, 50,000 records with 1000-byte values, a local socketpair and the empty
SIGPIPE handler:

| Case | Bytes read by sink | Sink read result | `mdb_env_copyfd2` | Sink action |
|---|---|---|---|---|
| Success | 51,392,512 | EOF | 0 | continue to hashing |
| Cancel by `shutdown` | 10,027,008 | EOF | `EPIPE` (32), 1.00 ms after shutdown | discard staging; job `cancelled` |
| Page-leak source | 50,331,648 | EOF | `MDB_INCOMPATIBLE` (-30784) | discard staging; job `failed` |

Both failing cases returned EOF to the sink exactly like success, so EOF alone cannot decide
publication.

`sink_fd` stays open until `copy_finished` is true (or copy never started) and is closed only
under `job.mu`. Cancel calls `shutdown(sink_fd, SHUT_RDWR)` under `job.mu` only while a copy is
active, so descriptor reuse cannot race the shutdown.

The job states, who may move them and cancellation behavior:

| State | Meaning | Who may move it and to what | Cancel from growth | Cancel from shutdown |
|---|---|---|---|---|
| `starting` | Job slot allocated; sink creating `.tmp-*` and temp `data.mdb`; copy thread not started; copy gate not held. | Coordinator `starting -> copying` after sink ready, copy gate held and copy thread created under `job.mu`; sink `starting -> failed` on staging error; cancel routine `starting -> cancelled`. | No copy gate is held, so growth proceeds without cancelling. | `starting -> cancelled` by the cancel routine; no copy thread to wait for; sink aborts staging when storage permits, otherwise is abandoned; slot stays busy until sink exits; no final backup. |
| `copying` | Copy thread in `mdb_env_copyfd2` with read transaction and copy gate; sink reading socket and writing temp file. | Copy thread moves `copying -> copied` on return 0, `copying -> failed` on nonzero return or sink error, or `copying -> cancelled` when cancel was requested; cancel routine sets the flag/shutdown, records outcome and waits `copy_finished`. | Sets cancel flag, calls `shutdown(sink_fd)`, records cancelled, waits only `copy_finished`; copy returns EPIPE or 0, enters `cancelled`, releases gate; writer grows map and retries group; client gets `canceled`; sink discards or is abandoned; no publish. | Same cancel path; waits only copy, not sink; client connection closes or gets `canceled`; no publish. |
| `copied` | Copy returned 0, result stored, `copy_fd` closed, `copy_finished` true, gate released; sink draining/closing temp file before hash. | Sink moves `copied -> hashing` after EOF, close, wait `copy_finished`, and check result 0/no cancel; sink `copied -> failed` on close/read error; cancel routine `copied -> cancelled`. | Gate released; growth proceeds without cancelling; backup continues. | `copied -> cancelled` by cancel routine; returns without waiting sink; sink observes cancel and discards staging instead of hashing; no publish. |
| `hashing` | Sink computing SHA-256, fsyncing data, writing/fsyncing manifest, fsyncing staging directory; copy and source read transaction gone. | Sink moves `hashing -> publishing` under `job.mu` only if all succeeded and no cancel; sink moves `hashing -> cancelled` when it observes cancel before that commit; sink `hashing -> failed` on hash/fsync/manifest error; cancel routine `hashing -> cancelled`. | Gate released; growth proceeds without cancelling; backup continues. | `hashing -> cancelled` by cancel routine; returns without waiting sink; sink checks cancel at each stage boundary and before publish commit and discards staging; if blocked in read/fsync it is abandoned and discards when storage returns; no publish. |
| `publishing` | Publish commit point passed under `job.mu`: complete staging directory synced; sink renaming to final name and fsyncing backup directory. | Sink moves `publishing -> done` on rename and directory fsync success; sink `publishing -> failed` on rename or directory fsync failure (if rename succeeded the complete final directory exists, durability uncertain). | Gate released; no cancel; growth proceeds; publish finishes. | Commit cannot be undone: cancel records its flag but leaves `publishing`; returns without waiting sink; sink finishes to `done` or `failed`; client reply may be dropped while workers drain; never a partial final. |
| `done` | Final directory complete and fsynced; success path stored; outcome fixed. | None; coordinator releases the job, then the sink thread waits pins and frees the ServiceJob. | No-op. | No-op; shutdown does not wait sink. |
| `failed` | Error outcome fixed (copy nonzero, sink I/O, hash/fsync, rename or post-rename fsync error); terminal. | None; sink finishes cleanup if needed, waits coordinator release and pins, then frees the ServiceJob. | No active copy gate after copy thread exits; no-op; growth proceeds. | No-op; shutdown does not wait sink cleanup. |
| `cancelled` | Cancel outcome fixed; no final backup will be published; terminal. | None; sink cleans staging if it returns, waits coordinator release and pins, then frees the ServiceJob; an abandoned sink keeps the active slot busy until it exits. | Copy gate released by copy thread (or none); growth proceeds. | No-op; already cancelled; shutdown does not wait sink cleanup. |

The final outcome is stored under `job.mu`: `idctl backup` receives `canceled` `BackupCanceled` for
cancelled, `internal` `BackupFailed` or the IO error name for failed copies, `internal`
`BackupDisabled` when this daemon started with backup disabled, and `ok` with the final path for
done. The publish commit point is the single `hashing -> publishing` transition under `job.mu`
after the staging directory and manifest are synced and before rename. Cancel and the sink both
take `job.mu`: whichever gets it first decides, so cancel before the transition prevents
publication and cancel after it cannot interrupt a complete publication; no backup filesystem
syscall is made while holding `job.mu`, only the non-blocking `shutdown(sink_fd)` socket call
and small field updates.

### 5.2 Shutdown, kernel exit limit and replacement

On the first SIGTERM/SIGINT the daemon releases service resources in this order. First it stops
accepting and closes both listeners (`beginShutdown` and `closeListener`,
`src/proto/server.zig:626-632`, `670-677`); born's Unix listener close unlinks the socket path after
checking it is still the socket this process bound. It cancels any active backup copy with the
cancel routine and waits only for the copy thread's `copy_finished`/copy gate. It drains workers,
stops handshake threads, writer and crypto pool (`src/proto/server.zig:641-651`,
`src/core/tls_listener.zig:443-456`, `475-490`), and then closes the LMDB environment (`db.close`,
`src/daemon/main.zig:558`), which unmaps `data.mdb` and releases the shared `lock.mdb` lock. Only
after the database and copy thread are finished does it close the restore guard descriptor
(releasing the shared restore guard lock), then unlink and close its pid file, and finally return
from `main` to attempt process exit. It never waits for a sink thread.

The daemon cannot force process exit while another thread is in an uninterruptible kernel wait.
Source-read on FreeBSD 15.1: `exit1` calls `thread_single(p, SINGLE_EXIT)` in a loop until only
the exiting thread remains (`sys/kern/kern_exit.c:269-301`, call at `286`) and asserts
`p_numthreads == 1` at `300`. For `SINGLE_EXIT`, `calc_remaining` counts every other thread
(`sys/kern/kern_thread.c:1119-1135`, `1126-1127`) and `thread_single` loops until the remaining
count is one (`sys/kern/kern_thread.c:1138-1142`, `1277-1311`). It schedules suspension for other
threads and aborts only a sleeping thread that is on a sleep queue with `TDF_SINTR` set
(`TD_CAN_ABORT`, `sys/sys/proc.h:454`, `604-605`; `sys/kern/kern_thread.c:1157-1167`). A thread
blocked in an uninterruptible storage wait has no abort path; `thread_suspend_switch` waits until
the thread reaches a suspend/exit point (`sys/kern/kern_thread.c:1309`, `1546-1571`), and
`thread_single` has no timeout. No signal or exit call can retire that thread until its kernel
wait ends. The process can therefore stay alive, with its PID, memory and remaining descriptors,
for as long as the sink is stuck; the daemon cannot prevent this. Releasing every service resource
before `main` returns is what lets a replacement start anyway.

The backup directory lock is the one resource deliberately left held by a stuck predecessor. The
old process cannot release it before exit without letting another daemon clean or write the same
directory while the abandoned sink may still return. When a new daemon starts and another process
holds the backup directory lock (`F_SETLK` returns `EAGAIN`/`EWOULDBLOCK`), it logs a clear
`BackupDirectoryInUse` error naming the directory and continues normal startup with backup
disabled until restart. It does not fail startup, does not remove `.tmp-*`, and answers backup
requests with `internal` `BackupDisabled`. This applies both to a stuck predecessor and to a
deliberate second daemon configured with the same backup directory: the process holding the lock
keeps backup capability, the new one serves all other operations with backup disabled. When the
old process finally returns from storage and exits, the kernel releases the lock; the next daemon
startup can acquire it, remove `.tmp-*` leftovers and enable backup. The restore guard was already
released before the old process attempted exit, so restore can also proceed while a stuck
predecessor remains. A second signal aborts client connections as today
(`src/proto/server.zig:35-46`, `src/proto/server.zig:626-650`) but still does not wait for backup
storage.

Pid file ownership: process exit is not guaranteed to complete before the kernel waits on a stuck
sink, so the pid file must not remain held by a supervisor until actual exit. The shipped rc.d
script runs `daemon(8)` without `-p` or `-u`: `rc.subr` switches to `identityd_user` once via
`su -m`, and the script passes `--pid-file` so identityd owns the pid file. With `-p`, `daemon(8)`
opens and locks a child pid file and removes it only after child exit, which would keep a locked
pid file for a child stuck in exit and block replacement startup. `identityd` writes its pid file
during startup (removing it on startup
failure), and during shutdown verifies it still owns the same path/inode, unlinks it and closes
its descriptor before attempting exit. Startup opens the path and checks the descriptor with
`fstat`: a zero link count (a predecessor unlinked the path between open and `fstat`) retries,
and a link count above one is refused with `MultipleLinks`. It takes the lock, then compares the
path inode with the locked descriptor inode; when a predecessor unlinks and closes the path
between open and lock, the open/lock sequence retries up to eight times and reports
`PidFileRace` if the path keeps changing. If the predecessor still holds the lock during that
window, the new daemon exits 1 printing `identityd: pid file <path>: PidFileInUse`; the operator
reruns the start command after the predecessor releases the file. If no pid file is configured,
no pid file exists. The
daemon releases the user-space resources it owns, so a replacement can bind the socket, open the
database, take the restore guard, write its pid file and serve even if the old process remains
stuck in exit with the backup directory lock and sink descriptors. `rc.subr` `stop` and
`restart` wait in `wait_for_pids` for a PID captured from the pid file before signaling; if the
old process is already stuck in exit after removing its pid file, operators must use
`service identityd start` rather than waiting on that old PID. `stop` or `restart` started while
the predecessor still has its pid file will wait until the kernel exit wait finishes.

### 5.3 Client completion and sink failures

- Client completion: the worker parses a `backup` request (`0x50` reserved tag) in dispatch
  (`src/proto/worker.zig:1747-1785`), checks Unix transport and the named permission, and hands a
  job to the backup coordinator. The originating connection waits for the deferred reply, as it
  already does for deferred crypto work (`src/proto/worker.zig:16-17`,
  `src/proto/worker.zig:1112-1122`); other connections and workers continue serving. The
  coordinator posts one completion (request id, job id, success path or error) to the originating
  worker's completion ring and wakes its event port (`src/core/writer.zig:611-625`,
  `src/core/crypto_pool.zig` pattern). The worker replies `ok` with the path string, or `err`
  (`canceled` `BackupCanceled`, `busy` `BackupBusy`, `invalid_request` for permission/config
  errors, `internal` with `BackupFailed`, `BackupDisabled` or the IO error name). If the
  connection closed or its slot generation changed, the worker drops the reply; the backup still
  completes and logs its result.
- `idctl backup` is a blocking client. It prints the returned path on `ok`, prints the daemon error
  and exits 1 on `err`, and exits on transport failure. A timeout or killed client does not cancel
  the daemon copy; the job continues and publishes a complete backup or publishes nothing.
- Sink error handling: if the sink reports a staging open/write error during `starting` it moves
  the job to `failed`; during `copying` it records the failure request, calls `shutdown(sink_fd)`
  and waits for `copy_finished` before closing `sink_fd` and removing staging; in `copied`,
  `hashing` or `publishing` the sink itself moves the job to `failed` on its error and removes
  staging where possible. The coordinator replies `internal` `BackupFailed` or the IO error name.
  A sink stuck in storage during `starting` holds no copy gate and does not affect writes or
  shutdown; it leaves the client waiting or cancelled without blocking service.
- Abandoned sink accounting: while a cancelled or failed sink thread has not returned, the job
  slot remains allocated and new backup requests get `busy` `BackupBusy`. This bounds stuck backup
  storage to one abandoned job and one thread; it never consumes worker threads, writer time or
  event-loop time. When the sink eventually returns, it observes the terminal state, closes its
  descriptors, removes its `.tmp-*` directory if possible, and releases the slot. If storage never
  recovers, the process remains until storage returns or the host restarts; a restarted daemon
  that acquires the backup directory lock removes `.tmp-*` leftovers. A restarted daemon that
  cannot acquire the lock runs with backup disabled as above.
- Service job ownership and pins: the coordinator owns `Service.active` until the job reaches a
  terminal state and it sets `coordinator_released`; the coordinator never frees a job. The sink
  exit callback sets `sink_done`, waits for `coordinator_released`, calls `Job.deinit` to wait for
  every manager pin (writer growth pins and cancellation pins), then clears the active slot and
  frees the `ServiceJob`. No path frees a job while a pin is held; a writer that holds a fast
  backup's growth pin therefore keeps the job allocated until `endGrowth`. The coordinator and
  shutdown never wait for a blocked sink or for pins; an abandoned sink keeps its job and service
  resources until storage returns, then follows the same release sequence. The Service allocation
  stays valid for process lifetime because its manager mutex may be touched by direct test jobs.

## 6. Authority and configuration

Every configured client can send every current request; the wire protocol has no per-client
permission table (`doc/PROTOCOL.md:8-21`, `src/proto/server.zig:761-770`,
`src/proto/worker.zig:1747-1785`). A request that tells the daemon to create a file at a
client-chosen path is a file-write primitive for every configured client, including a client
authenticated by a TLS certificate. The comparison:

| Authority option | Who chooses the target path | Unix/TLS behavior | Failure/permission consequence |
|---|---|---|---|
| Unix socket only + named permission | Client chooses the path | Unix peers authenticated by uid; TLS excluded | Prevents a remote write primitive, but a local authorized uid could make the daemon write anywhere the daemon can write. Not enough alone. |
| Fixed backup directory in configuration | Daemon; client sends no path | Restricted to Unix; fixed directory removes arbitrary path choice | Requires daemon-side directory ownership/mode checks, unique generated names and directory lock; chosen. |
| Passed descriptor over Unix socket | Client opens target and passes an fd with `SCM_RIGHTS` | Unix only; TLS cannot pass descriptors | Avoids a path in the protocol, but adds ancillary-data handling, client controls inode/mode, and parent fsync/rename/manifest still need coordination. Not chosen. |
| No protocol request; separate process copy | Operator process chooses path | Separate `idctl`/helper needs database and lock-file access | No daemon write primitive, but stale readers after kill, lock-file ownership and duplicate backup logic; rejected in section 3. |

Chosen authority:

- `[backup] directory` is required for backup and is an absolute path. At startup the daemon
  opens/checks it without following symlinks: existing directory, owned by the daemon effective
  uid, mode 0700, not the database directory or inside it, and must not contain
  `[credentials] key_file`. The key file is never copied or read for a backup.
- The daemon opens `<backup directory>/.identityd-backup.lock` once with `O_RDWR|O_CREAT|O_NOFOLLOW`
  mode 0600, checks regular/owner/mode/link count, tries non-blocking `fcntl(F_SETLK, F_WRLCK)` on
  byte 0, and keeps that descriptor open for its lifetime while backup is enabled. If `F_SETLK`
  fails with `EAGAIN` or `EWOULDBLOCK` because another process holds the lock, the daemon logs a
  clear `BackupDirectoryInUse` error naming the directory and lock, closes the failed descriptor
  and continues service startup with backup disabled until restart; it does not remove `.tmp-*`
  entries. Other failures to open or validate the lock file remain startup errors. Only while
  holding the lock does startup remove leftover `.tmp-*` entries below the configured backup
  directory (it logs and skips entries it cannot remove). The lock descriptor is never reopened or
  closed until shutdown, and closing any descriptor of a file releases the process's `fcntl` locks
  on that file; a process stuck in kernel exit keeps the descriptor and lock until it exits.
- `[client.<name>] backup = true` is a named boolean permission, default false. `backup = true`
  requires `uid` in that client section; a section with `backup = true` and no `uid` is rejected at
  configuration validation with a message naming the section and `uid`. Only a Unix peer mapped by
  `getpeereid` to that `[client.<name>]` may send the backup request. A TLS connection presenting
  that client's certificate is refused for the backup tag. The request has no payload path.
- Backup names are generated by the daemon: `backup-<YYYYMMDDTHHMMSSZ>-<counter>`. The sink
  creates a `.tmp-<pid>-<counter>` staging directory (mode 0700), `data.mdb` and `manifest` (mode
  0600, `O_CREAT|O_EXCL|O_NOFOLLOW`, owned by the daemon effective uid); an existing temporary
  name fails the job rather than overwriting it. Publication renames the complete staging
  directory to a final name on the same filesystem and fsyncs the backup directory. Candidate
  counters start at `next_backup_id` (1 at daemon start, incremented per job) with one fixed UTC
  second per publish. For each candidate the sink checks `fstatat` (`AT.SYMLINK_NOFOLLOW`): if
  an entry exists it advances the counter and tries again; if absent it calls `renameat` and
  also advances on `PathAlreadyExists` (`EEXIST`/`ENOTEMPTY`) or `NotDir` (a file, symlink or
  non-empty directory appeared after the check), returning any other error. Advancing never
  waits or sleeps for the next second and tries at most `PUBLISH_MAX_ATTEMPTS` (64) candidates
  before failing with `BackupNameCollisionLimit`. The exclusive backup directory lock bars
  other daemons from publishing there and a directory rename never replaces a file, symlink or
  non-empty directory, so only an empty directory created by another process between the check
  and rename could be replaced, which loses no data. `resultPath`, the `idctl` reply and the
  `backup complete` log line use the published name; cleanup removes only unpublished staging
  and never touches a pre-existing final entry.
- `idctl backup` has no `--out` or path option. It connects to the daemon's Unix socket (the
  existing `--socket` global remains available), sends the request, prints the returned completed
  path, and exits. A second concurrent request, or a request while an abandoned sink still holds
  the job slot, returns `busy` `BackupBusy`; a request to a daemon that started with backup
  disabled returns `internal` `BackupDisabled`.
- The daemon logs a backup's final path, duration, copy time, hash/fsync time, copied bytes, digest
  and source growth, and logs backup-disabled startup with the lock reason; it never logs key bytes
  or credential plaintext.

## 7. Backup format and a complete file or none

A completed backup directory (format 1) contains exactly:

```
data.mdb
manifest
```

`manifest` is strict ASCII with LF line endings, maximum 256 bytes:

```
identityd-backup-v1
format 1
data-size <decimal u64>
data-sha256 <64 lowercase hex digits>
```

`data.mdb` is an LMDB compacting snapshot (`MDB_CP_COMPACT`) of the source environment, including
the `identities`, `identity_idx`, `groups`, `group_idx`, `edges`, `edges_rev` and `credentials`
namespaces, check records and credential ciphertext. It contains no lock file, no key file and no
key bytes. The manifest is unkeyed; it detects accidental truncation or modification, not a
malicious writer who can recompute it.

Staging and publication (all filesystem steps on the sink thread):

1. Create `.tmp-<pid>-<counter>` (mode 0700) below the configured backup directory.
2. Create `data.mdb` (mode 0600, `O_EXCL|O_NOFOLLOW`), read the copy socket while writing each chunk
   through the `max_write_rate` pacer, and close the data file when the socket reaches EOF or read
   error. EOF happens after the copy thread aborted its LMDB read transaction and closed `copy_fd`;
   the sink then waits for `copy_finished` and continues only when the stored `copy_rc` is 0, the
   state is `copied` and no cancel is requested (section 5.1). Otherwise it removes the staging
   directory without hashing or manifest creation.
3. Compute SHA-256 over the closed temporary file; fsync the data file; create and write
   `manifest` (mode 0600, `O_EXCL|O_NOFOLLOW`); fsync the manifest; fsync the staging directory.
   Check cancel state at each stage boundary; a cancel observed before publication removes staging.
   LMDB copy functions do not fsync (`mdb.c:9614-9631`, `mdb.c:9369-9496`), so the explicit data
   fsync is required for durability. Only after all checks pass does the sink move the job
   `hashing -> publishing` under the job mutex, the publish commit point.
4. Rename the complete temporary directory to the chosen final `backup-...` name under the
   naming rule above (same parent filesystem); fsync the backup directory; move the job to
   `done`. A cancel that arrives after the publish commit does not stop this rename and
   directory fsync; a rename or directory fsync failure moves the job to `failed`, never a
   partial final directory.
5. On any error or cancellation before publication, close descriptors and remove the staging
   directory and its files. A final backup directory is never created from a partial copy or from
   a copy whose return code was nonzero. Startup cleanup under the exclusive backup-directory lock
   removes owner-owned `.tmp-*` entries left by a killed daemon or abandoned sink; a daemon that
   could not acquire the lock starts backup disabled and does not clean them.

Detection of damaged or truncated backups:

- LMDB pages have no checksums. Measured on a valid 100,000-identity backup (64,065,536 bytes):
  truncating `data.mdb` to 8192 bytes left `mdb_stat -e` returning 0 and reporting the original page
  count and entries (it only read meta pages), while `mdb_dump -a` died with SIGBUS (exit 138)
  touching missing pages. Flipping one byte at offset 33,554,432 left `mdb_dump -a` returning 0
  while SHA-256 changed from `bf78ece8...` to `116ad425...`. Open or metadata checks alone do not
  prove a backup complete.
- Format 1 therefore requires the manifest size and SHA-256 check before restore replaces
  anything, and restore additionally opens and validates the staged database. The digest catches
  truncation and bit flips anywhere, including free pages and identity values LMDB cannot detect.
  Credential AEAD still authenticates individual credential values; check records are verified
  against the key file. A future version may add manifest authentication if protection against a
  writer on the backup store is required; format 1 does not claim it.

## 8. Restore

Command: `idctl restore --config <identityd.conf> --backup <dir> [--replace]`. It is offline: it
does not connect to the Unix socket and does not require the daemon to be running. It is rejected
if run as a different effective uid than the key file owner; `credential_key.loadKeyFile` enforces
that and the existing key-file mode/owner checks (`src/daemon/main.zig:475-512`). Restore loads the
config's `database.path`, `credentials.key_file` and `database.map_size`, and checks that the key
file is outside the database directory.

Lock proof, immediate failure and descriptor ownership:

- LMDB opens `lock.mdb` and holds a shared `F_RDLCK` on byte 0 for the life of the environment
  (`mdb_env_share_locks`, `mdb.c:4581-4619`); setup tries `F_WRLCK` first (`mdb.c:4642-4662`). A
  restore opens an existing target `lock.mdb` (`O_RDWR|O_NOFOLLOW`, checked regular, owned by the
  effective uid and single-link) and calls `F_SETLK` for `F_WRLCK` on byte 0 without blocking. A
  running daemon or LMDB tool holds the shared lock, so the call fails with `EAGAIN`; restore
  refuses `DatabaseInUse` before touching the target. Measured on a running daemon:
  `F_SETLK F_WRLCK` returned -1 errno 35 (`EAGAIN`); after stopping the daemon it returned 0.
- The guard file `<database directory>/.identityd-restore.lock` is opened/created once by each
  process with `O_RDWR|O_CREAT|O_NOFOLLOW`, mode 0600, owner/mode/link checks. If two processes race
  to create it, the loser of `O_EXCL` opens the existing file once with the same checks. Daemon
  startup takes a shared `F_RDLCK` on byte 0 with non-blocking `F_SETLK`; if a restore holds the
  exclusive lock, startup fails immediately with a clear message naming the database directory and
  restore guard, before opening LMDB or the backup directory and without listening. Restore takes
  an exclusive `F_WRLCK` with non-blocking `F_SETLK`; if any daemon or another restore holds a
  lock, it fails immediately with `DatabaseInUse` or `RestoreInProgress`. No start or restore
  blocks on the guard.
- Each process opens its lock files once and holds those descriptors for its lifetime: the daemon
  opens guard, backup directory lock and LMDB `lock.mdb` once; restore opens guard and target
  `lock.mdb` once. In particular, restore holds the target `lock.mdb` descriptor through the data
  rename and lock removal and does not reopen or close another descriptor of the same file while
  the lock is held. This is required because POSIX `fcntl` locks are per process: closing any
  descriptor of a file releases all that process's locks on it. The daemon closes the restore
  guard descriptor during shutdown only after the database and backup copy thread are finished and
  before attempting process exit (section 5.2), so a restore can start even if a stuck sink keeps
  the old process in kernel exit.
- Opens of names in the target, staging and backup directories use `O_NONBLOCK` and check the
  opened descriptor type before reading, locking or removing, so a named pipe cannot block
  restore, validation or the guard. The validator rejects a FIFO `data.mdb` or `manifest` as
  `EntryNotRegular` before LMDB opens, and the validation deadline kills and reaps the child if
  an LMDB open stalls.
- With the guard held exclusively, a missing target `lock.mdb` is not an error. It occurs after a
  previous successful restore removed the stale lock and before a daemon starts, and in the
  crash state after lock removal. Restore proceeds, stages and verifies, and starts the daemon
  later with a fresh lock file. If `data.mdb` exists and `lock.mdb` exists, the exclusive LMDB lock
  test is still required to catch non-daemon LMDB processes that do not use the guard. A restore
  therefore works twice in a row before any daemon starts.

Checks before replacement:

1. **Backup descriptor and manifest.** Open the backup directory with `O_DIRECTORY|O_NOFOLLOW`;
   verify owned by effective uid and mode 0700. Require regular, mode 0600, single-link
   `data.mdb` and `manifest`; reject extra files and symlinks. Parse the strict manifest; require
   `format 1`, exact data size and 64-hex SHA-256.
2. **Copy and digest.** Stream `data.mdb` into a staging directory below the target directory while
   hashing and counting bytes; compare with the manifest before proceeding; fsync the staged data
   file. These are the exact bytes that will replace the target.
3. **LMDB structure and schema.** Check the staged file length from `fstat` against metadata
   `last_pg + 1` pages before scanning (a short file can pass meta-only tools), open the staged
   database with the configured `map_size` in a read-only/validation transaction, and scan every
   entry in every namespace with cursors so all live B-tree and overflow pages are touched.
   Accept exactly one of two namespace sets: the pre-audit seven namespaces
   (`identities`, `identity_idx`, `groups`, `group_idx`, `edges`, `edges_rev`,
   `credentials`) or the nine-namespace schema that adds `audit` and `audit_meta`. Any other
   set fails `NamespaceMissing` or `NamespaceExtra`. The nine-namespace schema also requires
   `\x00identityd-schema-v1` = `1` in `credentials`, schema version 1 `0x00state` above the
   highest audit sequence, `0x00prune`, valid CBOR audit records with contiguous parts, and
   closed-block filters and block states matching the records. Decode every identity, group,
   edge and index record through the store decoders and reject malformed records.
4. **Key checks.** Load the key file with existing owner/mode/grammar checks; build the process key
   ring only from database-admitted keys. Apply the startup check semantics
   (`src/store/credential_store.zig:278-398`): require at least one reserved check record; require
   each listed key id in the key file and a valid check value; require the active key id listed;
   reject `PlaintextDatabase`, `MissingDatabaseKey`, `CredentialCheckFailed`,
   `CredentialHeaderCorrupt` and `ActiveKeyNotInDatabase`. Restore never creates a check record for
   an empty/plaintext backup.
5. **Credential records readable.** Scan `credentials` excluding the reserved `0x00` check prefix.
   For every user record derive identity id and type byte from the LMDB key, call
   `credential_crypto.open` with the key ring and exact AAD, validate the plaintext shape
   (`src/store/credential_store.zig:224-246`, `src/store/credential_store.zig:400-425`) and wipe the
   plaintext buffer. Any failure is `CredentialDamaged` and aborts before replacement.
6. **Map size.** Do not trust the backup's stored `mm_mapsize` as target configuration. Open the
   staging environment with the target config's `[database] map_size`; LMDB maps at least the used
   size, rounding up if the configured size is smaller than committed pages (`mdb.c:4438-4450`),
   and the daemon opens the restored database with that configured size
   (`src/daemon/main.zig:544-550`). Log if the backup map size is neither the configured target
   map size nor its address-space reservation. Restore does not enlarge or shrink the file beyond
   copied backup bytes; unused virtual map stays sparse.
7. **Replacement policy.** If `target/data.mdb` exists and `--replace` is absent, refuse before
   target change (`TargetExists`). If the target directory is absent, create it mode 0700 owned by
   the effective uid and fsync its parent directory before reporting success; an existing target
   directory must be owned by the effective uid and is preserved (mode and owner
   operator-managed).

Preserving the replaced database and atomic replacement:

- On `--replace` when `target/data.mdb` exists, create a hard link in the same target directory:
  `data.mdb.replaced-<YYYYMMDDTHHMMSSZ>` (if that name exists, add `-<counter>`), using `link`
  with `O_EXCL` semantics via `linkat`/`link` failing on an existing name. This adds a directory
  entry and link count only, no extra data blocks. fsync the target directory so the preserved link
  is durable before replacing the active file. Report the preserved path in the success output and
  log it. If hard-link creation or directory fsync fails, abort before any data rename; the old
  database remains active and untouched.
- Stage the new `data.mdb` in `.restore-<pid>-<counter>` below the target directory (same
  filesystem), mode 0700, data file mode 0600 owner effective uid. Validate it there, fsync the
  staged file and verify staged stat. Before renaming `data.mdb`, publish the restore trace
  sidecar: write temp `restore.trace.<restore_id hex>.tmp` (mode 0600, `O_EXCL`, no symlink),
  fsync it, hard-link `restore.trace.<restore_id hex>`, atomically rename over `restore.trace`
  and fsync the target directory. All sidecar fsyncs complete before the data rename. Then
  rename staged `data.mdb` over `target/data.mdb` with one POSIX rename; fsync the target
  directory. Sidecar CBOR format, per-restore links for overlapping restores, startup
  consumption and restore record rules are in `doc/design/audit-log.md` under "Restore
  sidecar and rename order".
- Remove the old target `lock.mdb` (we hold its exclusive lock; it refers to old data) and fsync
  the target directory again. Remove the staging directory, release the guard. The daemon creates
  a fresh `lock.mdb` with its own mode and max-readers on next start; it contains no database
  payload. The old preserved `data.mdb.replaced-...` remains for the operator to delete.

Crash states:

- before preserved hard link: old `data.mdb` and old `lock.mdb` active; staging only.
- after preserved link before data rename: old data active, old lock active, preserved link exists
  pointing to same old inode; crash leaves old active and one preserved copy; no mixture.
- after data rename before lock removal: new data active, preserved old link exists, old
  `lock.mdb` remains. Guard prevents concurrent start. Next daemon start takes the LMDB lock
  exclusively, reinitializes the lock header (`mdb.c:4933-4936`) and aligns `mti_txnid` with the
  new metadata (`mdb.c:4586-4588`). Measured: a target with valid backup data and a foreign old
  `lock.mdb` started `identityd` and answered `getuser` for `pre00000000`.
- after lock removal: new data active, no `lock.mdb`; next daemon creates a fresh lock; a second
  restore before daemon start succeeds because the guard is exclusive and missing lock is allowed.
- after a second `--replace`: the first restored database is hard-linked to another preserved name,
  the new restore is active; both old preserved files remain until operator deletion.
- if a restore created the target directory and was killed before the parent-directory fsync: the
  next restore finds the directory and uses it with its mode preserved, or finds it missing if
  that creation was not durable and creates it again; stale staging cleanup applies in either
  case.

With the guard held, restore removes stale `.restore-<pid>-<counter>` entries only when an entry
is a directory owned by the effective uid, mode 0700, link count 2, containing nothing or only a
regular mode 0600 single-link effective-uid `data.mdb`; type, owner, mode and link count are
checked through descriptors relative to the target directory, never through paths. Staging
entries and `data.mdb` are opened with `O_NONBLOCK` before their type is checked, so a named pipe
is left in place with a warning instead of blocking cleanup. Any other entry is left in place
with a warning naming it, and no recursion is done. A killed restore leaves an empty staging
directory or one with only its staged `data.mdb`, so the next restore cleans it.

SIGINT and SIGTERM install handlers that set the interrupted flag and write a byte to a
non-blocking self-pipe. The copy loop, hash and fsync check the flag; the validation wait monitors
the self-pipe with the child result pipe in the same event wait, kills and reaps the validation
child before returning `RestoreInterrupted`, and only then does cleanup remove the staging
directory. `idctl restore --check` passes no interrupt descriptor and keeps its default signal
behavior: SIGINT terminates it and the validation child dies with its parent; no child remains.

A failed check before rename leaves the old database and old lock untouched and removes only the
staging directory. A failed hard link or directory fsync aborts before rename. Sidecar write,
fsync or publish failures abort before rename (`RestoreSidecarWriteFailed` or
`RestoreSidecarPublishFailed`) and remove only the sidecar files this restore created. A clean
SIGINT/SIGTERM before data rename removes this restore's sidecars as well. A pre-existing
`restore.trace` symlink, directory, non-regular file or other-owner file is never replaced
(`RestoreSidecarSymlink`, `RestoreSidecarIsDirectory`, `RestoreSidecarNotRegular`,
`RestoreSidecarOwnerMismatch`). A failed fsync after
rename reports an error naming the new file and preserved old name, telling the operator to
verify before starting the daemon; its sidecars stay for the next startup to consume.

Success output names the restored backup, its creation time from `backup-<UTC>-<counter>`, target
directory, size, digest, per-namespace record counts, credential and check counts, sorted key
ids, the preserved file path or `(none)`, and two operator warning lines: changes after the
backup are gone and old passwords and TOTP codes are valid again, and resurrected data must be
inspected, passwords reset or TOTP re-enrolled, and the preserved file removed only when
satisfied. A failed restore prints the same `idctl: restore: <backup>: <Name>: file=...
namespace=... record=...: <detail>` line as `--check`, followed by one target sentence stating
whether the target changed and naming the preserved old database when it did. Every printed
field from the backup, paths, ids and details uses the `--check` escaping rules. Exit codes are
0 on a completed restore, 1 on any named failure, including `CredentialChecksNotRun`, and 2 for
usage errors. If writing or flushing the success report fails after the restore completed, idctl
prints on standard error that the restore completed and the preserved old database path (or that
none was preserved) and exits 0; other output-only errors after the data rename follow the same
rule. The map size check logs a warning when the backup map size is neither the configured
target map size nor its address-space reservation, and logs when LMDB maps more than the
configured size for committed pages.

Restore failure names outside the shared validator (`backup_validate`):
- Target directory and guard: `TargetDirectoryOpenFailed`, `TargetDirectorySymlink`,
  `TargetDirectoryNotDirectory`, `TargetDirectoryStatFailed`, `TargetDirectoryOwnerMismatch`,
  `TargetDirectoryChanged`, `TargetDirectorySyncFailed`, `GuardOpenFailed`, `GuardStatFailed`,
  `GuardSymlink`, `GuardNotRegular`, `GuardOwnerMismatch`, `GuardInvalidMode`,
  `GuardMultipleLinks`, `GuardChanged`, `GuardLockFailed`, `DatabaseInUse`,
  `RestoreInProgress`.
- Target lock, data and policy: `TargetLockStatFailed`, `TargetLockSymlink`,
  `TargetLockNotRegular`, `TargetLockOpenFailed`, `TargetLockChanged`,
  `TargetLockOwnerMismatch`, `TargetLockMultipleLinks`, `TargetLockFailed`,
  `TargetDataStatFailed`, `TargetDataSymlink`, `TargetDataNotRegular`, `TargetExists`.
- Staging, preservation, commit and cleanup: `StagingCreateFailed`, `StagingOpenFailed`,
  `StagingHashFailed`, `StagingWriteFailed`, `StagedDataSyncFailed`, `StagedFileChanged`,
  `PreservedNameTooLong`, `PreservedLinkFailed`, `PreservedLinkSyncFailed`, `RenameFailed`,
  `RenameDirSyncFailed`, `LockRemovalFailed`, `LockRemovalDirSyncFailed`,
  `StagingCleanupFailed`, `RestoreInterrupted`, `RestoreSidecarSymlink`,
  `RestoreSidecarIsDirectory`, `RestoreSidecarNotRegular`, `RestoreSidecarOwnerMismatch`,
  `RestoreSidecarWriteFailed`, `RestoreSidecarPublishFailed`.
- Verification failures from section 10, including `DigestMismatch`, `SizeMismatch`,
  `CredentialChecksNotRun`, `PageHeaderInvalid`, `PageNumberMismatch`,
  `NamespaceEntryInvalid`, `CredentialDamaged`, key check names and command/config names
  (`ConfigUnreadable`, `ConfigInvalid`, `KeyInsideDatabase`, `KeyPathInvalid`,
  `CoreDumpControlFailed`, `InternalError`).

## 9. Consequences of going back in time

A restore is a rollback of the entire database snapshot, not a merge. [Inferred from the current
record model and restore semantics.]

- Identities deleted after backup return, including hard deletions
  (`IdentityStore.removeIn`, `src/store/identity_store.zig:176-196`) and their credentials and
  edges. Identities created after backup disappear. Status changes revert; tombstones are part of
  the snapshot (`src/store/identity_store.zig:80-85`, `src/store/identity_store.zig:386-430`).
- Old group documents, names and memberships return; edges added after backup disappear and old
  edges return. Email and handle indexes revert with the snapshot, so released identifiers can
  belong to old identities again.
- Old password hashes return: changes after backup are replaced by old passwords, which can make a
  compromised or retired password valid again. SCRAM and Argon2id rows are those present at the
  snapshot.
- Old TOTP secrets and last accepted steps return (`src/store/credential_store.zig:564-608`).
  Accepted codes never verify again only within one continuous database history; a restored row
  has an older step. A code accepted after backup can verify again while still inside its time-step
  window, and a previous authenticator secret works again. TOTP period is 30 seconds with a
  plus/minus one-step match window (`src/engine/crypto.zig:38-40`, `src/engine/crypto.zig:638-655`).
  This is the accepted rollback limitation of `doc/design/credential-encryption.md` section 1; no
  anti-rollback state is added.
- Old WebAuthn and API key credential rows in the snapshot return or disappear.
- Changes to the key file are independent of the database. A backup restores only with the key
  file that verifies its check records. If a listed key id is missing from the current key file,
  restore/startup fails `MissingDatabaseKey`; restore the old key line or choose another backup.
  Extra newer keys in the file are ignored for restore validation.
- The database has no audit history, so the daemon cannot list changes after backup. Consumers
  (identity-oidc, caches, sessions, mail systems and other clients) may still hold state derived
  from the newer database.

Operator actions after restore:

1. Keep the daemon stopped until restore succeeds; inspect the restored backup time, checks and
   warnings.
2. Treat the restore as an incident until reconciled: delete resurrected identities, groups or
   edges that should stay revoked; reapply changes made after backup.
3. Force password resets for accounts whose password changed or may have been compromised after
   backup. Rotate or replace WebAuthn credentials and API keys as appropriate.
4. Re-enroll TOTP for affected active identities, or explicitly accept the replay window for codes
   accepted between backup and restore. Re-enrollment removes the old secret and starts a fresh
   encrypted row with step zero.
5. Ensure the key file is the database's own key and is stored separately; never copy it into the
   backup directory during recovery.
6. Restart `identityd` and verify startup key checks before opening clients. Delete preserved
   `data.mdb.replaced-...` files once satisfied, or keep one for rollback according to policy.

## 10. Verify without restoring

`idctl restore --check --config <identityd.conf> --backup <dir>` verifies a backup in place
without touching the target. An untested backup is not a backup; retention jobs run a check before
deleting an older copy, and periodic restore drills are still needed.

- **Read only and offline.** `--check` opens the backup directory and files read-only, never
  connects to the daemon socket, and takes no target database, restore guard or backup directory
  lock. It creates no lock file, temporary file or other entry and changes no mode or modification
  time. The backup directory is checked again at the end of validation, so an external directory
  change during the scan is a named failure rather than a silent success. The check works while
  the daemon runs and while the daemon takes another backup.
- **Order and same-file rule.** Validation checks directory/entry ownership, modes, link counts
  and the exact `data.mdb` plus `manifest` layout, parses the strict manifest, and hashes
  `data.mdb` before any LMDB environment exists. The hashed descriptor is kept open. After the
  digest passes, a child process reads the LMDB metadata pages from that descriptor and checks
  that the file length equals `(last_pg + 1) * page_size` before opening LMDB. From the same
  hashed descriptor it reads every page header in constant memory and requires the stored page
  number to equal the page's position, skipping the continuation pages of each overflow run
  whose count comes from the first overflow page header; an impossible overflow run length is
  `PageHeaderInvalid` and a wrong page number is `PageNumberMismatch`. LMDB
  (`MDB_RDONLY|MDB_NOLOCK`, so lock setup is skipped, `mdb.c:5024`, `mdb.c:5036`) opens
  `data.mdb` by path from the validated directory; the child compares the LMDB data descriptor
  device and inode with the hashed descriptor, then rechecks the hashed and LMDB descriptors
  after the scan. The main database namespace scan requires every namespace entry value to have
  exactly `@sizeOf(MDB_db)` bytes, rejecting other record sizes with `NamespaceEntryInvalid`.
  The parent rechecks the hashed descriptor, the path inode, the manifest and the backup directory
  before reporting success. A path replacement or in-place modification during verification
  fails with `InodeMismatch`, `FileChanged` or `EntryChanged`.
- **Searchable trees.** One shared scan helper walks each of the seven record namespaces with a
  cursor, decodes the record, and checks that the tree is searchable: keys are strictly
  ascending, the number of records walked equals the `mdb_stat` entry count for that namespace,
  and a lookup of each key returns the same mapped value address and length as the cursor's
  current record. Any ordering, count or lookup mismatch is `TreeInvalid` naming the namespace;
  a wrong separator key and swapped or copied leaf pages cannot pass because lookups no longer
  return the walked record. The helper takes the namespace, record kind, malformed-record
  failure name and record check, so all seven record namespaces share one scan path with
  constant memory (one previous-key buffer). In the nine-namespace schema the audit and
  `audit_meta` namespaces use the same sort, count and lookup checks plus record, key, part,
  control-record, filter and block-state validation.
- **References between namespaces.** Identity and group index rows are checked against the
  records that demand them without a second copy of the row rule: the stores' row iterators
  (`IdentityIndexRows`, `GroupIndexRows`) generate the rows for each record during the scan and
  for the owner record of each row. Validation walks each index once, does one owner lookup per
  row, and requires the row key and value to equal a row the owner record demands; it also
  compares the number of rows walked with the total number of rows all records demand. Together
  these prove no row is missing, extra, names a missing owner or points at another record.
  Every forward edge is looked up once in the reverse namespace under
  `{to} NUL {type} NUL {from}`; the reverse value must equal the forward value and both
  namespace counts must match, so every edge has exactly one reverse edge with the same payload.
  Each credential user record's key is parsed and its identity record must exist and not be
  deleted. Every broken reference is one named failure, `BrokenReference`, naming the namespace
  and record kind and printing no ids, keys or record contents. All these checks use constant
  memory: one lookup per row plus counters.
- **References guaranteed by daemon write paths.** A credential identity exists and is not
  deleted because writer operations check it before setting or removing credentials, identity
  delete and update-to-deleted remove credentials in the same write transaction, and
  verify_totp writes only for an active identity. Edge endpoints are not guaranteed: the
  protocol and store validate only the edge key grammar and allow an edge to name an identity
  or group that does not exist, so validation does not require edge endpoints to be records.
- **Bounded damaged-data handling.** The LMDB open, metadata length check, namespace set check
  and full record scan run in a child process with `RLIMIT_CORE` set to 0 and stdout/stderr
  redirected to `/dev/null`. The first action in the child is FreeBSD
  `procctl(P_PID, 0, PROC_PDEATHSIG_CTL, &SIGKILL)` (a Linux `PR_SET_PDEATHSIG` equivalent on
  that target) followed by comparing `getppid()` with the parent id saved before the fork, so a
  killed parent cannot leave a child scanning with key material; a `procctl` failure is
  `ProcctlFailed`. The child writes one fixed, defined binary result message (magic, version,
  enum tags, numeric fields and bounded lengths); the parent decodes it with range checks and
  reports any malformed message as `BackupDamaged`. The parent waits for the pipe through a born
  event port on every supported platform, with no kqueue-only path and no sleep loop,
  recomputing the remaining timeout from the absolute deadline after every wait; it kills and
  reaps the child on timeout (`ScanTimeout`), and reports death by signal or abnormal exit as
  `BackupDamaged`; raw crash output is never printed to the operator. Restore passes a
  non-blocking self-pipe descriptor that is monitored with the child result pipe in the same
  event wait; when readable, the child is killed and reaped before the wait returns
  `RestoreInterrupted`. `--check` passes no interrupt descriptor and keeps default SIGINT
  termination with no surviving child. The deadline is derived
  from the manifest data size: `max(60 s, ceil(data_size * 1000 / 5 MiB/s))`, saturating on
  overflow, rather than a fixed limit. Section 12 gives the measured margin of the 5 MiB/s
  minimum for a slow disk; the 60 s floor covers small backups. The child scans namespaces with
  cursors and validates records in place, so memory is constant apart from the mapped file and
  the key file.
- **Checks and shared key rules.** `--check` runs section 8 checks 1 to 6: strict manifest, size
  and SHA-256, metadata length, exact namespace set (the old seven or the nine-namespace schema
  with `audit` and `audit_meta`), schema/record decode for every identity, group, edge, index
  and audit record, reference checks between records, audit state and closed-block filter/state
  checks, key check records against the key file, and decryption and shape validation of every
  credential record with the exact LMDB key as AAD. The daemon startup path and validation both
  call `CredentialStore.verifyChecksIn` and `hasUserRecordsIn`; validation uses read-only
  transactions and never creates a check record. A restored old seven-namespace backup is
  upgraded by the next daemon start, which creates the audit namespaces, schema marker, state
  and prune control. Decrypted plaintext and key bytes are wiped on every path.
  `backup_validate.zig` exposes
  `validateBackupDirectory` and `validateStagingDirectory` taking an open directory descriptor
  and no target path; staging validation takes the already parsed expected manifest and rejects
  a manifest file inside the staging directory. Restore validates the staged copy only through
  `validateStagingDirectory`, so the same checks and failure names apply to restore and
  `--check`.
- **Not compared.** Fields that no other record copies or constrains are not cross-checked:
  identity `display_name`, `created_at`, `updated_at` and `attributes`; group `description`,
  `created_at`, `updated_at` and `attributes`. Edge payloads are compared only between the
  forward and reverse copies; edge endpoints are not checked because the daemon does not require
  endpoint records. A verified file can therefore differ from another copy of the same database
  in those fields, while every indexed field, index row, edge pair and credential record must
  match its counterpart. The seeded mutation test uses the same list: after a mutation is
  verified it compares every original key and record with the original database, allowing only
  these fields to differ.
- **Missing key file and exit codes.** A configured key file that does not exist, or a config
  without `[credentials] key_file`, runs only the structural checks and reports
  `CredentialChecksNotRun` with output that plainly states credential checks were not run and the
  backup is not fully verified. Exit codes are `0` only when all checks including key checks and
  credential authentication pass; `1` for any failed check and for `CredentialChecksNotRun`,
  because a partial structural check is not a verified backup; `2` for usage errors. Other
  unreadable, malformed or mis-owned key files are failures (`KeyFileLoadFailed`), not partial
  checks.
- **Success output.** Path, creation time parsed from `backup-<UTC>-<counter>`, size, SHA-256
  digest, record count per namespace, user credential count, sorted key ids seen in check and
  credential records, and the map size check 6 note: stored backup `mm_mapsize`, configured target
  `database.map_size`, and the size LMDB mapped, flagging a backup map size that is neither the
  configured size nor its address-space reservation and the committed-size rounding when the
  configured map is smaller than the data.
- **Named failures and escaping.** Every failure prints
  `idctl: restore --check: <backup>: <Name>: file=<file> namespace=<namespace|-> record=<kind|->: <detail>`
  without credential plaintext, ciphertext or key bytes. One escaping function is applied to
  every printed field from the backup, path arguments, ids and detail text: backslash, LF, CR
  and tab use `\\`, `\n`, `\r` and `\t`, and every other byte outside printable ASCII, including
  ESC, DEL and invalid UTF-8 bytes, is `\xHH`. Success output escapes the path argument the same
  way, and usage errors escape their argument:
  - Directory and layout: `BackupDirectoryOpenFailed`, `BackupDirectorySymlink`,
    `BackupDirectoryNotDirectory`, `BackupDirectoryStatFailed`, `BackupDirectoryReadFailed`,
    `BackupDirectoryChanged`, `BackupDirectoryOwnerMismatch`, `BackupDirectoryInvalidMode`,
    `UnexpectedEntry`, `MissingEntry`, `EntryOpenFailed`, `EntryStatFailed`, `EntryNotRegular`,
    `EntrySymlink`, `EntryOwnerMismatch`, `EntryInvalidMode`, `EntryMultipleLinks`, `EntryChanged`.
  - Manifest and data: `ManifestReadFailed`, `ManifestTooLarge`, `ManifestEmpty`,
    `ManifestNotAscii`, `ManifestMissingNewline`, `ManifestBadHeader`, `ManifestBadFormat`,
    `ManifestBadSize`, `ManifestBadDigest`, `ManifestExtraLine`, `SizeMismatch`, `DataReadFailed`,
    `DigestMismatch`, `MetadataInvalid`, `LengthMismatch`, `InodeMismatch`, `FileChanged`.
  - Child scan: `BackupDamaged`, `ScanTimeout`, `TreeInvalid`, `BrokenReference`,
    `NamespaceMissing`, `NamespaceExtra`, `NamespaceEntryInvalid`, `PageHeaderInvalid`,
    `PageNumberMismatch`, `MalformedIdentity`, `MalformedIdentityIndex`,
    `MalformedGroup`, `MalformedGroupIndex`, `MalformedEdge`, `MalformedReverseEdge`,
    `MalformedCredentialKey`, `CredentialDamaged`, `OutOfMemory`. Any lack of memory on the
    host running the check reports `OutOfMemory` (with an `out of memory ...` message) and
    never `BackupDamaged` or another damaged-data failure: LMDB `NOMEM` on open, namespace or
    transaction setup or cursor scan, `OutOfMemory` from allocator-backed structures
    (including the expunge proof/marker maps and key-file loading), allocation failure of the
    parent's event port while waiting for the scan child, and `ENOMEM` from `fork` all map to
    `OutOfMemory`. File SHA-256 uses OpenSSL (`hashData` runs in the calling `idctl` process for
    both `restore --check` and `restore` staging validation, before the scan child forks). A raw
    `mmap` preflight of `map_size` plus headroom runs in that process before `hashData` and again
    in the scan child before LMDB opens, so low address-space limits fail `OutOfMemory` before
    any OpenSSL or LMDB C allocation can crash, never as damaged data.
  - Key checks: `CredentialHeaderCorrupt`, `MissingDatabaseKey`, `CredentialCheckFailed`,
    `ActiveKeyNotInDatabase`, `PlaintextDatabase`, `MissingCheckRecord`, `KeyFileLoadFailed`,
    `KeyRingLockFailed`, `CredentialChecksNotRun`.
  - Command and process: `ProcctlFailed`, `CoreDumpControlFailed`, `ConfigUnreadable`,
    `ConfigInvalid`, `KeyInsideDatabase`, `KeyPathInvalid`, `InternalError`.
- **Limits.** `--check` cannot prove future restore permissions, target disk space, hard-link
  support, atomic rename behavior or service attachment; restore tests and periodic drills cover
  these. `idctl restore` uses the same named failure and escaping rules; its validation order,
  replacement policy, crash states, target-change sentence and failure names are in section 8 and
  its tests in section 13. The `idctl` usage text keeps the exit codes and refers to this section
  for verification failures and section 8 for restore failures.

## 11. Failure table

Backup failures:

| Case | Behavior | Final state | Evidence |
|---|---|---|---|
| Partial write / write error | The sink records the failure, requests copy abort via `shutdown` if `copying`, waits `copy_finished`, replies `internal` `BackupFailed` (or the IO error name); sink removes temp. | No final backup; old backups untouched. | Source error paths `mdb.c:9141-9167`, `mdb.c:9573-9591`; design state table; tests. |
| Full disk (`ENOSPC`) | Sink `write` fails with `ENOSPC`; sink requests failure and removes staging; no hash, manifest or rename. | No final backup; partial temp removed or startup cleans it. | Measured on an 8 MiB memory disk: compacting copy returned `ENOSPC` (rc 28) after 7,340,032 partial bytes and the caller removed the partial file; the sink path returns the error and aborts the copy by design and tests. |
| Copy nonzero after EOF (`MDB_INCOMPATIBLE` page leak or corrupt tree) | Sink sees EOF, waits `copy_finished`, reads nonzero `copy_rc`; job moves to `failed`, staging is discarded, no hash/manifest/rename; client gets `internal` `BackupFailed` or the error name. | No final backup; old backups untouched. | Measured LMDB 0.9.31 50k records: reader got EOF after 50,331,648 bytes, `mdb_env_copyfd2` returned `MDB_INCOMPATIBLE` (-30784); section 5.1. |
| Cancel during copying | Cancel sets flag, calls `shutdown(sink_fd, SHUT_RDWR)`, records cancelled and waits only `copy_finished`; sink sees EOF and `copy_rc` `EPIPE`, discards staging; writer grows map and retries group; client gets `canceled` `BackupCanceled`. | No final backup; writes proceed; sink abandoned if storage stuck, slot busy until it returns. | Measured 50k: reader got EOF after 10,027,008 bytes, copy rc 32 `EPIPE` 1.00 ms after shutdown; 1M stalled sink cancel 0.59-0.84 ms, growth wait 1.99-4.87 ms; source `mdb_env_copyfd1` join `mdb.c:9480-9495`. |
| Cancel while hashing/syncing (after copy finished) | Shutdown cancel moves `copied`/`hashing -> cancelled` under the job mutex and returns without waiting sink; sink checks cancel at stage boundaries and before publish commit, discards staging; growth does not cancel after gate release and proceeds. | No final backup; sink abandoned if storage stuck; slot busy until it exits. | Design state table; tests with blocked hash/fsync seam; final publish commit is mutex transition. |
| Cancel during publishing (publish commit passed) | Cancel cannot undo commit; shutdown records its flag but leaves `publishing` and returns without waiting sink; sink finishes rename and directory fsync to `done`, or `failed` if rename/fsync fails (complete final directory may exist with durability uncertain); client reply may be dropped. | Never partial final; complete backup or no new final. | Design commit point under `job.mu`; state table; crash/failure tests. |
| Killed client | Daemon copy continues; publishes complete backup; worker drops reply. | Complete backup or no final. | Design; copy ownership and completion route. |
| Killed daemon during copy | Process death leaves `.tmp-*`; final name was never created. Next daemon startup that acquires the backup directory lock removes its own `.tmp-*`; if lock is still held it starts backup disabled. | No final partial; old backups untouched. | Design; test. |
| Shutdown during backup | First signal closes listeners/unlinks socket, cancels copy and waits only `copy_finished`, drains/stops workers/writer/pool, closes DB, releases restore guard and removes pid file before attempting exit; it does not join sink. A stuck uninterruptible sink can keep exit1 waiting in kernel with only backup lock/sink descriptors, but replacement can start. Second signal aborts connections, still no storage wait. | No partial final; service resources released; replacement serves, backup disabled if old backup lock remains. | Measured cancel path; FreeBSD `sys/kern/kern_exit.c:286`, `sys/kern/kern_thread.c:1126-1142`, `1157-1167`, `1277-1310`; design shutdown order. |
| Two daemons same backup directory | Second daemon's non-blocking backup lock fails `EAGAIN`; it logs clear `BackupDirectoryInUse` error and starts normally with backup disabled until restart; cannot clean first daemon's `.tmp-*`; backup requests get `internal` `BackupDisabled`. | First daemon keeps backup capability and is unaffected; service serves on both. | Design; startup test with held lock. |
| Predecessor stuck in kernel exit holding backup lock | Old process already released listeners, DB, restore guard and pid file; new daemon starts and serves normally, logs backup disabled, leaves `.tmp-*`; old sink returns and exits, kernel releases lock; next startup cleans temp and enables backup. | Replacement service available; no partial final; backup resumes after restart. | Kernel source read; test seam with helper holding backup lock while old service resources released. |
| Two backups at once / abandoned sink | Second request (or request while abandoned sink holds job slot) returns `busy` `BackupBusy`; no second staging. | One active or abandoned job. | Design; concurrency test. |
| Existing target/name | Unique generated names with `O_EXCL`/`link`/rename checks; never overwrite existing backup or temp. | Existing untouched. | Design; test. |
| `fsync`/rename failure | Sink failure reports error; before publish commit removes staging; parent fsync failure after rename moves job to `failed`, reports final path complete but durability uncertain; operator verifies. | Never a partial final. | Source LMDB copy does not fsync (`mdb.c:9614-9631`, `mdb.c:9369-9496`); design explicit fsync. |
| Write-tail/rate limit | Sink writes temp file at `max_write_rate`; default 512M; hash/fsync after copy. Lower rate extends backup; higher rate risks writer sync latency. | Writer p99 measured median 17 ms at 512M vs 15.6 ms baseline; unlimited 220 ms. | Measured 5 alternating runs per case section 4. |
| Truncated/damaged backup | Manifest size/SHA-256 rejects before replacement; LMDB scan/key checks/AEAD catch further damage. | Target untouched. | Measured: truncated backup passed `mdb_stat -e` rc 0 but `mdb_dump -a` SIGBUS 138; flipped byte passed dump rc 0 while SHA-256 changed. |

Restore failures:

| Case | Behavior | Final state |
|---|---|---|
| Daemon or another restore active | Guard nonblocking exclusive lock fails; restore returns `DatabaseInUse`/`RestoreInProgress` immediately; if lock.mdb exists, exclusive LMDB byte-0 lock is also required. | Target untouched. |
| Daemon starts during restore | Daemon guard nonblocking shared `F_SETLK` fails immediately with clear `RestoreInProgress` message naming the database directory and guard, before opening LMDB or the backup directory and without listening; does not block. | Restore continues, daemon exits. |
| Missing `lock.mdb` after prior restore/crash | Guard exclusive proves no guard-participating daemon; restore allows missing lock and proceeds. | Target replaceable; daemon creates fresh lock later. |
| Backup wrong/incomplete or check failure | Reject before hard link/rename; remove staging only. | Old database/lock untouched. |
| Wrong/missing key or plaintext backup | Existing key check rules reject (`MissingDatabaseKey`, `CredentialCheckFailed`, `ActiveKeyNotInDatabase`, `CredentialHeaderCorrupt`, `PlaintextDatabase`); a missing or unconfigured key file leaves credential checks unrun and restore fails `CredentialChecksNotRun` before replacement. | Target untouched. |
| Backup check failure (`restore --check`) | Named failure from section 10; exit 1; read-only backup and target untouched. | Backup untouched; target untouched. |
| Out of memory during `restore --check` | `OutOfMemory` failure with `out of memory ...` message (LMDB `NOMEM`, allocator `OutOfMemory`, parent event-port OOM, `fork` `ENOMEM`, preflight map headroom shortage, config `OutOfMemory`); never `BackupDamaged`, never a check-child crash from allocator exhaustion. | Backup untouched; target untouched. |
| Backup check without key file | Structural checks pass; `CredentialChecksNotRun` states credential checks were not run and the backup is not fully verified; exit 1. | Backup untouched; target untouched. |
| SIGINT during `restore --check` | Default signal disposition terminates the command; the validation child dies with its parent and is not left behind. | Backup untouched; target untouched. |
| Existing target without `--replace` | Refuse `TargetExists` before hard link/rename. | Target untouched. |
| Missing target directory | Create it mode 0700 owned by effective uid, fsync parent directory before success; failure reports `TargetDirectoryOpenFailed` or `TargetDirectorySyncFailed` and leaves no database replaced. | New directory or untouched target. |
| Guard creation race | Loser of `O_EXCL` opens the existing guard once with the same type, owner, mode and link checks; lock acquisition then proceeds normally. | Target untouched; normal lock conflict rules apply. |
| Stale staging leftovers | While holding the guard, remove only exact `.restore-<pid>-<counter>` directories owned by effective uid, mode 0700, link count 2, empty or holding only a regular mode 0600 single-link effective-uid `data.mdb`; leave anything else with a warning naming it. | Only valid stale staging removed; other entries untouched. |
| `--replace` hard-link failure | Abort before data rename; old database/lock active. Link or directory fsync failure reports `PreservedLinkFailed` or `PreservedLinkSyncFailed` and removes staging and any preserved link. | Old intact. |
| Full disk during staging, link or fsync | `StagingWriteFailed`, `StagedDataSyncFailed`, `PreservedLinkFailed` or `PreservedLinkSyncFailed` aborts before rename and removes staging; tests cover injected `ENOSPC` and a small memory disk. | Old database/lock active; staging removed. |
| Sidecar target conflict | `RestoreSidecarSymlink`, `RestoreSidecarIsDirectory`, `RestoreSidecarNotRegular` or `RestoreSidecarOwnerMismatch` before data rename; never follows, replaces or unlinks the conflicting path. | Old database/lock active; conflicting path untouched. |
| Sidecar write, fsync or publish failure | `RestoreSidecarWriteFailed` (temp open/write/fsync, including unwritable dir or `ENOSPC`) or `RestoreSidecarPublishFailed` (link/rename/dir fsync); removes only this restore's sidecars. | Old database/lock active; this restore's sidecars removed. |
| Rename failure | `RenameFailed` aborts without replacing data and removes staging, any preserved link and this restore's sidecars. | Old database/lock active. |
| Post-rename fsync, lock removal or staging cleanup failure | `RenameDirSyncFailed`, `LockRemovalFailed`, `LockRemovalDirSyncFailed` or `StagingCleanupFailed` reports target changed, names the new active `data.mdb` and the preserved old file (or states none was preserved), and tells the operator to verify before starting the daemon. Sidecars stay for next startup, which writes the restore record before listening. | New database active; sidecar kept until next startup; preserved old file where `--replace` applied. |
| Interrupted before data rename | Clean SIGINT/SIGTERM checks before rename, including during validation where the wait wakes on the self-pipe and the validation child is killed and reaped before staging cleanup, return `RestoreInterrupted` with old data/lock active and staging and any preserved link removed; SIGKILL leaves staging and a preserved link if created. | Old database intact; preserved copy maybe present after kill. |
| Output failure after completed restore | Writing or flushing the success report fails after the new data is active; standard error states the restore completed and the preserved old database path (or none), exit code 0. | New database active; old preserved when `--replace` applied. |
| Interrupted after data rename before lock removal | New data active; preserved old link exists; old lock remains; guard prevents concurrent start; next start resets lock header. A signal after rename still finishes the remaining directory fsync, lock removal and staging cleanup. | New database; old preserved; never mixture. |
| Interrupted restore second time | First restore active after success with no lock; second uses guard exclusive, preserves first data hard link (adding a counter when the timestamp name exists in the same second), atomic rename; crash states same. | Old/current or new database; preserved links present. |
| Killed restore process | Kernel releases guard/LMDB locks; staging may remain; data rename is sole commit point. | Old or new database; preserved old link if past link step. |
| Restore while old daemon stuck in exit with backup sink | Old daemon already closed DB and restore guard before exit1 wait; restore takes exclusive guard and succeeds though old process still holds backup directory lock; starting a replacement during restore still fails `RestoreInProgress`. | Restore proceeds; replacement daemon starts only after restore releases guard. |
| Descriptor lock rule | Each process opens guard, backup lock and LMDB lock once; closing another descriptor of same file would release fcntl locks and is forbidden while held; daemon releases guard only after DB/copy finished and before pid cleanup; restore holds guard and target lock.mdb through rename and lock removal, verified with second-process probes at both seams. | Locks remain valid for process lifetime. |

## 12. Scale measurements

Acceptance measurements for the merged code used ReleaseSafe `identityd`, `idctl` and
`identityd-bench` from a clean export, with 4 workers, 2 crypto threads, 100,000 and 1,000,000
preloaded identities, daemon and backup helper on CPUs 0-7, and the benchmark on CPUs 12-19
(4 threads, 16 connections, depth 1). Every series started with 1-minute host load below 6;
all healthy runs reported `errors=0` and `err_internal=0`. Full tables, commands, load averages
and per-target statuses are in [BENCHMARKS.md](../BENCHMARKS.md#backup-and-restore-acceptance).

Current values (min/median/max unless noted):

- Full-path backup time and write-tail measurements at 100,000 and 1,000,000 identities for the
  8 MiB receive sync are in [BENCHMARKS.md](../BENCHMARKS.md).
- Get impact (five alternating pairs): backup and baseline median p99 are 239 and 219 us at
  100,000 identities (+20 us) and 249 and 229 us at 1,000,000 identities (+20 us); median
  throughput is 96.3 and 99.4 percent of baseline.
- Cancellation and growth at 1,000,000 identities: copy cancellation as a separate target takes
  0.42 / 0.50 / 1.59 ms at 512M and 0.38 / 0.47 / 0.56 ms at 1M in the fresh-daemon early-copy
  series, and up to 5.03 ms in the resident-map cold runs. With the address-space reservation,
  configured `map_size` crossings at the whole resident map do not reach `MapFull` or a barrier
  and pass the crossing target; the fallback growth path remains missed when the whole map is
  resident. Full per-run steps, controls and measurements are in
  [BENCHMARKS.md](../BENCHMARKS.md).
- Verification and restore of the 1,000,000 identity backup with 100,000 password and 200,000
  TOTP identities (400,000 user credential records and one check record, 734,793,728-byte
  backup): `idctl restore --check` takes 18.47 / 19.09 / 22.45 s and `idctl restore --replace`
  takes 27.36 / 28.34 / 28.44 s wall. The smaller 641,294,336-byte credential preload
  (15.73 / 17.44 / 18.63 s check and 22.57 / 22.99 / 23.15 s replace) and external phase
  probes are in BENCHMARKS.md.

The 512M default output rate was selected over unlimited output, which misses the write-tail
target, and 256M, which is slower for full backups; the control runs are in section 4. The
64 KiB `MDB_WBUF` copy buffer is the design choice in section 3.4. The 5 MiB/s validation
deadline floor remains below the measured check throughput (about 35 MiB/s for this backup).

## 13. Tests

- SIGPIPE and write paths: tests install the empty SIGPIPE handler, not `SIG_IGN`, before listener
  threads and check that closed-peer Unix writes (`MSG_NOSIGNAL`) and TLS `SSL_accept`,
  `SSL_write`, `SSL_shutdown` return errors immediately without terminating the process. The
  LMDB copy cancellation case returns `EPIPE` with the empty handler.
- Copy handoff and job states: tests cover success, cancel by `shutdown` and page-leak
  `MDB_INCOMPATIBLE` copies. Only success publishes; failed and cancelled copies remove staging
  and leave no final directory or manifest. Tests cover every state in the table (`starting`,
  `copying`, `copied`, `hashing`, `publishing`, `done`, `failed`, `cancelled`), allowed
  transitions, cancel from each state, growth cancelling only while the copy gate is held, cancel
  during hashing or syncing never publishing, cancel in publishing leaving a complete final
  directory or none, and the sink descriptor lifetime. Deterministic sink-wait tests let a
  success, failed or cancelled copy finish before the sink leaves its starting wait and assert a
  terminal state in `finishSink`. Service job-lifetime tests hold a growth pin across normal
  completion, failure, cancel, shutdown and an abandoned sink, and repeat real map growth against
  short backups.
- Cancellation: blocked sink seam tests show `shutdown` returns without joining a blocked sink,
  the copy returns `EPIPE`, the read transaction aborts, the writer grows the map and retries
  while the sink remains blocked, the client receives `canceled` `BackupCanceled`, and an
  abandoned sink answers `BackupBusy` until it exits. Startup cleanup removes `.tmp-*` entries
  only under the backup directory lock. Growth and cancel timing at 1,000,000 identities is
  measured in `BENCHMARKS.md`; the tests assert functional outcomes and bounded test waits.
- Shutdown, replacement and pid file: tests assert shutdown releases listeners, workers, writer,
  crypto pool, LMDB environment, restore guard and pid file before process exit is attempted,
  while a sink seam keeps the sink blocked. A replacement daemon serves requests, logs
  `BackupDirectoryInUse`, starts backup disabled, preserves old `.tmp-*` entries and answers
  `BackupDisabled`; after lock release and restart it enables backup, removes `.tmp-*` and backs
  up successfully. Restore starts while a predecessor holds only the stuck backup lock. Pid file
  tests cover startup creation, startup-failure cleanup, shutdown unlink and close, retry after
  unlink between open and `fstat`, refusal of multiple links, inode-check retry after
  unlink or path replacement between open and lock, bounded retry exhaustion, `PidFileInUse`,
  and rc.d passing `--pid-file` without `daemon(8)` `-p` or `-u` (plus `sh -n` syntax check).
- Backup lifecycle: tests cover a consistent snapshot while reads and writes run, concurrent
  `BackupBusy`, two daemons sharing a backup directory, missing permissions and `backup = true`
  without `uid`, invalid `[backup]` directories, existing final names and name collisions
  (directories, files, symlinks and candidate limit), SIGTERM during a stalled
  copy, SIGKILL leaving only a temporary entry cleaned on restart, `NoSpaceLeft` and fsync
  failure seams, exact manifest bytes and digest, periodic receive sync success, failure and
  cancel seams, receive sync interval arithmetic at zero bytes, exact multiples and a final
  partial block, and pacer token refill and bucket limits.
- Scale: merged-code acceptance measurements are in `BENCHMARKS.md`. The implementation tests
  cover pacer refill and bucket limits and backup publication while writes run; the acceptance
  section records the full write-tail, backup, get, verification and restore measurements and
  their statuses.
- Restore: tests cover valid round trips into fresh and existing `--replace` targets; two
  consecutive restores before daemon start with a missing lock; daemon start while a restore
  holds the guard fails immediately and creates no socket, database, lock or backup lock; restore
  while a daemon runs, while a daemon starts and while another restore holds the guard fails with
  `DatabaseInUse` or `RestoreInProgress`; another LMDB process holding target `lock.mdb` fails
  `DatabaseInUse`; second-process probes show the guard and target lock remain held before rename
  and lock removal; `--replace` reports and preserves `data.mdb.replaced-*` as a hard link, old
  preserved files start, and repeated replaces in the same second keep each old file. Tests
  inject hard-link, rename, staging write, staged fsync, preserved-link fsync, staged
  inode/size/mtime, post-rename fsync, lock removal and staging cleanup failures; clean
  SIGINT/SIGTERM before rename leaves the old database active and removes staging and preserved
  link; SIGINT/SIGTERM during validation with a held child stops well before the deadline for
  process and process-group signals, returns `RestoreInterrupted` and reaps the child before
  staging cleanup; `--check` SIGINT leaves no child; SIGINT/SIGTERM after rename finishes lock
  removal and cleanup; every crash state before link, after link, after rename before lock
  removal, after lock removal and during a second `--replace` restarts a daemon that reads a
  record; a kill at every restore stage leaves a staging directory the next restore cleans; an
  old lock with new data starts; target symlink, non-directory, owner mismatch, missing target
  creation mode 0700 with parent directory fsync and existing mode preservation are covered;
  symlinked guard, lock and data are rejected and the guard creation race reopens the existing
  guard with checks. Stale `.restore-*` cleanup runs only under the held guard, removes only
  valid exact-name staging directories with type, owner, mode and link-count checks and empty or
  single mode 0600 single-link `data.mdb` content, leaves other entries with warnings naming
  them, and does not block on a FIFO `data.mdb`. Wrong, missing, unconfigured, inactive and
  plaintext backups never change the target; output escaping, success lines, warnings, closed
  stdout completion report, failure target sentence and exit codes are tested; restore succeeds
  while a predecessor backup lock is held; full-disk restore on a small memory disk is covered;
  the smoke test writes data and a password, backs up, changes the password and adds an
  identity, stops, refuses without `--replace`, restores with `--replace`, starts and verifies
  the old password and old data; `--check` writes nothing and rejects corruption.
- Verification (`restore --check`): tests cover one named failure for each of directory layout,
  manifest grammar, size, digest, short file, namespace set, malformed record of each kind,
  missing check record, missing key id, wrong key, active key absent from the database,
  corrupted check record, damaged credentials of each type and moved credentials. Broken
  reference cases cover identity and group index rows with a missing owner, another existing
  owner, a missing row and an extra row; forward edge without reverse, reverse edge without
  forward and differing edge values; and credentials whose identity is missing or deleted, each
  producing `BrokenReference`. Dangling edges whose endpoint records do not exist still verify.
  A healthy database written by every protocol write operation takes a backup and verifies
  fully. Partial results cover unset and missing key files; staging validation uses the expected
  manifest; before and after directory, file metadata and entry snapshots are compared; inode
  swap, in-place changes, child death and deadline tests wait through born; searchable-tree tests
  cover swapped leaf pages and a wrong separator key (`TreeInvalid`); page-header tests cover
  every page, overflow continuation skips, exchanged `edges`/`edges_rev` roots
  (`PageNumberMismatch`), invalid overflow run lengths (`PageHeaderInvalid`) and a wrong-size
  namespace entry (`NamespaceEntryInvalid`); the parent-death test kills the parent during a
  held-open scan and waits for the child to disappear; message decoding maps random bytes,
  invalid magic/version/tags and out-of-range lengths to `BackupDamaged`; escaped output covers
  newline, ESC, DEL and invalid UTF-8; deadline floor, scaling and overflow are tested; at least
  2,000 seeded mutations of a real `data.mdb` with recomputed manifests cover metadata, branch,
  leaf including node data values, overflow, node offsets and sizes, page swaps, copied pages
  and changed branch child page numbers, each ending in success or a named failure within the
  deadline, and every verified mutation compares keys and records with the undamaged database
  while allowing only the named unconstrained fields to differ. Concurrent daemon backup plus
  check is covered; the smoke test takes a backup, checks it, checks missing-key refusal and
  exit code, takes another backup while checking, damages a copy and checks it again.
- Backup boundary: tests confirm a backup contains no key file bytes, key bytes or lock file;
  manifest digest detects truncation and bit flips; credential records remain ciphertext and
  restore with the key; a page-leak compacting copy fails `MDB_INCOMPATIBLE` without publishing
  even though its partial bytes have a valid size and digest shape.
- Descriptor and fcntl tests: guard, backup lock and LMDB lock descriptors open once and are not
  duplicated while held; failed backup-lock acquisition closes only its own descriptor and starts
  backup disabled; daemon and restore contention use non-blocking failure paths; daemon normal
  startup opens the guard once and calls `fcntl` once; guard hooks show the database is closed
  and the pid file still exists when the daemon closes the restore guard; shutdown releases the
  guard before exit and a stuck old process retains only the backup lock; daemon creates a missing
  database directory mode 0700 after key checks and before guard open, preserves an existing
  directory mode, creates nothing without a valid key, reports clear errors for creation failure
  and read-only directory, and the startup reload script first-starts without pre-creating the
  database directory; restore takes the guard before LMDB, backup directory lock or listening;
  the guard creation race opens the existing guard with the same checks.

## 14. Acceptance status

The full per-target results table, measured values and sources are in
[BENCHMARKS.md](../BENCHMARKS.md#backup-and-restore-acceptance).

- Backup correctness: pass.
- Cancellation and handoff: pass. Functional handoff, state/cancel, shutdown and SIGPIPE tests
  pass. At 1,000,000 identities, copy cancellation took at most 1.59 ms at 512M and 0.56 ms at
  1M in the fresh-daemon early-copy series and at most 5.03 ms in the resident-map runs, below
  the 50 ms cancellation target.
- Map growth: configured `map_size` crossings pass with the address-space reservation: writes
  do not reach `MapFull`, double the map or wait at a barrier, and `get` requests do not wait
  for one; backup during crossing, restart, smaller configured map size and RLIMIT_AS fallback
  passed. The fallback growth path when the reservation is refused or exhausted remains missed
  when the map is resident. Values and per-run steps are in
  [BENCHMARKS.md](../BENCHMARKS.md).
- Service availability and replacement: pass.
- Full-path backup time: missed at 1,000,000 identities (4.966 to 6.191 s; median 5.539 s; one
  run, pair 3, at 6.191 s over the 6 s target) and passes at 100,000 identities (0.525 to
  0.646 s). The 512M default rate is unchanged.
- Write tail: missed at 1,000,000 identities (backup p99 19.999 to 70.999 ms; median 19.999 ms,
  change +5.000 ms; one run, pair 5, at 70.999 ms over the 30 ms target; median paired
  throughput 85.74%) and passes at 100,000 identities (p99 15.999 to 40.999 ms; median paired
  throughput 90.31%). The slowest single client write at 1,000,000 identities was 77.012 to
  271.548 ms with a backup (median 160.864 ms) and 26.833 to 218.937 ms without one (median
  172.165 ms); on a shared host it is not a target. The full old/new comparison and per-run
  values are in [BENCHMARKS.md](../BENCHMARKS.md).
- Get impact: pass (median p99 +20 us at both sizes; median throughput 96.3 and 99.4 percent).
- Verification and restore: pass; the 1,000,000-identity database with 100,000 passwords and
  200,000 TOTP identities verified 400,000 user credentials plus the check record, with
  `restore --check` taking 18.47 / 19.09 / 22.45 s and `restore --replace` taking
  27.36 / 28.34 / 28.44 s; the smaller preload and phase probes are in BENCHMARKS.md.
- Default config: pass.

## 15. Built components

The implementation contains:

1. **SIGPIPE disposition, job state machine and copy/growth cancellation.** `identityd` installs
   the empty SIGPIPE handler before threads and listeners. The backup manager provides the
   copy/growth gate, cancellation routine, socketpair copy thread and sink test seam, job mutex
   and condition, copy-result-before-close handoff, socket descriptor lifetime rule, and tests
   for every state and cancel transition, copy nonzero and cancel EOF cases, and SIGPIPE across
   Unix and TLS paths.
2. **Hot backup with output rate limit and service release order.** The daemon supports `[backup]`
   `directory` and `max_write_rate`, the sink fsyncs staging data every 8 MiB received on the
   sink thread only, the backup directory lock with nonfatal contention (backup
   disabled), startup cleanup only under the lock, `backup = true` requires `uid`, protocol
   backup tag `0x50`, `canceled = 8` and `BackupDisabled`, coordinator and copy/sink threads,
   SHA-256, fsyncs and manifest, atomic publish, rate pacing, `idctl backup`, the shutdown
   release order, daemon-owned pid file via `--pid-file` with rc.d support, and failure,
   shutdown, replacement and backup-boundary tests.
3. **Backup verification without target changes.** The read-only manifest and LMDB `MDB_NOLOCK`
   validation module checks namespace and record decoding, key checks and credential validation,
   with `idctl restore --check --config ... --backup ...` tests.
4. **Offline restore with preserved replacement.** The restore command provides the non-blocking
   `.identityd-restore.lock` guard (daemon shared, restore exclusive, single-open descriptor rule,
   guard released during daemon shutdown after database and copy finish and before pid cleanup),
   missing-lock handling with exclusive guard, target LMDB lock proof, hard-link preserved old
   `data.mdb` with report name, staged copy and validation, atomic rename, ownership, mode and
   map-size handling, `--replace`, crash-state tests and the restore-during-predecessor-stuck
   test.
5. **Acceptance documentation.** `doc/BENCHMARKS.md` records the merged-code measurements and
   per-target status; this design keeps the current summary values and links to that record.

## 16. Operations

These are operating procedures, not design choices:

- Put `[backup] directory` on a dedicated backup location owned by the daemon user, mode 0700,
  with a backup policy separate from the key file; keep the key file off backup storage. Retain
  and copy backups off host according to policy; schedule `idctl backup` in a low-write window.
- Grant `backup = true` only to the dedicated local UID used by the scheduler (or daemon user), not
  to interactive clients; TLS clients cannot trigger backup. Configure one daemon per backup
  directory. If startup logs `BackupDirectoryInUse` and backup disabled, service still runs; find
  and resolve the process holding the backup lock (for example a predecessor stuck in exit with
  backup storage), then restart the service to enable backup and clean `.tmp-*` leftovers.
- After `--replace`, inspect the reported `data.mdb.replaced-<time>` file; delete preserved old
  files when no longer needed or retain one according to rollback policy.
- After any rollback restore, treat resurrected identities, groups, edges, passwords and TOTP steps
  as an incident: force password resets, re-enroll TOTP or accept the documented replay window,
  and revoke/reissue WebAuthn or API credentials as appropriate.
- Run `idctl restore --check` after each backup and perform periodic restore drills; check backup
  logs for duration, bytes, digest, source growth and rate-limit throttling; keep free space for
  live database plus one compact backup and `[database] map_size` adequate for writes during copy.
- On ZFS, keep generous free space in the pool that holds the database and backups, or put
  backups on another pool: commits can wait for a transaction group sync when free space is small
  relative to pending unsynced backup output. The sink fsyncs the staging file every 8 MiB
  received to bound that output.
- Under `rc.d`, pass the service pid file path to identityd with the daemon-owned pid file option
  rather than `daemon(8) -p`, so a shutdown with a stuck sink releases the pid file before kernel
  exit wait and a replacement service can start.
- If a predecessor is stuck in exit after its pid file was removed, run
  `service identityd start` to start the replacement (the old backup directory lock keeps backup
  disabled until the old sink returns and the old process exits, then restart the service to
  enable backup and clean `.tmp-*`). Do not run `stop` or `restart` while the old pid file still
  resolves to that predecessor, because `rc.subr` waits for the captured PID with `pwait`.

## 17. Open decisions

None remain. The design fixes the daemon backup mechanism, fixed-directory Unix authority,
`backup = true` requires `uid`, output rate limit default `512M`, copy-result handoff and all job
states/cancel behavior, publish commit point, shutdown release order and kernel exit limit, backup
disabled on backup-directory lock contention, daemon-owned pid file release, restore
guard/missing-lock handling, preserved old database hard link, and `idctl restore --check`.
Operating choices are listed under Operations.
