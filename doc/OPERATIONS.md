# Operating identityd

Reference for running the server: configuration, network clients, the key file, backup and
restore, and the audit log. Build and install steps are in the [README](../README.md).

- [Run](#run)
- [Upgrading from 0.2.6](#upgrading-from-026)
- [TCP clients with mutual TLS](#tcp-clients-with-mutual-tls)
- [Key file](#key-file)
- [Backup and restore](#backup-and-restore)
- [Audit log reads](#audit-log-reads)
- [Audit retention and disk space](#audit-retention-and-disk-space)
- [Audit expunge](#audit-expunge)

## Run

Copy the installed sample configuration (`/usr/local/etc/identityd/identityd.conf.sample` under
a `/usr/local` prefix, or `<prefix>/etc/identityd/identityd.conf.sample`) to the deployment's
configuration path (default `/usr/local/etc/identityd/identityd.conf` for the service script) and
adjust it; the sample comments give defaults and valid ranges. `etc/rc.d/identityd` is the
FreeBSD service script.

## Upgrading from 0.2.6

0.3.0 does not convert a 0.2.6 database in place and ships no conversion tool. Identities, groups
and edges stored in a 0.2.6 database are not imported, and passwords (with their SCRAM material)
and TOTP secrets are not carried over: they must be created again in a new database initialized
by 0.3.0. An empty 0.2.6 database, one in which no user records exist (for example one that 0.2.6
only opened and never wrote user data to), is accepted by 0.3.0 directly; startup then writes its
schema marker and key check records and runs normally.

1. Stop 0.2.6 (for example `service identityd stop` or SIGTERM to its pid) and wait for it to
   exit.
2. Keep a copy of its database directory (or keep the directory itself untouched and work on a
   separate directory) together with its 0.2.6 configuration and binary for fallback to 0.2.6.
   Do not reuse that directory for 0.3.0.
3. Create the key file with `idctl keygen --out <path>` (see [Key file](#key-file)): an absolute
   path outside the new database directory, mode `0600`, owned by the user that runs 0.3.0. Keep
   a separate secure backup of it, and in a FreeBSD jail set `allow.mlock` before starting 0.3.0.
4. Prepare a configuration for 0.3.0 with a new, empty `[database] path` (the directory may be
   missing or empty), `[credentials] key_file = <path>` and at least one `[client.<name>] uid`
   matching the user id of every local client such as `idctl` (`id -u`). For a client connecting
   over TCP set its `cert_uri` as well. If the old configuration set `[server] listen`, 0.3.0 now
   opens a TCP port on that address with mandatory mutual TLS: unset `listen` to stay on Unix
   sockets only, or configure `[tls]` `cert`, `key` and `client_ca` and a client `cert_uri`, and
   review network exposure because 0.2.6 did not open that port. A 0.2.6 configuration file
   parses on 0.3.0, while a 0.3.0 configuration using `[credentials]` or new `[tls]` keys such as
   `ktls` is refused by 0.2.6.
5. Start 0.3.0 with `--config` (and `--pid-file` if used) and wait for `identityd ready` in the
   log. Startup writes the credential schema marker and check records to the new database and
   starts listening.
6. With `idctl` create the identities, groups and edges again and set new passwords
   (`idctl passwd <id>`) and TOTP secrets (`idctl totp <id>`).

A refused 0.3.0 startup exits with status 1 and leaves no socket file or pid file behind. The
start errors to handle are:

- `PlaintextDatabase`: the configured database directory contains user records (identities,
  groups or credentials) without 0.3.0's check records, typically a 0.2.6 database pointed to by
  mistake. The logged line is:

  ```text
  identityd: PlaintextDatabase: database at <dir> has user records but no credential check records; it is a plaintext database or its check records were removed; create a new database with a provisioned key (doc/design/credential-encryption.md)
  ```

  Point `[database] path` at a new empty directory. Leave the 0.2.6 directory for 0.2.6.

- No `[client.*] uid` configured:

  ```text
  identityd: <config-path>: no [client.*] uid is configured; the Unix socket refuses every peer
  ```

  Add `uid = <numeric uid>` to at least one `[client.<name>]` section for the local user that
  runs `idctl`. The same configuration without `uid` was accepted by 0.2.6.

- `CredentialKeyRequired` (key file not set):

  ```text
  identityd: CredentialKeyRequired: [credentials] key_file is not configured
  ```

  Set `[credentials] key_file` to the key file created in step 3.

- `listen` set without a client `cert_uri` or `[tls]` server certificate:

  ```text
  identityd: <config-path>: [server] listen requires a [client.*] cert_uri
  identityd: <config-path>: [server] listen requires [tls] cert
  ```

  Remove `listen` to run on the Unix socket only, or configure `cert_uri` on a
  `[client.<name>]` section and `cert`, `key` and `client_ca` under `[tls]`.

Going back to 0.2.6: 0.2.6 can open its own database directory again, also after a refused 0.3.0
start. Its stored identities, groups, edges, password records and TOTP secrets are unchanged by
that refused start. Stop 0.3.0 if it is running and start 0.2.6 on its own 0.2.6 directory (or
the preserved copy) with the 0.2.6 configuration.

**Warning: never open a database that 0.3.0 has initialized with 0.2.6.** 0.2.6 does not refuse
it: it starts and serves ordinary reads. A password set in 0.3.0 cannot be verified by 0.2.6, and
setting a password there (`idctl passwd`) replaces the encrypted record with a plaintext one
without refusing. 0.3.0 still starts on that database afterwards, but reports `CredentialDamaged`
(`verify` fails with `error: internal: CredentialDamaged (verify password)`) for each credential
0.2.6 overwrote. Use 0.2.6 only on its own 0.2.6 database directory, never on a database 0.3.0
has initialized.

## TCP clients with mutual TLS

Set `[server] listen` and the server certificate, key and client CA under `[tls]`. Every TCP
client must present a certificate whose `clientAuth` EKU and single URI SAN match a configured
`[client.<name>] cert_uri`. The client trusts only the configured server CA bundle; the system
trust store is never used. The bundle may contain the issuing CA without its root.

```ini
[server]
listen = 127.0.0.1:9443

[tls]
cert = /usr/local/etc/identityd/server-chain.pem
key = /usr/local/etc/identityd/server.key
client_ca = /usr/local/etc/identityd/client-issuing.pem

[client.idctl]
cert_uri = identityd:client/idctl
uid = 1005
```

The server certificate needs a `serverAuth` EKU and exactly one URI SAN, for example
`identityd:server/main`. `idctl` connects with all five TLS settings:

```sh
idctl --tls identityd.example:9443 \
  --tls-cert /usr/local/etc/identityd/idctl.pem \
  --tls-key /usr/local/etc/identityd/idctl.key \
  --tls-ca /usr/local/etc/identityd/server-issuing.pem \
  --tls-server-uri identityd:server/main \
  getuser user:example
```

Each instance needs its own TLS address or port: a second instance binding the same address and
port refuses to start and logs `TLS address <addr> is already in use`. This is not covered for
wildcard overlap: `0.0.0.0:<port>` and a specific address on the same port are different
addresses to the kernel, and the instance on the specific address gets its connections.

`--socket` and every TLS option are mutually exclusive. `--tls-crl` optionally enables server
certificate revocation checks. `--connect-timeout-ms`, `--handshake-timeout-ms` and
`--reply-timeout-ms` override the defaults 5000, 5000 and 30000. The library exposes the same
settings through `client.TlsOptions` and `Client.connectTls`; it remains blocking and serializes
one request at a time. TLS 1.3 is mandatory, the cipher suites and groups match the server, and
the client never enables kernel TLS. Every user of the exported `client` module links OpenSSL,
including Unix-only clients.

After a timeout, transport I/O error, malformed or oversized received frame, or wrong request id,
the connection is permanently unusable. Later calls fail with `ConnectionUnusable`; `close`
stays safe to call again, returns no error and never waits for the peer or retries a write. On a
usable TLS connection whose handshake finished, `close` sends one `close_notify` before closing;
after a timeout, TLS or transport failure or framing error it closes without sending one. The
Unix path follows the same rule for transport and framing failures. On platforms
with `SO_NOSIGPIPE`, the TLS descriptor uses it without changing process signal handling. TLS
connect fails with `NoSigpipe` where that descriptor option is unavailable; the Unix path still
uses `MSG_NOSIGNAL`.

If `idctl` reports `ConnectionLost` on its first TLS request, check the server log and the client's
configured `cert_uri`; a valid certificate with an unconfigured URI is closed after the handshake
without a TLS alert.

### Certificate revocation lists (optional)

A certificate revocation list (CRL) is a file from the CA that names certificates to refuse before
they expire. identityd does not need one. With `[tls] crl` unset, it accepts every unexpired
certificate that `client_ca` signed and that matches a configured `cert_uri`. Nothing has to be
refreshed apart from the certificates themselves.

identityd only reads the CRL from a local file. It never downloads one and needs no outbound
network access. How the file reaches the host is up to you: any CA tool, a scheduled job, or a
copy by hand.

**Without a CRL**, withdraw a client in one of these ways:

- Remove its `[client.<name>]` section, or its `cert_uri` if it also uses the Unix socket, and
  restart identityd.
- If its key was exposed but the client stays, issue a certificate with a new URI, for example
  `identityd:client/mailserver-2`, set `cert_uri` to match and restart identityd. The old
  certificate no longer matches.

A restart also closes connections that are already open. Shorter certificate lifetimes limit how
long an exposed key is useful.

**Hardened deployments should use a CRL** when their CA publishes one and its refresh is automated
and monitored. It refuses a revoked certificate after a reload, without a configuration change or
a restart.

Before setting `crl`, plan for its expiry. Every CRL carries a `nextUpdate` time. After that time
identityd refuses all new TLS connections, and it does not start, until a current CRL is in place.
Open connections and the Unix socket of a running daemon keep working. To stay clear of that:

- Have the CA issue lists that are valid for much longer than the refresh interval, for example
  valid for 7 days and refreshed daily.
- Replace the file by renaming a new one into place, then run `service identityd reload`.
- Monitor the refresh itself. identityd warns in its log 7 days before `nextUpdate`, or at every
  start and reload when less time remains, so lists valid for 7 days or less always log the
  warning.

To stop using a CRL, unset `crl` and restart identityd. Certificates it had revoked are then
accepted again until they expire, so withdraw those clients as described above first.

## Key file

Credential encryption is mandatory. Configure `[credentials] key_file` with an absolute path
outside the database directory; the daemon exits before creating or opening the database when the
setting or file is missing or invalid. `idctl keygen --out <path>` creates a new credential key
file offline; it does not connect to a daemon. Run it as the daemon's effective user so the file
is owned by that user. The command creates the file with mode 0600 regardless of umask, refuses to
overwrite an existing path, prints only the 8-digit lowercase hexadecimal key id and leaves a
valid key file. An agent may create the same file with mode 0400 or 0600.

The daemon locks its credential key in memory (`mlock`) and refuses to start when it cannot lock
it. In a FreeBSD jail, set `allow.mlock` in the jail's configuration on the host and restart the
jail so `mlock` is permitted. Outside a jail, `EPERM` points to `security.bsd.unprivileged_mlock`,
while other `mlock` failures point to the memlock resource limit.

Existing plaintext databases are refused with `PlaintextDatabase` and are not converted. To start
a new encrypted database, stop the daemon, move or remove the old database directory, provision a
key with `idctl keygen` or a secret agent, set `key_file`, and start the daemon. Key file and
check-record formats are described in [credential-encryption.md](design/credential-encryption.md).

## Backup and restore

`identityd` takes hot backups while it runs and restores them offline. A backup directory
contains one consistent LMDB snapshot (`data.mdb`) and a manifest with its size and SHA-256
digest. Backups are disabled until `[backup] directory` is set. The directory must already
exist, be owned by the service user, have mode `0700`, be outside the database directory, and
not contain the key file. Every parent directory of the backup directory must be searchable
(execute permission) by the service user; on FreeBSD `/var/backups` is `root:wheel` mode `0750`
and cannot be traversed by `identityd`, so the documented path `/var/db/identityd-backups` is used.
Create it as root, replacing the user and group if the service runs as another user:

```sh
install -d -o identityd -g identityd -m 0700 /var/db/identityd-backups
```

The rc.d service runs `identityd` as user `identityd` by default
(`identityd_user`); the database directory and credential key file must also be owned by that
user. The offline check requires the effective user to own the backup directory and key file.
Restore also requires ownership of the target directory, restore guard and target lock file.
Running as root against a service-owned backup or database fails with
`BackupDirectoryOwnerMismatch` or `TargetDirectoryOwnerMismatch`; run them as the service user.

Set `[client.<name>] backup = true` on a local Unix client with `uid`. Use the numeric uid of
the service user from `id -u identityd`; the example uses 1005:

```ini
[backup]
directory = /var/db/identityd-backups

[client.backup]
uid = 1005
backup = true
```

Restart `identityd` after changing the configuration. TLS clients cannot request backups, and
`backup = true` without `uid` is rejected at startup. `max_write_rate` defaults to `512M`
(1 MiB to 4 GiB per second). If another process holds the backup directory lock, `identityd`
logs `BackupDirectoryInUse` and serves with backups disabled until restart. A local uid other
than the service user can request a backup when it has `backup = true` and receives the backup
path, but it cannot read the mode 0700 backup directory or its mode 0600 files; run check,
restore and removal as the service user.

On ZFS, keep generous free space in the pool that holds the database and backups, or put backups
on another pool: commits can wait for a transaction group sync when free space is small relative
to pending unsynced backup output. The backup sink fsyncs its staging data file after every 8 MiB
received to bound unsynced output. In the measurements in [BENCHMARKS.md](BENCHMARKS.md), the
`dmu_tx_quota` counter changed during 1,000,000-identity backups on a filesystem with about 7.1 GB
free.

A backup contains no key file or key bytes. Restore and `restore --check` require the same key
file. Keep a separate copy of the key file under a policy independent of the backups; losing it
makes every credential in the database and its backups unrecoverable.

Set these shell variables to the deployment paths; the examples use the rc.d and sample config
defaults:

```sh
CONFIG=/usr/local/etc/identityd/identityd.conf
SOCKET=/var/run/identityd/identityd.sock
DATA_DIR=/var/db/identityd
BACKUP_DIR=/var/db/identityd-backups
```

Use `$BACKUP_DIR` for `[backup] directory`; the configuration example above shows a suggested
path, and backup is disabled when `directory` is unset.

From a root shell, take a backup and verify it as the service user; the root shell only captures
the returned backup path:

```sh
BACKUP=$(su -m identityd -c "idctl --socket '$SOCKET' backup")
su -m identityd -c "idctl restore --check --config '$CONFIG' --backup '$BACKUP'"
```

`su -m` keeps the caller's `PATH` and environment. `restore --check` verifies the manifest, LMDB
tree, records, credential check records and every credential with the configured key. For audit
metadata it requires `0x00prune` `removed_records` and listed ranges to match missing sequences
exactly when `ranges_evicted` is 0, and for partly cleaned closed blocks (`dirty = true`) requires
stored filters to keep every remaining record's filter bits and stored min/max to bound the
remaining records. When `ranges_evicted` is greater than 0, sequences missing outside the listed
ranges cannot all be attributed and are reported as `warning: UnverifiedGap sequences ...` lines
without failing an otherwise verified backup (exit code stays 0); structural, record, filter,
block state and prune consistency failures still exit 1. It exits 0 only when fully verified
(possibly with `UnverifiedGap` warnings), exits 1 for a named failure or missing credential
checks, exits 2 for usage, and leaves the backup directory unchanged. Running out of memory or
address space during the check reports `OutOfMemory` with an out-of-memory message (never
`BackupDamaged` and without crashing the check child).

To restore, stop the daemon as root (for example `service identityd stop`), run the restore
commands as the service user, and start the daemon again as root (`service identityd start`):

```sh
su -m identityd -c "cd '$DATA_DIR' && idctl restore --config '$CONFIG' --backup '$BACKUP' --replace >restore.out"
su -m identityd -c "cat '$DATA_DIR/restore.out'"
PRESERVED=$(su -m identityd -c "sed -n 's/^preserved: //p' '$DATA_DIR/restore.out'")
```

The service user owns `$DATA_DIR/restore.out` and performs the redirect, so the file and later
extraction work with its permissions. Restore is offline and fails with `DatabaseInUse` if a
daemon still holds the database. Without `--replace`, an existing `data.mdb` is refused. With
`--replace`, the old `data.mdb` is hard-linked to `data.mdb.replaced-<UTC>` in the target
directory and named by the `preserved:` line in `restore.out`; the new file is renamed into
place only after the staged copy passes full validation. The old file is a hard link, so keeping
it keeps the old database size occupied. During restore, sidecar files (`restore.trace` and
`restore.trace.<restore_id hex>`) are written in the database directory before `data.mdb` is
replaced. The next daemon start writes the restore record (`"op":"restore"`) before it starts
listening and removes those sidecar files. `idctl audit list` and `idctl audit export` show the
record, and backups taken afterwards pass `idctl restore --check`.

If `idctl restore` refuses a pre-existing `restore.trace` (a symlink, directory or another
owner's file), it has not touched `data.mdb`: stop the daemon, move that conflicting entry out
of the database directory yourself, and run `idctl restore` again. If startup refuses a
sidecar, the daemon does not listen and logs the sidecar file name and reason: inspect that
file while the daemon is stopped and move it aside (or run `idctl restore` offline for a clean
restore), then start the daemon again. Copying `data.mdb` by hand or rolling back a filesystem
snapshot without `idctl restore` writes no sidecar and no restore record and leaves the old log
id unchanged. `idctl restore --check` never writes or removes sidecar files. The exact sidecar
format, multi-restore rules and startup errors are in
[the audit log design](design/audit-log.md#restore-sidecar-and-rename-order).

After the restored database is verified and the old
file is no longer needed, remove the preserved file as the service user:

```sh
su -m identityd -c "rm -- '$PRESERVED'"
```

On the Xeon E5-2620 v4 host described in [BENCHMARKS.md](BENCHMARKS.md), with 1,000,000
preloaded identities, 100,000 password identities and 200,000 TOTP identities (400,000 user
credential records and one check record), `idctl restore --check` took 18.47 to 22.45 s
(median 19.09 s) and `idctl restore --replace` took 27.36 to 28.44 s (median 28.34 s) over three
runs. The backup `data.mdb`, staging copy and replaced old `data.mdb` were each 734,793,728 bytes.
On a loaded host (load average 8 to 10), full 1,000,000-identity backups took 6.2, 6.7 and 8.1 s,
above the 6 s target, and check and restore times rise with host load. Restore needs free space
in the target filesystem for the staging copy, at least the backup's `data.mdb` size, while the
existing database and preserved old file remain.

In the five-pair measurement in [BENCHMARKS.md](BENCHMARKS.md), the slowest single client
write at 1,000,000 identities ranged from 77.0 to 271.5 ms with a backup and 26.8 to 218.9 ms
without one (medians 160.9 and 172.2 ms). The slowest single write on a shared host is reported
for information and is not a target.

Going back to an older backup loses every change made after it: new and changed identities,
groups, edges, handles, emails, passwords and TOTP replay state return to the backup, deletes
are undone and deleted records reappear. After a rollback, force password resets on affected
accounts, re-enroll TOTP or accept the replay window, and revoke or reissue WebAuthn and API
credentials as appropriate.

## Audit log reads

Recorded credential, edge and identity/group create and delete operations are stored in the
audit log. Reading them requires `[client.<name>] audit_read = true`; the default is `false` and
non-boolean values fail configuration validation. Unlike `backup = true`, `audit_read = true`
does not require `uid`: Unix peers and mutually authenticated TLS clients may both hold it.
Without permission every audit query is refused before a read transaction opens with
`invalid_request` and message `AuditForbidden`.

```ini
[client.idctl]
uid = 1005
audit_read = true

# A TLS-only client can also hold audit_read:
[client.audit-reader]
cert_uri = identityd:client/audit-reader
audit_read = true
```

SIGHUP reloads `audit_read` and `audit_expunge` booleans from the startup configuration file by
client section name as well as the four TLS files. Client indices, `uid` and `cert_uri`
mappings and all other keys stay at their startup values, and SIGHUP reloads no other non-TLS
key. The permission reload thread runs off the daemon and worker event loops, opens the config
file non-blockingly and requires a regular file; a failed or invalid reload keeps all previous
permission bits for both booleans. Granted or revoked permissions apply to already open
connections on their next `audit_query` or `audit_expunge` request.

`idctl audit` queries use `--socket <path>` like other online commands and print JSON to standard
output:

```sh
idctl --socket "$SOCKET" audit status
idctl --socket "$SOCKET" audit list --limit 16
idctl --socket "$SOCKET" audit export --limit 16
idctl --socket "$SOCKET" audit --id svc:example --limit 16
idctl --socket "$SOCKET" audit --client idctl --limit 16
idctl --socket "$SOCKET" audit --client idctl --start 1798000000 --end 1798003600
idctl --socket "$SOCKET" audit --start 1798000000 --end 1798003600 --limit 16
```

- `audit` or `audit status` prints one status JSON object. It includes oldest/newest sequence and
  wall time, logical record count (`next_seq - 1 - removed_records`), `audit_bytes` (allocated
  pages of the audit namespace from `mdb_stat` in the status snapshot, not key+value bytes),
  log id, `next_seq`, prune floor (contiguous removed sequence count from sequence 1 inside
  listed ranges), `ranges_evicted`, listed removed ranges (up to 64), stored prune
  guard/cursor fields, cumulative `removed_records` and `removed_bytes`, `retention` (integer
  days or `"forever"`, from startup `[audit] retention_days`), `file_size_bytes` (`data.mdb`
  size), `fs_total_bytes`/`fs_free_bytes`/`fs_available_bytes` and their integer percents of
  total, `warning_threshold_bytes` (`max(1 GiB, 10% of file_size_bytes)`) and `warning_state`
  (`"ok"` or `"warning"`). Status also reports running expunge progress (`expunge_running`,
  `expunge_blocked` and `expunge_blocked_seq`, cursor, examined/redacted/probe/step/transaction/
  negative-skip counters, `expunge_failures` and `expunge_last_error`) and the last finished
  job's receipt id, totals and finish time (`expunge_last_*` fields). None of these fields ever
  contains the expunged id. Status reads stored prune and expunge metadata and writer-published
  values in one read snapshot. Workers make no filesystem calls: `stat` and `statvfs` run only on the
  writer at startup and on its 60 s timer, and only on FreeBSD (where `statvfs` layout is
  defined); on other targets `file_size_bytes`, filesystem fields, threshold and warning state
  render as `"not_available"` while `retention` is still set.
- `audit list`, `audit export` and the query forms page until the server reports `more = false`
  and emit one JSON object per stored record part with `seq`, `part` and the decoded audit
  fields. A multi-part delete can span pages; group parts by `log_id` and `seq` in `part` order
  until `"more_parts": false`. Binary `log_id` and peer bytes are hex strings. A restore record
  has `"op":"restore"`, `"client":null`, `"id":null` and hex `"restore_manifest_digest"` and
  `"restore_id"` fields (both `null` on non-restore records).
- All text taken from records is written as ASCII-only JSON strings (control characters and
  non-ASCII codepoints use `\uXXXX` escapes, with surrogate pairs above U+FFFF). No C0, DEL or C1
  control character or escape sequence can reach a terminal, and any JSON parser recovers the
  exact original text.
- `--limit` sets the requested page size (1..16, default 16); the server caps every page at
  16 records and 32 KiB encoded, and scans at 16 decoded parts, 16 filter probes
  or 256 block state reads. `idctl` pages until `more = false` and exits 0 only when complete.
- Exit codes are 0 for complete output, 2 for command usage errors and 1 for permission refusal,
  server errors, malformed replies or an incomplete export. An export is incomplete if a page
  fails, its cursor stops advancing or it hits `--max-pages` (default 10,000,000) while the
  server still reports `more = true`; exit status is 1 and `AuditExportIncomplete` is reported
  on standard error. JSON lines already emitted before a mid-export failure are partial and must
  not be treated as a complete export.

Query-by-client cost has two forms. The direct wire `kind = by_client` has no id filter and
decodes at most 16 parts per request: at 10 million records at limit 16 it makes 625,001 requests
(625,000 full pages plus one final empty `more = false` page), measured at 49.34 s over the wire
on an idle server (`errors=0`). `idctl audit --client` instead reads `kind = all` export pages
and filters client names locally: at 10 million records with no time range that is 625,000 export
pages at 16 records per page (a full `idctl audit export` took a measured 100.24 s to
`/dev/null` on an idle server). Passing `--start` and `--end`
lets the server skip closed blocks outside the range through stored block time state first
(at most 256 state reads per request; time-bounded `kind = all` pages also obey the 16-decoded-part
budget, so pages can be smaller than 16 items). Full wire layouts, cursor phases and limits are in
[PROTOCOL.md](PROTOCOL.md#audit-queries).

## Audit retention and disk space

`[audit] retention_days` sets retention to an integer number of days `1..36500` (default `365`) or
lowercase `forever`. It is read only at startup: SIGHUP never changes it, shortening takes effect
on the next running daemon's first startup pass, lengthening never restores removed records, and
invalid values fail startup with a `<path>:<line>: invalid retention_days (want 1..36500 or forever)`
diagnostic. There is no size cap that removes younger records.

Records are removed only when both `record.wall + retention <= guard` and
`record.guard + retention <= guard` hold on the writer's monotonic guard clock:

- Guard clock starts at stored prune guard and never moves backward. It advances by 1x monotonic
  elapsed time plus up to 23x per second of catch-up only while it trails wall time (1x to 24x
  elapsed total), so backward wall steps neither lower nor accelerate it. A wall/guard gap above
  300 s is logged at most once an hour. Guard time is persisted with cleanup transactions, on a
  60 s timer and at clean shutdown, never per write group. Because guard time is only ever
  advanced monotonically once loaded, record guard timestamps do not decrease in sequence order
  within a run or across clean restarts. After an unclean stop (for example SIGKILL) stored guard
  can lag the guard written to pre-crash records by up to one guard-persist interval of monotonic
  elapsed at the 24x catch-up cap: at most about 60 guard seconds at normal 1x advance and at most
  1,440 guard seconds (`24 x 60 s`) in the worst case. Records can therefore be delayed by at most
  that step after an unclean stop, never removed early.
- Eligibility requires both `record.wall + retention <= guard` and `record.guard + retention <= guard`
  on the writer's guard clock. Multi-part logical records share one wall and guard timestamp
  across all parts and are removed only whole, so `removed_records` counts logical sequences.
  Bounded removal takes at most 256 logical records or 64 KiB of removed key/value bytes per
  transaction, with one exception: a single logical multi-part record larger than 64 KiB is
  removed whole and runs alone in its transaction (the write path also commits whole multi-part
  deletes in one group).

Cleanup runs only on the writer thread as **two independent retention schedules**: a record
sweep schedule and a block scan schedule. Each has its own due time, its own transaction
budget and its own 60 s idle timer set when that schedule finishes, using the writer's existing
condition-variable timer with no polling thread or sleep loop. A running expunge job adds a
third schedule on the writer (own due time, own 16 write transactions budget, read-only steps
not counted). An active open-block accumulator rebuild adds a fourth, read-only schedule
(at most 1,024 decoded records per step, no write budget). Each writer loop turn serves
queued writes first and runs at most one maintenance
unit, and only from a schedule whose due time has passed; due schedules take turns and none
runs during another's pause. Full rules are in
[audit-log.md](design/audit-log.md#cleanup-cadence):

- Record bounds: an eligible record is removed at most 60 seconds after it becomes eligible,
  plus the eligible records in front of it and the rest of a sweep that is already running.
  A due block is rebuilt at most 60 seconds after it becomes due, plus one full scan with the
  due blocks in front of it. Neither depends on the backlog of the other half: each half sets
  its own 60 s idle timer as soon as its own work ends, even while the other half still has
  hours of backlog.
- Write-load limit: at most 16 record transactions and 16 rebuild transactions per second
  (each schedule pauses for 1 second after 16 write transactions; a failed rebuild counts
  as one). `forever` runs only the block scan schedule (no record sweep).
- A record sweep starts from the oldest present record on its 60 s timer and startup and stops
  at the first record whose guard time is inside retention (`record.guard + retention > guard`).
  Old-guard records with future wall time are skipped without ending the sweep (1,024 per step,
  65,536 examine budget per pass with 0 s between steps, then a 1 s pause). Persisted cursor is
  for skipped-area continuation and budget-stopped record passes. Multi-part records are removed
  whole, bounded at 256 records or 64 KiB per multi-record transaction with one exception: a
  single larger logical record runs alone. The record pass summary info line with its totals is
  logged before record pass counters reset (record half only; rebuilds never log or reset it).
- The block scan visits only blocks that still exist, in steps of at most 256 existing `0x11`
  keys per block-schedule turn. Bad-length keys or undecodable values are logged and counted
  and skipped without stopping or rewinding the scan. Failed rebuilds continue behind the
  failed block and emit at most one rebuild failure warning line per 16 attempts with the
  number of failures and the last failed block and error (`last_block=`, `last_error=`) while
  the failure counter counts all of them.

Lookup state and ranges:

- Removing some but not all records from a closed block keeps its filter and marks block state
  `dirty = true` while keeping the original min/max time and `last_rebuild`. The filter is a
  superset of remaining ids (extra false positives only). A dirty block becomes due 24 guard
  hours after `last_rebuild` and is rebuilt in one bounded transaction from remaining records
  with exact min/max, `last_rebuild = guard` and `dirty` cleared, at most once per 24 hours per
  block and within the block bound above. A block with no remaining records deletes its filter
  and block state instead.
- Removing the last record of a closed block deletes its filter and block state in the same
  transaction. Removal from the open block rebuilds the writer's in-memory open-block filter and
  count/min/max accumulator from remaining records in the same transaction.
- `0x00prune` stores merged non-adjacent removed sequence ranges (last 64 ranges kept, lowest
  sequence ranges evicted on overflow with `ranges_evicted` incremented) and exact cumulative
  `removed_records` and `removed_bytes`, plus the reserved HMAC `chain_anchor` which retention
  never alters.

Cleanup interacts with queries and exports as follows:

- A closed block with no present records and a missing filter or block state was removed by
  retention, not damaged. `by_id` and time-bounded queries decide from present records with one
  `iteratorFrom` seek at the block's start: if the seek finds no present record in that block,
  the seek result also names the next present block (or the open block), and the query jumps
  straight there. A removed area of any length costs one seek per hole, and at most 256 separate
  removed holes are skipped per request (`AUDIT_BLOCK_SKIPS_MAX`), with `more = true` cursor at
  the next unvisited block when that budget is hit. A block that still has records but lacks a
  filter or block state still fails with `AuditFilterMissing` or `AuditBlockStateMissing`.
- A cursor pointing at a removed record or block continues at the next present record. Cleanup
  never changes `next_seq`, so cursor snapshot checks (`next_seq` unchanged by cleanup) stay
  valid, and each page is read in one consistent snapshot even while cleanup commits.

Disk space and full-disk behavior:

- On FreeBSD the writer reads `statvfs` on the database directory and `data.mdb` size at startup
  and on its 60 s timer and publishes the snapshot atomically. On targets other than FreeBSD
  (whose `statvfs` layout is not the defined layout) the writer publishes no disk snapshot, so
  `file_size_bytes`, filesystem byte and percent fields, `warning_threshold_bytes` and
  `warning_state` report `not_available` while `retention` is still reported. `fs_free_bytes`
  and `fs_available_bytes` are clamped to non-negative values (FreeBSD `statvfs` wraps negative
  `f_bavail` in unsigned fields once reserved blocks are exhausted). Free space warning is
  logged with file size, available, free and threshold bytes on crossing below
  `warning_threshold_bytes` and at most once an hour while below; it resets once available space
  reaches or exceeds the threshold. The warning is advisory and does not block writes.
- All commits are copy-on-write and need free LMDB pages and filesystem space. On a full
  filesystem writes and cleanup transactions that cannot find free pages fail with storage
  errors (`NOSPC`, `MapFull`, reported as storage errors to clients). Failed cleanup transactions
  commit nothing: `removed_records`, ranges, records, filters and block states stay unchanged.
  LMDB can sometimes recycle internal free pages for a while, so cleanup cannot be relied on to
  reclaim a completely full disk; free space outside the database or enlarge the filesystem.
  Read-only status, lookup and export continue to work on a full disk, and removing filler files
  restores writes and cleanup without losing records.
- On UFS with soft updates, deleted blocks can count as free shortly before they are usable. The
  first daemon start or `idctl restore` right after freeing space on a full disk can still fail
  with a storage error. It leaves the active database unchanged; run it again.

Retention sizing rule: record sweep and block scan run on two independent schedules (each
bounded at 16 write transactions per second, so at most 16 record and 16 rebuild transactions
per second). An eligible record is removed within at most 60 s of eligibility plus eligible
records in front of it and the rest of a sweep already running; a due block rebuilds within at
most 60 s of becoming due plus one full scan with due blocks in front of it. Sustained write rate
supported without growing an aged backlog indefinitely is about **3,900 logical records/s** of
recorded changes (sustained removal is bounded by 4,096 records per busy pass and the 1 s timer
between busy passes); higher sustained write rates build an aged backlog until eligible without
ever removing records younger than retention. All measurement tables, per-run values and pair
comparisons on a 10,000,000-record log are in
[BENCHMARKS.md](BENCHMARKS.md#audit-retention-cleanup-and-baseline-measurements).

## Audit expunge

Expunge redacts one person's id from audit log records in place (subject `id`, edge `from`/`to`,
and multi-part cascade `edges` endpoints equal to the id become empty text, while the other
party, edge type, operation, times, client, peer and credential fields stay) and rebuilds the
affected closed-block Bloom filters so a guessed id is not left testable in filters. It is never
automatic on delete and covers the audit namespaces only.

- Permission: `[client.<name>] audit_expunge = true` (default `false`) with `uid` in the same
  section. It is Unix-socket only: a request over TLS always answers `invalid_request`
  `AuditExpungeForbidden`, and a Unix client without the permission gets the same refusal before
  payload decoding or opening a transaction. SIGHUP reloads `audit_expunge` booleans together
  with `audit_read` under the same validation and all-or-nothing rules.

```ini
[client.operator]
uid = 1005
audit_read = true
audit_expunge = true
```

- Command: `idctl --socket "$SOCKET" audit expunge <id>` requires typing the id a second time at
  a prompt (`Retype id to expunge: ` on a terminal; one line read from stdin when piped). A blank
  input or mismatch exits 1 without sending a request. An accepted request returns at once with
  a random 16-byte receipt id as 32 lowercase hex characters; `idctl` prints
  `{"receipt_id":"..."}` and exits without holding the connection open for the job.
- Atomic refusals and admission: refusals and the `0x00expunge` job write run in one writer
  transaction. Refusal reasons are `invalid_request` `AuditExpungeEntityPresent...` (a row with
  the id is still present in `identities` or `groups`, including a `deleted` status tombstone;
  delete the entity first), `invalid_request` `AuditExpungeHasEdges...` (an edge in either
  direction names the id; remove the edges first, since later edge removal would record the id
  again), and `busy` `AuditExpungeBusy` when a job is already running. While a job runs,
  `set_password` for the target answers `not_found` from the worker identity lookup (the
  entity row is already gone, which job creation requires), and other writes reaching the
  writer whose subject or edge endpoints include the target answer `busy` `AuditExpungeBusy`
  with no partial write and no audit record, from job creation until finish and directly
  after a restart before the first request is served. Writes not naming the target
  continue; records appended during the job (for example cascade records) are still examined
  because the job may finish only when its cursor has reached `next_seq` inside the finishing
  transaction. One job runs at a time.
- Execution and filters: the durable job under `audit_meta` key `0x00expunge` is run by the
  writer thread in bounded steps (at most 1,024 record parts examined, 16 closed-block filter
  probes, and 256 rewritten record parts or 64 KiB rewritten, whichever comes first) and resumes
  after a crash or restart. It runs as a third writer schedule beside the record sweep and
  block scan: due schedules take turns, none runs during another's pause and none runs during
  its own pause, and expunge pauses itself for 1 s after 16 committed write transactions per
  burst window (steps that only read commit no write transaction and do not count towards that
  limit). Closed blocks whose filter is negative for the target are skipped; positive blocks are
  scanned and matching records redacted. A multi-step closed block keeps `block_changed` in the
  job and marks `dirty = true` after intermediate steps (keeping its filter a superset for
  backups and concurrent readers), then rebuilds its filter and exact time range and clears
  `dirty` in the step that finishes the block, ignoring the 24-hour cleanup delay. Open-block
  changes rebuild the writer's in-memory accumulator. Rewritten records and the marker part
  proving them commit in the same transaction. Purely read-only steps advance the in-memory and
  live status cursor without a write transaction; after a restart the job resumes from the last
  committed cursor, which is idempotent because already-redacted records no longer name the id.
- Markers and summary: each group of at most 32 rewritten record parts appends one expunge marker
  record (operation `expunge_marker`) with a fresh random 16-byte `marker_id` (unique per marker),
  job client/time and up to 32 `(seq, part, SHA-256 of post-redaction record value)` proofs. The
  finishing transaction appends a summary marker whose `marker_id` is the job receipt id, with
  total records changed and fields redacted, and in the same transaction deletes `0x00expunge`
  and writes the last-finished receipt and totals metadata. Redacted records carry only
  `redaction_count` and empty placeholders and no job or expunge id. The target id appears in no
  log line, error text, marker, status value or metric. `idctl audit --id <id>` returns no records
  after expunge, and `idctl audit status` shows whether a job runs, progress counts, failures and
  the last finished receipt id and totals, never the target id.
- Marker retention and cleanup: retention keeps an expunge marker while any record it proves is
  still present, doing at most 32 key lookups per marker; a kept marker never ends the sweep or
  blocks eligible records behind it. Once all proven records are removed, normal retention
  applies to the marker (summary markers have no proofs and follow normal retention). Status
  `removed_records` and `0x00prune` keep cumulative prune accounting exact.
- Failures and undecodable records: a failed step never drops the job. It logs a warning without
  the target id, increments `failures` (shown as `expunge_failures` in status), and retries after
  1 s. A record the job cannot decode might contain the id, so the job must not report success:
  the whole step rolls back (nothing staged before it commits and the cursor does not advance),
  the job stays with `expunge_blocked = true`, `expunge_blocked_seq` set to the sequence and
  `expunge_last_error` `"decode"`, and retries after 60 s. Operator action for a blocked job: do
  not delete `0x00expunge` (deleting it abandons the erase with partial redaction and no receipt).
  Instead repair or replace the damaged record through an operator backup/restore or offline
  repair procedure, or remove it with retention once it is legitimately eligible, and the next
  60 s retry resumes the job automatically once the record decodes (or is absent). Expunge
  resumes on every retry and clears blocked state on success.
- Backup and validator: backups taken mid-job are consistent and pass `idctl restore --check`:
  the validator checks `0x00expunge` and last-summary records, marker and proof structure, unique
  `marker_id` values, `redaction_count` consistency, that every present redacted record has at
  least one marker proof with its current body digest, that proofs do not name present unredacted
  records (and name only present records or retention-removed sequences), summary marker and
  last-summary agreement, and filter/block-state exactness or dirty superset rules. Restoring a
  backup taken while a job was running resumes the job on startup and finishes it. Online reads
  during a job may see partial redaction.
- External ledger and reapply: keep an external request ledger under operator control recording
  each accepted expunge (target id, receipt id, time, requesting client and returned totals, plus
  the external access-request reference). The recommended operator proof of completion is the
  summary marker (receipt id, time, client, totals) matched to that ledger entry and `idctl audit
  status` / `idctl restore --check`. Restoring an old backup or snapshot brings erased ids back
  into the audit log: after any restore, re-run `idctl audit expunge <id>` for every id in the
  external ledger. For an access request, export `idctl audit --id <id>` (JSON lines per record
  part) before expunge if a pre-expunge copy is required; after expunge it returns no records.
- What expunge does NOT cover (plain residue):
  - Free pages inside the active `data.mdb` file: LMDB is copy-on-write, so old record versions,
    deleted job state and old filters remain in free pages until LMDB reuses them. Expunge does
    not overwrite live free pages. A compacting `idctl backup` writes a fresh file without free
    pages; restoring that compacting backup offline replaces the active file, after which old
    files must be destroyed or allowed to expire.
  - Old backups, filesystem snapshots, backup/restore working directories and preserved
    `data.mdb.replaced-*` files from `idctl restore --replace`. Restoring one reintroduces the id.
  - Daemon logs written before or outside expunge (for example credential-damage or write-failure
    lines that logged an id), external logs and external exports taken before expunge.
  - Shell history, command arguments and operator terminal scrollback containing the id.
  - Other entities' attributes (`invited_by`, `subject`, custom attributes) and edge data, which
    may contain id strings and are never rewritten by audit expunge.
  - Future records: caller-chosen service-account and group ids can be re-created after hard
    delete, and reusing an id creates new records carrying that id. Do not reuse an expunged id
    if the intent is to keep its audit footprint erased.

Expunge gives operators a technical erasure mechanism and verifiable markers, not a claim of
legal compliance. Marker chaining and MAC fields are reserved for a later version (version 1
markers carry proofs and random marker ids without MAC fields). The write-latency acceptance
measurement with expunge and cleanup active met the get p99 target but not the write p99 target
in the complete measured set (median paired write p99 ratio 1.600, median get p99 delta +30 us);
full rules, tables and numbers are in
[audit-log.md](design/audit-log.md#expunge-of-a-persons-data) and
[BENCHMARKS.md](BENCHMARKS.md#audit-expunge-under-maintenance-measurements).
