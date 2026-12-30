# identityd wire protocol

Binary request/response protocol over a Unix stream socket or, when `[server] listen` is
configured, a TCP connection with mandatory TLS 1.3 mutual authentication.

## Transport

The Unix socket is created with mode 0660. The server calls `getpeereid(2)` on each accept, maps
the peer's effective uid to a `[client.<name>] uid` section and stores that client index on the
connection; a peer whose uid matches no configured section is closed before a request byte is
parsed.

The optional TCP listener accepts TLS 1.3 only, with fixed cipher suites
`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` and `TLS_AES_128_GCM_SHA256`, groups
`X25519:P-256`, and no session tickets, resumption or renegotiation. A client certificate is
mandatory. The server trusts only the configured `[tls] client_ca` bundle (never the system trust
store), requires the `clientAuth` Extended Key Usage extension and exactly one URI subject
alternative name equal to a configured `[client.<name>] cert_uri`. kTLS offload is controlled by
`[tls] ktls` (`require` or `prefer`) on the server; a client that fails any TLS, verification or
authorization check is closed before a request byte is parsed. Frames above are identical on both
transports.

SIGHUP (`service identityd reload`, or sending SIGHUP to the identityd process rather than the
`daemon(8)` supervisor) reloads the configured `[tls] cert`, `key`, `client_ca` and optional
`crl` files from their startup paths and, separately, the `audit_read` and `audit_expunge`
booleans in `[client.*]` sections from the startup configuration file. The TLS files must be readable by the daemon's
user when the reload happens. A failed TLS reload logs the file and reason and keeps the previous
TLS configuration; a successful TLS reload logs one line. Established connections are not
revalidated: they keep the server certificate and client verification result from handshake time
until they close, so a client certificate revoked by a reloaded CRL stays connected on its
existing connection while new handshakes are refused.

Audit permission reload runs on a background thread and matches client sections by their startup
name. It reloads only the `audit_read` and `audit_expunge` booleans, including on already open
connections (TLS connections still get `AuditExpungeForbidden` on `audit_expunge`); it never
changes client indices, `uid`, `cert_uri` mappings or any other key. A successful permission
reload logs `audit_read permissions reloaded`. A failed reload (invalid syntax, a non-boolean
`audit_read` or `audit_expunge`, `audit_expunge = true` without `uid`, an invalid configuration, a
missing startup client name or an unreadable file) logs the reason and keeps every previous
permission bit for both permissions. The reload opens the
configuration file with `O_NONBLOCK` and requires a regular file after `fstat`; a FIFO or other
non-regular config path is refused with `ConfigNotRegularFile` and never blocks reload or
shutdown. No other configuration key is reloaded.

To rotate the server certificate and key, replace the `cert` and `key` files with a matching pair
carrying `serverAuth` EKU and the exact URI SAN clients expect via `--tls-server-uri`,
then reload. To rotate a CRL, replace the
`crl` file with a fresh CRL satisfying `lastUpdate <= now < nextUpdate`, then reload. Startup and
reload log each CRL's issuer, `nextUpdate` and remaining time; the daemon warns 7 days before the
earliest `nextUpdate` (immediately if less remains) and logs an error at expiry. An expired CRL
refuses new handshakes until a fresh CRL is loaded; CRL messages do not use the handshake failure
warning limiter. A Unix-only daemon still reloads audit permissions on SIGHUP and logs
that there is no TLS configuration to reload.

## Frame layout

| Bytes | Field |
|---|---|
| 4 | length, little-endian u32 |
| 4 | request id, little-endian u32 |
| 1 | tag |
| N-5 | payload |

The length counts the request id, the tag byte and the payload; it does not count the 4-byte
length itself. The client picks the request id (0 is valid) and the server echoes it in the
response, so several requests can be in flight on one connection.

`MAX_FRAME_LEN` is 65536 and the smallest valid length is 5. A length outside 5..65536 is a
framing error and the server closes the connection.

## Field encoding

| Function | Wire bytes |
|---|---|
| `writeStr` | 2-byte LE length, then bytes |
| `writeOptionalStr` | 1-byte present flag (0x00 absent, 0x01 present), then the string encoding when present |
| `writeU64` | 8 bytes LE |
| `writeU32` | 4 bytes LE |
| `writeU16` | 2 bytes LE |
| `writeU8` | 1 byte |
| `writeBool` | 1 byte (0x00 = false, 0x01 = true) |

`FieldDecoder.readStr`, `readOptionalStr`, `readU64`, `readU32`, `readU16`, `readU8` and
`readBool` consume the same encodings and return `error.UnexpectedEof` when the payload ends too
early.

## Limits and validation

The server applies these limits while decoding and validating a request:

- Identity, group and edge-endpoint ids are 1 to 200 bytes of valid UTF-8 with no NUL. Where
  the server generates the id (users, bots and groups), the create request's `id` must instead
  be empty or exactly the bare prefix. A group `name` follows the id rule.
- Edge types are 1 to 64 bytes of valid UTF-8 with no NUL. Edge `data` is opaque bytes bounded
  only by the frame.
- Display names and group descriptions are 0 to 1024 bytes of valid UTF-8 with no NUL.
- Email addresses are 3 to 320 bytes of valid UTF-8 with no NUL, exactly one `@` with at least
  one byte on each side, and no ASCII whitespace or control byte.
- Handles are 1 to 64 bytes and match `[a-z0-9][a-z0-9._-]{0,63}` after ASCII case folding.
- Identity types are 0 to 2, identity statuses 0 to 3, group types 0 to 2 and credential
  removal kinds 0 to 3.
- Passwords are 1 to 1024 opaque bytes. A supplied TOTP secret is exactly 20 bytes and a TOTP
  code is exactly six ASCII digits.
- `max_depth` is effectively capped at 16. A traversal tracks at most 256 nodes including the
  start; exceeding that answers `invalid_request` with message `TraversalLimit`.

## Request tags

| Tag | Hex | Request fields (in order) | Success response |
|---|---|---|---|
| `create_identity` | 0x01 | str `id`, str `display_name`, optional str `email`, u8 `identity_type`, u8 `status`, u64 `created_at`, u64 `updated_at`, optional str `handle` (trailing, may be omitted) | `ok` with the assigned id as `str` |
| `get_identity` | 0x02 | str `id` | `identity_result` |
| `update_identity` | 0x03 | not decoded, dispatch rejects the tag | `err` (`invalid_request`) |
| `delete_identity` | 0x04 | str `id` | `ok` |
| `list_identities` | 0x05 | not decoded, dispatch rejects the tag | `err` (`invalid_request`) |
| `lookup_by_email` | 0x06 | str `email` | `id_list_result` with one id |
| `lookup_by_handle` | 0x07 | str `handle` (normalized before lookup) | `id_list_result` with one id |
| `set_handle` | 0x08 | str `id`, optional str `handle` (absent clears it), u64 `updated_at` | `ok` |
| `create_group` | 0x10 | str `id`, str `name`, optional str `description`, u8 `group_type`, u64 `created_at`, u64 `updated_at` | `ok` with the assigned id as `str` |
| `get_group` | 0x11 | str `id` | `group_result` |
| `update_group` | 0x12 | not decoded, dispatch rejects the tag | `err` (`invalid_request`) |
| `delete_group` | 0x13 | str `id` | `ok` |
| `list_groups` | 0x14 | not decoded, dispatch rejects the tag | `err` (`invalid_request`) |
| `lookup_by_name` | 0x15 | str `name` | `id_list_result` with one id |
| `add_edge` | 0x20 | str `from`, str `edge_type`, str `to`, str `data` | `ok` |
| `remove_edge` | 0x21 | str `from`, str `edge_type`, str `to` | `ok` |
| `has_edge` | 0x22 | str `from`, str `edge_type`, str `to` | `bool_result` |
| `get_edge` | 0x23 | str `from`, str `edge_type`, str `to` | `edge_data_result` |
| `list_edges_from` | 0x24 | not decoded, dispatch rejects the tag | `err` (`invalid_request`) |
| `list_edges_to` | 0x25 | not decoded, dispatch rejects the tag | `err` (`invalid_request`) |
| `has_path` | 0x30 | str `start`, str `target`, str `edge_type`, u8 `max_depth` | `bool_result` |
| `reachable` | 0x31 | str `start`, str `edge_type`, u8 `max_depth` | `id_list_result` |
| `set_password` | 0x40 | str `id`, str `password` | `ok` |
| `verify_password` | 0x41 | str `id`, str `password` | `bool_result` |
| `set_totp` | 0x42 | str `id`, optional str `secret` | `ok` with the secret as `str` |
| `verify_totp` | 0x43 | str `id`, str `code` | `bool_result` |
| `remove_credential` | 0x44 | str `id`, u8 `kind` | `ok` |
| `get_scram_credential` | 0x45 | str `id` | `scram_credential_result` |
| `backup` | 0x50 | empty (no payload) | `ok` with the absolute completed backup directory path as `str` |
| `audit_query` | 0x51 | `u8 kind`, str `value`, `u64 start_sec`, `u64 end_sec`, `u64 after_block`, `u64 after_seq`, `u16 after_part`, `u8 cursor_phase`, `u16 limit` | `audit_page_result` or `err` |
| `audit_expunge` | 0x52 | str `target` (target id, 1..200 bytes) | `ok` with receipt id `str` (32 lowercase hex chars) or `err`; see Audit expunge |

`backup` is accepted only over the Unix socket from a Unix peer mapped to a
`[client.<name>]` section with `backup = true` and `uid`. A TLS connection is
refused with `invalid_request` message `BackupUnixOnly`; a Unix client without
the permission gets `invalid_request` `BackupForbidden`. A daemon started with
backup disabled answers `internal` `BackupDisabled`. A second request while a
job or an abandoned sink holds the slot answers `busy` `BackupBusy`. A growth
or pre-publish shutdown cancellation answers `canceled` `BackupCanceled`; a
failed backup answers `internal` `BackupFailed` or the I/O error name. The
request names no path; names are generated by the daemon under its configured
backup directory.

## Response tags

| Tag | Hex | Payload |
|---|---|---|
| `ok` | 0x80 | empty; creates carry the assigned id as `str`, `set_totp` the secret, `audit_expunge` the 32-hex receipt id `str` |
| `err` | 0x81 | u8 error code, then str message |
| `bool_result` | 0x82 | bool |
| `identity_result` | 0x83 | str `id`, str `display_name`, optional str `email`, u8 `identity_type`, u8 `status`, u64 `created_at`, u64 `updated_at`, optional str `handle` (trailing; see Compatibility) |
| `group_result` | 0x84 | str `id`, str `name`, optional str `description`, u8 `group_type`, u64 `created_at`, u64 `updated_at` |
| `id_list_result` | 0x85 | u16 LE count, then that many strings |
| `edge_data_result` | 0x86 | str `data` |
| `scram_credential_result` | 0x87 | str of 100 bytes; see Credentials |
| `audit_page_result` | 0x88 | page header and items, or page header and status fields; see Audit queries |

## Audit queries

`audit_query` (`0x51`) and `audit_page_result` (`0x88`) serve the audit log without filesystem
calls. A client needs `[client.<name>] audit_read = true`; the default is `false`. Both Unix
clients with `uid` and mutually authenticated TLS clients can hold the permission, and it does
not require `uid`. Non-boolean values are rejected by the configuration parser. Workers check
the client's current atomic permission bit before opening a read transaction; refusal is `err`
with code `invalid_request` and message `AuditForbidden`. The check runs per request, so a
permission changed by SIGHUP applies to already open Unix and TLS connections.

Every page runs in one LMDB read transaction opened or renewed for that request. The snapshot
is reset before the worker returns, so no page leaves a read snapshot pinned. Record CBOR is
decoded from the mapped value into stack structures and emitted values are copied into the
caller's page buffer; the worker allocates nothing per record and nothing per query on the LMDB
read path.

### Request payload

Fields are in this exact order with no trailing bytes (40 fixed bytes plus `value`):

| Field | Encoding | Meaning |
|---|---|---|
| `kind` | u8 | `1` status, `2` all, `3` by id, `4` by client, `5` time range |
| `value` | str (u16 LE length) | Lookup value; empty for status, all and time range |
| `start_sec` | u64 LE | Inclusive start Unix second |
| `end_sec` | u64 LE | Inclusive end Unix second |
| `after_block` | u64 LE | Cursor block field (see cursor rules) |
| `after_seq` | u64 LE | Cursor sequence field |
| `after_part` | u16 LE | Cursor part field |
| `cursor_phase` | u8 | Cursor phase value below |
| `limit` | u16 LE | Maximum items requested for this page |

Per-kind field rules and query behavior:

| Kind | `value` and time fields | Scan behavior and cursor phases accepted |
|---|---|---|
| `status` (1) | `value` empty, `start_sec = end_sec = 0`; `limit` 0..16 (ignored) | Returns status fields and `more = false` in one bounded read transaction. Accepts initial cursor (`start` all zero) or terminal cursor (`end` all zero). |
| `all` (2) | `value` empty. If both time fields are 0, unbounded export; otherwise `start_sec <= end_sec` and the range is active | Unbounded: global sequential part scan (export), at most `limit` (1..16) items per page, phases `start`, `scan`, `end`. Time-bounded: closed blocks skipped through block time state (at most 256 state reads), intersecting closed blocks and the open block scanned with per-record time filter, at most 16 decoded parts per page, phases `start`, `block_meta`, `block_records`, `open_records`, `end`. Both forms obey the 32 KiB page cap. |
| `by_id` (3) | `value` is a valid id (1..200 UTF-8 bytes, no NUL); time fields both 0 | Closed blocks are checked with their stored Bloom filter (at most 16 filter probes); filter-positive blocks and the open block are scanned directly. A part matches when `value` equals its `id`, `from`, `to` or any cascade edge endpoint in that part's CBOR. At most 16 decoded parts per request. Phases `start`, `block_meta`, `block_records`, `open_records`, `end`. |
| `by_client` (4) | `value` is a client name matching `[A-Za-z0-9_-]{1,64}`; time fields both 0 | Direct wire by-client query: no filter or time state, sequential decode scan of at most 16 parts per request, matching parts returned up to `limit` (1..16). Phases `start`, `scan`, `end`. |
| `time_range` (5) | `value` empty; `start_sec <= end_sec` (inclusive seconds; `0, 0` is the exact range at second 0, not unbounded) | Closed blocks skipped through exact block state min/max wall seconds; intersecting closed blocks and the open block scanned directly and filtered by `start_sec <= wall_sec <= end_sec`. At most 256 block state reads and at most 16 decoded parts per request. Phases as time-bounded `all`. |

Hard limits are named constants in `protocol.zig` and enforced by the server:

| Constant | Value | Enforcement |
|---|---|---|
| `AUDIT_PAGE_RECORDS_MAX` | 16 | `limit` above 16 is rejected with `invalid_request` `AuditLimitInvalid`, never clamped; non-status `limit` 0 is also rejected. Page item count never exceeds `limit` or 16. |
| `AUDIT_PAGE_BYTES_MAX` | 32768 (32 KiB) | The complete encoded `audit_page_result` payload, including header or status fields, is at most 32768 bytes. |
| `AUDIT_SCAN_DECODED_MAX` | 16 | Every request decodes at most 16 stored parts (matching and non-matching) per page. Unbounded `all` export also stops at `limit` (at most 16). |
| `AUDIT_FILTER_PROBES_MAX` | 16 | `by_id` reads and probes at most 16 closed-block filters per request. |
| `AUDIT_BLOCK_STATES_MAX` | 256 | Time-bounded `all` and `time_range` read at most 256 closed-block state keys per request. |
| `AUDIT_BLOCK_SKIPS_MAX` | 256 | Separate removed closed-block holes skipped per request in `by_id` and time-bounded `all`/`time_range` block visits. Each removed hole is crossed in one record seek directly to the next present block, so one long removed area costs one skip and one seek. When the hole budget stops a page it returns `more = true` with a cursor at the next unvisited block. |
| `AUDIT_RECORD_VALUE_MAX` | 4096 | Largest stored CBOR record value; emitted `value` strings fit the u16 length field. |

Each filter probe, state read, decoded part and emitted item is charged once to its per-request
budget. When a decoded-record, page-item, byte, filter-probe, state-read or removed-block skip budget
stops a page,
the server returns `more = true` with a cursor at the next unvisited position. Consequently the
next request does not re-probe a filter, does not re-read a block state and does not skip or
repeat a part. Because a budget hit reports `more = true` without guessing future matches, the
final request can be an empty page with `more = false`. When a scan reaches its natural end with
budget left, it returns `more = false` and the terminal `end` cursor.

An `audit_query` frame also uses the rest of its connection's 256-frame dispatch budget for
the worker batch: at most one `audit_query` is dispatched per connection per batch, and any
further pipelined frames on that connection wait on the worker's resume ring for later
batches. Other connections on the same worker are served between its audit queries, even
when sparse audit replies are too small for write-buffer backpressure to pause the sender.

### Cursors and multi-part records

All cursor fields identify the **next** position to visit. A fresh query starts with all cursor
fields zero and `cursor_phase = 0` (`start`). A terminal `more = false` response carries `end`
(phase `5`) and zero position fields; status also returns this cursor.

| Phase | Value | Required cursor fields and meaning |
|---|---|---|
| `start` | 0 | `after_block = after_seq = after_part = 0`; initial position for the kind. |
| `block_meta` | 1 | `after_block` is the next closed block index to filter-probe (`by_id`) or read block state for (time-bounded `all`, `time_range`); `after_seq = after_part = 0`. When `after_block` equals the snapshot's current open block index, all closed blocks are finished and the server moves to the open block without probing or reading block state. |
| `block_records` | 2 | Inside an already accepted closed block (`after_block`): `after_seq` and `after_part` are the next part key to scan. Its filter or block state is not read again. |
| `open_records` | 3 | Direct continuation of block `after_block` that was open when a cursor was taken: scan from `(after_seq, after_part)` to the end of that block without consulting a filter even if the block has since closed. Afterwards remaining closed blocks use `block_meta` and the current open block uses `open_records`. |
| `scan` | 4 | Global sequential part scan (`all` unbounded and direct `by_client`): next key is `(after_seq, after_part)`. |
| `end` | 5 | Terminal cursor; all position fields 0. Returns an empty `more = false` page if sent again (status ignores it and returns status). |

Record phases (`block_records`, `open_records`, `scan`) require `after_seq >= 1` and
`after_block == (after_seq - 1) / 4096`. Cursor fields are validated for type/range structure
before use and against the page's snapshot (`after_block` relative to the open block and
`after_seq` relative to `next_seq`) before any iterator is created. For `scan`, `after_seq`
must not exceed the snapshot's `next_seq`: `after_seq == next_seq` points at the first
unwritten sequence and ends normally with an empty `more = false` page, while
`after_seq > next_seq` (for example after a restore from an older backup) is refused with
`AuditCursorSequence` rather than reported as a complete export. Invalid phases, phase-kind
mismatches, inconsistent fields or out-of-range snapshot positions return `invalid_request`
(`AuditCursorInvalid`, `AuditCursorPhase`, `AuditCursorBlock` or `AuditCursorSequence`), never an
assertion.

Cleanup removes whole logical sequences and never reduces `next_seq` or reuses sequence
numbers. When cleanup commits between page requests (each page reads its own snapshot), a
cursor pointing at a removed record or block continues at the next present record: sequential
scan cursors seek past removed keys, closed-block cursors skip removed blocks within the
`AUDIT_BLOCK_SKIPS_MAX` budget and `open_records` cursors continue over remaining records.
Records that remain present after the cursor are not skipped, already emitted records are not
repeated, and the request never fails solely because positions it passed or pointed at were
cleaned. When cleanup removes records inside a block while one page or snapshot is being read,
that snapshot still sees one consistent pre-cleanup set of records.

An item is one stored record part, because a maximum multi-part delete has 2,341 parts and cannot
fit in one 32 KiB page. Items carry `(sequence, part, value)` where `value` is the stored CBOR
record value and `part` matches the key part (CBOR field 15 on multi-part records, 0 for
single-part records). Keys sort by big-endian sequence then big-endian part, so pages and cursor
phases never reorder, skip or repeat parts. A reader reassembles a multi-part logical record from
consecutive parts with the same `sequence` (and `log_id` from CBOR field 18) ordered by `part`,
continuing across page boundaries until CBOR field 16 (`more`) is false.

A restore record (`operation` 11 `restore`) is written once by the next daemon start after
`idctl restore` consumed a matching `restore.trace` sidecar. It has CBOR field 18 (`log_id`)
set to the new random log id, field 26 set to a two-element array `[bytes(32) manifest_digest,
bytes(16) restore_id]` where `manifest_digest` is SHA-256 of the backup manifest file bytes, no
client, transport, peer, id, edge or part fields, and startup wall/guard times. `idctl audit
list`, `idctl audit export` and query forms render it with `"op":"restore"`, `"client":null`,
`"id":null` and JSON fields `"restore_manifest_digest"` and `"restore_id"` as hex strings (both
`null` on all non-restore records).

Counters in each response describe that page request only:

- `scanned`: stored parts decoded from the log in this request;
- `matched`: items returned in this page (for `idctl --client` local filtering, the wire count is
  before the CLI's local client filter);
- `filters_probed`: closed-block Bloom filters read and probed in this request;
- `block_states_read`: closed-block state values read in this request.

### Query cost by client

Direct `kind = by_client` has no Bloom filter and decodes records to compare `client`. With the
16-decoded-record budget at limit 16, a 10M-record log takes 625,001 requests (625,000 full pages
plus one final empty `more = false` page); a direct `kind = by_client` scan of 10,000,000 records
took a measured 49.34 s on an idle server (load 4.76 before the run, `errors=0`).

`idctl audit --client` follows the design's client-side filter path: it reads `kind = all` export
pages (page cap 16 records / 32 KiB, or a smaller CLI `--limit`) and filters the client name locally.
With `--start` and `--end` it passes the time range on `kind = all` so the server skips
non-intersecting closed blocks through block state before scanning pages. Because `0, 0` on
the wire means unbounded `all`, `idctl` refuses `--client` with `--start 0 --end 0` as a
usage error (exit code 2) instead of silently dropping the requested range. With no time range a
10M-record log takes 625,000 export pages at 16 records per page (a full `idctl audit export`
to `/dev/null` took a measured 100.24 s on an idle server); selective pages can be
smaller when the 32 KiB byte cap or 16-decoded cap on a
time-bounded `kind = all` applies. Wire pages are bounded per request, so long exports never pin
one long-lived LMDB read transaction.

### Response payload

Common 54-byte header (all integers little-endian):

| Offset | Field | Encoding |
|---|---|---|
| 0 | `item_count` | u16 (`0` for status; at most 16 for pages) |
| 2 | `next_after_block` | u64 |
| 10 | `next_after_seq` | u64 |
| 18 | `next_after_part` | u16 |
| 20 | `next_cursor_phase` | u8 (`0`..`5`) |
| 21 | `more` | u8 (`0` or `1` only) |
| 22 | `scanned` | u64 |
| 30 | `matched` | u64 |
| 38 | `filters_probed` | u64 |
| 46 | `block_states_read` | u64 |

For non-status kinds, `item_count` items immediately follow the 54-byte header. Each item is
`u64 sequence`, `u16 part`, `str value` (12 bytes plus CBOR bytes). The payload ends immediately
after the last item and never exceeds `AUDIT_PAGE_BYTES_MAX`.

For `kind = status`, `item_count` is 0 and these status fields follow the header in order:

| Field | Encoding |
|---|---|
| `has_records` | u8 (`0` or `1`); when `0`, oldest/newest numeric fields are 0 and `record_count` is 0 |
| `oldest_seq`, `oldest_wall_sec` | two u64 |
| `oldest_wall_nsec` | u32 |
| `newest_seq`, `newest_wall_sec` | two u64 |
| `newest_wall_nsec` | u32 |
| `record_count`, `audit_bytes` | two u64 |
| `prune_floor`, `ranges_evicted` | two u64 |
| `log_id` | str of exactly 16 bytes (current log id from `0x00state`) |
| `next_seq` | u64 from `0x00state` |
| `prune_guard_sec` (u64), `prune_guard_nsec` (u32) | stored prune guard time |
| `prune_cursor_seq` (u64), `prune_cursor_part` (u16) | stored prune cursor position |
| `removed_records`, `removed_bytes` | two u64 cumulative stored prune counts |
| `removed_ranges` | u16 count (at most 64) followed by that many `(u64 first_seq, u64 last_seq)` pairs from `0x00prune` |
| `retention` | tagged value: `u8 0` = not available (no more bytes); `u8 1` = days followed by u64 days; `u8 2` = forever (no more bytes) |
| `file_size_bytes` | optional u64: `u8` present flag `0` = not available, `1` followed by u64 |
| `fs_total_bytes`, `fs_free_bytes`, `fs_available_bytes` | three optional u64 values (`u8` 0/1 + u64 when 1) |
| `fs_free_percent`, `fs_available_percent` | two optional u64 integer percents (0..100; `u8` 0/1 + u64 when 1) |
| `warning_threshold_bytes` | optional u64 (`u8` 0/1 + u64 when 1) |
| `warning_state` | u8: `0` = not available, `1` = normal, `2` = below warning threshold |
| `expunge_running` | u8 strict bool: `1` while an expunge job is running |
| `expunge_blocked` | u8 strict bool: `1` while the running job is blocked on an undecodable record |
| `expunge_blocked_seq` | u64 sequence of blocking record when blocked, else `0` |
| `expunge_cursor_seq` | u64 next sequence cursor of running job (live writer value while running) |
| `expunge_filters_probed`, `expunge_examined` | two u64 job counters: closed-block filters probed and record parts examined |
| `expunge_records_changed`, `expunge_fields_redacted` | two u64 job counters: record parts rewritten and id fields replaced with empty text |
| `expunge_steps`, `expunge_write_txns` | two u64 job counters: steps run and committed write transactions by the job |
| `expunge_failures` | u64 failed/blocked step count of the running job (`0` when no job runs) |
| `expunge_last_error` | u8 last job error kind: `0` none, `1` decode, `2` write, `3` metadata/other |
| `expunge_last_receipt_id` | optional receipt id: `u8 0` = none, or `u8 1` followed by a `str` of exactly 16 bytes |
| `expunge_last_records_changed`, `expunge_last_fields_redacted` | two u64 totals of the last finished job (from `0x00explast`, `0` if none) |
| `expunge_last_wall_sec` (u64), `expunge_last_wall_nsec` (u32) | finish wall time of the last finished job (`0` if none) |
| `expunge_blocks_skipped` | u64 closed blocks skipped by the running job on a negative Bloom filter |
| `expunge_last_filters_probed`, `expunge_last_steps`, `expunge_last_blocks_skipped` | three u64 final totals of the last finished job from `0x00explast` (`0` if none) |

Optional u64 flags other than 0 or 1 and `more` bytes other than 0 or 1 are malformed responses,
and `expunge_last_receipt_id` flag bytes other than 0 or 1 or a receipt string length other than
16 (when flag is 1) are also malformed.
The daemon always populates `retention` from startup configuration and disk and warning fields
from writer-published disk snapshots (on FreeBSD published from startup; on other targets no
snapshot is published so those fields use their `not_available` tags). Status fields are read in
one snapshot:

- `prune_floor` is the highest sequence `L` such that every sequence `1..L` is inside the listed
  removed ranges of stored `0x00prune` (`0` when sequence 1 is not in the first removed range).
  This reports contiguous removal from the start of the sequence space without treating skipped
  future records or non-contiguous gaps as pruned. `ranges_evicted`, `removed_ranges`, the guard
  and cursor fields and cumulative `removed_records` and `removed_bytes` come directly from
  stored `0x00prune` in the status request's read snapshot. `removed_records` counts removed
  logical sequences and `removed_bytes` sums removed key and value byte lengths.
- `record_count` is `next_seq - 1 - prune.removed_records` (assigned logical sequences minus the
  stored logical removed count). `audit_bytes` is the space the
  `audit` namespace occupies in the status request's own read transaction, computed in
  constant time from LMDB `mdb_stat` (`Database.stat`) as
  `(branch_pages + leaf_pages + overflow_pages) * page_size`. It is allocated pages, not the
  sum of key and value bytes; it is consistent with the rest of the status snapshot, needs no
  startup sum and never scans the log. `oldest` and `newest` sequence and wall time are read
  from the first and last present stored records in the same snapshot with bounded seeks.
- `retention` is tag `1` with startup `[audit] retention_days` (1..36500, default 365) or tag `2`
  for `forever`. `file_size_bytes` is the `data.mdb` size read by the writer via `fstat`. The
  `fs_*` byte fields are read by the writer via `statvfs` on the database directory with fragment
  size (`f_frsize`); `fs_free_bytes` and `fs_available_bytes` are clamped to non-negative values
  (FreeBSD `statvfs` wraps negative `f_bavail` in unsigned fields once reserved blocks run out),
  and `fs_free_percent`/`fs_available_percent` are integer percents of `fs_total_bytes` (0..100).
  `warning_threshold_bytes` is `max(1073741824, (file_size_bytes * 10) / 100)` and `warning_state`
  is `2` (`warning` in `idctl` JSON) when `fs_available_bytes` is below it, otherwise `1` (`ok`).
  The writer refreshes disk values at startup and on a 60 s timer and stores them in atomics on
  FreeBSD only (the target whose `Statvfs` layout is defined here); on other targets no disk
  snapshot is published and `file_size_bytes`, `fs_*` fields, `warning_threshold_bytes` and
  `warning_state` use their `not_available` encodings (`retention` is still populated).
  Worker threads never call `stat`, `statvfs` or any other filesystem function for status.

Expunge status fields never contain the expunged id. While a job runs, the running fields are
read from writer-published atomics so read-only expunge steps update them without extra write
transactions (`0x00expunge` holds the last persisted job state in the snapshot for clients or
tools reading it directly). `expunge_records_changed` and `expunge_examined` count audit record
parts (`(seq, part)` records; a multi-part delete part is one part each). Last-finished fields
come from `0x00explast` in the same status read snapshot and remain available after the summary
marker record itself is later pruned. See Audit expunge for lifecycle semantics.

## Audit expunge

`audit_expunge` (`0x52`) starts a durable expunge job for one target id. It is Unix-socket only.

- Client requirements: the connection must be a Unix socket and its `[client.<name>]` section
  must have `audit_expunge = true` (default `false`) with `uid`. Configuration validation fails
  startup or SIGHUP reload with `AuditExpungeRequiresUid` (and diag message `[client.<name>]
  audit_expunge = true requires uid`) when `audit_expunge = true` has no `uid`; non-boolean values
  fail parsing. SIGHUP reloads this boolean together with `audit_read`.
- Check order on worker: first transport (`conn.tls != null` or `is_tls`), then permission bit,
  then payload decode, then target id validation. Both TLS refusal and missing Unix permission
  return `err` code `invalid_request` with message `AuditExpungeForbidden`, before any read or
  write transaction opens and without echoing the target. Malformed payloads return
  `invalid_request` `UnexpectedEof` or `TrailingBytes`; invalid ids return `invalid_request`
  `Empty`, `TooLong`, `InvalidUtf8` or `ContainsNul`.
- Execution: on passing worker checks the worker submits an unrecorded writer op (kind
  `audit_expunge`) and answers when the job-creation transaction commits, so the client gets an
  immediate asynchronous completion and the connection is not held open for the job. Job
  creation runs alone in its own top-level writer write transaction: inside that transaction the
  writer checks `0x00expunge` and in-memory active job absence, `identities` and `groups` row
  absence (any row including a `deleted` status tombstone), bounded edge existence via at most
  one prefix seek per direction (`<target>\0` prefix in `edges` and in `edges_rev`), then writes
  the job record under `0x00expunge`. Either all checks and the job write commit together or
  nothing commits.
- Accepted answer: `ok` whose payload is one `str` of 32 lowercase hex characters encoding the
  random 16-byte receipt id stored in the job and later used as the summary marker's `marker_id`
  and in `0x00explast`.
- Refusals and `busy` (all static messages; none ever includes the target id):
  - `busy` (code 6) `AuditExpungeBusy`: another expunge job is already running (one job at a
    time). Nothing is created; safe to retry later.
  - `invalid_request` (code 3) `AuditExpungeEntityPresent: delete entity first`: a row for the id
    exists in `identities` or `groups` (a `deleted` status tombstone counts as present; a hard
    delete removes the row). Nothing is created; delete the entity/group first.
  - `invalid_request` `AuditExpungeHasEdges: remove edges first`: an edge with endpoint equal to
    the id exists in either direction. Nothing is created; remove the edges first.
  - `invalid_request` `AuditExpungeInvalidTarget`: target fails writer-side id validation.
  - Storage or transaction commit failures return `internal` with the storage error name and
    never drop a running job.

### Target-naming write busy rule and job lifecycle on the wire

- From job creation commit until job finish commit (and immediately after a restart, because
  `initAuditState` loads `0x00expunge` before listeners accept connections), target-naming
  writes split into two groups. First, `set_password` for the target answers `not_found`
  (`IdentityNotFound` or `IdentityDeleted`) from the worker's pre-submission identity lookup:
  a job starts only after the target row is gone, so the entity is absent. Second, every
  other write that reaches the writer and names the active target in its subject id or edge
  `from`/`to` fails with `busy` and message `AuditExpungeBusy`: `create_identity` and
  `create_group` whose resolved id is the target, `delete_identity`, `delete_group`,
  `add_edge` (`from` or `to`), `remove_edge` (`from` or `to`), `set_handle`, `set_totp`,
  `verify_totp` and `remove_credential`. The writer check runs before store lookup/mutation
  and before any audit record is built, and the op's child transaction aborts, so nothing is
  stored and no audit record or sequence is consumed. `.no_record` paths such as removing a
  missing edge still answer `busy` when they name the target. `upgrade_scram` is an internal
  follow-up of a successful `verify_password` on an active identity and is never submitted
  for the absent target (`verify_password` on the target answers `false`). Another
  `audit_expunge` while a job runs answers `busy` `AuditExpungeBusy` from job creation.
  Writes not naming the target proceed normally. Reads are unaffected and may observe
  partial redaction.
- The writer executes one expunge step per maintenance turn after queued writes have committed.
  Per-step bounds: at most 1,024 record parts examined, 16 closed-block filter lookups/probes, and
  at most 256 record parts rewritten or 64 KiB rewritten, whichever comes first. Closed blocks
  with negative filters are skipped; positive blocks and the open block are scanned for exact
  id matches. Rewrites replace only matching `id`/`from`/`to`/edge endpoint strings with empty
  text and update `redaction_count`; they commit in the same write transaction as their marker
  proofs and job cursor update. The job finishes only in a write transaction where its cursor
  has already reached `next_seq` before appending the summary marker; that transaction appends
  the summary marker, writes `0x00explast` and deletes `0x00expunge` atomically.
- A failed step keeps the job, logs without target id, increments `failures` and retries after
  1 s. An undecodable record blocks the job at that sequence with 60 s retries until the record
  decodes or is removed. `audit status` exposes running state, progress, failures and blocked
  sequence as well as the last finished receipt and totals.

Cleanup interacts with queries without changing cursor layout or snapshot checks:

- `next_seq` never decreases or reuses sequence numbers under cleanup, so cursor `next_seq`
  snapshot checks are unchanged. A cursor that points at a removed record or block seeks or
  skips to the next present record and never fails, repeats or skips a record that is still
  present at that snapshot. Each page request reads one LMDB read transaction, so a page is
  internally consistent even when cleanup commits between requests.
- A closed block with no present records whose filter or block state is missing is treated as
  removed by retention, not damage: `by_id` and time-bounded queries do one record seek from
  the block's first sequence to the next present record. If that record is not in the block,
  the block was removed and the query jumps directly to that next present block (or the open
  block if none remains), so a removed area of any length costs one seek per hole. At most
  `AUDIT_BLOCK_SKIPS_MAX` (256) separate holes are skipped per request; on hitting that budget
  the page returns `more = true` with a cursor at the next unvisited block. Present-record
  lookup decides both listed and unlisted removed blocks (including `ranges_evicted > 0`).

Stored-data damage is reported, never skipped or asserted:

- A stored record part that fails CBOR decode or key/part checks answers `internal` with a message
  such as `AuditRecordDecode seq=<seq> part=<part>` (also `AuditRecordPartMismatch` or
  `AuditRecordKeyInvalid`).
- A closed block that still has present records but a missing or wrong-sized Bloom filter answers
  `internal` with `AuditFilterMissing block=<block>` or `AuditFilterInvalid block=<block>`.
- A closed block that still has present records but missing or undecodable block state answers
  `internal` with `AuditBlockStateMissing block=<block>` or `AuditBlockStateInvalid block=<block>`.
- Missing or invalid `0x00state`/`0x00prune` answers `internal` naming the control key.

Error messages contain only static error labels and decimal numbers or the static control key;
they never echo request `value` or stored record text, and the server stays up after answering.

## Error codes

| Name | Value |
|---|---|
| `unknown` | 0 |
| `not_found` | 1 |
| `already_exists` | 2 |
| `invalid_request` | 3 |
| `internal` | 4 |
| `key_too_long` | 5 |
| `busy` | 6 |
| `has_edges` | 7 |
| `canceled` | 8 |

The server does not send `unknown`.

- `invalid_request`:
  - a tag that dispatch does not handle (message `UnknownTag`);
  - a payload that does not decode (`UnexpectedEof`, `InvalidOptionalFlag` or `TrailingBytes`);
  - a field that fails validation (`Empty`, `TooLong`, `InvalidUtf8`, `ContainsNul`,
    `InvalidEmail` or `InvalidHandle`);
  - an unknown identity type, identity status or group type (`InvalidIdentityType`,
    `InvalidStatus` or `InvalidGroupType`);
  - a graph query that would visit more than 256 nodes (message `TraversalLimit`);
  - a caller-chosen id for a type whose ids are generated (message `IdNotAssignable`);
  - a handle on a type that may not carry one, or a handle on an identity created as `deleted`
    (message `HandleNotAllowed`); an email on an identity created as `deleted` answers
    `EmailNotAllowed`;
  - an empty password (message `Empty`) or one over 1024 bytes (message `TooLong`);
  - a TOTP secret that is not 20 bytes (message `InvalidTotpSecret`);
  - a TOTP code that is not exactly six ASCII digits (message `InvalidCode`);
  - a credential removal kind outside 0 to 3 (message `InvalidCredentialKind`);
  - an `audit_expunge` request over TLS or without `audit_expunge` permission (message
    `AuditExpungeForbidden`), a target still present in `identities` or `groups` (`AuditExpungeEntityPresent:
    delete entity first`), an edge naming the target (`AuditExpungeHasEdges: remove edges first`),
    or a writer-side invalid target (`AuditExpungeInvalidTarget`); malformed expunge payloads or
    invalid target strings (`UnexpectedEof`, `TrailingBytes`, `Empty`, `TooLong`, `InvalidUtf8`,
    `ContainsNul`);
  - an `audit_query` without `audit_read` permission (message `AuditForbidden`, checked before a
    read transaction opens) or with an invalid kind, value, range, limit, trailing bytes or
    cursor (`InvalidAuditKind`, `Empty`, `TooLong`, `InvalidUtf8`, `ContainsNul`,
    `AuditInvalidClientName`, `AuditValueNotAllowed`, `AuditRangeInvalid`, `AuditLimitInvalid`,
    `AuditCursorInvalid`, `InvalidAuditCursorPhase`, `AuditCursorPhase`, `AuditCursorBlock`, `AuditCursorSequence`).
- `not_found` and `already_exists`: the store result. A write failure carries the store error
  name: `IdentityNotFound`, `GroupNotFound` or `IdentityDeleted` for `not_found`, and one of
  `IdentityAlreadyExists`, `EmailAlreadyExists`, `GroupAlreadyExists`, `NameAlreadyExists`,
  `IdInUse` or `HandleTaken` for `already_exists`. A read that finds nothing answers
  `not_found` with `identity not found`, `group not found`, `email not found`,
  `handle not found`, `name not found` or `edge not found`; `get_scram_credential` uses
  `CredentialNotFound`.
- `key_too_long`: a key needed for the request exceeds the 511-byte storage key limit (message
  `KeyTooLong`).
- `busy`: a bounded server queue is full (`WriterQueueFull` for writes, `CryptoQueueFull` for
  password work, `BackupBusy` while a backup job or abandoned sink holds the slot), an expunge
  request arrives while another expunge job is running (`AuditExpungeBusy`), a target-naming
  write other than `set_password` reaches the writer while the target is active expunge
  target (`AuditExpungeBusy` from job creation until job finish, including after restart;
  `set_password` for that target answers `not_found` `IdentityNotFound`), or a read
  (including `audit_query`) met a map resize in progress (`Resizing`).
  Nothing was done by the refused request; retry later (after the expunge job finishes for
  target-naming writes).
- `has_edges`: `delete_identity` or `delete_group` on an entity with more edge entries than
  `[database] delete_edges_max` (edges from it plus edges to it; a self-loop counts twice),
  with message `HasEdges`. Nothing was deleted; remove edges with `remove_edge` first.
- `canceled`: a hot backup was cancelled before publication; the message is `BackupCanceled`.
  Nothing was published; retrying `backup` is safe.
- `internal`: a storage or resource failure; the message is the error name. Backup answers
  `internal` with `BackupDisabled` when this daemon started with backup disabled (no directory
  or the backup directory lock is held by another process), `BackupFailed` or the I/O error name
  when the sink or copy fails. A present
  credential record that fails authentication or format validation answers `internal` with
  message `CredentialDamaged` immediately (no dummy password job); the server logs one scoped
  error line with namespace, identity, type, key id, version, reason and request context, never
  credential bytes, ciphertext, nonce or key bytes. Repeated damaged read and write failures use
  one limiter implementation on the monotonic clock: each worker and the writer thread keeps its
  own state and logs at most 16 lines per 60-second window; excess failures are counted and the
  suppressed count is reported at the next window. If the monotonic clock cannot be read, the
  window does not rotate and the limit stays in effect. The server logs every other internal
  reply with its request context. Stored audit damage answers `internal` with a message naming
  the sequence and part or closed block as specified in Audit queries.

`busy` is safe to retry unchanged because nothing was done by the refused request; for expunge
target `busy` a retry during the active job also gets `busy` until the job finishes. Only `busy` is safe to retry unchanged: nothing was done, so the client sends the same request
again later. A generated-id collision (see Ids and handles) is the only other answer after which
the client repeats the request as sent.

## Ids and handles

Identity ids of type user (0) and bot (2) are generated by the server. The `id` field of
`create_identity` must be empty or equal to the type's bare prefix (`user:`, `bot:`), and the
answer's `ok` payload carries the assigned id. A caller-chosen body answers `invalid_request`
with message `IdNotAssignable`. Generated ids are `<prefix>` plus 26 lowercase base32 characters
encoding 128 random bits (for example `user:7bnh5amr6volbnbw5u34yjujwm`); because callers can
never name them, a generated id is never reassigned. Should a generated id collide with an
existing one, `create_identity` answers `already_exists` (`IdentityAlreadyExists`); the client
retries the create and the server draws a fresh 128-bit body. The rollout of opaque ids is a
documented reset of the LMDB environment, not a migration (SCHEMA section 2.1b).

Group ids work the same way: `create_group` takes an empty `id` or `group:` and answers with the
assigned `group:<26>` id. The unique `name` is the lookup key (`lookup_by_name`);
`update_group` is not served.

Service accounts (type 1) keep caller-chosen ids; the certificate SAN name convention is the
consumer's business. A caller-chosen id must carry the type's registered prefix with a non-empty
body (`svc:<name>`): any other id, including one in a generated namespace (`user:`, `bot:`,
`group:`), answers `invalid_request` with message `IdNotAssignable`. After a hard delete a
caller-chosen id must never be reissued.

Users and bots carry a mutable `handle`: a normalized login name (`[a-z0-9][a-z0-9._-]{0,63}`
after ASCII case folding), unique in the `handle` index. `lookup_by_handle` resolves a handle to
its identity id; `set_handle` changes it atomically in one write transaction. A freed handle may
be reused immediately: consumers must key on the opaque id, not the handle.

A `deleted` identity holds no resolvable identifier:

- `create_identity` with `status = deleted` and a handle or an email answers `invalid_request`
  (`HandleNotAllowed`, `EmailNotAllowed`);
- becoming deleted releases the `handle` and `email` index entries;
- `set_handle` on a deleted identity answers `not_found` (`IdentityDeleted`).

`lookup_by_handle` and `lookup_by_email` therefore never return a deleted id; they do return
`suspended` and `locked` ones.

## Credentials

A password is 1 to 1024 bytes. It is opaque to identityd: canonicalization and normalization are
the caller's responsibility. An empty password answers `invalid_request` with message `Empty`;
a longer one answers with message `TooLong`.

`set_password` works on an identity that exists and is not `deleted`. It stores an Argon2id PHC
string hashed with the configured `[argon2]` parameters. When `[scram] iterations` is not 0, it
also stores SCRAM-SHA-256 material with a fresh salt; when the setting is 0, no SCRAM material
is written and an existing SCRAM credential is removed. The password rows change in one write
transaction.

`verify_password` answers true only for an `active` identity whose password matches. It answers
false for a wrong password, an unknown id, a `deleted`, `suspended` or `locked` identity, and an
active identity without a password credential. Argon2id is used when the identity has a PHC
string, otherwise the SCRAM credential is used. When there is nothing to verify against, the
server still runs one Argon2id computation with the configured parameters over the supplied
password and discards the result, so the reply time does not reveal whether the id or credential
exists. A used stored password row that fails decryption or validation answers `internal`
`CredentialDamaged` immediately. A damaged SCRAM row is not decrypted while a valid PHC row is
used, so it does not block an Argon2id login or get overwritten; unknown, inactive and
credential-free identities keep the dummy Argon2id answer false.

When verification succeeds through Argon2id, the identity has no SCRAM credential and SCRAM is
enabled, the server derives SCRAM material from the supplied password and submits it for storage
before answering true. The write is skipped if the stored PHC string changed meanwhile, and a
failed or refused upgrade never turns the answer false. When an upgrade write is submitted, the
verification reply waits for its completion; when that write succeeds, the credential is visible
once the reply arrives. The upgrade is not one of the client's writes, however, so a
`get_scram_credential` pipelined behind the verification may run before the upgrade exists.

`set_totp` works on an identity that exists and is not `deleted`. The secret is 20 raw bytes. If
the optional secret is absent, the server generates 20 random bytes; if it is present, its length
must be exactly 20 bytes. The successful `ok` response carries the secret as a `str` payload.

`verify_totp` takes the six-digit decimal code as a string. The code must be exactly six ASCII
digits. It answers true only for an `active` identity with a TOTP credential when the code
matches the previous, current or next 30-second step of the server clock and that step is later
than the last accepted step. Acceptance stores the step, so a step is accepted once; replaying it
answers false. An unknown or inactive identity, an identity without TOTP, a wrong code and a
replayed step answer false. An active identity whose TOTP record fails decryption or validation
answers `internal` `CredentialDamaged` with no rewrite; unknown and inactive identities do not
decrypt and answer false.

`remove_credential` removes credential material of one kind:

| Kind | Meaning |
|---|---|
| 0 | all credentials |
| 1 | password (both the Argon2id PHC string and the SCRAM credential) |
| 2 | TOTP |
| 3 | WebAuthn |

The identity must exist and not be `deleted`. Removing an absent credential is a successful
no-op; removing one twice therefore answers `ok` both times.

`get_scram_credential` answers the stored SCRAM credential of an `active` identity. The payload
is a `str` of exactly 100 bytes: 32 bytes of salt, 32 bytes of stored key, 32 bytes of server
key, then the iteration count as a big-endian u32. An unknown or inactive identity, and an active
identity without a SCRAM credential, answer `not_found` with message `CredentialNotFound`. An
active identity whose stored SCRAM record fails decryption or validation answers `internal`
`CredentialDamaged`, never `CredentialNotFound`; unknown and inactive identities do not decrypt
and answer `CredentialNotFound`.

`delete_identity` removes the identity's credentials in the same transaction as the identity
delete.

## Deletes

`delete_identity` and `delete_group` delete the record, its index entries and every edge from or
to the id (forward and reverse keys) in one transaction. This holds when the entity has at most
`[database] delete_edges_max` edge entries (default 1024); above that the delete answers
`has_edges` and changes nothing. Edges are keyed by id only, so identities and groups share one
id space: `create_identity` with an id a group uses, and `create_group` with an id an identity
uses, answer `already_exists` (message `IdInUse`).

## Connection model

The server accepts many connections over both transports and reads every complete frame a
connection sends; responses carry the request id and may arrive out of request order. The
configured `max_connections` is a daemon-wide limit across all workers and transports. With no
setting it is `min(65536, descriptors available after the daemon reserve)`; explicit values are 1
to 1048576 and must fit that descriptor budget. A connection accepted when the total is reached,
or when no worker has a free slot, is closed at once without a response frame. TLS connections
also count against `[tls] max_tls_connections` from accept through close; unfinished handshakes
share `[tls] handshake_queue` and close at `[tls] handshake_timeout_ms`, and past those limits a
new TCP accept is closed at once.

At most 256 frames of one connection are dispatched in one worker batch; remaining input waits
for a later batch. Reads, including bounded `audit_query` pages, are answered on the owning
worker with one snapshot per request that ends with the request. Writes (`create_*`, `delete_*`,
`set_handle`, `add_edge`, `remove_edge`, `set_totp`, `verify_totp` and `remove_credential`) go
to a writer thread that commits them in groups (one disk sync per group); their responses follow
when the group has committed. Credential material produced by `set_password`, and a SCRAM
upgrade produced by `verify_password`, also finish through the writer after their password work
is done.

Ordering per connection:

- Writes from one connection are applied in the order they were sent.
- A read is not processed while writes sent earlier on the same connection are still in flight,
  so a read sees the connection's own earlier writes. Requests sent after that read wait behind
  it.
- `set_password` and `verify_password` wait for writes sent earlier on the same connection,
  because dispatching them reads the current database state.
- While a `set_password` is being hashed, no later request of that connection is dispatched, so
  its write keeps its place among the connection's writes.
- `set_password` and `verify_password` are password jobs. At most 16 password jobs of one
  connection are in flight. Further password requests of that connection wait; they are not
  refused.
- Other connections are not held up by this.

A connection ends when the client closes it (after its outstanding responses are written), on a
framing error, a TLS close/error, or when a response cannot be written. On TLS the server sends
one non-blocking close_notify when draining a clean connection; a peer KeyUpdate ends the
connection.

## Compatibility

There is no version negotiation.

- Tag values and error code values are stable.
- A tag the server does not serve answers `err` with `invalid_request` and message `UnknownTag`.
- The server may add trailing optional fields to a request or a response, as `handle` on
  `create_identity` and `identity_result` shows. In a response a client ignores bytes after the
  fields it knows, and treats a trailing optional field that is missing as absent.
- In a request a trailing optional field may be omitted, but the server accepts no bytes after
  the fields it knows: they answer `invalid_request` with message `TrailingBytes`.
