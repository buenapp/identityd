# Audit log design

## Summary

- `audit` holds append-only event records inserted with LMDB `MDB_APPEND`.
  `audit_meta` holds block Bloom filters, cleanup state, schema and control
  records (`0x00state`, `0x00prune`, `0x00explast`), and running job state
  (`0x00expunge`).
- Store changes run in child write transactions, one per operation. Audit
  records are built in memory during the operation, kept only if the child
  commits, and appended once per group in the parent transaction just before
  it commits. The change and its records always commit or abort together.
- Sequences are monotonic and stored in `0x00state`, updated in the same
  transaction as the appended records. Every record stores real server wall
  time, a separate guarded cleanup time and a random 128-bit log id so
  `(log id, sequence)` stays unique across restores.
- Recorded operations are set_password, set_totp, remove_credential, add_edge,
  remove_edge, delete_identity, delete_group, create_identity and create_group.
  `[audit] retention_days` defaults to 365 days and accepts 1..36500 or `forever`.
- Lookup by id uses one block Bloom filter per closed block of 4096 records.
  Reads are a paged, permission-gated wire request and `idctl` command.
- Expunge replaces one id with empty placeholders, updates or rebuilds its
  lookup state, and leaves an append-only proof trace without the id. It is
  Unix-socket only and re-applies from an external operator ledger after a
  restore.
- The prototype measurements that inform this design are in the final
  "Prototype measurements" section.

## Recorded operations and non-recorded writes

Recorded operations:

- `set_password`, `set_totp`, `remove_credential`
- `add_edge`, `remove_edge`
- `delete_identity`, `delete_group`
- `create_identity`, `create_group`

Rules:

- Never record display name, group name, description, email, handle, arbitrary
  attributes, edge data, password hashes, SCRAM material, TOTP secrets or codes,
  or key bytes.
- A failed, refused or no-op operation records nothing. A failed audit append
  fails the operation.
- `add_edge` overwrites both edge keys and returns ok even when the edge
  already exists; every successful `add_edge` is recorded as set/replace.
- `remove_edge` and `remove_credential` delete missing keys without error and
  return ok; check presence in the same child transaction and append no record
  when nothing was present.
- `create_identity` and `create_group` record the assigned id and the identity
  or group type, plus time, client and peer. They are included in operation
  codes, `Op.keysMax`, lookup filters, expunge, tests and the size table.
- `set_handle`, `upgrade_scram` and `verify_totp` are not recorded. A
  `verify_totp` write of replay state happens only after a successful code.
- Operators currently have only operational logs for refused or failed
  requests, TLS failures, credential damage, backup/restore and map growth.

## Client identity and request context

`Config.Client` has `name` (1 to 64 bytes, `config.validClientName`), `uid`,
`cert_uri`, `backup`, `audit_read` and `audit_expunge`. Client identities and their order
(names, `uid`, `cert_uri` and client indices) are immutable startup data. The `audit_read`
and `audit_expunge` boolean permissions reload together on SIGHUP.

- Unix accept calls `getpeereid` and maps the effective uid to a client index
  (`server.Daemon.resolvePeer`).
- TLS `ServerConn.authorize` checks one URI SAN against `cert_uri` and stores
  the config index (`tls.ServerConn.client`).
- `Connection.attach` and `attachTls` keep that index.
- `Worker.createAndSubmit` builds `writer.Route` from loop, slot, generation and
  request id.

The writer needs the name, not the index, because `Config.clients` order can
change across restart. Extend `writer.Route` or `Op` with a copied bounded
context captured when the operation is created from a client-name table like
`backup_clients`:

- client name bytes, at most 64, length-prefixed;
- transport, `unix` or `tls`;
- Unix peer effective uid, captured in the accept handoff;
- TLS numeric peer address and port, captured once with `getpeername`, no DNS.

`Op.create` owns one allocation for route and strings, so the context survives
connection close and slot reuse. If the connection closes before commit,
`Worker.deliverWrite` drops the reply on the generation check while the writer
still commits the change and record with the copied name. A `set_password`
closed during its crypto stage is dropped in `Worker.deliverCompletion` before
a writer operation exists, so neither change nor record exists. Transport,
uid and address are incident metadata, never authentication.

## Transactions, group buffering and append order

The writer commits a group with `Writer.commitGroup`:

1. Begin one parent write transaction.
2. For each admitted operation, begin a nested child transaction in
   `applyInChild`, apply the store change, build the pending audit record in
   writer memory, and commit the child. A failed or no-op child aborts and
   contributes no pending record.
3. After the group's child transactions have committed, append every kept
   pending record to the parent transaction in operation order.
4. Update `0x00state` and commit the parent once.

A child commit merges its store keys into the parent and adds its write count
to `parent.writes`; aborting the parent discards every child's store changes
and every pending record.

### Pending records and limits

- The pending record for a normal operation is one CBOR value. A delete record
  is built as all of its parts with part number and `more` flag. The record
  bytes are built before the child commits; an encoding or allocation failure
  aborts the child and fails the operation, so the change does not commit.
- A pending record is kept only if its child commits. A domain failure, no-op
  or abort discards its pending bytes and releases everything it reserved.
- When a recorded operation's child commits, its worst-case reservation is
  replaced with what it used: the exact bytes it appended to the pending
  buffer and its built record parts plus two closed-block keys. The used bytes
  and keys are asserted never to exceed that operation's reservation.
- Pending entries are held in a writer-owned group buffer reused and reset for
  each group. The entry array is bounded by `writer_batch`; the encoded record
  parts and keys in the buffer are capped at 16 MiB. This is larger than the
  maximum legal single delete record, under 8.6 MiB at 16384 edges, so the
  first operation of a group always fits.
- Before an operation is admitted to a group, reserve its store keys
  (`storeKeysMax`) and its worst-case audit keys (`auditKeysMax`: record parts
  plus two closed-block keys). The first recorded operation admitted to a group
  also reserves the single `0x00state` key for the group. Admit the operation
  only when
  `parent.writes + reserved_audit_keys + state_key + storeKeysMax + auditKeysMax`
  fits `dirty_keys_max` and `audit_pending_len + auditBytesMax` fits the byte
  cap. If the group is non-empty and either limit would be exceeded, close the
  group before that operation. An operation whose maximum alone exceeds
  `dirty_keys_max` runs alone as today.
- `Op.keysMax` is the sum of `storeKeysMax` and `auditKeysMax` for the
  operation. The worst-case audit keys and bytes are held while the child
  transaction runs; after a successful recorded child commits, only the parts
  built plus two closed-block keys and the actual bytes appended to the pending
  buffer remain reserved for the rest of the group. A failed child, or one
  without a record, releases everything. The separate `0x00state` key is not
  counted in `Op.keysMax`; it is counted once when a group first has a recorded
  operation. Before the parent append, reserved audit keys equal the total
  pending parts plus two per recorded operation.

### Parent append

After the child loop, before `parent.commit()`:

- Assign each kept record its sequence from the group snapshot, build
  `0x01 || be64(seq) || be16(part)` keys and call `parent.putAppend` on the
  `audit` namespace in sequence order. No child transaction writes the `audit`
  namespace, so LMDB copies the audit root-to-leaf pages once in the parent
  instead of once per child.
- Add every id named by each record to the writer's in-memory open-block Bloom
  filter and update its minimum and maximum wall time. When sequence crosses a
  4096-record boundary, write the closed block's 16 KiB filter at
  `0x10 || be64(block)` and its block state at `0x11 || be64(block)` in
  `audit_meta` in the same parent transaction, then start the next open block.
  Every closed block in a group is written in this same parent append step.
- Update `0x00state.next_seq` and the writer's log state in the same parent
  transaction as the records. A group with no committed records leaves
  `next_seq` unchanged.
- Commit the parent. The store changes, all group records, closed-block filters
  and `0x00state` update become durable together or not at all.

### Errors, retry and sequence rollback

- A child `MapFull` aborts the parent and returns the existing map-full outcome;
  no record was appended yet.
- A `MapFull` during the parent append or commit aborts the parent, clears the
  pending records, restores the group-start snapshot of `next_seq` and the
  open-block filter, and returns the map-full outcome. `commitWithGrowth`
  takes the existing grow-and-retry path: `quiesceAndGrow` takes the backup
  copy gate and cancels an active copy, raises the writer quiesce barrier, waits
  for every loop to park its read transaction, calls `Backend.growMap` to
  double the map, releases the loops and gate, and retries the same group.
- Any other error during the parent append or commit aborts the parent and
  fails every operation in the group with `Storage`, as a failed commit does
  today. The parent abort discards all child store changes and pending records.
- Sequences are assigned only at append time. A failed or no-op child never
  advances `next_seq`; no per-operation rollback is needed. Only an aborted
  parent restores the group snapshot.
- The open-block filter accumulator is rebuilt from the open block's stored
  records at startup (startup-only whole-block scan). Maintenance steps never
  run a whole-block rebuild: expunge builds the post-redaction open accumulator
  during its own bounded scan and installs it once it covers the open block to
  `next_seq`, and open-block cleanup removals rebuild it in bounded read-only
  chunks on its own open-rebuild schedule.

`map_size` is an address-space reserve, not a disk quota: a read-write open
reserves 256 times the configured size, capped at 16 TiB (`MAP_RESERVE_FACTOR`,
`MAP_RESERVE_MAX`). `Backend.growMap` doubles the reservation and map; the data
file grows with allocated pages until the filesystem has no free space.

## Sequence, log identity and time

### Sequence and `0x00state`

Primary key is `0x01 || be64(seq) || be16(part)`. `0x00state` in `audit_meta`
holds schema version 1, the current random 16-byte log id, the consumed restore
id when one exists, and `next_seq`, the next unused sequence.

Rules:

- A writer-memory `next_seq` loads from `0x00state` at startup. Startup checks
  that `next_seq` is greater than the highest sequence in the `audit` namespace;
  a lower value or missing state on a non-empty log is a startup error.
- A new database initializes `next_seq = 1` and a random log id.
- A group snapshots `next_seq` before applying operations and restores the
  snapshot only when the parent aborts. Successful groups update
  `0x00state.next_seq` in the same transaction as the appended records.
- Retention cleanup deleting every record does not change `next_seq`. The next
  appended record therefore continues above the removed history instead of
  restarting at 1.
- A restore changes the log id before the restore record and later records,
  while restored records keep their stored log ids. The restore record consumes
  the next sequence under the new log id.
- Gaps in the sequence keys come only from retention deletion, including
  expired expunge marker parts. Expunge rewrites records and removes none, so
  it creates no sequence gaps. Failed operations create no gap because their
  sequence is never assigned.

### Wall time, guard time and cleanup eligibility

Every record stores three time values and a log id:

- Fields 1 and 2 are real server wall time from `CLOCK_REALTIME`, read on the
  writer when the record is built. They are never request timestamps.
- Fields 20 and 21 are `guard_sec` and `guard_nsec`, the writer's retention
  guard at record creation.
- Field 18 is the current random 16-byte log id.

Cleanup-only guard state lives in `0x00prune` with `guard_sec`, `guard_nsec`,
cleanup cursor, cumulative removed counts and bytes, the last-64 removed-range
list, `ranges_evicted`, and the reserved HMAC chain anchor.

Rules:

- A new log sets the guard from wall time and persists it. Restart loads the
  persisted guard, not the newest record time.
- While running, the guard never moves backward and advances between 1 and 24
  times monotonic elapsed time: 1 second per second, plus bounded catch-up of
  up to 23 extra seconds per second only while `guard < wall`. Backward wall
  steps do not lower or accelerate it. A wall/guard gap over 300 seconds is
  logged.
- A persistent forward wall step catches up in bounded running time. One jump
  cannot move the cutoff far, and cleanup remains bounded per transaction.
- A record is eligible only when both
  `record.wall + retention <= guard` and
  `record.guard + retention <= guard`. Removal is therefore late or on time,
  never early because of guard catch-up.
- Cleanup scans oldest-first with a persisted cursor. It skips future-stamped
  or not-yet-old records, including records after a future-stamped record,
  advances, and wraps after a bounded count per pass. Future records do not
  block later records and are revisited until both of their times are old.

### Gaps, bounded history and validator conclusions

`0x00prune` keeps at most 64 removed `[first_seq, last_seq]` ranges in sequence
order plus an exact cumulative removed count and byte total.

- If a removed range is adjacent to a listed range and extends it, extend that
  range in place instead of adding an entry. Ranges stay disjoint and
  non-adjacent, so sequential 256-record cleanup steps coalesce into one range.
- When adding a non-adjacent range overflows 64 entries, the oldest listed range
  is evicted and `ranges_evicted` increments. Cumulative counts remain exact.
- Future-stamped records that remain and expunge markers that are kept are
  present records, not gaps; their eventual retention removal can create
  non-contiguous ranges. The overflow rule handles that without unbounded
  metadata.
- A validator classifies missing sequences covered by the listed ranges as
  authorized retention deletion. It also requires `removed_records` to equal
  `(next_seq - 1)` minus present logical sequence count, forbids listed ranges
  from containing present sequences, requires filter and state on closed blocks
  that still have records and forbids them on empty closed blocks, and for
  `dirty` closed blocks checks stored filter bits are a superset of remaining
  record bits and stored min/max contains remaining record min/max (non-dirty
  blocks require exact filter and min/max match).
- When `ranges_evicted == 0`, any other missing sequence below
  `0x00state.next_seq` is damage and validation fails.
- When `ranges_evicted > 0`, missing sequences outside the listed ranges cannot
  be proven retention deletion or damage. Validation reports them as
  `UnverifiedGap` warnings with their sequence ranges and does not fail on them;
  structural, CBOR, reference, filter, marker and state checks still fail.
- `idctl audit status` reports `ranges_evicted`, the prune floor and the last
  prune summary so operators can see that range history overflowed.

## Record format

Values are versioned CBOR maps matching the document stores (`engine/cbor.zig`).
Limits come from `proto/validate.zig` (id 200, edge type 64) and
`config.validClientName` (64). Operation codes are fixed and stable.

| Field | Key | Content |
|---|---|---|
| version, wall time | 0, 1, 2 | uint 1; real server Unix seconds and nanoseconds |
| operation | 3 | 1 set_password, 2 set_totp, 3 remove_credential, 4 add_edge, 5 remove_edge, 6 delete_identity, 7 delete_group, 8 create_identity, 9 create_group, 10 expunge marker, 11 restore |
| client, transport, peer | 4, 5, 6, 7 | name text 1..64 (absent on restore); 1 Unix / 2 TLS; Unix peer uid; TLS peer bytes (family, port, address) |
| ids | 8, 9, 10, 11 | target `id`, edge `from`, `edge_type`, `to`; ids 1..200, edge type 1..64; no display or group names, description, email, handle, attributes, edge data or secrets |
| credential | 12, 13 | removed kind 0..3 and bitmask (password, TOTP, WebAuthn, Argon2id); no hash, SCRAM material, TOTP secret, code or key byte |
| cascade | 14, 15, 16 | `edges` array of `[from, edge_type, to]`, `part` u16, `more` bool; delete records only |
| redaction, log id | 17, 18 | empty-text id count after expunge; bytes(16) random per log generation, changed by restore |
| type, guard time | 19, 20, 21 | identity/group type 0..2 for creates; retention guard seconds and nanoseconds at creation |
| expunge | 22..25 | unique `marker_id` bytes(16), `records_changed`, `fields_redacted`, `proofs` array (1..32 entries of `[seq uint, part uint, bytes(32) SHA-256 digest]`; omitted on summary marker) |
| restore, chain | 26, 27..29 | field 26 two-element array `[manifest SHA-256 bytes(32), restore id bytes(16)]` (SHA-256 of exact `manifest` file bytes; restore op only); `chain_anchor`, `prev_mac`, `mac` reserved |

- `post_body_digest` is SHA-256 over the exact stored CBOR value bytes of the
  redacted record at `(seq, part)` after redaction. Markers are single records
  with key part `0`, no field `part`/`more`/`edges` (`14..16`), no id fields and
  no `redaction_count`; they carry `client`, `transport = unix` and `peer_uid`
  from the requesting client (and standard `log_id`, wall and guard times).
  A proof marker has `1..32` proofs, `records_changed == len(proofs)` and
  `fields_redacted >= records_changed` (`fields_redacted` counts id fields newly
  emptied by this job in those proven records). The final summary marker omits
  field 25, stores the job's receipt id in field 22 (`marker_id`) and the job
  totals in `records_changed` and `fields_redacted`.

### Record sizes and HMAC

- The maximum delete part with 7 edges and maximal fields is under 3.7 KiB.
  `RECORD_MAX_BYTES` is 4096, so a part holds at most 7 edges and the maximum
  16384-edge delete needs at most 2341 parts (147 parts at default 1024).
- Measured typical values are 68 to 77 bytes, average 76.8, with an 11-byte
  key. A 32-proof marker is about 1.6 KiB and fits well under 4096 bytes.
- A later HMAC version uses fields 27..29, MACs canonical bytes for all
  operations and markers, and anchors a version 2 chain at a signed
  `chain_anchor` in `0x00prune`. Version 1 records stay unchanged, and version 1
  markers carry proofs and random marker ids without MAC fields.
- In version 1 a verifier accepts a redacted record only when an expunge marker
  names its sequence and part and carries a matching post-redaction body digest;
  step 4 validates marker/proof structure and digests without MAC authentication
  (MACs belong to the later chain milestone).

### Delete, create and delete budget

`IdentityStore.removeIn` removes edges (`EdgeStore.removeAllEdgesIn`), all four
credential rows (`CredentialStore.removeAllIn`), the document and indexes in
one batch. `removeKeysMax` is `5 + KEYS_MAX + 2 * edges_max`: 32777 maximum and
2057 at default 1024. `GroupStore.removeIn` removes edges, document and indexes
without credentials; base 32771 and 2051. `delete_identity` removes credentials;
`delete_group` does not.

Rules:

- Delete records carry deleted id, credential bitmask and removed memberships by
  ids and types, never edge data or secrets.
- The delete store call collects removed edge endpoints and the credential
  bitmask while it deletes keys in the child, so the pending multi-part record
  is built before child commit without a later scan.
- Delete records are multi-part, share one sequence and use 7 edges per part:
  2341 parts at 16384 edges, 147 at default 1024. A reader reassembles parts
  until `more` is false.
- `Op.keysMax` adds audit keys to store keys. Closing a block writes two keys,
  `0x10` filter and `0x11` block state. With Bloom filters:
  `delete_identity` 32777 + 2341 + 2 = 35120 maximum and 2057 + 147 + 2 = 2206
  default; `delete_group` 32771 + 2341 + 2 = 35114 and 2051 + 147 + 2 = 2200;
  `create_identity` 5 + 1 + 2 = 8; `create_group` 3 + 1 + 2 = 6. Other recorded
  operations add one record key and at most two closed-block key reservations.
  The 2 in these sums is the worst-case closed-block reservation; the
  `0x00state` key is reserved once per group.
- The maximum operation runs alone and stays below LMDB's roughly 111000
  dirty-entry `TxnFull` point. Default deletes fit the 16384 dirty-key budget.

## Reading, permission and lookup

### Audit query protocol

Tag `0x51 audit_query` request:

- `u8 kind`: status, all, by id, by client, time range
- `str value`
- `u64 start_sec`, `u64 end_sec`
- cursor: `u64 after_block`, `u64 after_seq`, `u16 after_part`, `u8 cursor_phase`
- `u16 limit`

Response `0x88 audit_page_result`:

- sequence and part, record values, next cursor and phase, `more`
- `scanned`, `matched`, `filters_probed`
- status fields for kind=status: oldest/newest sequence and time, record count,
  audit bytes, prune floor, `ranges_evicted`, retention, file size and free
  filesystem space

Hard limits per request:

- page encoding: at most 16 records and 32 KiB encoded;
- decoded records: at most 16 per page;
- closed-block Bloom filters probed: at most 16;
- closed-block time state reads for a time range: at most 256;
- separate removed closed-block holes skipped per request: at most 256
  (`AUDIT_BLOCK_SKIPS_MAX`); each hole jumps in one record seek to the next present block.

A request that reaches the decoded-record, filter-probe, block-state-read or
removed-block skip limit commits the page and returns `more = true` with an advanced
cursor. The
cursor identifies the next unprobed block, the next block state to read, the next
unvisited block after a skip budget, or the
next record inside an accepted block, so the next request neither revisits a
filter or state nor skips a present block. `filters_probed` lets tests and operators
verify the cap. Higher limits stall workers in proportion to decoded records,
cold filter reads or block state reads and are rejected.

The concrete wire layouts, kind values (1 status, 2 all, 3 by id, 4 by client, 5
time range), cursor phases (`start` 0, `block_meta` 1, `block_records` 2,
`open_records` 3, `scan` 4, `end` 5), status optional/not-available tags and
named limit constants (`AUDIT_PAGE_RECORDS_MAX` 16, `AUDIT_PAGE_BYTES_MAX` 32768,
`AUDIT_SCAN_DECODED_MAX` 16, `AUDIT_FILTER_PROBES_MAX` 16,
`AUDIT_BLOCK_STATES_MAX` 256, `AUDIT_BLOCK_SKIPS_MAX` 256) are specified in
`doc/PROTOCOL.md` ("Audit queries").
Wire request `limit` is 1..16 for non-status kinds and above 16 is rejected rather
than clamped. Items are stored record parts `(sequence, part, value)`; multi-part
records may span pages and cursors name the next unvisited position. `open_records`
explicitly continues direct scanning of a previously open block even after it
closes, so a later filter or state transition never skips the rest of that block.
Each page runs in one fresh snapshot that is reset before the request returns.

Status encodings and definitions (full field order in `doc/PROTOCOL.md`):

- `prune_floor` is the highest sequence `L` such that every sequence `1..L` is in
  the listed removed ranges of `0x00prune` (0 when sequence 1 is not in the first
  listed range), computed from stored prune ranges rather than the cleanup cursor.
  `ranges_evicted`, listed `removed_ranges`, the stored guard/cursor fields and
  cumulative `removed_records` (logical sequences) and `removed_bytes` (removed key
  and value bytes) come directly from `0x00prune` in the status snapshot.
- `record_count` is `next_seq - 1 - prune.removed_records`. `audit_bytes` is the space
  the `audit` namespace occupies in the status request's own read transaction:
  LMDB `mdb_stat` (`Database.stat`) gives
  `(branch_pages + leaf_pages + overflow_pages) * page_size` in constant time.
  It counts allocated namespace pages, not key and value bytes; it needs no
  startup sum, never scans the log and is consistent with the status snapshot.
  Oldest and newest sequence and wall time come from bounded seeks of the first
  and last present records in the status read snapshot.
- Retention has a tagged encoding (`1` days plus u64, `2` forever in the daemon; `0`
  not available reserved for absent configuration). File size, filesystem
  byte/percent fields and warning threshold are reported by the daemon from
  writer-published atomics (free and available bytes clamped non-negative, percents
  0..100, threshold `max(1 GiB, 10% of data.mdb file size)`) and warning state is
  `1` (normal) or `2` (below threshold). The writer reads `statvfs` and `data.mdb`
  size at startup and on a 60 s timer on FreeBSD (the target whose `Statvfs` layout
  is defined here); on other targets no disk snapshot is published so file and
  filesystem fields, threshold and warning state use their `not_available` tags
  while `retention` is still reported. Workers never call the filesystem.

Cleanup interacts with queries without changing cursor layouts. A closed block
whose filter or block state is missing and has no present records is a removed
block. `by_id` and time-bounded queries resolve a missing filter or block state
with one record seek from the block's first sequence to the next present record:
if that record belongs to a later block (or none exists), the block was removed
and the query jumps directly to that next present block (or the open block), so
one long removed area costs one seek per hole rather than one per block. At most
256 separate removed holes are skipped per request (`AUDIT_BLOCK_SKIPS_MAX`), with
`more = true` cursor at the next unvisited block when the hole budget is hit.
Present-record lookup decides listed and unlisted removed blocks alike. A closed
block that still has present records
with a missing filter or block state still fails `AuditFilterMissing` or
`AuditBlockStateMissing`. Cleanup never changes `next_seq`, so cursor snapshot
validation is unchanged; a cursor pointing at removed records continues at the
next present record, and each page's single read snapshot stays consistent when
cleanup commits inside a block or between pages.

### Permission

- `[client.<name>] audit_read = true` grants read permission; default false.
- It follows `backup = true` without a uid requirement.
- Unix and mutually authenticated TLS clients may hold it. Reads are pure
  database reads with no local path.
- Reject non-boolean values in `[client.*]` validation.
- Workers check the per-client bit before opening a read transaction; refusal
  is `invalid_request` with `AuditForbidden`. The bit is stored in a fixed array
  of atomic u8 slots shared by workers, so checking it takes no lock.
- SIGHUP reloads `audit_read` and `audit_expunge` booleans by matching startup
  client names on a dedicated event-port-woken background thread. It opens the
  startup config path with `O_NONBLOCK`, requires a regular file after `fstat`,
  parses and validates the whole file (so `audit_expunge = true` without `uid`
  fails reload), and publishes per-client atomic stores only after every startup
  client name matched uniquely. A failure keeps all previous bits for both
  permissions and applies to already open Unix and TLS connections without
  dropping them. `uid`, `cert_uri` and client indices never reload. These two
  audit booleans are the non-TLS exceptions to the TLS-only SIGHUP rule and are
  documented in `doc/PROTOCOL.md` and `doc/ARCHITECTURE.md`. A successful reload
  logs `audit_read permissions reloaded`.
- `audit_expunge` permission and refusals are specified in "Expunge of a person's
  data" below: default false, requires `uid`, Unix only, and TLS always gets
  `AuditExpungeForbidden`.

### Block Bloom filters

- One filter key per closed block of 4096 sequence records in `audit_meta`:
  `0x10 || be64(block)`.
- Value is 16384 bytes: 131072 bits, 8 FNV/double hashes.
- Filters cover every id named by any recorded operation, including
  create_identity and create_group ids.
- The open block, at most 4095 records, is scanned directly. The writer keeps
  its filter accumulator in memory and rebuilds it from the stored open block
  at startup.
- Filters have no false negatives. A delete naming many endpoints may saturate
  its block filter; that only sends lookups to scan that block.
- Query requests probe at most 16 filters each as specified above.
- Expunge and cleanup rebuild changed-block filters or delete them, so a filter
  cannot reveal a guessed id after rebuild. Filter cleanup cadence is defined in
  the retention section.

Each closed block also has a block state key `0x11 || be64(block)` with the
minimum and maximum wall time of its records. Time-range lookups read block
state, skip closed blocks whose time range does not intersect the query, and
scan only intersecting blocks plus the open block. Requests read at most 256
block states each. Block state is exact across wall-clock steps because it is
derived from the stored records, not from sampled time.

The rejected per-id index alternative (`0x02 || id || 0x00 || be64(seq)`) gives
faster sparse lookup but measured lower write throughput, about 60 extra bytes
per record and a larger delete budget, so block Bloom filters are recommended.

### Client queries

- A query by client has no id filter, so the server must decode records. At limit 16
  a 10M-record log takes 625,001 requests (625,000 full pages plus one final empty
  `more = false` page). Direct `kind = by_client` measured 49.34 s on an idle server
  (`errors=0`, load 4.76 before the run).
- `idctl audit --client` uses closed-block time state to skip blocks outside a
  given time range, then reads `kind = all` export pages at 16 records/32 KiB
  and filters the client name locally. With no time range, 10M records require
  625,000 export pages; full-export time is reported in "Step 2 read
  measurements" below. Time-bounded `kind = all` uses block state and also obeys
  the 16-decoded-part budget per request, so selective time ranges can return
  fewer than 16 records on a page while still making progress and advancing the
  cursor.
- Long scans on workers pin old LMDB pages. Page and scan limits reset the
  existing read transaction before each page and each popped write completion.
- Get p99 under export and sparse filtered scan is an acceptance measurement in
  the read path implementation step; results are in "Step 2 read measurements"
  below and `doc/BENCHMARKS.md`.

## Retention, cleanup, filters and disk space

### `[audit] retention_days`

- Value is a decimal integer in `1..36500` days, default `365`, or lowercase
  `forever`.
- Invalid values, including 0, negative, unknown words and out-of-range
  numbers, fail startup with the config parser's line and key diagnostic.
- Settable only at startup. Shortening makes aged records eligible on the next
  check; lengthening cannot restore removed records.
- There is no size cap that removes younger records.

### Cleanup cadence

Cleanup runs only on the writer as two independent retention schedules: a record sweep
schedule and a block scan schedule. A running expunge job adds a third schedule on the
same writer, and an in-progress open-block accumulator rebuild adds a fourth read-only
schedule with the same turn rules. Guard persistence and disk checks run on their own
writer timers as before.

- Independent schedules: the two retention schedules have their own next due times
  (`next_record_cleanup_mono_ns` and `next_block_scan_mono_ns`), own write-transaction
  budgets and own 60 s idle timers. Each sets its 60 s idle timer as soon as its own
  work finishes (record sweep ended, or block scan wrapped once) without waiting
  for the other schedule. Both start due at startup. The expunge schedule has its own
  due time `next_expunge_mono_ns` and runs only while a job is active (`maxInt(u64)`
  when no job runs, so an idle expunge schedule has no timer and never wakes the
  writer). The open-rebuild schedule has its own due time `next_open_rebuild_mono_ns`:
  set to current monotonic time by a committed open-block cleanup removal that starts
  `open_rebuild`, kept at `now` between active chunk turns (0 s delay), set to
  `now + 1 s` on a rebuild read/decode error (own 1 s backoff only), and reset to
  `maxInt(u64)` once the exact open accumulator is installed, on block close or while
  no open rebuild is active. Open rebuild steps are read-only and commit no write
  transactions, so open rebuild has no write budget. The writer's single cleanup
  deadline `next_cleanup_mono_ns` is always the minimum of all four due times
  (`syncCleanupMinDue`), and the condition-variable relative timer parks until the
  earliest of cleanup due, guard persist due and disk check due, waking on submit or
  stop signals. No polling thread or sleep loop is used.
- Turn selection and queued writes: each writer loop turn drains and serves queued writes
  first, then runs at most one maintenance unit, and only from a schedule whose own due
  time has passed. When neither expunge nor open rebuild is due the two retention
  schedules alternate on successive turns via `next_record_turn`; otherwise all due
  schedules among record, block, expunge and open rebuild take cyclic round-robin turns
  (`maint_rr` modulo 4) among due schedules only. A schedule is never run while its due
  time is in the future (so its 1 s budget pause and 60 s idle timer cannot be bypassed
  by work in another schedule). Open rebuild never writes `next_record_cleanup_mono_ns`,
  so record cleanup's 1 s budget pause, failure/retry pause and 60 s idle timer are never
  shortened. Each open-rebuild step gets its own decode budget of at most 1,024 records
  independently of `selectCleanupBatch`, so open rebuild always makes progress even when
  a record selection uses all 1,024 examine decodes. No schedule waits for another's
  backlog.
- Bounds and write-load limit: an eligible record is removed at most 60 seconds after it
  becomes eligible, plus the eligible records in front of it and the rest of a sweep that
  is already running. A due block is selected at most 60 seconds after it becomes
  due, plus one scan pass with due blocks in front of it, then rebuilds in bounded
  1,024-record chunks at one chunk per block-schedule turn. Neither depends on the backlog
  of the other schedules. Each retention schedule pauses for 1 second after 16 write
  transactions (counting failed rebuild attempts in the block schedule), capping write
  load at 16 record transactions and 16 rebuild transactions per second. Expunge pauses
  its own schedule for 1 second after 16 write transactions committed by expunge steps
  (steps that only read commit no write transaction and do not count). Every pause
  belongs to that schedule alone and never delays another schedule. `forever` runs no
  record sweep and still runs block scan and expunge schedules.
- Record sweep start and cursor: an idle record sweep starts at the oldest present record
  (sequence seek from sequence 1, so removed prefixes cost nothing). Startup always
  resets the in-memory sweep cursor to 0 so a stored mid-log cursor never delays front
  records after restart. Persisted `0x00prune.cursor_seq` is used only for skipped-area
  continuation and for record passes stopped at their budget (resuming immediately or
  after that record pass's 1 s pause, never after the 60 s idle delay); it wraps to 0
  when a record sweep ends. A sweep with no eligible work does not run one transaction
  per write; it ends and waits 60 s on the record schedule's timer.
- Stored guard time is monotonic once loaded, and records store the writer guard
  when built, so record `guard_sec` never decreases in sequence order within a
  process run or across clean restarts. Only an unclean stop can make later records
  carry a lower guard than a small group just before the stop: stored prune guard
  persists at most every 60 s of monotonic elapsed and guard advances at most 24x
  monotonic elapsed, so that unclean regression step is bounded by `24 * 60 = 1,440`
  guard seconds in the worst case (about 60 guard seconds at normal 1x advance).
- A sweep in sequence order ends at the first record whose guard time is still
  inside retention (`record.guard + retention > guard`): later records normally
  have guard times at least as new and are young too. After an unclean stop this
  boundary can delay a record with a regressed guard behind the boundary by up to
  the unclean step size above, never remove one early: every removed record still
  satisfies both `record.wall + retention <= guard` and `record.guard + retention
  <= guard` at removal time.
- A record with an old guard time (`record.guard + retention <= guard`) whose wall
  time is not yet old (`record.wall + retention > guard`, including future wall
  timestamps after a backward wall step) does not end the sweep: skip it and
  continue scanning behind it.
- Long skipped areas do not wait 60 s per window. Steps examine at most 1,024
  logical records and return to the writer loop with 0 s delay inside the pass
  examine budget (at most 65,536 examined logical records per pass). The record
  pass also pauses for 1 second once its examine budget or its 16-transaction
  budget is exhausted, resuming from its cursor until the sweep ends. Neither
  budget counter nor 1 s pause is shared with the block scan schedule.
- A record pass runs at most 16 bounded transactions of at most 256 removed records
  or 64 KiB removed each. Multi-part logical records share wall and guard time across
  parts and are removed whole: `removed_records` counts logical sequences and
  `removed_bytes` counts removed key and value bytes. A single logical record above
  64 KiB is removed whole and alone in one transaction (the write path likewise
  commits whole multi-part deletes in one group). One maintenance unit runs per
  writer loop turn, never back to back without serving queued writes.
- Record totals and summary line: each cleanup transaction deletes only eligible
  records, updates lookup state and `0x00prune`. Record pass counters and pass totals
  belong only to the record schedule. A pass that removes records logs one summary
  info line with its totals before record pass counters are reset on every reset path
  (sweep end, record pass budget stop, or failure after earlier record commits in the
  pass). Rebuild transactions never increment, reset or log those record totals.

### Filter cleanup and time limit

Deleting records leaves their ids inside the block filter until it is rebuilt.
The rule is:

- When a closed block's filter is created, create its block state at
  `0x11 || be64(block)` with `last_rebuild` set to the current guard time and
  minimum and maximum wall time across the block's records.
- When the last record in a closed block is removed, delete the filter key and
  its block state in the same transaction. No rescan is needed.
- When some records are removed from a closed block and some remain, mark the
  block dirty in `0x11 || be64(block)` with its last rebuild guard time. The
  block remains internally correct, with only extra false positives for removed
  ids.
- A dirty block becomes due when 24 guard hours have elapsed since its last
  rebuild. It is rebuilt on the block scan schedule from its remaining records
  in bounded chunks of at most 1,024 decoded records per block-schedule step
  (`FILTER_REBUILD_STEP_MAX`). Partial chunks commit no write transaction and
  leave the old filter and min/max untouched as a superset (`dirty = true`);
  the chunk reaching the end of the block commits the exact filter and min/max
  with `dirty = false` and `last_rebuild = guard` in one write transaction, or
  deletes both keys when no records remain. Partial build state is in memory
  only; restart discards it and the next scan starts the block from its start.
  A partial build restarts from the block start if block content changed
  mid-build (expunge rewrite or cleanup removal generation mismatch) and is
  discarded before its final write if `0x11` is no longer dirty. A due block
  is selected within 60 s plus one scan pass with due blocks in front, and then
  advances one chunk per block-schedule turn with 0 s delay between chunk
  turns and at most 16 rebuild commits per second. Neither depends on the
  record sweep's backlog.
- Removing more records from a dirty block before it is due does not rescan it;
  the existing due time applies. This bounds each partially cleaned block to at
  most one rescan per day and bounds how long a removed id remains testable in
  the filter to 24 hours plus the block schedule delay above.
- To find due dirty blocks, the block scan schedule visits only blocks that
  still exist by scanning existing `0x11` block state keys in steps of at most
  256 states per block-schedule turn with 0 s delay between clean scan steps
  until the scan wraps once, then waits 60 s on the block schedule's own idle
  timer. Removed blocks have no state key and cost zero work. A resume key
  remembers the exact last consumed key of the current block scan pass so
  bad-length keys are skipped past without resetting the scan to 0 and keys
  removed between steps do not repeat or rewind the scan. Bad-length keys and
  undecodable values are logged (with block number where known), counted once
  each per block scan pass as cleanup failures and do not stop the scan; a
  scan-level read error finishes the block scan pass to its own 60 s timer so
  every pass reaches rest and starts fresh after its own 60 s wait.
- Rebuild budget and failures: rebuild write attempts have their own budget of
  at most 16 per block pass, followed by a 1 s pause of the block schedule only.
  A failed rebuild commit counts as one write attempt in that budget and the
  scan continues behind the failed block (via the resume key), so one bad block
  never hides the blocks after it. Failed rebuilds increment `cleanup_failures`
  for every failure, while rebuild failure warning lines are rate-limited to at
  most one line per 16 attempts, reporting the number of failures in that
  window plus `last_block` and `last_error` of the last failure in the window.
- The open block has no stored filter; if cleanup removes from it, the removal
  transaction marks the in-memory accumulator dirty and starts an incremental
  open-accumulator rebuild on its own schedule (`runOpenRebuildStep`, due time
  `next_open_rebuild_mono_ns`). Each open-rebuild step decodes at most 1,024
  records in a read-only pass and writes nothing to LMDB; `runRecordCleanupStep`
  itself does not run open rebuild chunks and never touches open rebuild's
  timer. Until `open_rebuild` catches up to `next_seq` the old accumulator stays
  in place as a superset; then the exact filter, logical count and min/max are
  installed in memory atomically on the writer thread and the open-rebuild timer
  returns to `maxInt(u64)`. If the open block closes before the rebuild catches
  up, the close writes the superset filter with `0x11` `dirty = true`, bounding
  min/max and `last_rebuild = 0` (immediately due for bounded block-scan rebuild),
  or no keys if no records remain, and cancels the pending `open_rebuild` and its
  timer.
- Delete block state with its filter when the block has no records.

### Prune control, expunge marker retention and status

- `0x00prune` is cumulative metadata, not an append-only event record. No
  per-batch prune records exist.
- Expunge marker parts are retained while any record they prove remains: an
  eligible proof marker checks up to 32 `(seq, part)` keys (its proofs cap) in
  the sweep read transaction and skips removal if any is present. A kept marker
  never ends the sweep and never blocks eligible records behind it. A marker
  kept for records pruned in the same sweep batch can be removed on a later pass
  once none of its proven records remains. Summary markers carry no proofs and
  follow normal retention immediately. After all proven records are gone,
  normal retention applies to proof marker parts; `0x00prune`, `0x00explast` and
  the external ledger keep proof/receipt metadata longer.
- `idctl audit status` reports record count, audit bytes, oldest and newest
  sequence and time, prune floor, `ranges_evicted`, log id, `next_seq`, and the
  last prune summary.
- `idctl audit status` also reports `data.mdb` file size, filesystem total,
  free and available bytes and percent, the warning threshold and its state.
  Free space is read from the filesystem containing the database directory.
- `idctl audit status` also reports expunge job state and progress without ever
  showing the target id: `expunge_running`, `expunge_blocked` and
  `expunge_blocked_seq`, `expunge_cursor_seq`, `expunge_filters_probed`,
  `expunge_examined`, `expunge_records_changed` (rewritten parts),
  `expunge_fields_redacted`, `expunge_steps`, `expunge_write_txns`,
  `expunge_blocks_skipped` (negative-filter closed-block skips),
  `expunge_failures`, `expunge_last_error`, and last-finished `expunge_last_*`
  fields from `0x00explast` (`expunge_last_receipt_id`, record and field totals,
  finish wall time, `expunge_last_filters_probed`, `expunge_last_steps`,
  `expunge_last_blocks_skipped`). While a job runs the live running fields come
  from writer-published atomics; last-finished fields come from `0x00explast` in
  the same status snapshot and survive pruning of the summary marker.

### Sizing guidance, warnings and a full disk

`map_size` does not limit disk use. The log shares `data.mdb` with identities,
groups, credentials and edges, so a full filesystem fails writes that need new
pages, including password changes. With `forever` this is only a capacity
question, and the log also increases backup size and backup and restore time.

Sizing guidance:

- Estimate live audit bytes from the measured bytes per recorded change in the
  final measurements section (about 105 bytes with Bloom filters). Multiply by
  projected changes over the retention window and add non-audit database bytes
  and LMDB free pages.
- Keep room for one full copy of `data.mdb` for backups, compacting copies and
  restore staging as guidance, not as the warning threshold. A hot backup or
  compacting copy writes a full extra copy; offline restore stages a full
  backup copy before renaming; normal growth and cleanup also need copy-on-write
  pages.
- Backups stored on another filesystem need space for a full copy there. A
  restore target needs the backup data file size free in addition to the old
  `data.mdb`, plus room for the preserved hard link.
- `forever` requires capacity planning for projected growth or periodic exports
  to other storage; the database does not impose a size cap.
- Sustained write rate and cleanup rate balance: retention removes at most 4,096 logical
  records per busy pass (16 transactions of at most 256) and sleeps 1 s between busy passes,
  which measured 3,924.77 logical records/s sustained mean over 45 s windows on a 10M-record
  log. About 3,900 logical records/s of sustained recorded writes is the level cleanup can
  match long-term without growing an aged backlog; write rates above that accumulate an aged
  backlog while old records are being cleaned. Measured sizing details are in "Retention,
  cleanup and baseline measurements".

Warning and full-disk behavior:

- The warning threshold is `max(1 GiB, 10% of the data.mdb file size)`, using
  available filesystem bytes from statvfs. The writer logs when free space
  crosses below the threshold and then at most once an hour while below it. The
  warning includes file size, available and free bytes, and threshold. The
  threshold state resets when free space rises above the threshold.
- All writes, deletes, cleanup steps, expunge rewrites and filter rebuilds are
  copy-on-write and need free pages and filesystem space to commit. Cleanup
  cannot be relied on to reclaim a completely full disk and may itself fail.
  Once free space is exhausted the operator must free space outside the
  database or enlarge the filesystem before writes can succeed.
- Read-only status, lookup and export may still work when writes fail.

## Expunge of a person's data

### Permission, wire request, CLI and refusal

- Expunge requires `[client.<name>] audit_expunge = true` (default `false`) with
  `uid` in the same section. Non-boolean values fail startup config parsing with
  line diagnostic `audit_expunge must be true or false`; `audit_expunge = true`
  without `uid` fails validation with `AuditExpungeRequiresUid` (diagnostic
  `audit_expunge = true requires uid`). SIGHUP reloads `audit_expunge` with
  `audit_read` under the all-or-nothing validation rules above.
- It is Unix-socket only. Worker check order: transport first, permission bit
  second, payload decode third, `validate.id` target check fourth. A TLS
  connection always answers `invalid_request` message `AuditExpungeForbidden`
  (even with permission true); a Unix client without the permission answers the
  same error before payload decoding or any transaction. `idctl` itself
  connects over Unix sockets.
- Wire request is tag `0x52 audit_expunge` with payload one `str target`. Answer
  is `ok` with `str` of 32 lowercase hex characters encoding the random 16-byte
  receipt id. Malformed payloads answer `invalid_request` `UnexpectedEof` or
  `TrailingBytes`; invalid target strings answer `Empty`, `TooLong`,
  `InvalidUtf8` or `ContainsNul`.
- `idctl audit expunge <id>` requires retyping the id at a prompt
  (`Retype id to expunge: ` on a TTY; one line from stdin when piped). Blank or
  mismatched confirmation exits 1 without sending the request. On acceptance it
  prints `{"receipt_id":"<32 hex>"}` and exits. The answer is the writer's
  immediate completion for job creation; nothing holds the connection open
  while the job runs.
- Refusals and job creation are ONE writer transaction on the writer thread:
  the unrecorded writer op runs alone in `commitGroup` (never grouped with other
  ops) and its checks and job-key write execute in one child transaction of that
  top-level write transaction, never on a worker. Refusals:
  - `busy` (code 6) `AuditExpungeBusy` when another job runs (`0x00expunge`
    present or active in-memory job).
  - `invalid_request` `AuditExpungeEntityPresent: delete entity first` while a
    row with the id exists in `identities` or `groups`, including a row with
    `status = deleted` tombstone. Hard delete removes the row from `identities`
    so after hard delete this check passes. Named error tells the operator to
    delete the entity first; the target id is never in the message.
  - `invalid_request` `AuditExpungeHasEdges: remove edges first` while an edge
    in either direction names the id: at most one prefix seek (`iteratorFrom`)
    with `<target>\0` prefix on `edges` and on `edges_rev`, an existence check,
    never a table scan. NUL separator makes `<target>` exact so a strict prefix
    id such as `u:ab` is not matched by edges of `u:abc`. Named error tells the
    operator to remove edges first.
  - `invalid_request` `AuditExpungeInvalidTarget` for writer-side invalid id.
- Expunge is never automatic on delete. Keep the external ledger (below) to
  request expunge after delete and cleanup of edges.

### Redaction method

- Keep the event and replace every occurrence of the TARGET id in primary record
  id positions (subject `id`, `edge_from`, `edge_to`, every multi-part delete
  `edges[i].from`/`edges[i].to`, create subject id) with empty text. Only exact
  matches are replaced; other ids and endpoints containing the target as a
  substring stay unchanged. Valid ids are at least one byte, so empty marks
  redaction. `redaction_count` (field 17) is set to the total count of empty id
  strings in that record (accumulating if a second job redacts another id from
  the same record).
- Operation, wall time, guard time, client, transport, peer, edge type,
  credential kind/types, delete `part`/`more`/`kind_type`, log id and the other
  party remain. Records whose `op` is already `expunge_marker` are never
  redacted. A record is decoded and re-encoded with canonical ascending CBOR
  keys and must pass codec `validateDecoded` (`redaction_count` present iff at
  least one empty id field and equal to the exact empty id field count).
- Redacted records carry no job or expunge id, only the redaction count and
  empty placeholders. `idMatches` (`by_id` lookup) never matches an empty
  placeholder because target ids are non-empty.
- Changed-block Bloom filters are rebuilt from remaining records because a
  filter still reveals a guessed id; filters for other ids remain. Bloom helpers
  skip zero-length ids so redacted fields add no filter bits.
- Removing whole records loses other people's history and makes multi-part
  records ambiguous; per-subject encryption leaves ciphertext, needs key
  storage and destruction, and still needs lookup cleanup.

### Durable job execution and admission

- The job lives under `audit_meta` key `0x00expunge` as a versioned CBOR map with
  fixed ascending keys `0..20`: version (1), `target` text (1..200), `client`
  text, `peer_uid`, `receipt_id` bytes(16), `pos_seq` (>=1), `pos_part` (u16),
  `block_started`, `block_changed`, `filters_probed`, `examined`,
  `records_changed`, `fields_redacted`, `markers_written`, `steps`,
  `write_txns`, `failures`, `blocked`, `blocked_seq` (nonzero iff `blocked`),
  `last_error` (0 none, 1 decode, 2 write, 3 meta/other), and `blocks_skipped`
  (closed blocks skipped on negative filter). Max encoded size 1 KiB.
  `0x00expunge` is the ONLY persistent key holding the target id while running,
  is visible in reads only while running, and is deleted by the summary-writing
  transaction. `initAuditState` loads it synchronously in writer `init` before
  `listen` and worker start, so refusal and busy rules apply before the first
  request after a restart and a restart resumes the job on its first maintenance
  turns. Persisted cursor sanity: `1 <= pos_seq <= next_seq`.
- One job runs at a time. The writer maintains `expunge_job` in memory, updated
  after commit on write steps and immediately on read-only steps, and publishes
  live progress in `published_expunge` atomics read by status.
- Bounded step limits, whichever comes first: at most 1,024 record parts
  examined, 16 closed-block `0x10` filter lookups/probes (missing-filter probes
  count too), 256 record parts rewritten, or 64 KiB of rewritten key+value bytes
  (checked with a conservative per-record reserve before each record so the
  cap is never exceeded). A step does at most one unit per writer turn after
  `processTaken` served queued writes; never back to back without returning to
  the writer loop and checking queued writes. Injected clock drives retries and
  pauses in tests with no real-time sleeps.
- Third schedule: `next_expunge_mono_ns` due time and its own write transaction
  counter (16 committed expunge write transactions then 1 s pause of expunge
  only). Read-only steps commit no write transaction, do not count toward the 16
  write transactions limit, do not update the stored `0x00expunge` key, and
  advance the in-memory cursor and live atomics immediately. After a crash or
  restart a job resumes from the last committed `0x00expunge` cursor; re-scanning
  a read-only range is idempotent because already-committed redactions no longer
  match the target and negative filters stay negative. Write steps persist
  cursor and counters in the same write batch as their rewrites and markers, so
  committed steps resume at an exact step boundary.
- A job starts at cursor `(pos_seq=1, pos_part=0)`, `block_started=false`,
  `block_changed=false`. For each block containing `pos_seq` below `next_seq`:
  - Open block (`block == audit_open_block`): no stored filter; scan directly.
  - Closed block with `block_started == false`: read `0x10` filter (counting one
    probe). Negative filter (`bloomHas` false) skips the block (`blocks_skipped`
    increments, cursor jumps to next block first sequence, zero records
    examined). Missing filter on a block with no present records skips the block;
    missing filter on a block that still has present records fails the step with
    `ExpungeFilterMissing` (retry after 1 s). Positive filter sets
    `block_started = true` and scans.
  - Once `block_started == true` it stays true for that block until the block is
    finished, so neither a cleanup filter rebuild mid-block nor a block closing
    mid-job can cause the job to skip unscanned positions based on a changed
    filter. Scans use `iteratorFrom` from `(pos_seq, pos_part)` and advance the
    cursor past every examined part (`part + 1` within sequence, next keys via
    B-tree seek).
- While active, writes that name the target split into two groups:
  - `set_password` does not reach `apply` for the target: `handleSetPassword`
    looks the identity up in a worker read transaction before hashing and
    answers `.not_found` (`IdentityNotFound` when the row is absent,
    `IdentityDeleted` for a tombstone). A job starts only once the target row
    is absent from both `identities` and `groups` (tombstones refuse job
    creation), so `IdentityNotFound` is the normal answer. `verify_password`
    on the target answers `false` and never submits its internal
    `upgrade_scram` follow-up (which writer `apply` still guards defensively).
  - Every other target-naming write that reaches writer `apply`
    (`create_identity` and `create_group` whose resolved subject id is the
    target, `delete_identity`, `delete_group`, `add_edge` or `remove_edge`
    with `from` or `to` equal to the target, `set_handle`, `set_totp`,
    `verify_totp` and `remove_credential`) fails in `apply` with `error.Busy`
    (`OpError.Busy` -> wire `.busy`) and static detail `AuditExpungeBusy`
    inside the child transaction, before store lookup or mutation, which
    aborts and releases all audit reservations. No partial store write and
    no audit record happen and no sequence is consumed. `.no_record` paths
    such as removing a missing edge or deleting an absent id still answer
    `busy` if they name the target. An `audit_expunge` request while a job
    runs fails in job creation with `busy` `AuditExpungeBusy`.
  Writes not naming the target proceed normally and reads continue (they may
  see partial redaction).
- The job may finish only when its cursor has reached `next_seq` INSIDE the
  finishing transaction: `plan.finish_requested` requires cursor at or past the
  scanned `next_seq`, and phase 2 re-checks `job.pos_seq >= current next_seq`
  AFTER appending any proof markers of that step (proof marker appends bump
  `next_seq`, so appended markers are themselves scanned before finishing).
  Because the writer is single-threaded no record can be appended between
  planning and commit. Thus records appended during the job (including cascade
  records written by another entity's deletion or new writes in higher blocks)
  are always examined before the summary is written. The finishing write
  transaction appends the summary marker, writes `0x00explast` and deletes
  `0x00expunge` atomically, then clears the in-memory job and publishes
  `running = 0`. `next_seq` itself never decreases and expunge creates no prune
  gaps and never changes `removed_records`/`removed_bytes` (markers appended by
  expunge are present logical sequences; `0x00prune` unchanged until retention
  later removes records or markers).
- Note on cascade example vs edge refusal: decisions bar edges naming the target
  at job creation and target endpoints in `add_edge`/`remove_edge` while running,
  so a live cascade record naming target as an edge endpoint cannot normally be
  produced during a running job through admitted ops. The cursor/`next_seq` rule
  is still enforced unconditionally for every record below `next_seq` regardless
  of op shape (and is tested with an appended cascade-shaped record body).

### Filters during multi-step blocks and closing blocks

- Per-step decode bound: no maintenance step on the writer thread decodes more
  than 1,024 records (`EXPUNGE_EXAMINED_STEP_MAX`, `CLEANUP_EXAMINED_PER_STEP_MAX`
  and `FILTER_REBUILD_STEP_MAX` are all 1,024), regardless of parts per logical
  sequence. Expunge's planner already decodes every part it examines within its
  1,024-part budget, so it also builds the replacement filter and min/max during
  that same scan and decodes nothing extra in the write transaction. Cleanup
  block rebuild decodes at most 1,024 parts per chunk. Startup is the only
  caller of the whole-open-block `rebuildOpenBlockIn` scan.
- Closed positive blocks: in-memory `exp_build` starts at `blockFirstSeq(b)` on
  block entry (if the cursor is mid-block when the build starts, `pos_seq` is
  rewound to `blockFirstSeq(b)`; redaction is idempotent so records redacted in
  earlier steps are not rewritten or double counted). Each examined part adds
  its post-redaction ids and wall time to `build` (no decode for the redacted
  view). Intermediate steps leave `0x10` untouched as a superset and mark `0x11`
  `dirty = true` with min/max and `last_rebuild` unchanged, so a backup taken
  mid-block passes dirty superset checks while the filter keeps target bits
  until block finish. When the scan reaches the end of a closed block
  (`blockLastSeq(b) < read_next_seq`), the block is rebuilt in the same batch
  that applies that step's rewrites if `job.block_changed` is set OR the stored
  `0x11` block state exists with `dirty = true` (checked by one metadata read
  only at block end and only when `job.block_changed` is false; no extra record
  decodes). Rebuilding writes `build`'s exact filter and min/max with
  `dirty = false` and `last_rebuild =` current guard (bypassing the 24-hour
  rule), or deletes `0x10` and `0x11` if no records remain. A non-dirty clean
  false-positive block (`job.block_changed` false and `0x11` not dirty) stays
  untouched (`dirty` preserved as found). Checking `0x11` `dirty` at finish
  ensures blocks that closed from a dirty superset or were dirtied by cleanup
  end exact even when the re-scan finds no additional target rewrites.
- Open block and change flag lifecycle: `job.block_changed` (persisted in
  `0x00expunge` on every write commit) is the record that open-block changes
  still need an exact accumulator install or exact closed filter. `exp_build`
  accumulates the open block's post-redaction filter, min/max and logical
  sequence count in lockstep with `job.pos_seq`. A write batch installs
  `exp_build` into the writer's open accumulator only once it covers every
  open record below `next_seq` (`install_open`), BEFORE any proof marker append
  can close the block, and ONLY in that step clears `job.block_changed` for
  the open block (together with `open_accum_dirty = false`). Open-block
  rewrites in steps that do NOT install the exact accumulator leave
  `job.block_changed = true` and set `open_accum_dirty = true`; markers appended
  in such a step may close the block as a dirty superset, and `job.block_changed`
  remains set (and persisted) until the closed block's exact filter is written
  at its block finish step (where `job.block_changed` is reset on block
  advance). Markers never add ids and never set `job.block_changed`. Because
  `job.block_changed` is persisted, the change record survives restart between
  open redaction and exact install/finish. Job finish also requires the open
  accumulator to be exact (`install_open` runs in the finishing transaction
  before the summary marker append).
- Job finish filter invariant: at job finish no filter holds the erased target
  id (beyond Bloom false positives of remaining ids). Closed blocks the job
  itself finished have an exact, non-dirty filter and exact min/max matching
  their remaining records (`dirty = false`), and empty closed blocks have no
  `0x10`/`0x11` keys. Retention cleanup can remove records from a closed block
  after the job passed it: cleanup then marks the block `dirty` with the
  previous filter and bounding min/max until the scheduled block scan rebuilds
  it, or deletes `0x10`/`0x11` if it removed the last record. A block cleaned
  after the job passed it may therefore still be `dirty` at or after job
  finish; the finish invariant on that block is that its filter holds no
  erased target bits. Verified orders with the last open-block target
  redaction before the event:
  - Block closes, then job goes on: close writes dirty superset; `job.block_changed`
    stayed set; job re-scans block from `blockFirstSeq` and writes exact clean filter.
  - Restart, then block closes: startup `rebuildOpenBlockIn` makes open accumulator
    exact from already redacted records and resets `open_accum_dirty = false`, so
    close writes an exact `dirty = false` filter; persisted `job.block_changed` is
    cleared by the later clean block step/skip and job finishes clean.
  - Block closes, then restart: dirty superset close persists `dirty = true` and
    persisted `job.block_changed` / dirty `0x11` survive reload; resumed job scans
    block from `blockFirstSeq` and rebuilds exact non-dirty filter before finish.
  - Cleanup removes records behind cursor, then block closes: removal marks
    `open_accum_dirty` and invalidates builders; close writes dirty superset;
    `job.block_changed` or dirty `0x11` triggers exact rebuild at block finish.
  - Job's own marker closes the block: either exact accumulator was already
    installed in that batch so close writes exact clean filter, or close writes
    dirty superset while `job.block_changed` stayed set and the job subsequently
    rebuilds the now-closed block to exact clean filter before finishing.
- Concurrent-change and failure cases:
  - Appends to the open block during the scan have `seq >=` already scanned
    positions; later planner steps read them from LMDB into `exp_build` as the
    cursor advances, so the installed accumulator includes them.
  - A block closing during the scan with `open_accum_dirty` writes the superset
    accumulator with `dirty = true`, `last_rebuild = 0` and bounding min/max.
    Because open-block `next_seq` never exceeds `blockLastSeq(open_block)`, the
    job cursor is still inside that block; on its next step expunge treats it
    as a closed block, scans it from `blockFirstSeq` into a fresh `exp_build`
    and writes its exact closed filter at block finish.
  - Restart loses in-memory `exp_build` and `open_rebuild`. Startup rebuilds the
    open accumulator once (`rebuildOpenBlockIn`), and the first planner step on
    a partially scanned block sees `exp_build` inactive and restarts the block
    scan from `blockFirstSeq(b)` within per-step budgets.
  - Cleanup removal behind the build cursor: after commit `applyCleanupDelete`
    sets the in-memory `invalid` flag on every active builder (`exp_build`,
    `dirty_rebuild` or `open_rebuild`) whose watched block it removed from (and
    expunge commits set it on `dirty_rebuild`/`open_rebuild` for blocks they
    rewrote, which `exp_build` has already accounted for). The next chunk of an
    invalidated builder restarts from block start and clears the flag, so bits
    of removed or rewritten records are dropped without relying on any bounded
    lookup table that could evict an entry. Removals ahead of the cursor are
    simply absent when the iterator reaches them.
  - Failed or rolled-back step: planner mutates only a local copy of `job` and
    `build` and staged `rewrites`; `self.exp_build` and job state are replaced
    only after commit (or immediately on pure-read steps that commit no write
    batch). Batch failures restore the snapshot of `audit_state.next_seq`, open
    filter/min/max/count, `open_accum_dirty` and `open_rebuild` and abort the
    batch, so a rolled-back step leaves neither partial filters nor advanced
    builders behind.
- A block that closes normally without pending accumulator changes has its
  close filter written from the exact writer accumulator (`dirty = false`).
  A block whose last record is removed by cleanup deletes its `0x10`/`0x11`;
  expunge handles missing filter/state cleanly when a block becomes empty
  under its cursor and cleanup removal of a block never fails the job.

### Marker parts, summary receipt and uniqueness

- For each group of at most 32 rewritten record parts (in the order they were
  rewritten in that step), append ONE marker record in the same write transaction
  as the records it proves: key `0x01 || be64(seq) || be16(0)`, op code `10`
  (`expunge_marker`), wall time of the step, current guard time, log id, job
  `client`, `transport = unix` (1), job `peer_uid`, field 22 `marker_id` = fresh
  random 16 bytes from `std.crypto.random` (never shared between marker parts),
  field 23 `records_changed` = proof count, field 24 `fields_redacted` = sum of
  newly emptied field counts of those records, and field 25 `proofs` array of
  `[seq, part, SHA-256(encoded post-redaction record value)]` (1..32 items, field
  25 never encoded as an empty array). Markers add no ids to Bloom filters and
  update open-block min/max/count, close-block filter/state at boundaries and
  `0x00state.next_seq` in the same batch (via `appendExpungeMetaRecord`).
- A final summary marker record has its own (job) receipt id in field 22 (the
  receipt returned to the caller at acceptance, stored in the job), job totals
  `records_changed` (rewritten record parts) and `fields_redacted`, wall/guard
  times and client, and field 25 OMITTED. Summary is appended at `next_seq` and
  in the same transaction `KEY_EXPUNGE` is deleted and `KEY_EXPUNGE_LAST` =
  `"0x00explast"` written with CBOR keys `0..12`: version 1, `receipt_id`
  bytes(16), `records_changed`, `fields_redacted`, `markers_written` (proof
  markers only), `wall_sec`, `wall_nsec`, `summary_seq`, `filters_probed`,
  `examined`, `steps`, `write_txns`, `blocks_skipped`.
- `marker_id` uniqueness is guaranteed by random 128-bit generation and checked
  by the backup validator across all stored markers (`DuplicateExpungeMarkerId`).
- One marker links the proofs it lists, but no field ties redacted records
  across markers and no marker stores the erased id or a keyed digest of it
  (keyed digests of guessable ids allow confirmation attacks if the key leaks).
  Residual correlation remains through same client, time, sequence locality and
  placeholder fields, which cannot be removed without dropping the events.
  Retention never rewrites a record body. A later expunge job for a different
  target id may redact other id fields of an already redacted record
  (`redaction_count` accumulates) and appends a new marker with the new body
  digest at a higher sequence without rewriting any earlier marker.

### Failures and undecodable records

- A failed step (planner read/filter error or write batch commit error) NEVER
  drops the job and never commits partial cursor progress (in-memory job cursor
  is only replaced on commit; on commit failure `restoreAuditSnapshot` restores
  `audit_state.next_seq` and the open-block accumulator and rebuild snapshot).
  Storage/write failures set `last_error = write` (2), log one warning line with
  failure count and static error name only (`audit expunge step failed
  failures={d} error={s}`, no target id and no record payload), increment
  `failures`, persist the job key best-effort, publish atomics so status shows
  failures immediately, and retry after 1 s (`next_expunge_mono_ns = now + 1 s`).
- `MapFull` in an expunge step uses the same map growth path as the request path:
  the failed batch is aborted and the audit snapshot restored before returning
  from `runExpungeStepReal`, then `runExpungeStep` calls `quiesceAndGrow` with no
  batch open, no writer `mutex` held and lock order `backup` growth gate
  (`beginGrowth`, cancelling an active copy) before `barrier_mutex` and quiesce
  barrier, then `db.growMap()`, then releases the barrier and `endGrowth`. A
  `.grown` result clears `grow_failed` and retries the step immediately, so an
  erase finishes on an idle server with no client write. Growth failure sets
  sticky `grow_failed` (cleared by the next committed expunge write transaction)
  and `readers_active`/`copy_active` do not set it; giving up after
  `GROW_ATTEMPTS_MAX` or a failed growth reports `.write` and retries in 1 s.
- Metadata/filter errors `ExpungeFilterMissing` (filter key absent on a closed
  block that still has records), `ExpungeFilterInvalid` (filter value length not
  `BLOOM_BYTES`) and `InvalidAuditState` (malformed audit key/state or inconsistent
  block metadata) cannot be repaired by a blind 1 s retry. They set
  `last_error = meta` (3, shown as `"meta"` in `idctl` JSON status), increment
  `failures`, keep `blocked = false` and `expunge_running = true`, log one warning
  line per attempt (`audit expunge metadata error failures={d} error={s}
  retry_s=60`, never target id) and retry after 60 s
  (`next_expunge_mono_ns = now + 60 s`), like an undecodable record.
- Operator action for a `meta` error: do NOT delete `0x00expunge` by hand (that
  abandons the erase mid-way and produces no summary receipt). Check the logged
  static error name and `expunge_last_error = "meta"`. Repair the underlying
  metadata offline (stop the daemon, back up or copy the database directory for
  safety, then restore/rebuild the missing or corrupt `0x10` filter from the
  block's current records or repair the malformed audit key/block state from a
  clean source, or restore the database from a clean verified backup). A missing
  filter on a non-empty closed block must not be worked around by skipping the
  block, because skipping could leave the target id in records. After restart
  with valid metadata, the next due step (at once on startup, or at the 60 s
  boundary without restart) resumes from the last committed cursor and finishes
  with a normal summary marker.
- A record the job cannot decode may contain the target id, so the job must NOT
  report success or skip past it. The entire step aborts before phase 2 (no
  staged rewrite, filter update or marker from that step commits and persisted
  cursor stays before the undecodable record). A small metadata write batch sets
  `blocked = true`, `blocked_seq` = undecodable sequence, `last_error = decode`
  (1), increments `failures` and `steps`, and schedules retry after 60 s
  (`next_expunge_mono_ns = now + 60 s`). It logs `audit expunge blocked on
  undecodable record seq={d} part={d} failures={d}` (sequence/part only, never
  target id). Status shows `expunge_blocked = true`, `expunge_blocked_seq` and
  `expunge_failures` and keeps `expunge_running = true`. Before 60 s no retry
  runs; on each 60 s retry it re-decodes the same cursor position.
- Operator action for a blocked job: do NOT delete `0x00expunge` by hand
  (deleting the job key abandons the erase mid-way, leaves partial redaction and
  produces no summary receipt). Options: (a) repair/replace the damaged record
  through an offline database/backup recovery procedure and restart; (b) let
  legitimate retention delete the damaged record if it is already eligible (or
  restore a clean backup offline and reapply ledger); once the record at cursor
  decodes (or is absent) a 60 s retry runs the step normally, clears `blocked`,
  redacts any remaining target records and finishes with a normal summary
  marker. If corruption also breaks startup `rebuildOpenBlockIn` when located in
  the open block, startup fails closed before serving and operator offline
  repair is required first.

### Backup validator checks for expunge

The backup validator (`idctl restore --check` and offline restore staging)
checks, all in one consistent snapshot and failing closed without printing any
target id (validator failure detail strings are static or error/seq numbers):

- Meta keys: `0x00expunge` decodes and passes job field/cursor rules with
  `pos_seq <= next_seq` (`MalformedExpungeJob`); `0x00explast` decodes with
  `summary_seq < next_seq` (`MalformedExpungeLast`). Both are accepted control
  keys alongside `0x00state` and `0x00prune` (no `UnknownAuditMetaKey`).
- Codec: `decodeRecord`/`validateDecoded` enforces marker field set and count
  rules and redacted empty-id/`redaction_count` consistency on all records.
- Marker uniqueness and proofs: no two markers share `marker_id`
  (`DuplicateExpungeMarkerId`). Every proof has `1 <= proof.seq < marker seq`
  and valid `part < MAX_DELETE_PARTS`. A proof naming a present record requires
  that record to be redacted (`redaction_count != null`), else
  `MalformedExpungeProof`; a proof naming an absent record requires that
  sequence to be pruned or under `ranges_evicted > 0` (removed by retention).
  Every present redacted record must have AT LEAST ONE marker proof matching
  `(seq, part)` and current body SHA-256 (`UnprovenRedactedRecord`); older stale
  digests from a prior redaction of the same record are allowed once a current
  digest proof covers it. Markers proving partially pruned records remain valid
  while the proven records still present are covered.
- Summary link: if `0x00explast` is absent there must be no summary marker; if
  present, its `summary_seq` record when still present must be a summary marker
  whose receipt, totals, wall time match `0x00explast` and which is the latest
  summary marker, and when pruned its sequence must be authorized by listed
  prune ranges (or `ranges_evicted > 0`) (`MalformedExpungeLast`).
- Filters and block states: closed blocks finished by expunge are non-dirty and
  pass exact filter/min-max equality; blocks mid-expunge are marked `dirty` and
  pass superset filter and min/max containment, so backups taken while the job
  still runs pass validation. Existing sequence gap, prune and
  `removed_records` invariants still apply (expunge creates no gaps).
  Allocation failure (`error.OutOfMemory`) while building the validator's
  in-memory expunge marker/proof maps is reported as named failure
  `OutOfMemory` with an out-of-memory detail message, never as
  `MalformedAuditRecord`, so lack of validator host memory is not misreported
  as a damaged backup.

### External ledger, reapply, HMAC fit and status guarantees

- Recommended operator proof is the summary marker with receipt id, time,
  client and totals (and `0x00explast` for last finished job while retained in
  status) plus an external request ledger kept under operator control outside
  the database. `idctl audit --id <id>` returns no records afterwards. `idctl`
  status never shows target id, running receipt or any guessable digest of it.
- Target id appears in NO log line, error text, marker, status value or metric:
  all failure details and log format strings are static or sequence/block/count
  fields; marker proofs carry sequence/part and body digests (random-looking
  32-byte digests of records that no longer contain target); the only stored
  place holding target is the running `0x00expunge` job deleted by summary txn.
  The target id remains in old free pages, backups, snapshots and non-audit data
  described under Residue.
- HMAC fit (later chain milestone): each marker part carries its proofs and
  `marker_id`; the verifier accepts only named redacted body digests and
  authorized markers; no record rewrite later (a later redaction of the same
  record by a new job appends a new marker at a higher sequence with the new
  body digest and never rewrites old records). Version 2 adds MACs over records
  and markers anchored at `0x00prune`.
- Do not claim legal compliance: expunge gives operators technical means, not a
  claim of legal compliance.

### Residue and operator action

- LMDB is copy-on-write; rewritten or deleted values remain in free pages of
  `data.mdb` (including old pre-redaction record versions, deleted job state and
  replaced filters) until reused or compacted. LMDB has no supported in-place
  overwrite of live free pages.
- A compacting copy (`idctl backup`, LMDB `mdb_env_copyfd2` with
  `MDB_CP_COMPACT`) writes a file without free pages. Restoring that backup
  offline replaces the active file; old files, blocks, backups, snapshots and
  preserved copies must then be destroyed or expired.
- Old backups and filesystem snapshots still contain the id. Restoring one
  brings it back, so after restoring an old backup or snapshot, re-run
  `idctl audit expunge <id>` for every ledger id in the external ledger.
- Other id residue: daemon logs written before expunge or by non-expunge paths
  (credential-damage lines in `Writer.logFailure` and `Worker.queueReadError`,
  write failure logs and backup validation failure lines), `idctl restore
  --replace` preserved `data.mdb.replaced-*`, backup/restore directories,
  pre-expunge exports, shell history, terminal scrollback and external logs.
- Other entities' attributes (`invited_by`, `subject`, arbitrary attributes)
  and edge data can contain id strings and are not part of audit expunge. Edges
  do not validate endpoints, which is why live edges naming the target block
  expunge until removed.
- There is no retired-id table in code: caller-chosen service-account and group
  ids can be re-created after hard delete despite `doc/SCHEMA.md`, and reusing a
  retired id creates new records naming that id.
- Expunge covers the audit namespaces only. For an access request, `idctl audit
  --id <id>` (and full `idctl audit export`) emits all audit records for that id
  as JSON lines per record part before expunge; after expunge the lookup returns
  none.
- Write p99 while expunge and cleanup run is an acceptance measurement in the
  expunge implementation step (see step 4 and `doc/BENCHMARKS.md`).

## Existing databases, backups and restore

### Namespaces, schema marker and old databases

- The namespace list has nine entries: the seven existing namespaces plus
  `audit` and `audit_meta` (`writer.NAMESPACES`, `server.NAMESPACES`, backup
  validator).
- `LmdbBackend.open` creates missing namespaces on a write open. Startup writes
  schema version 1, random log id, guard time, `next_seq` and prune control
  when absent, and reserved marker `\x00identityd-schema-v1` in `credentials`.
- That marker sits under the reserved prefix scanned by
  `CredentialStore.verifyChecksIn`. An older binary rejects it as
  `BadCheckKey` or `CredentialHeaderCorrupt` before serving, so downgrade is
  fail-closed. The new binary skips it as a check record and writes it in the
  startup credential transaction.
- Old databases upgrade in place with empty audit namespaces, no backfill, log
  id and `next_seq = 1`.
- Old backups have exactly seven namespaces and no marker. The validator
  accepts exactly seven as pre-audit schema and exactly nine with both audit
  namespaces, marker and schema version 1; other sets fail
  `NamespaceMissing` or `NamespaceExtra`.
- Restoring an old seven-namespace backup works. Next startup creates audit
  namespaces, new log id, guard state and `next_seq`, then consumes a matching
  restore sidecar and appends the restore record.

### Restore sidecar and rename order

`idctl restore` stages and validates a copy of `data.mdb`, preserves the old
file with a hard link on `--replace`, verifies staged stat, publishes the
restore trace sidecar before touching active `data.mdb`, renames the staged
`data.mdb` over the target, then syncs and removes the staging directory and
old lock. The audit trace must be durable before the rename:

1. Validate the staged database and verify `staged_stat`.
2. Check that an existing fixed `restore.trace` is safe to replace (regular
   file owned by effective uid, never a symlink or directory).
3. Create a temporary sidecar `restore.trace.<32 lowercase hex restore id>.tmp`
   in the target directory with `O_CREAT|O_EXCL|O_NOFOLLOW`, mode `0600`, write
   the CBOR trace, fsync the file and hard-link it to
   `restore.trace.<restore_id hex>`. Rename the temp name over fixed
   `restore.trace` (an atomic rename of a fresh inode, never writing through an
   existing symlink) and fsync the target directory. Both sidecar names link to
   one fsynced inode, so both are durable before the `data.mdb` rename.
4. Rename the staged `data.mdb` over the target (preserving the staged inode),
   fsync the target directory, remove the old `lock.mdb` and staging directory.
5. Leave the sidecar files for the next daemon start. Do not unlink them in
   `idctl restore` after a successful rename.

Sidecar paths in the database directory (all relative to one open directory
descriptor, never through symlinks):

- Fixed sidecar: `restore.trace` (latest published restore).
- Per-restore sidecar: `restore.trace.<32 lowercase hex restore id>` (one per
  restore id, never overwritten by another restore).
- Temp sidecar: `restore.trace.<32 lowercase hex restore id>.tmp` (exists only
  between temp create and rename). Leftover temp files matching this exact
  pattern are ignored and unlinked by startup.

Each sidecar file is a version 1 CBOR map with exactly six keys `0..5` in
ascending order and total size at most 1024 bytes:

| Key | Value |
|---|---|
| 0 | format version uint `1` |
| 1 | random `restore_id` bytes(16) |
| 2 | `manifest_digest` bytes(32), SHA-256 over the exact `manifest` file bytes |
| 3 | `manifest_size` uint, byte length of the `manifest` file (`1..256`) |
| 4 | `data_size` uint, `data.mdb` byte size from manifest (`> 0`) |
| 5 | `staged_ino` uint, staged `data.mdb` inode number (`> 0`) |

The staged file and the old `data.mdb` exist in the same filesystem at the same
time, so their inode numbers differ. Only the inode number is compared (never
device number, size or mtime), so the check survives reboot, device-number
changes and startup writes to `data.mdb`.

Sidecar conflicts during `idctl restore` (fail closed before `data.mdb` rename,
target `data.mdb` unchanged, no sidecar overwrite):

- A pre-existing `restore.trace` that is a symlink, a directory, not a regular
  file, or owned by another uid fails with `RestoreSidecarSymlink`,
  `RestoreSidecarIsDirectory`, `RestoreSidecarNotRegular` or
  `RestoreSidecarOwnerMismatch`. A symlink is never followed or replaced and a
  directory or other owner's file is never unlinked.
- Target directory unwritable, temp create/write/fsync failure (including
  `ENOSPC`) fails with `RestoreSidecarWriteFailed` (detail carries `permission
  denied` or the posix error reason).
- Link/rename/directory fsync failure while publishing sidecars fails with
  `RestoreSidecarPublishFailed` and cleans files this restore created.

Failure cleanup around `data.mdb` rename:

- If `idctl restore` fails or receives SIGINT/SIGTERM before or at the
  `data.mdb` rename without a crash, it removes ONLY its own sidecar files
  (files matching the inodes it published; never an earlier restore's sidecar)
  before returning the failure. If it had replaced fixed `restore.trace` and an
  earlier per-restore sidecar still exists, it relinks `restore.trace` to that
  surviving sidecar best effort.
- If the `data.mdb` rename succeeded and a later step reports failure, the
  sidecars stay on disk for startup because the new `data.mdb` is active
  (`target_changed = true`).
- SIGKILL or a crash leaves whatever sidecars were published before the kill
  and any temp file from a crash before atomic rename for startup rules below.

#### Multiple restores before startup

A single `restore.trace` slot alone is insufficient: two restores can run
before the daemon starts again, and the second would replace `restore.trace`
of the first before its own rename. If the second then failed or crashed before
its `data.mdb` rename, the first restore's `data.mdb` would still be active
while its sidecar was gone or named the second inode, and no restore record
would ever be written for the active database.

The per-restore hard link `restore.trace.<restore_id hex>` closes that gap
together with a pre-restore sidecar sweep and these startup rules.

Before creating its staged file and before removing stale staging directories,
`idctl restore` (holding the exclusive restore guard, after acquiring the
guard) sweeps sidecars in the target directory and fsyncs the target
directory afterwards. The sweep unlinks every valid sidecar owned by the
effective uid (regular file, expected uid, no group/other mode bits, valid
trace CBOR and matching per-restore filename restore id) whose `staged_ino` is
not the active `data.mdb` inode (following symlinks like LMDB), or every valid
sidecar when there is no `data.mdb`. A valid sidecar matching the active inode
stays. A malformed sidecar or one of another owner or wrong mode stays and is
left to the fail-closed startup rules below. Because the sweep removes stale
sidecars before `cleanupStaleRestores` frees staging directories and before
any new staged file is allocated, inode numbers reused from a crashed
restore's staging directory cannot make its leftover sidecar match a later
restore, and repeated crashed restores cannot pile up sidecars to the startup
file limit. `idctl restore --check` never performs this sweep.

Daemon startup holds the shared restore guard lock (so no `idctl restore` and
no other daemon is active), runs before writer, workers and `listen()`, and
applies:

1. Enumerate and read/validate all sidecar files (`restore.trace` and every
   `restore.trace.<hex>`) before any DB write or unlink. Validate regular
   file, effective-uid owner, no group/other mode bits (published `0600`),
   size bounds, exact file length and strict CBOR trace. A sidecar for a
   `restore.trace.<hex>` name must also carry that `restore_id` in its content.
   Two sidecar files naming the same restore id must agree on every field.
2. Stat `data.mdb` following symlinks for the active inode (LMDB follows the
   link too, so the inode that matters is the inode of the file LMDB opened;
   `idctl restore` itself installs a regular file by rename). The database
   directory descriptor is opened following directory path symlinks just like
   LMDB and the restore guard; only sidecar files themselves are opened and
   checked with `O_NOFOLLOW`.
3. Per distinct sidecar restore id, check `consumed_restore_id` in `0x00state`
   before the inode: if its `restore_id` already equals
   `0x00state.consumed_restore_id`, that restore's record is already committed;
   never append another record or change the log id for it, and just unlink its
   leftover sidecar files.
4. Among sidecars not yet consumed, find those whose `staged_ino` equals the
   active `data.mdb` inode. At most one distinct restore id may match:
   - More than one distinct restore id matching the active inode is ambiguous
     and fails startup closed before commit (sidecars left for operator).
   - Exactly one match means the active `data.mdb` came from that completed
     restore. Generate a new random log id, append the restore record (`op 11`,
     field 18 new log id, field 26 `[manifest_digest, restore_id]`, no id, no
     client/transport/peer, startup wall time and current `0x00prune` guard
     time) at `0x00state.next_seq`, and update `0x00state` with the new log id,
     `consumed_restore_id` and `next_seq + 1` in the same write transaction.
     If appending the record closes a block boundary (record sequence equals
     block last sequence), write that block's exact `0x10` filter and
     non-dirty `0x11` state covering all present records including the restore
     record in the same transaction. Commit once, then unlink the sidecars.
   - Zero matches: no sidecar belongs to the active database. Append no restore
     record and do not change an existing log id.
5. Unlink sidecars after commit. Leftover sidecars for restores that were not
   active (already-consumed leftovers, superseded earlier restores and
   unfinished restores) are all unlinked with a log line so they cannot fire
   later if an inode number is reused. Unlink failure after commit logs a
   warning and never stops the server from starting; on the next start
   `consumed_restore_id` prevents a second record and startup retries unlink.
   Temp sidecar files are unlinked after handling (immediately when no fixed
   sidecar is present; startup handles all sidecars together). Directory fsync
   after unlink is best effort (a crash that resurrects an unlinked sidecar is
   handled by the `consumed_restore_id` check on next start).
6. Old seven-namespace database restored with `idctl restore`: audit state
   creation and the restore record commit in one startup transaction, so the
   database starts with a new restore log id, the restore record at sequence 1
   and `next_seq = 2`.
7. `MapFull` or disk space at startup write: the startup write batch aborts
   completely (no partial record or state write). On `MapFull` startup grows
   the LMDB map with `db.growMap()` (safe before writer and readers start) and
   retries the whole audit startup plus restore transaction, at most 8 growth
   attempts. If growth or commit still fails (including `ENOSPC` disk full),
   daemon startup fails before listening and leaves sidecars and old DB state
   untouched; it never serves a restored database without its restore record.
8. Malformed or unreadable sidecar (bad CBOR, wrong version or keys, trailing
   bytes, filename/content restore id mismatch, symlink, directory,
   non-regular file, wrong owner, group/other mode bits) is a startup error
   before listening and before any DB write or unlink, never a silent discard.
   Log lines and failure details use phrases consistent with TLS file
   diagnostics (`no such file`, `permission denied`, `is a directory`, plus
   `is a symlink` and owner reason).

Guarantee: whatever order restores and failures happen in before a daemon
start, the database that is active at startup gets exactly one restore record
if it came from an `idctl restore` rename whose trace survived (always true for
the most recent completed restore on that inode), and an unfinished or
superseded restore leaves no restore record in the active database.

Copying `data.mdb` by hand or rolling back a filesystem snapshot without
`idctl restore` leaves no sidecar and no trace: the log id stays unchanged, no
restore record is appended, and sequence numbers can repeat under the same log
id after such a rollback. `idctl restore --check` never writes or removes a
sidecar in either the backup or target directory.

### Restore record, exports and validator

- A successful restore returns the log to the backup's point; newer records
  remain only in preserved `data.mdb.replaced-*`, a pre-restore backup or an
  export.
- The restore itself is represented by the next-start restore record; no
  validated byte in the restored backup is modified during `idctl restore`.
- Restored records keep stored log ids. Exports identify records by
  `(log_id, sequence)`, so sequence reuse after restore is unambiguous.
- `idctl audit list`, `idctl audit export` and query forms emit `"op":
  "restore"` with `"client": null`, `"id": null` and two JSON fields
  `restore_manifest_digest` (hex) and `restore_id` (hex), both `null` on
  non-restore records. `idctl audit` status works unchanged on restored logs.
- The validator checks audit metadata and control records (`0x00state`,
  `0x00prune`, `0x00expunge` if present, `0x00explast` if present), `0x00state.next_seq`
  above the highest record, CBOR fields/versions/allowed keys, key order and
  part contiguity, id/edge limits and redacted placeholders with
  `redaction_count`, filter and block state references (including the exact
  closed filter/block state when a restore record closes a block), block
  cleanup state, prune state and expunge markers/proofs/summary link as
  specified under "Backup validator checks for expunge". For restore records:
  - Codec rejects field 26 on non-restore ops, rejects missing or malformed
    field 26 on `op 11` (must be a 2-element array of `bytes(32)` and
    `bytes(16)`), and rejects client, transport, peer, id, edge, credential,
    part and redaction fields on `op 11` (`MalformedAuditRecord`).
  - Restore record present in `audit` with `0x00state.consumed_restore_id`
    absent fails `AuditRestoreStateMismatch` (both commit in one transaction).
  - If a restore record carries `0x00state.consumed_restore_id`, its field 18
    `log_id` must equal `0x00state.log_id` and it must be the highest-sequence
    present restore record, else `AuditRestoreStateMismatch`. A consumed
    restore record later pruned away by retention is allowed (pruned sequence
    gap rules apply).
- Validation cost is linear in present records.

## Test plan

- Group append: record built during apply and kept only after child commit;
  failed/no-op child records nothing; no `audit` namespace write in child
  transactions; all kept records appended once in parent order; immediate
  visibility only after parent commit.
- Group limits: pending audit keys reserved before admission against
  `dirty_keys_max`; pending bytes capped at 16 MiB; maximum delete record fits
  alone; successful operation keeps only the parts, two closed-block keys and
  bytes it used while a failed or no-record child releases everything; group
  closes before exceeding either limit.
- Append errors: `MapFull` during parent append aborts parent, restores
  `next_seq` and open-block filter snapshot, takes quiesce-and-grow retry and
  produces no duplicate records. `TxnFull` or other append error aborts parent
  and fails the whole group with `Storage`. A failed child alone leaves other
  operations and records committed.
- Filter close: closed block filter written in same parent transaction as the
  4096th record; rollback on append abort; open-block accumulator rebuilt at
  startup and after expunge/cleanup changes.
- Sequence state: `next_seq` survives retention removing every record and
  restart; startup rejects state below highest record; restore record consumes
  next sequence under new log id; failed child consumes no sequence.
- Restore ordering: sidecar file and directory fsynced before rename; crash
  before sidecar durable or before atomic rename ignores and removes temp files
  without a restore record; crash after sidecar durable before data rename
  leaves inode mismatch and startup discards with log line; crash after rename
  matches inode and appends restore record once; crash after startup commit
  before sidecar unlink restarts without a second record and removes leftover
  sidecar; unlink failure after commit still starts and next start writes no
  second record; consumed restore id checked before inode and skips duplicate
  with matching or mismatching inode; inode check works across reboot and
  device-number changes and after startup writes; idctl restore failure before
  or at rename removes only its own sidecars without a crash (including sidecar
  write/fsync/publish failure and signal interruption); malformed, symlink,
  directory, wrong-owner or wrong-mode sidecar fails startup closed before
  listen; sidecar path conflicts fail `idctl restore` closed before rename;
  two restores before startup (second fails, crashes or succeeds, and R1 then
  R2 rename orders) give active database exactly its restore record; startup
  MapFull grows map and retries and MapFull without growth fails closed with
  sidecar kept and no partial record; fresh empty database with non-matching
  sidecar discards sidecar and starts clean; old seven-namespace backup restore
  appends restore record in initial startup transaction; restored mid-expunge
  backup and retention-due backup start cleanly with restore record and pass
  validator; startup block-closing restore record writes exact closed filter
  and block state; direct file copy or snapshot rollback leaves no trace and
  unchanged log id.
- Filter probes and cursors: at most 16 filters and 16 decoded records per
  request; cursor advances across block and record phases without revisiting a
  filter or skipping a block; absent id pages through all filters; status and
  response `filters_probed` count.
- Client queries and export: `idctl audit --client` uses block state time
  ranges and export pages; direct by-client wire cost is documented and tested;
  export page cap 16 records/32 KiB.
- Filter cleanup: dirty block due 24 guard hours after last rebuild, rebuilt on
  the block schedule within 60 s of due plus one full scan with due blocks in
  front, at most once per 24 hours; filter deleted with last record; open block
  updated; record sweep and block scan run on two independent schedules each
  with its own 60 s idle timer and at most 16 write transactions per second
  (16 record and 16 rebuild transactions per second total), and queued writes
  served before every maintenance unit; expunge steps also yield to queued
  writes after every transaction.
- Block state and time ranges: closed block state stores exact min/max wall
  time and includes records written after wall-clock steps; time lookup skips
  out-of-range blocks and advances cursor at 256 block-state reads; validator
  checks block state against records.
- Gaps and history: adjacent removed ranges merge instead of adding entries;
  65th non-adjacent range evicts oldest and increments `ranges_evicted`;
  validator accepts listed ranges, fails unexplained gaps when `ranges_evicted
  == 0`, reports `UnverifiedGap` warnings when overflowed; expunge creates no
  gaps; future-stamped retained records and kept expunge markers do not block
  cleanup or corrupt history.
- Disk space: status reports file size, free filesystem space and threshold;
  warning logged on crossing max(1 GiB, 10% of data.mdb size) and at most once
  an hour while below; storage-full injection fails writes and cleanup with
  clear storage errors; full cleanup cadence still yields to writes.
- Expunge: permission, uid config and TLS refusal; entity/tombstone and edge
  refusal; id absent from values, filters, job key, status and multi-part edges;
  prefix/suffix ids intact; skip closed blocks whose filter is negative;
  16-filter probe cap and 1,024 examined / 256 rewritten / 64 KiB step caps;
  read-only steps excluded from write budget; busy writes naming target from
  creation to finish and after restart; marker digests, unique marker ids,
  summary receipt and last-summary metadata; multi-step block `dirty` handling
  and filter rebuild ignoring 24 h rule; block closing or cleanup removal under
  cursor; failed step 1 s retry with failure count and commit-failure rollback;
  undecodable record blocked at sequence with 60 s retry and no partial commit;
  marker retention in cleanup with sweep continuing; cleanup/expunge orders;
  real-daemon SIGKILL at step boundary and inside multi-step block, backup
  validator acceptance mid-job and backup-then-restore resume; third schedule
  pacing and writer-thread queued-write order (and reversed-order copy fails).
- Existing safety tests: real-daemon `SIGKILL` crash test under concurrent
  unique create_identity, create_group, add_edge, set_password and set_totp
  writes checking both directions (every acknowledged change has a record and
  every recovered record replays to a present change, commit-before-reply
  allowed only when change exists), deletes and failed ops; no-secret scan of
  `audit` and `audit_meta` including creates and expunge; no-op behavior;
  restore/backup validator old and new formats; HMAC anchors.

## Implementation split

### 1. Write path, group append and storage

Implement:

- audit and audit_meta namespaces, record/key codec, `0x00state` with
  `next_seq`, log id and restore id, `0x00prune`, schema marker and upgrade;
- backup validator namespace lists for the nine namespaces, schema/state and
  credential marker checks, and acceptance of old seven-namespace backups;
  cleanup, expunge and restore record checks stay with their steps;
- client context copy through `Route`/`Op`;
- pending record buffer, group admission limits, parent append once per group,
  closed-block filters and block state, child/parent error paths and map growth
  retry;
- create operations, no-op checks, multi-part delete, `MDB_APPEND`, block
  cleanup state, HMAC fields and tests above.

Acceptance measurement (write target):

- Target: paired write throughput at least 85 percent of control at both depth
  1 and depth 8, on the new group append implementation.
- Method: ReleaseSafe build, 1,000,000 preloaded identities, 4 threads, 16
  connections, 5 alternating control/prototype pairs; workloads add_edge_new,
  create_delete (two records per pair) and set_password; control is the
  pre-audit writer commit path. Each measurement run must last at least 5
  seconds, including depth 8. Report median and range of paired ratios, average
  operations per commit, maximum group size, errors and run duration.
- Also verify the pending byte cap, dirty-key reservation and append MapFull
  grow-and-retry behavior by functional tests and fault injection.
- Verify the backup validator accepts new nine-namespace backups with schema,
  state and credentials marker and old seven-namespace backups, and rejects
  missing, extra or marker-invalid namespace sets.

### 2. Read path, permission and lookup

Implement:

- `audit_query` and `audit_page_result`, per-client `audit_read`, page, decoded
  scan and filter-probe limits, cursor phases, record values and status;
- block Bloom lookup, open-block handling, block state time ranges, export
  pages and `idctl audit` status, export and client query behavior;
- protocol documentation and paging, permission and cursor tests.

Acceptance measurements (read latency):

- Target: paired get p99 delta at most 60 us versus control baseline, at most
  60 us median while one 16-records-per-page export scans at least 1.92M records
  per run, and at most 60 us while a sparse filtered scan with the 16-filter
  probe limit runs, on a quiet host.
- Method: ReleaseSafe build, 10M-record audit log, 4 threads, 16 connections,
  depth 1, 8,000,000 get requests per run; five alternating pairs against
  control for baseline, export and sparse (three for four-exporter overload,
  which has no target). Exactly one export or one sparse scan connection, each
  active for the whole get run. Load below 8 and no `xz` before each measured
  run; `errors=0`. Include filter probes, pages and scanned/matched counters,
  absolute p99, paired delta and ranges. Baseline and sparse results carry over
  when their page code is unchanged by an export cap change.
- Verify cursor and filter-probe caps with unit tests and a cold-filter run.

### 3. Retention, cleanup, filter rebuild and disk space

Implement:

- `[audit] retention_days`, guard clock, cleanup cadence, bounded cleanup
  transactions, open-block updates and `0x00prune` including bounded history,
  `ranges_evicted` and HMAC anchor;
- dirty-block filter rebuild state `0x11 || be64(block)`, 24-hour due rule,
  filter deletion with last record and open-block rebuild;
- `idctl audit status` file size, free space, warning state and prune summary;
  threshold-crossing and hourly free-space warnings; storage-full behavior and
  loading directory filesystem stats.

Acceptance tests:

- Functional tests for cleanup cadence, guard catch-up, eligibility, future
  record skip/wrap, filter due timing and at-most-once rebuild, history
  overflow and validator conclusions.
- Disk-space test: cross the warning threshold, verify status values and
  rate-limited warning; fill a scratch filesystem and verify write/cleanup
  errors are explicit and do not silently lose records.

### 4. Expunge

Implemented:

- Unix-only `audit_expunge` permission (requires `uid`, SIGHUP reloadable),
  idctl retyping and single-transaction refusal rules, and `busy` refusal of
  target-naming writes from job creation to finish (including after restart);
- durable `0x00expunge` job with bounded steps yielding to queued writes after
  every step (1,024 examined / 16 filter probes / 256 rewritten / 64 KiB caps),
  16 write transactions per second expunge budget excluding read-only steps,
  skip of closed blocks whose filter is negative, record redaction, multi-step
  filter `dirty` and finish rebuild ignoring 24 h rule, open accumulator
  rebuild, cursor resume after restart and finishing at `next_seq` inside the
  finishing transaction;
- marker parts with unique `marker_id` and body digests committed with their
  rewrites, summary receipt marker and `0x00explast`, marker retention in
  cleanup with non-blocking sweep, failed-step 1 s retry and undecodable-record
  60 s blocked state with operator repair guidance, backup validator checks
  for running jobs, redacted records, markers and summary link, status and
  JSON fields without target id, external ledger and residue documentation
  and tests (including real-daemon SIGKILL and backup-restore tests).

Acceptance measurement (write latency under maintenance load):

- Target: paired write p99 at most 1.5 times the paired baseline, and paired
  get p99 at most 60 us above its paired baseline, while one expunge job and
  one cleanup pass run.
- Method: ReleaseSafe build, 1,000,000 identities plus an aged audit log and an
  expunge target present in a small subset of blocks so most block filters are
  negative; 4 threads, 16 connections, depth 1, add_edge_new or another
  recorded write not naming the target plus get, baseline and maintenance-active
  runs in 5 alternating pairs, each run at least 5 seconds. Cleanup must have an
  aged backlog and be actively removing records during the run, and one expunge
  job must be active. Report paired write and get p99 ratios/deltas, p50,
  throughput, errors, expunge step counts, filter probes and cleanup steps.
  Verify skip-negative-filter behavior in the same run. Before each run load
  is below 8 and no `xz` runs; prove activity from counters per run.
- Measured result on the complete 5-pair set: **target missed on write p99**.
  Median paired write p99 ratio was 1.600 (range 1.444 to 1.923; 2 of 5 pairs
  individually at or below 1.5, median above 1.5), and median paired get p99
  delta was +30 us (range 0 to +50 us; get target met). Every maintenance run proved one
  continuously running expunge job and active cleanup removal from counters,
  observed negative-filter skips during the run and zero errors or expunge
  failures; each job redacted all 51,200 target records to completion. An
  earlier incomplete set (4 of 5 pairs completed before pre-run load stayed
  >=8 past its timeout) is also reported. Per rule, measurement stopped at
  the miss with no write-path tuning and no weakened re-run. Per-run tables
  and both sets are in `doc/BENCHMARKS.md#audit-expunge-under-maintenance-measurements`.

### 5. Restore trace and restore record

Implemented:

- restore sidecar CBOR v1 codec, fsync before links/rename, atomic fixed sidecar
  publish plus per-restore `restore.trace.<restore_id hex>` hard link closing
  the two-restores-before-start gap, staged-inode check after consumed restore
  id, startup consume/discard rules and log lines, startup `MapFull` map growth
  retry and fail-closed failure behavior, fail-closed sidecar path conflict and
  malformed-sidecar rules; failure cleanup before or at rename removing only
  the failing restore's own sidecars;
- restore record `op 11` with field 26, new log id, consumed restore id and
  `next_seq` update in one transaction (with exact closed block filter/state
  when crossing a block boundary and initial audit state in one commit for
  seven-namespace databases), sidecar cleanup after commit, unlink-failure
  tolerance and consumed-id idempotence;
- strict field 26 codec checks, validator restore/consumed state checks
  (`AuditRestoreStateMismatch`), `idctl audit` and `idctl audit export` JSON
  fields for restore records, restore record/old backup and running expunge and
  immediate retention cleanup integration, direct-copy/no-trace documentation
  and tests (including real-daemon SIGKILL at restore stages and after startup
  commit before sidecar unlink, and smoke coverage of backup, restore, start
  and `idctl audit`).

Acceptance tests:

- Crash injection at every restore stage: before sidecar durable, after sidecar
  durable before rename, after rename before startup, after startup commit
  before sidecar unlink, malformed sidecar and matching/mismatching inodes;
  consumed restore id checked before inode; failure before or at rename removes
  sidecar without a crash.
- Old seven-namespace backup restore, new validated backup restore, missing or
  extra namespace rejection, and validator state/filter/gap/cleanup/expunge
  checks.

### 6. Chain milestone (later)

Add version 2 MAC fields and verification using the reserved fields, marker
proofs and `0x00prune` chain anchor. Do not rewrite version 1 records.

## Prototype measurements

These results come from an uncommitted prototype used to choose the layout,
compare variants and size the design. The prototype appended records inside
child transactions, so the depth-8 miss below motivated the parent-append
design; write target measurements must be repeated on the implementation with
runs of at least 5 seconds. The prototype did not implement filter-probe caps,
cleanup cadence, disk warnings, sidecar-before-rename, or expunge/cleanup under
load.

### Depth-1 variant comparison

ReleaseSafe daemon CPUs 0-11, benchmark CPUs 12-19, 4 threads, 16 connections,
depth 1, 1,000,000 identities, 5 alternating control/prototype pairs, record
scope includes create_identity and create_group, create_delete writes two
records per pair, all runs errors=0. Shared host load reached about 14, so
ranges include stalls. Ratio is median (range) of paired prototype/control
throughput.

| Variant | add_edge_new | create_delete | set_password | get p99 delta |
|---|---|---|---|---|
| record_shared | 89.3% (86.1-92.0) | 92.2% (79.5-108.0) | 100.0% (90.9-105.3) | -70 us |
| record_split | 93.3% (87.8-95.1) | 87.2% (85.3-88.2) | 95.0% (90.5-100.0) | -40 us |
| index_shared | 61.0% (46.0-132.5) | 57.1% (52.3-61.0) | 100.0% (95.0-105.3) | +10 us |
| index_split | 62.9% (58.4-75.0) | 52.9% (51.9-58.0) | 105.0% (95.2-110.5) | +20 us |
| bloom_shared | 99.0% (88.9-101.9) | 86.1% (74.2-89.3) | 95.0% (85.0-105.3) | 0 us |
| bloom_split | 95.3% (68.4-101.0) | 87.4% (75.4-92.9) | 105.3% (95.0-105.3) | +60 us |

Writer average operations per commit at depth 1: record_shared 31.06,
record_split 31.61, index_shared 32.13, index_split 31.38, bloom_shared 33.03,
bloom_split 30.76; each maximum 64. The control binary does not log writer
group statistics; the prototype was instrumented.

Creation-only cost on bloom_split (five alternating pairs): create_identity
98.8% (82.4-102.5%), create_group 91.8% (89.2-101.7%). Add_edge overwriting a
preloaded edge measured 90.3% (78.2-94.9%) with control file growth 0;
add_edge_new measured the common new-edge case.

### Depth-8 comparison

Bloom split versus control, fresh database copies, five alternating pairs:
add_edge_new 81.1% (72.6-85.4%), create_delete 82.7% (77.2-92.3%),
set_password 100% (95.2-105.0%), get p99 delta -170 us. Writer average 162.82
operations per commit, maximum 510. Those runs lasted only 1.3 to 2.1 seconds
and two of five pairs contained a 200 ms stall, so the required acceptance
measurement must use runs of at least 5 seconds.

DTrace profile-997 over 5 seconds during 300k depth-8 add_edge_new operations:
prototype writer thread took 3655 of 4366 samples (83.7%), workers 478
(10.9%); control writer took 3171 of 3756 samples (84.4%), workers 430
(11.4%). Prototype writer samples showed mdb_put 1680 versus 1162, mdb_cursor_put
1648 versus 1147, mdb_page_touch 911 versus 596, appendAudit 586, and commit
sync pwrite/fdatasync/writev about 924. Larger depth-8 groups kept the single
writer busy, and child-transaction audit appends copied parent-dirty audit
pages; the new design moves record appends to the parent transaction.

### Step 2 read measurements

The server limit is 16 records per page (`AUDIT_PAGE_RECORDS_MAX` 16, equal to
`AUDIT_SCAN_DECODED_MAX`), 32 KiB encoded page size, 16 Bloom filter probes and 256 block
state reads per request. One request holds a worker thread for its whole page, so bounding
a page to 16 decoded records bounds the extra latency a concurrent `get` request can see
from it. Full per-pair tables and every reported pair are in
[doc/BENCHMARKS.md](../BENCHMARKS.md#audit-read-path-acceptance).

| Condition | Connections during `get` | Paired get p99 delta us | Target | Result |
|---|---|---|---|---|
| Baseline | 0 | median 0 us (range -20 to +10, 5 pairs) | <= 60 us | PASS (5/5 pairs) |
| Export | 1 exporter, 16 records/page | median +40 us (+50, +30, +40, +20, +180, 5 pairs) | <= 60 us median | PASS |
| Sparse filtered scan | 1 sparse scan, 16-filter cap | median +30 us (range +10 to +50, 5 pairs) | <= 60 us | PASS (5/5 pairs) |
| Four-exporter overload (no target) | 4 exporters, 16 records/page | median +120 us (+170, +120, +70, 3 pairs) | none | throughput down 17.2% to 21.9% |

Export runs scanned 2,212,048 to 2,659,792 records each (minimum 1.92M); pair 5 was
disturbed (prototype p99.9 3,199 us) and is reported in every median. Baseline and sparse
results carry over because their page code is unchanged by the 16-record cap. One complete
export of the 10M-record log with `idctl audit export` (default `--limit 16`) to `/dev/null`
on an otherwise idle server took 100.24 s and exited 0.

### Retention, cleanup and baseline measurements

Operator sizing rule: record sweep and block scan are two independent writer schedules,
each with its own due time, transaction budget and 60 s idle timer set when its own work
ends. An eligible record is removed at most 60 seconds after it becomes eligible, plus
the eligible records in front of it and the rest of a sweep that is already running; a due
block is rebuilt at most 60 seconds after it becomes due, plus one full scan with the due
blocks in front of it. Neither depends on the backlog of the other half, and each is
limited to at most 16 write transactions per second.

The one capacity number an operator needs: sustained recorded write rate supported without
growing an aged backlog indefinitely is about **3,900 logical records/s** (cleanup removes at
most 4,096 logical records per busy pass with a 1 s timer between busy passes). Sustained write
rates above that are served and build an aged backlog until records are eligible; records
younger than retention are never removed to raise removal rate.

All measurement tables, per-run values, five-pair comparisons and idle check cost measurements
on a 10,000,000-record log live in
[doc/BENCHMARKS.md](../BENCHMARKS.md#audit-retention-cleanup-and-baseline-measurements).

### 10M log layout, lookup and validation

- Bloom log: 1,054,363,648 bytes, 105.4 B/record; 10,000,000 audit entries;
  key+value bytes 877,921,105 (value min 68, max 77, avg 76.79; key 11);
  243,844 leaf pages, 87.8% occupancy; 2441 filters of 16384 bytes in
  audit_meta (40,015,313 key+value bytes).
- Build from scratch 10M records: Bloom 18.94 s (528,049 records/s), 2442
  transactions.
- Warm lookup Bloom svc:erase-10 (10 matches): 52.7/27.5/27.2 ms, 2441 filters,
  11 blocks, 42,624 records scanned; absent: 23.3/2.2/1.8 ms, 2441 filters,
  1664 open-block records.
- Validation 10M: Bloom 4.56/4.99/5.00 s (2.0-2.2M records/s including filter
  rebuild and comparison); after expunge 5.53 s (1.81M/s).
- Size table at 105.4 B per recorded change (decimal units; includes Bloom
  filters and every recorded operation, including create_identity and
  create_group; a create_delete pair is two changes; prune/expunge markers are
  extra):

| Changes/day | Per day | 1 year | 7 years | Forever |
|---|---|---|---|---|
| 1,000 | 0.105 MB | 38.5 MB | 269 MB | unbounded |
| 100,000 | 10.5 MB | 3.85 GB | 26.9 GB | unbounded |
| 10,000,000 | 1.05 GB | 385 GB | 2.69 TB | unbounded |

### Prototype expunge measurements

Prototype audit-tool with batch 256, warm page cache, sequential on the 10M
Bloom log, includes filter rebuild and LMDB commits, not daemon job/marker path:

- 10 matches: 111.5 ms, 11 blocks scanned, 10 changed, 10 transactions, 42,624
  records scanned.
- 10,000 matches: 14.886 s, 2442 blocks scanned and changed, 10M records
  scanned, 10,000 changed, 2442 transactions.
- 1,000,000 matches: 27.056 s, 2443 blocks scanned, 2442 changed, 10,001,664
  records scanned, 1,000,000 changed, 4883 transactions.
- Validation after expunge: 5.53 s; lookups for all three ids returned 0
  matches; file grew about 0.7%.

These runs had no concurrent writers. Write p99 with expunge and cleanup under
load is an acceptance measurement in the implementation split.

### Projections and not yet measured

- 100M records are projected linearly from 10M, not built: Bloom about 10.5 GB
  (105.4 B/record), 400 MB filters, paged sparse lookup about 0.25 s warm plus
  up to about 1 s cold filter read.
- Daemon expunge jobs, marker writes, retention cleanup cadence, filter due
  rebuilds, disk warnings, restore sidecar ordering, group parent append and
  filter-probe caps are implemented; their acceptance measurements are in
  [BENCHMARKS.md](../BENCHMARKS.md). Only the HMAC tamper-evidence chain remains
  to implement and measure.
