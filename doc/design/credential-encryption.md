# Design: Encryption of credentials at rest

Status: implemented; acceptance benchmark results, including missed targets, are in
[doc/BENCHMARKS.md](../BENCHMARKS.md).

## Scope and fixed decisions

- Only values in the `credentials` namespace are encrypted. Every credential row is encrypted in
  full. Per-key check records in the same namespace are control metadata, not credentials, and are
  the only other values there; no other namespace has a transformed value.
- The LMDB key `{identity_id}\0{type}`, identity ids and credential type bytes stay readable, as do
  identities (display names, emails, handles, attributes, status), identity indexes, groups, group
  indexes, edges, edge indexes, record counts, ciphertext lengths, check records and LMDB free
  pages.
- Each credential value is one authenticated-encrypted record sealed with a 32-byte data
  encryption key (DEK). Keys are read from a key file outside the database directory. Encryption
  is mandatory and every database has its own key (section 1).
- A key file holds one or more raw keys and names the active key for new records. The database
  holds one check record per key id it has admitted. DEK rotation, a key encryption key (KEK) and
  OpenBao wrapping are later hardening work, not part of this implementation; the formats and
  startup rules already support rotation, KEK and OpenBao wrapping without a second format change
  (sections 4 and 5).
- No code path stores or serves plaintext credentials. The daemon never creates a key. Startup
  refuses plaintext databases. Authentication failure of a record is an internal `CredentialDamaged`
  error, never "no credential".
- Out of scope: implementing rotation, KEK or OpenBao wrapping; the hot backup tool; an audit
  namespace; per-client ACLs; encrypting other namespaces; physical erasure guarantees;
  anti-rollback state. The backup rule is in section 10.

## 1. Threat model

Protected:

- A stolen disk, copied database directory or leaked backup without the key file exposes no
  credential plaintext. Password hashes (SCRAM stored keys and Argon2id PHC strings), TOTP secrets
  and accepted steps, and WebAuthn records are encrypted. The metadata listed in Scope stays
  readable; check records expose key ids and ciphertext, not keys.
- A wrong key, missing key, malformed key file or failed check record prevents startup before any
  listener or worker starts.
- Modification of a record's version, key id, nonce, ciphertext, tag or associated data fails
  authentication and reports `CredentialDamaged`. Swapping a record to another identity, type or
  namespace fails because the associated data binds the namespace, full LMDB key and record header
  (section 3).

Not protected:

- Root on the host, the daemon's user, or access to the running process's memory. The key ring and
  transient plaintext are in the daemon's address space; root can read memory or replace the
  binary. Locking, core-dump advice and wiping reduce accidental disclosure but are not a boundary
  against root.
- An attacker who has both the database file and the key file can decrypt every credential and
  forge records.
- **Write access to the database file is a full compromise.** Identities, indexes, groups and edges
  are neither encrypted nor authenticated. An attacker with write access can grant roles, change
  an email or handle, point another account at an identity they control, or delete data without
  touching a credential. Encryption of credentials protects confidentiality of a copied file, not
  the integrity of a writable database.
- Deletion and rollback are documented limitations. Deleting a credential record is
  indistinguishable from a credential that was never configured. Replacing a record with an older
  valid ciphertext for the same key id, namespace, LMDB key and version authenticates, because the
  record format has no freshness counter. Replaying an old encrypted TOTP row restores the old
  secret and last accepted step, so a code whose step is above the restored step can verify again
  inside its time window; restoring an older whole database has the same effect. No anti-rollback
  state exists.
- Cross-database record movement is not detected by the record format. The associated data binds
  the namespace, LMDB key and record header, not a database identity, so a record from another
  database encrypted under the same key and the same identity id and type authenticates. Every
  database must have its own key; a key file is not shared between databases. Backups and restores
  of one database use that database's key.
- Ciphertext length equals plaintext length, so credential type and rough size remain visible.
  Access patterns and timing are unchanged outside the equal-cost rules in section 8.

## 2. Algorithm and nonce

The comparison uses the installed Zig 0.15.2 std source and base OpenSSL 3.5.6 headers and
source, not general algorithm reputation.

| Candidate | Availability | Key / nonce / tag | Overhead | Nonce safety and per-key limit |
|---|---|---|---|---|
| XChaCha20-Poly1305, random nonce | Zig std `std.crypto.aead.chacha_poly.XChaCha20Poly1305` (`std/crypto/chacha20.zig`); base OpenSSL has no XChaCha20-Poly1305 (`openssl list -cipher-algorithms`) | 32 / 24 / 16 bytes | 45 bytes | Fresh 24-byte random nonce per seal; collision probability for q records is about q(q-1)/2^193. A 2^-32 collision probability allows about 2^80 records per key (draft-irtf-cfrg-xchacha-03 section 2.1); no practical limit. |
| AES-256-GCM, random nonce | Zig std `std.crypto.aead.aes_gcm.Aes256Gcm` (`std/crypto/aes_gcm.zig`; plaintext length assert `16 * ((1 << 32) - 2)`); base OpenSSL `EVP_aes_256_gcm()` (`/usr/include/openssl/evp.h`) | 32 / 12 / 16 bytes | 33 bytes | 96-bit random nonce. NIST SP 800-38D sections 8 and 8.3 cap random-IV invocations at 2^32 per key across all instances and require nonce-reuse probability at or below 2^-32. Restarts, restored backups and two database copies have no shared counter, so the cap cannot be enforced locally. |
| AES-256-GCM-SIV, random nonce | Not in Zig 0.15.2 std (`std/crypto` has no SIV AEAD); base OpenSSL 3.5.6 default provider has `AES-256-GCM-SIV` (`/usr/src/crypto/openssl/providers/defltprov.c`; `doc/man7/EVP_CIPHER-AES.pod`, added in OpenSSL 3.2) fetched with `EVP_CIPHER_fetch` (`doc/man3/EVP_EncryptInit.pod`); no `EVP_aes_256_gcm_siv()` in `/usr/include/openssl/evp.h` | 32 / 12 / 16 bytes | 33 bytes | Nonce misuse resistant; repeated nonce leaks only plaintext equality. RFC 8452 section 9 recommends random nonces; for a 4096-byte maximum plaintext its random-nonce bound allows 2^64 messages per key with advantage at most 2^-32. Adds an EVP context and C-interop path beside Zig std. |

XChaCha20-Poly1305 uses a fresh random 24-byte nonce for every seal, including rewrites and
rotation, so it has no persisted counter or state that a restart resets. A restored backup and a
live original draw independent random nonces. `std.crypto.random.bytes` uses `arc4random_buf`
when libc is linked (`std/crypto/tlcsprng.zig`; `std/posix.zig` falls back to `getrandom`). The
single-message limit asserted by Zig std is `m.len <= 64 * ((1 << 32) - 1)`
(`std/crypto/chacha20.zig`), far above 4096 bytes. AES-based records save 12 bytes per record,
which does not matter for LMDB pages or wire frames; AES-256-GCM needs a cross-copy write cap and
AES-256-GCM-SIV exists only through OpenSSL here.

Recommendation: **XChaCha20-Poly1305 with a fresh 24-byte random nonce per record**. The record
version byte fixes version 1 to this algorithm; a future algorithm change is a new record version,
not a reinterpretation of version 1.

## 3. Record format

All integers are big-endian. A credential record is exactly:

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 1 | record version | `0x01`; any other value is `CredentialDamaged` |
| 1 | 4 | key id | nonzero `u32`; must be a key id admitted by the database and in the process key ring |
| 5 | 24 | nonce | fresh random bytes for every seal |
| 29 | N | ciphertext | XChaCha20-Poly1305 ciphertext; N equals plaintext length, 1..4096 |
| 29 + N | 16 | tag | Poly1305 authentication tag |

The header is bytes 0 through 28 (29 bytes). Record length is `45 + N` bytes, overhead is 45
bytes, minimum is 46 bytes and maximum is 4141 bytes. A shorter or longer record, a length other
than `45 + N` for `N` in 1..4096, or a version other than 1 is rejected before decryption.
Per-type plaintext validation runs after authentication: SCRAM exactly 100 bytes, TOTP exactly 28
bytes (20-byte TOTP values are rejected), WebAuthn a valid length-prefixed layout up to 4096
bytes, Argon2id a valid PHC string up to 160 bytes.

Associated data uses the namespace, full LMDB key and record header, never ciphertext or tag:

| AAD offset | Size | Field |
|---|---|---|
| 0 | 1 | AAD version `0x01` |
| 1 | 1 | namespace length `11` |
| 2 | 11 | namespace `"credentials"` |
| 13 | 2 | `u16` length of the LMDB key |
| 15 | key length | full LMDB key `{identity_id}\0{type_byte}` |
| 15 + key length | 29 | record header bytes 0 through 28: version, key id, nonce |

AAD length is `44 + lmdb_key.len`; identity ids are 1..200 bytes, so a credential LMDB key is
3..202 bytes and AAD is 47..246 bytes. Length-prefixing namespace and key makes the concatenation
unambiguous, the header binds version, key id and nonce, and the full LMDB key binds identity id
and type. The database identity is not in AAD; see section 1.

Sizes and comptime assertions:

```
pub const WEBAUTHN_VALUE_MAX = 4096;
pub const PLAINTEXT_MIN = 1;
pub const PLAINTEXT_MAX = 4096;
pub const HEADER_LEN = 1 + 4 + 24; // 29
pub const TAG_LEN = 16;
pub const RECORD_OVERHEAD = HEADER_LEN + TAG_LEN; // 45
pub const RECORD_MIN = PLAINTEXT_MIN + RECORD_OVERHEAD; // 46
pub const RECORD_MAX = PLAINTEXT_MAX + RECORD_OVERHEAD; // 4141
pub const CREDENTIAL_KEY_MAX = keys.ID_LEN_MAX + 2; // 202
pub const AAD_MAX = 15 + CREDENTIAL_KEY_MAX + HEADER_LEN; // 246

const XChaCha20Poly1305 = std.crypto.aead.chacha_poly.XChaCha20Poly1305;

comptime {
    std.debug.assert(XChaCha20Poly1305.key_length == 32);
    std.debug.assert(XChaCha20Poly1305.nonce_length == 24);
    std.debug.assert(XChaCha20Poly1305.tag_length == TAG_LEN);
    std.debug.assert(PLAINTEXT_MAX == @max(
        crypto.CREDENTIAL_LEN, // 100
        crypto.TOTP_SECRET_LEN + @sizeOf(u64), // 28
        crypto.ARGON2_PHC_MAX_LEN, // 160
        WEBAUTHN_VALUE_MAX, // 4096
    ));
    std.debug.assert(PLAINTEXT_MAX == 4096);
    std.debug.assert(RECORD_MAX == 4141);
    std.debug.assert(AAD_MAX == 246);
    std.debug.assert(CREDENTIAL_KEY_MAX <= keys.KEY_LEN_MAX); // 511
}
```

## 4. Key file

The key file is a strict ASCII text file with LF line endings. Its grammar is:

```
identityd-key-v1\n
active <kid>\n
key <kid> raw <payload>\n
... (one or more key lines)
```

- `<kid>` is 8 lowercase hexadecimal digits encoding a nonzero 32-bit key id. Key id 0 is reserved.
- `<payload>` is base64url (RFC 4648 section 5) without padding and with canonical trailing bits.
  For wrapper `raw`, it decodes to exactly 32 bytes (43 characters).
- Line 1 is exactly `identityd-key-v1`. Line 2 is exactly one `active` line and its key id must
  appear in exactly one `key` line. Lines 3 onward are 1..64 key lines with unique key ids.
- The wrapper token is 1..32 lowercase ASCII letters, digits and hyphens. This milestone accepts
  only `raw`; unknown wrappers fail startup naming the line number and error, never the wrapper
  text or payload. The same grammar carries later KEK or OpenBao wrapper tokens and payload
  formats without changing the record format, check records or line grammar.
- No blank lines, comments, CR characters, extra fields or trailing bytes. Maximum file size is
  65536 bytes; maximum line length is 4096 bytes. A single raw key file is 94 bytes (17 header +
  16 active + 61 key line). Duplicate key ids, duplicate active lines, missing lines and key id 0
  are startup errors.

Creation:

- `idctl keygen --out <path>` is an offline command that does not connect to the daemon. It draws
  a nonzero random key id and 32 random bytes from `std.crypto.random`, creates a new file with
  `O_CREAT | O_EXCL | O_WRONLY`, writes mode 0600, writes the header, active line and one raw key
  line, fsyncs the file and parent directory, and prints only the key id. It never overwrites an
  existing file or prints key bytes.
- Run the command as the daemon's effective user, for example
  `doas -u <daemon-user> idctl keygen --out <path>`. Running it as root produces a root-owned file
  that the daemon refuses; the startup error names the expected owner and mode and the actual owner
  and mode. A secret manager agent may create a temporary file in the key directory, set mode 0400
  or 0600 and owner to the daemon's effective uid, fsync and rename it into place. A replacement
  while the daemon runs is read only at the next start. The daemon never writes or creates a key
  file and never reloads keys on a signal.

Path, owner and permission checks on the open descriptor:

- `[credentials] key_file` is an absolute path. Before opening it, the daemon resolves the
  canonical path of the nearest existing parent of the database directory (the directory may not
  exist on a first start), appends the remaining components, and resolves the key path; it refuses
  if the key file is inside the resulting database directory path or equal to it.
- The daemon opens with `O_RDONLY | O_CLOEXEC | O_NOFOLLOW` (FreeBSD `open(2)`;
  `/usr/include/sys/fcntl.h`) and checks with `fstat`: regular file, owner equal to daemon effective
  uid, mode exactly 0400 or 0600 (no group or other bits), link count 1, size 1..65536. It reads
  exactly the file size from that descriptor, verifies with a second `fstat` that device, inode,
  size and mtime did not change, checks there is no extra byte and closes the descriptor. Wrong
  type, owner, mode, link count, size, changed file or bad format fails startup naming expected and
  actual owner/mode for ownership errors. The key directory is operator-managed and outside the
  database directory.

Multiple keys: a key file holds up to 64 raw keys; `active` selects the key id for new records.
The database owns the set of admitted key ids, one check record per key (section 5). Startup builds
the process key ring from the keys the database admits, not from extra file entries. Rotation adds
a key line, admits its check, switches `active`, re-encrypts records and retires old checks without
closing the daemon for a format change; implementation is future work (section 5).

Memory: one process key ring is described in section 5. The startup file-read buffer (at most
65536 bytes), parser buffers, credential scratch buffers, writer op buffers and crypto-job buffers
are unlocked fixed or allocator buffers and are wiped after use. The only locked allocation is the
process key ring.

## 5. Database header, startup behavior and rotation

The database has no database-wide active key id. Each admitted key id has one check record in the
`credentials` namespace under a reserved key:

```
header key = 0x00 || "identityd-cred-key-v1" || u32_be(key id)
```

The literal `"identityd-cred-key-v1"` is 21 bytes, so the key is 26 bytes. Every identity key
starts with an identity id character and every credential key is `{identity_id}\0{type}`, so the
leading NUL makes a reserved key impossible to collide with a credential key. A prefix scan of
`0x00 || "identityd-cred-key-v1"` (22 bytes) lists all admitted key ids.

Each value is exactly 82 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `"IDCE"` |
| 4 | 1 | header version `0x01` |
| 5 | 1 | algorithm `0x01` (XChaCha20-Poly1305) |
| 6 | 4 | key id, nonzero `u32` big-endian, equal to the key suffix |
| 10 | 24 | random check nonce |
| 34 | 32 | check ciphertext |
| 66 | 16 | check tag |

The check plaintext is a fixed 32-byte constant: 29 ASCII bytes `identityd credential check v1`
followed by three zero bytes. The check AAD is the 30-byte ASCII label
`identityd-credentials-check-v1` followed by header bytes 0 through 33 (34 bytes), 64 bytes total.
It is sealed with that key id's DEK and XChaCha20-Poly1305. A malformed value, wrong size, wrong
magic/version/algorithm, mismatched suffix key id or failed authentication fails startup.

Startup order in `src/daemon/main.zig` (`run`):

1. Parse config. Mandatory `[credentials] key_file` must be set; otherwise fail before opening the
   database. Read and validate the key file and build the active key reference.
2. Open the LMDB environment once through `LmdbBackend.open`. Its `openTable` creates missing
   namespaces in a write transaction; creating missing empty namespaces does not alter a record.
   Do not open the environment a second time.
3. Run one startup transaction that scans only the `0x00` reserved key prefix for check records.
   Any key under that prefix that is not a valid check key fails startup as `BadCheckKey`. Only
   when there are no check records does it look for a first user record in each user namespace,
   `credentials` included. If there are no check records and no user records, the database is new
   and empty: require the active key from the key file, write its check record in this
   transaction, verify it and commit. Extra keys in the file are ignored. If there are no check
   records and at least one user record, the database is plaintext or its check records were
   removed: abort and fail with a clear `PlaintextDatabase` message naming the database path,
   naming both causes (plaintext database or check records removed), and instructing the operator
   to create a new database (section 6). If check records exist, verify every one as below, do
   not visit non-check rows and do not write records.
4. Verify every database-listed check record against the key file: every listed key id must have a
   key line and a valid check; fail naming the key id if missing or failed. The
   active key id must be one of the listed ids; fail with `ActiveKeyNotInDatabase` otherwise. Extra
   key lines in the file that the database does not list are allowed and ignored. No record scan is
   performed; a damaged credential is handled on read (section 8).
5. Build and lock the process key ring from the verified database-listed keys only, then initialize
   the daemon, start threads and bind listeners. Startup verification finishes before the first
   request.

Process key ring:

- One `KeyRing` belongs to the daemon main thread. It is allocated as one page-aligned 4096-byte
  allocation containing at most 64 entries of 4-byte key id plus 32-byte key (2304 bytes) and a
  small header (less than 4096 bytes total). It is filled before any thread starts, then never
  mutated. Writer and workers receive a `*const KeyRing` after it is built; they only read it.
  The ring header stores the key count and active key id. Publication through thread creation
  establishes the order, so no lock is needed. After the ring is filled, the main thread wipes the
  temporary key-file read and parser buffers before starting threads.
- The allocation is locked with `mlock(2)` and advised with `MADV_NOCORE` (`madvise(2)`;
  `/usr/include/sys/mman.h`). One 4096-byte page is 4 KiB of the 64 KiB FreeBSD default login class
  `memlock` limit (`login.conf(5)`), leaving about 60 KiB of headroom. Failure of `mlock` or
  `MADV_NOCORE` on this page fails startup with a diagnostic naming the resource limit.
- Scratch buffers are not locked: the same plaintext passes through unlocked crypto jobs, writer
  ops and reply buffers, so wiping is the rule there. The startup key file read buffer and parser
  buffers are also unlocked and wiped before release. The only locked allocation is the key ring
  page.
- On shutdown, after listening stops and every thread that can read the ring (workers, writer,
  crypto pool, handshake threads, TLS reload thread) has been joined, the main thread wipes the
  ring with `crypto.secureZero` (`std.crypto.secureZero`; `src/engine/crypto.zig`), `munlock`s it
  and frees it. Failed startup paths join any started threads before the same wipe. No path wipes
  before a reader thread is joined. The key is never in a core file through this page because of
  `MADV_NOCORE`; transient plaintext in unlocked memory follows section 1.

Startup matrix:

| Database state | Key configuration | Startup behavior |
|---|---|---|
| Encrypted, every listed check exists | Valid key file, every listed key present and check passes, active key listed | Start; log verified key ids and active id, never key bytes. Extra file keys ignored. |
| Encrypted, wrong key | Key file with wrong key for a listed id; check fails | Fatal `CredentialCheckFailed` before listen; no request and no fallback. |
| Encrypted, database lists a key id missing from the file | File lacks a listed key id | Fatal `MissingDatabaseKey` naming the id. Operator action: restore that key line to the file. |
| Encrypted, active key not in database | File active id not among listed checks | Fatal `ActiveKeyNotInDatabase`. Operator action: admit that key with the rotation tool, or set `active` to a listed key. |
| Encrypted, file has extra key | File lists a key not listed by database | Start; extra key is ignored and not in the key ring. It becomes usable only after a check is admitted and the daemon restarts. |
| Encrypted, key setting removed or file missing/unreadable | `key_file` unset, file missing, directory, wrong owner/mode, oversized, symlink, malformed grammar, duplicate ids, unknown wrapper | Fatal before listen naming the setting/path and expected and actual owner/mode; removing the setting cannot make the database plaintext or start without a key. |
| Encrypted, header corrupt | Malformed reserved key/value, wrong magic/version/algorithm, key id mismatch, bad size | Fatal `CredentialHeaderCorrupt`; no repair or header replacement. A missing check record with user records is reported as `PlaintextDatabase`, as the next row says. |
| New empty database (no check, no user records) | Valid key file with active key | Create check record for the active key in the startup transaction, verify, commit and start. Extra file keys ignored. |
| New empty database | No `key_file`, missing/unreadable/invalid key file | Fatal before opening or creating the database: `CredentialKeyRequired` or key-file error. No key is generated and no plaintext database is created. |
| Any existing database | No `key_file` configured | Fatal `CredentialKeyRequired` before opening; removing the setting cannot start an encrypted database or turn one plaintext. |
| No check records and user records exist (plaintext database or its check records were removed) | Valid key file | Fatal `PlaintextDatabase` with path, both causes (plaintext database or check records removed) and new-database instruction; no migration path, no header write, no serving. Existing records are not modified. |

Rotation (header format fixed now, implementation later):

The header is one check record per admitted key id; `active` is only in the key file. A future
offline `identityd-rotate` tool adds a check record (`add-key`), re-encrypts records with a target
key id independent of `active` (`re-encrypt`), and removes a check record after verifying no
credential record uses that key id (`retire`). An operator updates the key file atomically with a
temporary file, fsync and rename; tool transactions commit atomically. Start the daemon between
steps only from a row below; every row starts.

| Step | Key file | Database check records | Credential records | Startup after crash at this step |
|---|---|---|---|---|
| R0 initial | `active K1; keys K1` | `C1` | all `K1` | Starts: verifies `C1`, active `K1` listed, new writes use `K1`. |
| R1 add candidate | `active K1; keys K1, K2` | `C1` | all `K1` | Starts: verifies `C1`, ignores extra `K2`, new writes use `K1`. |
| R2 admit key | `active K1; keys K1, K2` | `C1, C2` | all `K1` | Starts: verifies both checks, active `K1` listed, new writes use `K1`. A crash during `add-key` leaves R1 or R2. |
| R3 switch active | `active K2; keys K1, K2` | `C1, C2` | all `K1` | Starts: verifies both checks, active `K2` listed, new writes use `K2`; old `K1` records still read. |
| R4 re-encrypt in progress | `active K2; keys K1, K2` | `C1, C2` | mixture of `K1` and `K2` | Starts: both checks and keys exist; reads both, new writes use `K2`. Re-run `re-encrypt` to finish remaining `K1` records. |
| R5 re-encrypt complete | `active K2; keys K1, K2` | `C1, C2` | all `K2` | Starts: verifies both checks, new writes use `K2`. |
| R6 retire old check | `active K2; keys K1, K2` | `C2` | all `K2` | Starts: verifies `C2`, active `K2` listed, ignores extra `K1`. `retire` refuses while any record uses `K1`. |
| R7 remove old key line | `active K2; keys K2` | `C2` | all `K2` | Starts: verifies `C2`, active `K2` listed. |

Key file and database mismatches outside the table:

- Key file lists a key the database does not list: allowed and ignored, as in R1 and R6. If that key
  is set `active`, startup fails `ActiveKeyNotInDatabase`; the one operator action is to run
  `add-key` for it (then restart) or change `active` to a listed id.
- Database lists a key the key file no longer has: startup fails `MissingDatabaseKey`. If the old
  key has no records left and is being retired, restore its key line, run `retire` to delete its
  check record, then remove the key line; otherwise restore the key line. Startup never removes a
  check record on its own.
- Last record under an old key is gone: the database still lists the old check and startup still
  requires the old key until `retire` deletes that check record. After `retire`, the old key may
  remain as an ignored extra line (R6) and can then be removed (R7). `retire` is the one action
  that removes the check; startup does not infer retirement from record counts.
- KEK and OpenBao wrapping later change how a key line's 32-byte DEK is recovered in the key ring,
  not the check record key/value, record header or rotation rows.

Why the header does not use one global active field: two files cannot switch atomically, and a
fatal mismatch after a crash would make rotation non-recoverable. Per-key check records make every
crash state above startable, and `active` belongs only to the key file that selects new-record
encryption.

## 6. Plaintext databases

Encryption is mandatory. An existing database with user records and no check records is refused
with `PlaintextDatabase`; the message names the database path, both causes (a plaintext database or
check records that were removed), and tells the operator to create a new database. There is no
supported migration path. Documentation describes stopping the daemon, moving or removing the old
database directory, provisioning a key with `idctl keygen` or an agent, and starting the daemon to
initialize a new encrypted database. TOTP records are exactly 28 bytes; 20-byte TOTP values are not
accepted.

In-place encryption is not offered because LMDB uses copy-on-write pages (`lmdb.h`) and tracks
freed pages for reuse without scrubbing their old contents (`mdb.c` `mdb_page_touch`,
`mdb_page_malloc` and `mdb_freelist_save`); rewriting records would leave old plaintext in free
pages and earlier file pages. Even a compacting copy (`MDB_CP_COMPACT` in `lmdb.h`, `mdb_copy -c`
in `mdb_copy.1`) creates a new file while the old plaintext file remains on disk. A new database
created with check records and encrypted writes never contains credential plaintext in live or
free pages.

## 7. Where it runs in the code

New modules:

- `src/engine/credential_crypto.zig`: record constants and comptime assertions, `buildAad`, `seal`,
  `open`, `KeyRing` and fixed `PlaintextBuf`/`RecordBuf`/`AadBuf`/`Work` buffers with `wipe`. It
  imports Zig std crypto and never allocates.
- `src/core/credential_key.zig`: descriptor checks and parser (`loadKeyFile`, `parseKeyFile`),
  key-file creation (`createKeyFile`), single locked ring allocation/copy/wipe
  (`KeyRing.initLocked`, `KeyRing.wipeAndUnlock`), and check record encode/verify/scan
  (`encodeCheck`, `verifyCheck`, `scanChecks`).

Store API (`src/store/credential_store.zig`):

- `lookupIn(txn, id, t, ring, out) Error!?[]const u8` and
  `getIn(batch, id, t, ring, out) Error!?[]const u8`: fetch the record bytes; absent returns null;
  otherwise `credential_crypto.open(ring, bytes, NS_CREDENTIALS, key, out)` returns the slice in
  caller-owned `PlaintextBuf`. Caller wipes with `defer out.wipe()`. Format, key-id or tag failure
  returns `error.CredentialDamaged`, never null; no heap allocation.
- `putEncryptedIn(batch, id, t, plaintext, ring, work) Error!void`: validates shape, builds AAD and
  header in `work`, generates a fresh nonce, seals into `work`, calls `batch.put`; work is wiped
  after the operation and `batch.put` copies the value into LMDB. Encryption adds no allocation to
  read or write paths; the existing writer `Op.create` allocation remains unchanged.
- `presenceIn(batch, id, t) Error!bool`: raw LMDB key lookup without decrypting, used where only
  whether a row exists matters (the SCRAM row while PHC is used, the password row in
  `upgradeScramIn`, and the `has*` probes); a present damaged row returns true.
- `setPasswordIn`: encrypts PHC and optional SCRAM rows in the caller's batch. `upgradeScramIn`:
  decrypts the stored PHC row with `getIn`, compares it to `expected_phc`, and checks the password
  row with `presenceIn` only; a present damaged row counts as existing and is never overwritten.
  Damaged PHC returns `CredentialDamaged` with no write. `setTotpIn`: seals exactly 28 bytes.
  `verifyTotpIn`: authenticates and decrypts the TOTP row, checks step, and on success seals the
  same secret with the new step and puts it in the same child transaction; damaged row fails with
  no rewrite. `removeIn`, `removeTypeIn`, `removeAllIn` delete keys only.
- Self-contained tool/test wrappers (`setPassword`, `setPasswordWithIterations`, `verifyPassword`,
  `getScramCredential`, `removePassword`, `setTotp`, `setTotpSecret`, `verifyTotp`, `removeTotp`,
  `setWebAuthn`, `getWebAuthn`, `removeWebAuthn`, `setArgon2Phc`, `getArgon2Phc`,
  `setPasswordArgon2`, `verifyPasswordArgon2`, `removeArgon2`, `removeAll`) take the ring/work,
  decrypt only after authentication, return `CredentialDamaged` on failure and wipe buffers.
  `WebAuthnData.deinit` wipes its bytes; `getArgon2Phc` callers wipe. `hasTotp`, `hasScram` and
  `hasPassword` test raw key presence only and return true for a present damaged row.
  `decodeTotpValue` accepts only 28 bytes on the encrypted path; `encodeTotpValue` writes 28 bytes;
  `buildKey`, `assertScramShape`, `assertPhcShape` and `assertWebAuthnShape` keep their plaintext
  rules.

Writer (`src/core/writer.zig`):

- The writer holds a `*const KeyRing` pointer (no copy) and one unlocked `Work` scratch. `init`
  takes the validated ring and scratch; `deinit` wipes scratch. `applySetPassword`,
  `applyUpgradeScram`, `applySetTotp`, `applyVerifyTotp` and `applyRemoveCredential` call the
  matching store functions. `applyVerifyTotp` checks identity status first; inactive or missing
  identities answer verified false without decrypting. `StoreError` adds `CredentialDamaged`;
  `classify` maps it to `Storage` with detail `CredentialDamaged`, and the existing writer failure
  log contains no credential data. `Op.destroy` continues wiping the op allocation; `keysMax` and
  group-commit accounting are unchanged. `upgrade_scram` remains best-effort after a verified
  password; a damaged PHC or existing password row logs the failure and skips the optional
  upgrade, and the worker still answers the verified password result true.

Worker (`src/proto/worker.zig`):

- Each worker holds a `*const KeyRing` pointer (no copy) and one unlocked `Work` scratch; the main
  thread owns, fills and wipes the single ring after workers and writer are joined. Worker options
  carry the pointer during init. Threads only read the immutable ring; no lock is needed.
- `ReadError` adds `CredentialDamaged`; `queueReadError` maps it to `internal` `CredentialDamaged`
  without request data. Handlers use fixed worker `Work` buffers, never the heap; replies keep
  their existing wiping. `handleVerifyPassword`: unknown or non-active identities do not decrypt
  and keep the existing dummy Argon2id job answering false. For an active identity, when a PHC row
  exists, decrypt only the Argon2id PHC row and test the SCRAM row by raw presence (no decrypt):
  a valid PHC login works even if the SCRAM row is damaged, and presence true still suppresses the
  optional SCRAM upgrade. When no PHC row exists and a SCRAM row is present, decrypt only the
  SCRAM row. A damaged row that is actually used returns `internal` `CredentialDamaged`
  immediately; no new pending kind and no dummy Argon2id run is added. The existing
  `handleSetPassword`, `handleSetTotp`, `handleVerifyTotp` and `handleRemoveCredential` submit
  writer ops; `handleGetScramCredential` decrypts only the used SCRAM row and returns internal on
  damage instead of `CredentialNotFound`. Pending kinds and delivery paths stay as today.

Other integration points:

- `src/daemon/main.zig`: `run` validates key file before open, opens LMDB once, runs the startup
  transaction, builds/locks the process key ring, passes it to `Daemon.init` and wipes it after
  joins. `src/proto/server.zig`: `Options` carries the ring pointer; `Daemon.init` passes it to
  writer and workers without copying; `NAMESPACES` is unchanged. `src/core/config.zig`: new
  `[credentials] key_file` absolute-path key with duplicate/unknown checks; sample documents it and
  tests, smoke and benchmark create a key before starting. `src/ctl/main.zig`: offline `keygen`
  parses before `Client.connect`. `src/engine/lmdb.zig`: no new namespace; `MAX_DBS` unchanged.
- No key copy is written to logs, protocol frames or the database. Rotation is not implemented in
  this milestone.

## 8. Failure of one record

A present credential value that fails format validation or authentication is reported as
`error.CredentialDamaged`, answered as `err` `internal` with message `CredentialDamaged` at once,
as `InvalidPhc` and `InvalidScramCredential` are answered today. It does not run a dummy Argon2id
job: the response already differs from the `false` answer, so a dummy hash hides nothing. Unknown
identities, non-active identities and identities without credentials keep the existing dummy
Argon2id and false answer, preserving the equal-cost and existence rules of
[doc/ARCHITECTURE.md](../ARCHITECTURE.md) section 7.

Logging: each reported failure writes one scoped error line recording `namespace=credentials`,
`identity=<id>` (already readable in the LMDB key), `type=<name>`, `key_id=<u32>`, `version=<byte>`
and `reason=<BadLength|BadVersion|UnknownKeyId|AuthenticationFailed|InvalidPlaintext>`, plus the
existing worker/slot/generation/request or writer context. It never logs plaintext credential bytes,
PHC or SCRAM strings, TOTP secrets, WebAuthn bytes, ciphertext, tag, nonce, key bytes or key-file
content. Worker read damage lines and writer write damage lines use one shared limiter
implementation on the monotonic clock: each worker and the writer thread keeps its own state and
logs at most 16 lines per 60-second window. Excess failures are counted and the suppressed count
is reported at the next window, so a client repeating a damaged request cannot drive unbounded
synchronous log output on a loop thread or the writer thread. When the monotonic clock cannot be
read, the open window does not rotate and the limit stays in effect: at most 16 lines are logged
until the clock is readable again, and a window opened during the clock failure is stamped by the
first readable reading.

Client answers and behavior:

- `verify_password`: for an active identity, a damaged PHC row when PHC is used returns internal
  `CredentialDamaged`; a damaged SCRAM row is not decrypted when PHC is present and used, so it
  does not block a valid Argon2id login and presence true still suppresses upgrade; when PHC is
  absent, a damaged SCRAM row used for verification returns internal. Unknown, non-active and
  no-credential paths are unchanged (dummy Argon2id, false).
- `get_scram_credential`: active damaged SCRAM returns internal `CredentialDamaged`, never
  `not_found` `CredentialNotFound`; unknown or inactive identities keep `CredentialNotFound`
  without decrypting.
- `verify_totp`: the writer fails the child transaction with `Storage` detail `CredentialDamaged`;
  no rewrite and no code acceptance; client receives internal `CredentialDamaged`. A 20-byte TOTP
  value is invalid (damaged) in an encrypted record. Inactive or missing identities keep verified
  false without decrypting.
- `upgrade_scram`: damaged PHC or existing password presence logs the writer failure and skips the
  optional upgrade; the worker answers the already verified password true and does not overwrite.
- `set_password`, `set_totp` and `remove_credential`: explicit writes do not decrypt an old value;
  they may replace or delete a damaged row as an operator-authorized mutation. They do not treat
  absence as damage or damage as absence.
- `hasTotp`, `hasScram` and `hasPassword`: a present damaged row reports true by raw presence.

Read and authentication paths never return a damaged record as null, never skip it as missing and
never delete or replace it. Explicit mutating writes may replace or delete a damaged row as listed
above; a damaged record is never served as plaintext.

## 9. Cost

The figures in this section are the design-time prototype measurements. The implementation
benchmark, acceptance results and missed targets are kept separate in
[doc/BENCHMARKS.md](../BENCHMARKS.md).

Measured with a throwaway ReleaseSafe Zig 0.15.2 program (scratch area for this design) using
`std.crypto.aead.chacha_poly.XChaCha20Poly1305`, a fresh 24-byte random nonce per seal
(`std.crypto.random.bytes`), a 77-byte AAD (31-byte user id plus NUL and type byte), and the record
format of section 3. Iterations: 2,000,000 per size for 28, 100 and 160 bytes, 400,000 for 4096
bytes; three process runs on a shared 20-thread 2.10 GHz x86_64 FreeBSD 15.1 host. Times in
microseconds per operation, medians with minimum..maximum over three runs:

| Plaintext size (credential) | Seal (encrypt, includes random nonce) | Open (decrypt) | Seal + open |
|---|---|---|---|
| 28 (TOTP) | 1.180 (1.089..1.195) | 1.170 (0.936..1.195) | 2.284 (2.131..2.350) |
| 100 (SCRAM) | 1.615 (1.444..1.780) | 1.305 (1.165..1.495) | 3.085 (2.609..3.110) |
| 160 (Argon2id PHC max) | 1.635 (1.600..1.695) | 1.340 (1.310..1.440) | 3.005 (2.975..3.040) |
| 4096 (WebAuthn max) | 15.650 (13.924..17.050) | 16.300 (15.375..17.200) | 32.850 (29.299..33.350) |

The maximum AAD length is 246 bytes rather than 77; about 11 extra Poly1305 blocks, below the run
spread. Throughput at 4096 bytes is about 230-285 MiB/s; fixed overhead dominates small records.
ReleaseSafe figures measured on 0.2.6 in [doc/BENCHMARKS.md](../BENCHMARKS.md): `get` about 1.00 us
daemon CPU per request at depth 32; TOTP verify about 2.0 us; SCRAM verify about 2.7 ms;
Argon2id verify about 59 ms; writer group commit about 43k-50k writes/s at depth 32.

- `verify_password` decrypts only the row it uses: 160-byte PHC about 1.34 us, or 100-byte SCRAM
  about 1.31 us when PHC is absent. This is negligible beside 59 ms of Argon2id (about 0.002
  percent) or 2.7 ms of SCRAM (about 0.05 percent).
- `get_scram_credential` adds about 1.3 us to a worker read; `set_password` adds about 2.95 us of
  writer encryption for two rows; `set_totp` adds about 1.2 us; `verify_totp` adds about 2.3 us of
  writer work (open plus seal 28 bytes).
- A 4096-byte WebAuthn value costs about 16.3 us per open or 15.7 per seal. No wire request returns
  or stores WebAuthn bytes today; if one is added, about 16 us on a loop worker caps one worker near
  60,000 such operations/s and belongs in its benchmark.

Decision from the numbers: encryption and decryption run on the worker loops and writer thread for
current wire records (all at most 160 bytes; worst single open about 1.34 us, seal about 1.62 us).
The operations are bounded, allocation-free pure CPU with no blocking I/O or lock. If a future
handler exposes 4096-byte WebAuthn values on the request path and misses the target below, moving
that seal/open to the existing crypto pool is an internal change that does not alter the format.

Acceptance targets for the implementation benchmark (ReleaseSafe, same host, three runs, report
min/median/max and daemon CPU per request as in [doc/BENCHMARKS.md](../BENCHMARKS.md)):

- New `identityd-bench --credential-crypto` (or equivalent lines in `--crypto-cost`) measures
  seal and open at 28, 100, 160 and 4096 bytes with the real AAD: p50 seal + open at most 4 us for
  sizes at most 160 bytes and at most 40 us for 4096 bytes; p99 open at most 3 us for sizes at most
  160 bytes and at most 25 us for 4096 bytes; spread within 25 percent; zero allocations in record
  functions.
- Credential request benchmark: `get_scram_credential` at depth 1 has p99 at most 10 us above the
  unencrypted control and at depth 32 keeps at least 90 percent of control throughput; `verify`
  password adds at most 5 us daemon CPU per request beside Argon2id; `verify_totp` p99 at depth 1
  is at most 10 us above control; every encrypted credential read reports `read_allocations=0` and
  no internal errors in healthy runs.
- Existing non-credential workloads (`get`, `email`, `has_edge`, `has_path`, `mix`) stay within
  run spread (no more than 5 percent throughput or p99 regression beyond spread).
- Startup key file read, check verification and one key-ring lock complete before listen; this is
  not a per-request target.

## 10. Backup

Hot backup and restore are separate work. The rule that work must follow:

- For credentials, a database backup contains ciphertext only. The whole backup contains LMDB
  identity, group, edge and index records in clear, credential records as ciphertext, and the
  per-key check records. It never contains the key file or key bytes. The key file is stored apart
  from every database backup with separate access control and backup policy; keeping database and
  key in the same place defeats protection against backup theft.
- Every database has its own key; backups of different databases never share a key file. A backup
  of an encrypted database restores with that database's key file; startup verifies every listed
  check before serving. A backup taken while the daemon runs uses LMDB snapshot copy semantics
  (`mdb_env_copy2` or `mdb_copy`, optionally `MDB_CP_COMPACT` / `mdb_copy -c`; `lmdb.h`,
  `mdb_copy.1`); compacting omits free pages, though encrypted free pages contain only ciphertext.
- If the key file is lost, all encrypted credentials in the backup and database are permanently
  unrecoverable; startup refuses the database without the key. Identities, groups and edges remain
  readable only by recovering the file with a separate tool or starting a new database; every
  password, TOTP enrollment and WebAuthn credential must be recreated.
- A restored backup served beside a live original with the same key is safe for nonce uniqueness:
  each new write draws a fresh 192-bit random nonce. Old plaintext directories are not supported.

## 11. Tests

- Independent record vectors: published XChaCha20-Poly1305 vectors (draft-irtf-cfrg-xchacha-03
  appendix A.3.1) plus fixed record-format vectors whose header, AAD, ciphertext and tag are
  computed independently of the Zig implementation and stored as hex literals. Cover sizes 28, 100,
  160 and 4096 and boundary sizes; assert exact bytes, not only round trips.
- Record swaps: swap ciphertexts between two identities of the same type, two types of one
  identity, a credential and a reserved check key, and namespaces in an AAD test; swap nonces, tags
  and whole records; each fails authentication.
- Truncation at every length: for a record of length L, truncate to every length 0..L-1 and assert
  rejection without panic or plaintext output; append bytes and reject trailing data; test boundary
  plaintext lengths 1, 2, 20, 28, 100, 160 and 4096, plus oversize 4097; assert 20-byte TOTP is
  rejected in an encrypted record.
- Flipped bits in every field: flip every byte/bit of version, key id bytes, nonce bytes,
  ciphertext first/middle/last, tag bytes and each AAD component (namespace length, namespace, key
  length, identity id, NUL/type, header version/key id/nonce); every change fails. Include
  exhaustive single-bit flips over a short fixed record and bounds checks.
- Wrong key tests decrypt with a different key under the same key id, an unknown key id, a valid to
  the file but unlisted key id, and a key file whose listed check fails; startup and decrypt fail
  closed. Test a database with two admitted keys: both decrypt, only active seals new records, and
  an extra file key is ignored.
- Startup cases in section 5: encrypted with right key, wrong key, missing/unreadable/wrong-owner/
  wrong-mode/symlink/directory/FIFO/oversize/malformed key file, mode 0400 accepted, 0600 accepted,
  expected and actual owner/mode in errors, file listing an extra key, database-listing a missing
  key, active key not listed, corrupt check magic/version/algorithm/size/key id; new empty database
  with and without key; plaintext database refused with clear message; encrypted database with
  setting removed; startup creates a check record for active key only on new database and modifies
  no record on existing encrypted database. Assert no key is generated and no plaintext is written.
- Header and rotation-state startup fixtures: encode/scan reserved keys and exact 82-byte values;
  build fixtures for every state R0..R7 (key file contents, check records and credential records
  under the appropriate keys) and assert startup outcome for each; assert missing DB key fails,
  extra file key is ignored and active not listed fails.
- Raw database plaintext search: create records with distinctive known plaintext markers for
  SCRAM, TOTP 28-byte, Argon2id PHC and WebAuthn; scan every byte of `data.mdb` and all database
  directory files and assert no marker and no key bytes appear. Check header/check records contain
  only key ids, nonce, check ciphertext and tag.
- Secret wiping: canary every `PlaintextBuf`, `RecordBuf`, AAD buffer, worker/writer scratch,
  key-file read buffer and the process key ring; after success, failure, malformed/truncated record,
  queue failure, thread shutdown and failed startup assert buffers are zero (`crypto.secureZero`)
  and the ring is wiped only after all reader threads join. Test one locked 4096-byte allocation
  against the 64 KiB `memlock` limit through a seam and assert mlock/madvise failure fails startup;
  check scratch buffers are not locked; check key/secret bytes never appear in captured logs.
- Additional checks: nonce uniqueness over many seals; no new heap allocations on credential paths
  (worker reads report `read_allocations=0`); AAD 246 bytes at maximum id and 47 at minimum; key
  file parser
  accepts exactly the grammar and rejects CR, comments, blank lines, trailing bytes, noncanonical
  base64url and sizes over 65536; `handleVerifyPassword` decrypts only the used row, a damaged SCRAM
  row does not block a valid Argon2id login, and a damaged used row answers internal immediately
  with no dummy Argon2id.

## 12. Split

Each pull request leaves `master` working and none adds code that a later one removes. Rotation
and KEK/OpenBao are not implementation PRs.

1. **Crypto module, key file and keygen.** Add `src/engine/credential_crypto.zig` and
   `src/core/credential_key.zig`: record/check constants and comptime assertions, AAD, seal/open,
   key-file parser/open-descriptor checks, locked key-ring allocation, check record encode/scan/
   verify, and offline `idctl keygen --out`. Add independent vectors, swap/truncation/bit-flip,
   wrong-key, key-file grammar/ownership/mode and ring memory/wipe tests. The daemon request path
   and existing database behavior are unchanged; `master` keeps working and no code is added for a
   later PR to remove.
2. **Mandatory encryption turn-on.** Add `[credentials] key_file` config; validate key file before
   open; open LMDB once and perform the startup transaction (new check record creation, plaintext
   refusal, verify every listed check, active rule); build and lock one process key ring and wipe
   it after joins; wire encrypted credential reads/writes through store, writer and worker with
   `CredentialDamaged` immediate answers, decrypt-used-row behavior, 28-byte TOTP and no plaintext
   credential path. In the same PR update tests, smoke test, benchmark fixtures and sample setup to
   create a key first, add the policy/startup/rotation-state tests, and update
   [doc/ARCHITECTURE.md](../ARCHITECTURE.md), [doc/SCHEMA.md](../SCHEMA.md),
   [doc/PROTOCOL.md](../PROTOCOL.md) and the sample configuration. No keyless intermediate path
   exists; `master` works with mandatory encryption and all tests create a key.
3. **Benchmark and acceptance.** Add the `identityd-bench` credential crypto workload or
   `--crypto-cost` lines, credential read/TOTP end-to-end benchmark checks and the section 9
   acceptance targets and results in [doc/BENCHMARKS.md](../BENCHMARKS.md), and set the design
   status. No code is added for a later PR to remove; `master` stays working.

## Decided

- Encryption is mandatory. identityd does not start without a valid key file; there is no opt-out
  and no plaintext credential path in the finished code. Tests, the smoke test, the benchmark and
  the sample setup create a key first.
- The key is created by `idctl keygen --out <path>` or by a secret agent writing the file. The
  daemon never creates a key, not even for an empty database.
- Existing plaintext databases are not converted. Startup refuses a plaintext database with a clear
  message and the documentation describes creating a new database.
- Rollback and TOTP replay by someone with write access to the database file are a documented
  limitation. No anti-rollback state is added.
