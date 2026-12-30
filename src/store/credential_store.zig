//! # Credential Store
//!
//! Stores authentication credentials per identity. Generic over Backend.
//! Supports password (SCRAM-SHA-256 and Argon2id), TOTP and WebAuthn
//! credentials. Every user value is an authenticated encrypted record from
//! `credential_crypto`.
//!
//! ## Namespaces
//!
//! - `credentials`: keys under the `0x00` reserved prefix are key check
//!   records; user records use key `{identity_id}\x00{cred_type}` and an
//!   encrypted record value.
//!
//! ## Credential types (plaintext inside the encrypted record)
//!
//! - password (0x01): 100-byte SCRAM-SHA-256 credential
//! - totp (0x02): secret(20) | last accepted step (u64 BE), 28 bytes
//! - webauthn (0x03): credential_id(2B len + data) + public_key(2B len + data)
//! - argon2id (0x04): Argon2id PHC string (<= 160 bytes)
//!
//! TOTP plaintext must be exactly 28 bytes; a 20-byte encrypted value is
//! invalid and reported as `CredentialDamaged`. The TOTP HMAC key is the
//! first 20 bytes of the 28-byte plaintext.
//!
//! ## Key format
//!
//! `{identity_id}\x00{type_byte}` allows a prefix scan for all credentials of
//! an identity. Check keys sort before user keys.
//!
//! ## Threads
//!
//! `...In` functions run inside a caller's batch. The self-contained methods
//! are wrappers for tools and tests only; in the server, credential writes go
//! through the writer thread's ops like all other writes. Calling the
//! self-contained writers from a loop thread would block it on LMDB's writer
//! lock and escape the map-growth quiesce barrier.

const std = @import("std");
const builtin = @import("builtin");
const backend_mod = @import("backend");
const crypto = @import("crypto");
const keys = @import("store_keys");
const audit_store = @import("audit_store");
const credential_crypto = @import("credential_crypto");
const credential_key = @import("credential_key");

pub const NS_CREDENTIALS = "credentials";
/// Every namespace this store reads and writes (`OpenOptions.namespaces`).
pub const NAMESPACES = [_][]const u8{NS_CREDENTIALS};

/// Namespaces checked for a first user record when there are no check
/// records: credentials (its non-check keys) and every other namespace
/// opened by the daemon, including the audit namespaces. A database with
/// any record here and no check records is refused as a plaintext database,
/// not treated as new.
pub const STARTUP_USER_NAMESPACES = [_][]const u8{
    NS_CREDENTIALS,
    "identities",
    "identity_idx",
    "groups",
    "group_idx",
    "edges",
    "edges_rev",
    audit_store.NS_AUDIT,
};

/// Namespaces the credential tests open for startup, including the
/// metadata namespace startup reads.
pub const STARTUP_DB_NAMESPACES = STARTUP_USER_NAMESPACES ++ [_][]const u8{
    audit_store.NS_AUDIT_META,
};

pub const StartupError = error{
    CredentialHeaderCorrupt,
    CredentialCheckFailed,
    MissingDatabaseKey,
    ActiveKeyNotInDatabase,
    PlaintextDatabase,
};

pub const StartupDiagnostic = struct {
    key_id: u32 = 0,
    reason: []const u8 = "",
    user_records: bool = false,
    created_check: bool = false,
    created_schema_marker: bool = false,
};

pub const Startup = struct {
    ids: [credential_crypto.KEY_MAX]u32 = undefined,
    count: u8 = 0,
    active_key_id: u32 = 0,

    pub fn idsSlice(self: *const Startup) []const u32 {
        std.debug.assert(self.count <= credential_crypto.KEY_MAX);
        return self.ids[0..self.count];
    }
};

pub const CredentialType = enum(u8) {
    password = 0x01,
    totp = 0x02,
    webauthn = 0x03,
    argon2id = 0x04,
};

comptime {
    std.debug.assert(credential_crypto.IDENTITY_ID_MAX == keys.ID_LEN_MAX);
    std.debug.assert(TOTP_VALUE_LEN == 28);
    std.debug.assert(TOTP_VALUE_LEN == crypto.TOTP_SECRET_LEN + @sizeOf(u64));
}

/// Diagnostic of the last damaged record on this thread. Callers copy it
/// into their single error line; it contains no plaintext, ciphertext or key
/// bytes.
pub const Damage = struct {
    key_id: u32 = 0,
    version: u8 = 0,
    type_name: []const u8 = "",
    reason: []const u8 = "",
    identity_buf: [keys.ID_LEN_MAX]u8 = [_]u8{0} ** keys.ID_LEN_MAX,
    identity_len: u16 = 0,

    pub fn identity(self: *const Damage) []const u8 {
        return self.identity_buf[0..self.identity_len];
    }
};

threadlocal var last_damage: Damage = .{};

pub fn lastDamage() Damage {
    return last_damage;
}

/// Maximum credential damage error lines logged per limiter in one window.
pub const DAMAGE_LOG_LIMIT: u32 = 16;
/// Credential damage log window length in monotonic nanoseconds.
pub const DAMAGE_LOG_WINDOW_NS: u64 = 60 * std.time.ns_per_s;

pub const DamageLogDecision = struct {
    log_line: bool = false,
    suppressed_previous: u64 = 0,
};

/// One credential damage log limiter, owned by one thread. Time is passed as
/// monotonic nanoseconds or null when the clock cannot be read. A window
/// opened without a readable clock does not rotate and still stops after
/// DAMAGE_LOG_LIMIT lines; the first readable value stamps that window.
pub const DamageLogLimiter = struct {
    active: bool = false,
    window_timed: bool = false,
    window_start_ns: u64 = 0,
    logged: u32 = 0,
    suppressed: u64 = 0,

    pub fn allow(self: *DamageLogLimiter, now_ns: ?u64) DamageLogDecision {
        var report: u64 = 0;
        if (!self.active) {
            self.active = true;
            self.logged = 0;
            self.suppressed = 0;
            if (now_ns) |now| {
                self.window_start_ns = now;
                self.window_timed = true;
            } else {
                self.window_timed = false;
            }
        } else if (now_ns) |now| {
            if (!self.window_timed) {
                self.window_start_ns = now;
                self.window_timed = true;
            } else if (now >= self.window_start_ns and
                now - self.window_start_ns >= DAMAGE_LOG_WINDOW_NS)
            {
                report = self.suppressed;
                self.window_start_ns = now;
                self.logged = 0;
                self.suppressed = 0;
            }
        }
        if (self.logged >= DAMAGE_LOG_LIMIT) {
            self.suppressed += 1;
            return .{ .suppressed_previous = report };
        }
        self.logged += 1;
        return .{ .log_line = true, .suppressed_previous = report };
    }
};

/// Current monotonic time in nanoseconds, or null when it cannot be read.
pub fn monotonicNowNs() ?u64 {
    const ts = std.posix.clock_gettime(std.posix.CLOCK.MONOTONIC) catch return null;
    if (ts.sec < 0 or ts.nsec < 0) return null;
    const sec: u64 = @intCast(ts.sec);
    const nsec: u64 = @intCast(ts.nsec);
    return sec * std.time.ns_per_s + nsec;
}

fn recordDamage(
    id: []const u8,
    t: CredentialType,
    record: ?[]const u8,
    reason: []const u8,
) void {
    var d: Damage = .{ .type_name = @tagName(t), .reason = reason };
    if (record) |bytes| {
        if (bytes.len >= 1) d.version = bytes[0];
        if (bytes.len >= 5) d.key_id = std.mem.readInt(u32, bytes[1..5], .big);
    }
    const n = @min(id.len, keys.ID_LEN_MAX);
    @memcpy(d.identity_buf[0..n], id[0..n]);
    d.identity_len = @intCast(n);
    last_damage = d;
}

fn openDamageReason(err: anyerror) []const u8 {
    return switch (err) {
        error.BadLength => "BadLength",
        error.BadVersion => "BadVersion",
        error.UnknownKeyId => "UnknownKeyId",
        error.AuthenticationFailed => "AuthenticationFailed",
        else => "InvalidPlaintext",
    };
}

fn sealDamageReason(err: anyerror) []const u8 {
    return switch (err) {
        error.UnknownKeyId => "UnknownKeyId",
        else => "InvalidPlaintext",
    };
}

fn validWebAuthnShape(value: []const u8) bool {
    if (value.len < 4 or value.len > credential_crypto.WEBAUTHN_VALUE_MAX) return false;
    const id_len = std.mem.readInt(u16, value[0..2], .little);
    const pk_offset = 2 + @as(usize, id_len);
    if (pk_offset + 2 > value.len) return false;
    const pk_len = std.mem.readInt(u16, value[pk_offset..][0..2], .little);
    return pk_offset + 2 + @as(usize, pk_len) == value.len;
}

fn validPlaintext(t: CredentialType, plaintext: []const u8) bool {
    if (plaintext.len < credential_crypto.PLAINTEXT_MIN or
        plaintext.len > credential_crypto.PLAINTEXT_MAX) return false;
    return switch (t) {
        .password => plaintext.len == crypto.CREDENTIAL_LEN,
        .totp => plaintext.len == TOTP_VALUE_LEN,
        .webauthn => validWebAuthnShape(plaintext),
        .argon2id => blk: {
            if (plaintext.len > crypto.ARGON2_PHC_MAX_LEN) break :blk false;
            _ = crypto.parseArgon2Params(plaintext) catch break :blk false;
            break :blk true;
        },
    };
}

/// Number of credential type keys `removeAllIn` writes.
pub const KEYS_MAX: u32 = @typeInfo(CredentialType).@"enum".fields.len;

/// Wire-level credential removal kinds.
pub const CredentialKind = enum(u8) {
    all = 0,
    password = 1,
    totp = 2,
    webauthn = 3,
};

/// Stored TOTP value length: secret plus last accepted step.
pub const TOTP_VALUE_LEN: usize = crypto.TOTP_SECRET_LEN + @sizeOf(u64);

pub fn CredentialStore(comptime Backend: type) type {
    backend_mod.assertBackend(Backend);

    return struct {
        const Self = @This();
        const Batch = Backend.WriteBatch;
        db: *Backend,

        pub fn init(db: *Backend) Self {
            return .{ .db = db };
        }

        pub const Error = Backend.Error || error{ KeyTooLong, CredentialDamaged };
        pub const PasswordError = Error || error{InvalidPhc};
        pub const TotpError = Error || error{InvalidTotpSecret};

        /// Verify every reserved check record in `container` (a write batch
        /// or read transaction) against `file_ring`. Returns true when at
        /// least one check record exists and the active key is among them;
        /// returns false with empty `out` and `diag` when there are none.
        /// Shared by daemon startup and restore validation.
        pub fn verifyChecksIn(
            container: anytype,
            file_ring: *const credential_crypto.KeyRing,
            out: *Startup,
            diag: *StartupDiagnostic,
        ) (Backend.Error || StartupError)!bool {
            out.* = .{};
            diag.* = .{};
            var check_count: u8 = 0;
            var iter = try container.iterator(NS_CREDENTIALS, "\x00");
            defer iter.deinit();
            while (try iter.next()) |entry| {
                if (std.mem.eql(u8, entry.key, audit_store.SCHEMA_MARKER_KEY)) continue;
                if (check_count >= credential_crypto.KEY_MAX) {
                    diag.reason = "TooManyCheckRecords";
                    return error.CredentialHeaderCorrupt;
                }
                if (!std.mem.startsWith(u8, entry.key, credential_key.CHECK_KEY_PREFIX)) {
                    diag.reason = "BadCheckKey";
                    return error.CredentialHeaderCorrupt;
                }
                const key_id = credential_key.parseCheckKey(entry.key) catch |err| {
                    diag.reason = @errorName(err);
                    return error.CredentialHeaderCorrupt;
                };
                diag.key_id = key_id;
                const key = file_ring.lookup(key_id) orelse {
                    diag.reason = "MissingDatabaseKey";
                    return error.MissingDatabaseKey;
                };
                credential_key.verifyCheck(key_id, key, entry.value) catch |err| {
                    diag.reason = @errorName(err);
                    return switch (err) {
                        error.BadLength,
                        error.BadMagic,
                        error.BadVersion,
                        error.BadAlgorithm,
                        error.InvalidKeyId,
                        error.KeyIdMismatch,
                        => error.CredentialHeaderCorrupt,
                        error.AuthenticationFailed,
                        error.InvalidCheck,
                        => error.CredentialCheckFailed,
                    };
                };
                out.ids[check_count] = key_id;
                check_count += 1;
            }
            if (check_count == 0) return false;
            const active = file_ring.active_key_id;
            var active_listed = false;
            for (out.ids[0..check_count]) |id| {
                if (id == active) {
                    active_listed = true;
                    break;
                }
            }
            if (!active_listed) {
                diag.reason = "ActiveKeyNotInDatabase";
                return error.ActiveKeyNotInDatabase;
            }
            out.count = check_count;
            out.active_key_id = active;
            return true;
        }

        /// True when any namespace the daemon opens contains a record.
        /// Shared by startup and restore validation for the plaintext rule.
        pub fn hasUserRecordsIn(container: anytype) Backend.Error!bool {
            for (STARTUP_USER_NAMESPACES) |namespace| {
                var iter = try container.iterator(namespace, "");
                defer iter.deinit();
                while (try iter.next()) |entry| {
                    if (std.mem.eql(u8, namespace, NS_CREDENTIALS) and
                        std.mem.eql(u8, entry.key, audit_store.SCHEMA_MARKER_KEY))
                    {
                        continue;
                    }
                    return true;
                }
            }
            return false;
        }

        /// Startup verification inside one write transaction. Existing
        /// databases are verified without writing; a new empty database
        /// gets the active key's check record, which is verified in the
        /// same transaction before the caller commits.
        pub fn startupIn(
            batch: *Batch,
            file_ring: *const credential_crypto.KeyRing,
            out: *Startup,
            diag: *StartupDiagnostic,
        ) (Backend.Error || StartupError)!void {
            var created_marker = false;
            const marker = try batch.get(NS_CREDENTIALS, audit_store.SCHEMA_MARKER_KEY);
            if (marker) |value| {
                if (!std.mem.eql(u8, value, audit_store.SCHEMA_MARKER_VALUE)) {
                    out.* = .{};
                    diag.* = .{};
                    diag.reason = "InvalidSchemaMarker";
                    return error.CredentialHeaderCorrupt;
                }
            } else {
                const state_present =
                    (try batch.get(audit_store.NS_AUDIT_META, audit_store.KEY_STATE)) != null;
                if (state_present) {
                    out.* = .{};
                    diag.* = .{};
                    diag.reason = "MissingSchemaMarker";
                    return error.CredentialHeaderCorrupt;
                }
                try batch.put(
                    NS_CREDENTIALS,
                    audit_store.SCHEMA_MARKER_KEY,
                    audit_store.SCHEMA_MARKER_VALUE,
                );
                created_marker = true;
            }
            if (try verifyChecksIn(batch, file_ring, out, diag)) {
                diag.created_schema_marker = created_marker;
                return;
            }
            if (try hasUserRecordsIn(batch)) {
                diag.user_records = true;
                diag.reason = "PlaintextDatabase";
                return error.PlaintextDatabase;
            }

            const active = file_ring.active_key_id;
            const key = file_ring.lookup(active) orelse {
                diag.reason = "ActiveKeyNotInDatabase";
                return error.ActiveKeyNotInDatabase;
            };
            var check_key_buf: [credential_key.CHECK_KEY_LEN]u8 = undefined;
            defer crypto.secureZero(&check_key_buf);
            credential_key.checkKey(active, &check_key_buf) catch {
                diag.reason = "ActiveKeyNotInDatabase";
                return error.ActiveKeyNotInDatabase;
            };
            var check_value: [credential_key.CHECK_VALUE_LEN]u8 = undefined;
            defer crypto.secureZero(&check_value);
            credential_key.encodeCheck(active, key, &check_value) catch {
                diag.reason = "ActiveKeyNotInDatabase";
                return error.ActiveKeyNotInDatabase;
            };
            try batch.put(NS_CREDENTIALS, &check_key_buf, &check_value);

            const stored = (try batch.get(NS_CREDENTIALS, &check_key_buf)) orelse {
                diag.reason = "MissingCheckRecord";
                return error.CredentialHeaderCorrupt;
            };
            credential_key.verifyCheck(active, key, stored) catch |err| {
                diag.key_id = active;
                diag.reason = @errorName(err);
                return error.CredentialCheckFailed;
            };
            out.ids[0] = active;
            out.count = 1;
            out.active_key_id = active;
            diag.created_check = true;
            diag.created_schema_marker = created_marker;
        }

        pub const ParsedCredentialKey = struct {
            identity_id: []const u8,
            cred_type: CredentialType,
        };

        /// Parse a user credential LMDB key `{identity_id}\\x00{type}`.
        pub fn parseUserKey(key: []const u8) error{MalformedCredentialKey}!ParsedCredentialKey {
            const sep = std.mem.indexOfScalar(u8, key, 0) orelse
                return error.MalformedCredentialKey;
            if (sep == 0 or key.len != sep + 2) return error.MalformedCredentialKey;
            const id = key[0..sep];
            if (id.len > keys.ID_LEN_MAX or !std.unicode.utf8ValidateSlice(id)) {
                return error.MalformedCredentialKey;
            }
            const cred_type = std.meta.intToEnum(CredentialType, key[sep + 1]) catch
                return error.MalformedCredentialKey;
            return .{ .identity_id = id, .cred_type = cred_type };
        }

        pub const ValidatedCredential = struct {
            parsed: ParsedCredentialKey,
            key_id: u32,
        };

        /// Authenticate and validate one user credential record with the
        /// exact LMDB key AAD, then wipe the plaintext. Shared by restore
        /// validation and the read paths' decoder rules.
        pub fn validateUserRecord(
            ring: *const credential_crypto.KeyRing,
            key: []const u8,
            record: []const u8,
            out: *credential_crypto.PlaintextBuf,
        ) (error{MalformedCredentialKey} || Error)!ValidatedCredential {
            const parsed = try parseUserKey(key);
            out.wipe();
            defer out.wipe();
            _ = try decryptRecord(
                parsed.identity_id,
                parsed.cred_type,
                key,
                record,
                ring,
                out,
            );
            const key_id = std.mem.readInt(u32, record[1..5], .big);
            return .{ .parsed = parsed, .key_id = key_id };
        }

        fn decryptRecord(
            id: []const u8,
            t: CredentialType,
            lmdb_key: []const u8,
            record: []const u8,
            ring: *const credential_crypto.KeyRing,
            out: *credential_crypto.PlaintextBuf,
        ) Error![]const u8 {
            const plain = credential_crypto.open(
                ring,
                record,
                NS_CREDENTIALS,
                lmdb_key,
                out,
            ) catch |err| {
                recordDamage(id, t, record, openDamageReason(err));
                out.wipe();
                return error.CredentialDamaged;
            };
            if (!validPlaintext(t, plain)) {
                recordDamage(id, t, record, "InvalidPlaintext");
                out.wipe();
                return error.CredentialDamaged;
            }
            return plain;
        }

        /// Credential `t` of `id` inside a caller's read transaction,
        /// authenticated and decrypted into caller-owned `out`. Absent
        /// returns null; a present damaged record returns
        /// `error.CredentialDamaged` and clears `out`.
        pub fn lookupIn(
            txn: *Backend.ReadTxn,
            id: []const u8,
            t: CredentialType,
            ring: *const credential_crypto.KeyRing,
            out: *credential_crypto.PlaintextBuf,
        ) Error!?[]const u8 {
            out.wipe();
            var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = buildKey(&key_buf, id, t) orelse return error.KeyTooLong;
            const record = try txn.get(NS_CREDENTIALS, key) orelse return null;
            return try decryptRecord(id, t, key, record, ring, out);
        }

        /// Credential `t` of `id` as `batch` sees it, authenticated and
        /// decrypted into caller-owned `out`. The value slice is valid only
        /// until the next write in `batch`.
        pub fn getIn(
            batch: *Batch,
            id: []const u8,
            t: CredentialType,
            ring: *const credential_crypto.KeyRing,
            out: *credential_crypto.PlaintextBuf,
        ) Error!?[]const u8 {
            out.wipe();
            var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = buildKey(&key_buf, id, t) orelse return error.KeyTooLong;
            const record = try batch.get(NS_CREDENTIALS, key) orelse return null;
            return try decryptRecord(id, t, key, record, ring, out);
        }

        /// Encrypt and put one validated credential plaintext using the
        /// active key id. `work` is wiped before returning.
        pub fn putEncryptedIn(
            batch: *Batch,
            id: []const u8,
            t: CredentialType,
            plaintext: []const u8,
            ring: *const credential_crypto.KeyRing,
            work: *credential_crypto.Work,
        ) Error!void {
            defer work.wipe();
            if (!validPlaintext(t, plaintext)) {
                recordDamage(id, t, null, "InvalidPlaintext");
                return error.CredentialDamaged;
            }
            keys.assertIdShape(id);
            var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = buildKey(&key_buf, id, t) orelse return error.KeyTooLong;
            const sealed = credential_crypto.seal(
                ring,
                ring.active_key_id,
                plaintext,
                NS_CREDENTIALS,
                key,
                &work.record,
            ) catch |err| {
                recordDamage(id, t, null, sealDamageReason(err));
                return error.CredentialDamaged;
            };
            try batch.put(NS_CREDENTIALS, key, sealed);
        }

        /// Raw presence test in a write batch: a present damaged row returns
        /// true without authenticating or decrypting it.
        pub fn presenceIn(batch: *Batch, id: []const u8, t: CredentialType) Error!bool {
            var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = buildKey(&key_buf, id, t) orelse return error.KeyTooLong;
            return (try batch.get(NS_CREDENTIALS, key)) != null;
        }

        pub fn bitFor(t: CredentialType) u8 {
            return @as(u8, 1) << @intCast(@intFromEnum(t) - 1);
        }

        pub fn presentMaskIn(batch: *Batch, id: []const u8) Error!u8 {
            var mask: u8 = 0;
            inline for (comptime std.enums.values(CredentialType)) |cred_type| {
                if (try presenceIn(batch, id, cred_type)) mask |= bitFor(cred_type);
            }
            return mask;
        }

        pub fn presentMaskForKindIn(
            batch: *Batch,
            id: []const u8,
            kind: CredentialKind,
        ) Error!u8 {
            const full = try presentMaskIn(batch, id);
            return switch (kind) {
                .all => full,
                .password => full & (bitFor(.password) | bitFor(.argon2id)),
                .totp => full & bitFor(.totp),
                .webauthn => full & bitFor(.webauthn),
            };
        }

        pub fn presenceInTxn(
            txn: *Backend.ReadTxn,
            id: []const u8,
            t: CredentialType,
        ) Error!bool {
            var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = buildKey(&key_buf, id, t) orelse return error.KeyTooLong;
            return (try txn.get(NS_CREDENTIALS, key)) != null;
        }

        /// Set both password credential forms inside `batch`. `phc` must be
        /// a valid Argon2id PHC string; a null `scram` removes the SCRAM row.
        pub fn setPasswordIn(
            batch: *Batch,
            id: []const u8,
            phc: []const u8,
            scram: ?*const [crypto.CREDENTIAL_LEN]u8,
            ring: *const credential_crypto.KeyRing,
            work: *credential_crypto.Work,
        ) PasswordError!void {
            if (phc.len > crypto.ARGON2_PHC_MAX_LEN) return error.InvalidPhc;
            _ = crypto.parseArgon2Params(phc) catch return error.InvalidPhc;
            keys.assertIdShape(id);
            assertPhcShape(phc);
            try putEncryptedIn(batch, id, .argon2id, phc, ring, work);

            if (scram) |bytes| {
                assertScramShape(bytes);
                try putEncryptedIn(batch, id, .password, bytes, ring, work);
            } else {
                var scram_key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
                const scram_key = buildKey(&scram_key_buf, id, .password) orelse
                    return error.KeyTooLong;
                try batch.delete(NS_CREDENTIALS, scram_key);
            }
        }

        /// Add `scram` inside `batch` only while the stored PHC is exactly
        /// `expected_phc` and no SCRAM credential exists. A damaged PHC is
        /// returned as `CredentialDamaged` with no write; a present damaged
        /// SCRAM row counts as existing and is never overwritten.
        pub fn upgradeScramIn(
            batch: *Batch,
            id: []const u8,
            expected_phc: []const u8,
            scram: *const [crypto.CREDENTIAL_LEN]u8,
            ring: *const credential_crypto.KeyRing,
            work: *credential_crypto.Work,
        ) Error!bool {
            defer work.wipe();
            const stored = try getIn(batch, id, .argon2id, ring, &work.plain) orelse return false;
            const matches = std.mem.eql(u8, stored, expected_phc);
            work.plain.wipe();
            if (!matches) return false;
            if (try presenceIn(batch, id, .password)) return false;

            keys.assertIdShape(id);
            assertScramShape(scram);
            try putEncryptedIn(batch, id, .password, scram, ring, work);
            return true;
        }

        /// Store `secret` inside `batch` with no accepted step.
        pub fn setTotpIn(
            batch: *Batch,
            id: []const u8,
            secret: *const [crypto.TOTP_SECRET_LEN]u8,
            ring: *const credential_crypto.KeyRing,
            work: *credential_crypto.Work,
        ) Error!void {
            var value: [TOTP_VALUE_LEN]u8 = undefined;
            defer crypto.secureZero(&value);
            encodeTotpValue(&value, secret, 0);
            keys.assertIdShape(id);
            try putEncryptedIn(batch, id, .totp, &value, ring, work);
        }

        /// Verify `code` inside `batch` at `now`. A code is accepted only
        /// when its matched step is above the stored step; accepting one
        /// stores that step, so an accepted code never verifies again.
        pub fn verifyTotpIn(
            batch: *Batch,
            id: []const u8,
            code: u32,
            now: u64,
            ring: *const credential_crypto.KeyRing,
            work: *credential_crypto.Work,
        ) TotpError!bool {
            defer work.wipe();
            var secret: [crypto.TOTP_SECRET_LEN]u8 = undefined;
            defer crypto.secureZero(&secret);
            const stored = try getIn(batch, id, .totp, ring, &work.plain) orelse return false;
            const last_step = decodeTotpValue(stored, &secret) catch {
                recordDamage(id, .totp, null, "InvalidPlaintext");
                return error.CredentialDamaged;
            };
            work.plain.wipe();

            const matched = crypto.totpMatchCounter(&secret, code, now) orelse return false;
            if (matched <= last_step) return false;

            var value: [TOTP_VALUE_LEN]u8 = undefined;
            defer crypto.secureZero(&value);
            encodeTotpValue(&value, &secret, matched);
            keys.assertIdShape(id);
            try putEncryptedIn(batch, id, .totp, &value, ring, work);
            return true;
        }

        /// Remove credentials of `kind` inside `batch`. The password kind
        /// covers both the SCRAM and Argon2id rows.
        pub fn removeIn(batch: *Batch, id: []const u8, kind: CredentialKind) Error!void {
            switch (kind) {
                .all => return removeAllIn(batch, id),
                .password => {
                    try removeTypeIn(batch, id, .password);
                    try removeTypeIn(batch, id, .argon2id);
                },
                .totp => try removeTypeIn(batch, id, .totp),
                .webauthn => try removeTypeIn(batch, id, .webauthn),
            }
        }

        fn removeTypeIn(batch: *Batch, id: []const u8, t: CredentialType) Error!void {
            var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = buildKey(&key_buf, id, t) orelse return error.KeyTooLong;
            try batch.delete(NS_CREDENTIALS, key);
        }

        // ================================================================
        // Password (SCRAM-SHA-256)
        // ================================================================

        /// Set password credential for an identity. Overwrites existing.
        pub fn setPassword(
            self: *Self,
            ring: *const credential_crypto.KeyRing,
            work: *credential_crypto.Work,
            identity_id: []const u8,
            password: []const u8,
        ) !void {
            var cred: crypto.ScramCredential = undefined;
            defer crypto.secureZero(std.mem.asBytes(&cred));
            try crypto.generateCredentialInto(&cred, password, crypto.DEFAULT_ITERATIONS);
            var bytes: [crypto.CREDENTIAL_LEN]u8 = undefined;
            defer crypto.secureZero(&bytes);
            cred.toBytesInto(&bytes);
            keys.assertIdShape(identity_id);
            assertScramShape(&bytes);
            var batch = try self.db.writeBatch();
            putEncryptedIn(&batch, identity_id, .password, &bytes, ring, work) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
        }

        /// Set password with explicit iteration count.
        pub fn setPasswordWithIterations(
            self: *Self,
            ring: *const credential_crypto.KeyRing,
            work: *credential_crypto.Work,
            identity_id: []const u8,
            password: []const u8,
            iterations: u32,
        ) !void {
            var cred: crypto.ScramCredential = undefined;
            defer crypto.secureZero(std.mem.asBytes(&cred));
            try crypto.generateCredentialInto(&cred, password, iterations);
            var bytes: [crypto.CREDENTIAL_LEN]u8 = undefined;
            defer crypto.secureZero(&bytes);
            cred.toBytesInto(&bytes);
            keys.assertIdShape(identity_id);
            assertScramShape(&bytes);
            var batch = try self.db.writeBatch();
            putEncryptedIn(&batch, identity_id, .password, &bytes, ring, work) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
        }

        /// Verify a password against the stored credential.
        /// Returns true if valid, false if wrong, null if no credential.
        pub fn verifyPassword(
            self: *Self,
            allocator: std.mem.Allocator,
            ring: *const credential_crypto.KeyRing,
            identity_id: []const u8,
            password: []const u8,
        ) !?bool {
            _ = allocator;
            var txn = try self.db.readTxn();
            defer txn.abort();
            var out: credential_crypto.PlaintextBuf = .{};
            defer out.wipe();
            const data = try lookupIn(&txn, identity_id, .password, ring, &out) orelse return null;
            var cred = crypto.ScramCredential.fromBytes(data[0..crypto.CREDENTIAL_LEN]);
            defer crypto.secureZero(std.mem.asBytes(&cred));
            return try crypto.verifyPassword(password, &cred);
        }

        /// Get the raw SCRAM credential (for SASL auth flows).
        pub fn getScramCredential(
            self: *Self,
            allocator: std.mem.Allocator,
            ring: *const credential_crypto.KeyRing,
            identity_id: []const u8,
        ) !?crypto.ScramCredential {
            _ = allocator;
            var txn = try self.db.readTxn();
            defer txn.abort();
            var out: credential_crypto.PlaintextBuf = .{};
            defer out.wipe();
            const data = try lookupIn(&txn, identity_id, .password, ring, &out) orelse return null;
            return crypto.ScramCredential.fromBytes(data[0..crypto.CREDENTIAL_LEN]);
        }

        /// Remove the SCRAM password credential in its own batch.
        pub fn removePassword(self: *Self, identity_id: []const u8) !void {
            var batch = try self.db.writeBatch();
            removeTypeIn(&batch, identity_id, .password) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
        }

        // ================================================================
        // TOTP
        // ================================================================

        /// Set TOTP secret for an identity. Generates a new random secret.
        /// Returns the secret (caller should display as base32 to user).
        pub fn setTotp(
            self: *Self,
            ring: *const credential_crypto.KeyRing,
            work: *credential_crypto.Work,
            identity_id: []const u8,
        ) ![crypto.TOTP_SECRET_LEN]u8 {
            var secret = crypto.generateTotpSecret();
            errdefer crypto.secureZero(&secret);
            var batch = try self.db.writeBatch();
            setTotpIn(&batch, identity_id, &secret, ring, work) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
            return secret;
        }

        /// Set TOTP with an explicit secret (for import/migration).
        pub fn setTotpSecret(
            self: *Self,
            ring: *const credential_crypto.KeyRing,
            work: *credential_crypto.Work,
            identity_id: []const u8,
            secret: []const u8,
        ) !void {
            if (secret.len != crypto.TOTP_SECRET_LEN) return error.InvalidTotpSecret;
            var secret_copy: [crypto.TOTP_SECRET_LEN]u8 = undefined;
            defer crypto.secureZero(&secret_copy);
            @memcpy(&secret_copy, secret);
            var batch = try self.db.writeBatch();
            setTotpIn(&batch, identity_id, &secret_copy, ring, work) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
        }

        /// Verify a TOTP code and store its step when accepted. Returns true
        /// if valid, false if wrong or replayed, null if no TOTP is configured.
        pub fn verifyTotp(
            self: *Self,
            ring: *const credential_crypto.KeyRing,
            work: *credential_crypto.Work,
            identity_id: []const u8,
            code: u32,
            time: u64,
        ) !?bool {
            var batch = try self.db.writeBatch();
            var active = true;
            defer if (active) batch.abort();
            if (!try presenceIn(&batch, identity_id, .totp)) {
                active = false;
                batch.abort();
                return null;
            }
            const valid = verifyTotpIn(&batch, identity_id, code, time, ring, work) catch |err| {
                active = false;
                batch.abort();
                return err;
            };
            active = false;
            try batch.commit();
            return valid;
        }

        /// Remove TOTP credential in its own batch.
        pub fn removeTotp(self: *Self, identity_id: []const u8) !void {
            var batch = try self.db.writeBatch();
            removeIn(&batch, identity_id, .totp) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
        }

        /// Check if TOTP is configured for an identity.
        pub fn hasTotp(self: *Self, allocator: std.mem.Allocator, identity_id: []const u8) !bool {
            var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = buildKey(&key_buf, identity_id, .totp) orelse return error.KeyTooLong;
            const data = try self.db.get(allocator, NS_CREDENTIALS, key);
            if (data) |d| {
                crypto.secureZero(d);
                allocator.free(d);
                return true;
            }
            return false;
        }

        // ================================================================
        // WebAuthn (public key storage)
        // ================================================================

        /// Store a WebAuthn public key credential.
        /// Value format: credential_id_len(2B LE) + credential_id + pubkey_len(2B LE) + pubkey
        pub fn setWebAuthn(
            self: *Self,
            ring: *const credential_crypto.KeyRing,
            work: *credential_crypto.Work,
            identity_id: []const u8,
            credential_id: []const u8,
            public_key: []const u8,
        ) !void {
            // Encode value
            const val_len = 2 + credential_id.len + 2 + public_key.len;
            if (val_len > credential_crypto.WEBAUTHN_VALUE_MAX) return error.KeyTooLong;
            var val_buf: [credential_crypto.WEBAUTHN_VALUE_MAX]u8 = undefined;
            defer crypto.secureZero(&val_buf);
            var pos: usize = 0;
            std.mem.writeInt(u16, val_buf[pos..][0..2], @intCast(credential_id.len), .little);
            pos += 2;
            @memcpy(val_buf[pos..][0..credential_id.len], credential_id);
            pos += credential_id.len;
            std.mem.writeInt(u16, val_buf[pos..][0..2], @intCast(public_key.len), .little);
            pos += 2;
            @memcpy(val_buf[pos..][0..public_key.len], public_key);
            pos += public_key.len;

            keys.assertIdShape(identity_id);
            assertWebAuthnShape(val_buf[0..pos]);
            var batch = try self.db.writeBatch();
            putEncryptedIn(&batch, identity_id, .webauthn, val_buf[0..pos], ring, work) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
        }

        /// Get WebAuthn credential_id and public_key for an identity.
        pub const WebAuthnCredential = struct {
            credential_id: []const u8,
            public_key: []const u8,
        };

        pub fn getWebAuthn(
            self: *Self,
            allocator: std.mem.Allocator,
            ring: *const credential_crypto.KeyRing,
            identity_id: []const u8,
        ) !?WebAuthnData {
            var txn = try self.db.readTxn();
            defer txn.abort();
            var out: credential_crypto.PlaintextBuf = .{};
            defer out.wipe();
            const data = try lookupIn(&txn, identity_id, .webauthn, ring, &out) orelse return null;
            const copy = try allocator.dupe(u8, data);
            return .{ .raw = copy, .allocator = allocator };
        }

        /// Remove WebAuthn credential in its own batch.
        pub fn removeWebAuthn(self: *Self, identity_id: []const u8) !void {
            var batch = try self.db.writeBatch();
            removeIn(&batch, identity_id, .webauthn) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
        }

        // ================================================================
        // Argon2id password
        // ================================================================

        /// Store an already-computed Argon2id PHC string (the crypto pool
        /// hashes off the event loop). Validates format and length first.
        pub fn setArgon2Phc(
            self: *Self,
            ring: *const credential_crypto.KeyRing,
            work: *credential_crypto.Work,
            identity_id: []const u8,
            phc: []const u8,
        ) !void {
            if (phc.len > crypto.ARGON2_PHC_MAX_LEN) return error.InvalidPhc;
            _ = crypto.parseArgon2Params(phc) catch return error.InvalidPhc;
            keys.assertIdShape(identity_id);
            assertPhcShape(phc);
            var batch = try self.db.writeBatch();
            putEncryptedIn(&batch, identity_id, .argon2id, phc, ring, work) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
        }

        /// Return the stored PHC string (caller wipes and frees), or null.
        pub fn getArgon2Phc(
            self: *Self,
            allocator: std.mem.Allocator,
            ring: *const credential_crypto.KeyRing,
            identity_id: []const u8,
        ) !?[]u8 {
            var txn = try self.db.readTxn();
            defer txn.abort();
            var out: credential_crypto.PlaintextBuf = .{};
            defer out.wipe();
            const data = try lookupIn(&txn, identity_id, .argon2id, ring, &out) orelse return null;
            return try allocator.dupe(u8, data);
        }

        /// Hash and store in one call. For idctl and tests only; the daemon
        /// uses the crypto pool.
        pub fn setPasswordArgon2(
            self: *Self,
            allocator: std.mem.Allocator,
            ring: *const credential_crypto.KeyRing,
            work: *credential_crypto.Work,
            identity_id: []const u8,
            password: []const u8,
            params: crypto.Argon2Params,
        ) !void {
            var buf: [crypto.ARGON2_PHC_MAX_LEN]u8 = undefined;
            const phc = try crypto.argon2Hash(allocator, password, params, &buf);
            defer crypto.secureZero(&buf);
            try self.setArgon2Phc(ring, work, identity_id, phc);
        }

        /// Verify a password against the stored Argon2id credential.
        /// Returns true if valid, false if wrong, null if no credential.
        pub fn verifyPasswordArgon2(
            self: *Self,
            allocator: std.mem.Allocator,
            ring: *const credential_crypto.KeyRing,
            identity_id: []const u8,
            password: []const u8,
        ) !?bool {
            var txn = try self.db.readTxn();
            defer txn.abort();
            var out: credential_crypto.PlaintextBuf = .{};
            defer out.wipe();
            const data = try lookupIn(&txn, identity_id, .argon2id, ring, &out) orelse return null;
            return try crypto.argon2Verify(allocator, data, password);
        }

        /// Check if an identity has a SCRAM-SHA-256 (type 0x01) credential.
        pub fn hasScram(self: *Self, allocator: std.mem.Allocator, identity_id: []const u8) !bool {
            var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = buildKey(&key_buf, identity_id, .password) orelse return error.KeyTooLong;
            const data = try self.db.get(allocator, NS_CREDENTIALS, key);
            if (data) |d| {
                crypto.secureZero(d);
                allocator.free(d);
                return true;
            }
            return false;
        }

        /// Remove the Argon2id credential in its own batch.
        pub fn removeArgon2(self: *Self, identity_id: []const u8) !void {
            var batch = try self.db.writeBatch();
            removeTypeIn(&batch, identity_id, .argon2id) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
        }

        // ================================================================
        // Bulk operations
        // ================================================================

        /// Remove every credential of an identity inside `batch`.
        pub fn removeAllIn(batch: *Batch, identity_id: []const u8) Error!void {
            inline for (comptime std.enums.values(CredentialType)) |cred_type| {
                var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
                const key = buildKey(&key_buf, identity_id, cred_type) orelse
                    return error.KeyTooLong;
                try batch.delete(NS_CREDENTIALS, key);
            }
        }

        /// Remove all credentials for an identity in one batch.
        pub fn removeAll(self: *Self, identity_id: []const u8) !void {
            var batch = try self.db.writeBatch();
            removeAllIn(&batch, identity_id) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
        }

        /// Check if an identity has any password credential set.
        pub fn hasPassword(
            self: *Self,
            allocator: std.mem.Allocator,
            identity_id: []const u8,
        ) !bool {
            var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = buildKey(&key_buf, identity_id, .password) orelse return error.KeyTooLong;
            const data = try self.db.get(allocator, NS_CREDENTIALS, key);
            if (data) |d| {
                crypto.secureZero(d);
                allocator.free(d);
                return true;
            }
            return false;
        }
    };
}

/// Parsed WebAuthn data with deferred free.
pub const WebAuthnData = struct {
    raw: []u8,
    allocator: std.mem.Allocator,

    pub fn credentialId(self: *const WebAuthnData) ?[]const u8 {
        if (self.raw.len < 2) return null;
        const id_len = std.mem.readInt(u16, self.raw[0..2], .little);
        if (2 + id_len > self.raw.len) return null;
        return self.raw[2..][0..id_len];
    }

    pub fn publicKey(self: *const WebAuthnData) ?[]const u8 {
        if (self.raw.len < 2) return null;
        const id_len = std.mem.readInt(u16, self.raw[0..2], .little);
        const pk_offset = 2 + id_len;
        if (pk_offset + 2 > self.raw.len) return null;
        const pk_len = std.mem.readInt(u16, self.raw[pk_offset..][0..2], .little);
        if (pk_offset + 2 + pk_len > self.raw.len) return null;
        return self.raw[pk_offset + 2 ..][0..pk_len];
    }

    pub fn deinit(self: *WebAuthnData) void {
        crypto.secureZero(self.raw);
        self.allocator.free(self.raw);
    }
};

// ============================================================================
// TOTP value coding and key builders
// ============================================================================

fn decodeTotpValue(
    stored: []const u8,
    secret: *[crypto.TOTP_SECRET_LEN]u8,
) error{InvalidTotpSecret}!u64 {
    if (stored.len != TOTP_VALUE_LEN) return error.InvalidTotpSecret;
    @memcpy(secret, stored[0..crypto.TOTP_SECRET_LEN]);
    return std.mem.readInt(u64, stored[crypto.TOTP_SECRET_LEN..][0..@sizeOf(u64)], .big);
}

fn encodeTotpValue(
    value: *[TOTP_VALUE_LEN]u8,
    secret: *const [crypto.TOTP_SECRET_LEN]u8,
    step: u64,
) void {
    @memcpy(value[0..crypto.TOTP_SECRET_LEN], secret);
    std.mem.writeInt(u64, value[crypto.TOTP_SECRET_LEN..][0..@sizeOf(u64)], step, .big);
    if (builtin.mode == .Debug) {
        var check: [crypto.TOTP_SECRET_LEN]u8 = undefined;
        const decoded_step = decodeTotpValue(value, &check) catch unreachable;
        std.debug.assert(decoded_step == step);
        std.debug.assert(std.mem.eql(u8, &check, secret));
    }
}

/// Write-side half of the SCRAM decoder's check: a stored password
/// credential is exactly CREDENTIAL_LEN bytes.
fn assertScramShape(value: []const u8) void {
    std.debug.assert(value.len == crypto.CREDENTIAL_LEN);
}

/// Write-side half of the PHC decoder's checks: bounded length and a
/// parseable Argon2id PHC string.
fn assertPhcShape(phc: []const u8) void {
    std.debug.assert(phc.len >= 1);
    std.debug.assert(phc.len <= crypto.ARGON2_PHC_MAX_LEN);
    if (builtin.mode == .Debug) {
        _ = crypto.parseArgon2Params(phc) catch unreachable;
    }
}

/// Write-side half of the WebAuthn decoder's layout checks: two
/// length-prefixed slices spanning the value exactly.
fn assertWebAuthnShape(value: []const u8) void {
    std.debug.assert(value.len >= 4);
    const id_len = std.mem.readInt(u16, value[0..2], .little);
    const pk_offset = 2 + @as(usize, id_len);
    std.debug.assert(pk_offset + 2 <= value.len);
    const pk_len = std.mem.readInt(u16, value[pk_offset..][0..2], .little);
    std.debug.assert(pk_offset + 2 + pk_len == value.len);
}

fn buildKey(buf: []u8, identity_id: []const u8, cred_type: CredentialType) ?[]const u8 {
    std.debug.assert(std.mem.indexOfScalar(u8, identity_id, 0) == null);
    const needed = identity_id.len + 1 + 1;
    if (needed > buf.len) return null;
    @memcpy(buf[0..identity_id.len], identity_id);
    buf[identity_id.len] = 0;
    buf[identity_id.len + 1] = @intFromEnum(cred_type);
    return buf[0..needed];
}

// ============================================================================
// Tests
// ============================================================================

const MemoryBackend = backend_mod.MemoryBackend;

const TestCtx = struct {
    ring: credential_crypto.KeyRing = .{},
    work: credential_crypto.Work = .{},

    fn init() TestCtx {
        var ctx = TestCtx{};
        const key = startupTestKey(0x90);
        ctx.ring.add(0x09090909, &key) catch unreachable;
        ctx.ring.active_key_id = 0x09090909;
        return ctx;
    }

    fn deinit(self: *TestCtx) void {
        self.work.wipe();
        self.ring.wipe();
    }
};

test "credential damage log limiter bounds lines and reports suppression" {
    const window = DAMAGE_LOG_WINDOW_NS;
    const t0: u64 = 5 * window;
    var limiter = DamageLogLimiter{};
    for (0..DAMAGE_LOG_LIMIT) |_| {
        const decision = limiter.allow(t0);
        try std.testing.expect(decision.log_line);
        try std.testing.expectEqual(@as(u64, 0), decision.suppressed_previous);
    }
    for (0..5) |_| {
        const decision = limiter.allow(t0);
        try std.testing.expect(!decision.log_line);
        try std.testing.expectEqual(@as(u64, 0), decision.suppressed_previous);
    }
    const before_end = limiter.allow(t0 + window - 1);
    try std.testing.expect(!before_end.log_line);
    try std.testing.expectEqual(@as(u64, 0), before_end.suppressed_previous);
    try std.testing.expectEqual(@as(u64, 6), limiter.suppressed);

    const next = limiter.allow(t0 + window);
    try std.testing.expect(next.log_line);
    try std.testing.expectEqual(@as(u64, 6), next.suppressed_previous);
    try std.testing.expectEqual(@as(u32, 1), limiter.logged);
    try std.testing.expectEqual(@as(u64, 0), limiter.suppressed);

    for (0..DAMAGE_LOG_LIMIT - 1) |_| {
        const decision = limiter.allow(t0 + window);
        try std.testing.expect(decision.log_line);
    }
    const suppressed = limiter.allow(t0 + window);
    try std.testing.expect(!suppressed.log_line);
    try std.testing.expectEqual(@as(u64, 1), limiter.suppressed);

    const second_next = limiter.allow(t0 + 2 * window);
    try std.testing.expect(second_next.log_line);
    try std.testing.expectEqual(@as(u64, 1), second_next.suppressed_previous);
}

test "credential damage log limiter stays active without a readable clock" {
    const window = DAMAGE_LOG_WINDOW_NS;
    var limiter = DamageLogLimiter{};
    for (0..DAMAGE_LOG_LIMIT) |_| {
        try std.testing.expect(limiter.allow(null).log_line);
    }
    for (0..5) |_| {
        try std.testing.expect(!limiter.allow(null).log_line);
    }
    try std.testing.expectEqual(@as(u64, 5), limiter.suppressed);

    const stamped = limiter.allow(window);
    try std.testing.expect(!stamped.log_line);
    try std.testing.expectEqual(@as(u64, 0), stamped.suppressed_previous);
    try std.testing.expectEqual(@as(u64, 6), limiter.suppressed);
    const before_end = limiter.allow(2 * window - 1);
    try std.testing.expect(!before_end.log_line);
    try std.testing.expectEqual(@as(u64, 7), limiter.suppressed);

    const rotated = limiter.allow(2 * window);
    try std.testing.expect(rotated.log_line);
    try std.testing.expectEqual(@as(u64, 7), rotated.suppressed_previous);
    try std.testing.expectEqual(@as(u64, 0), limiter.suppressed);

    var backward = DamageLogLimiter{};
    for (0..DAMAGE_LOG_LIMIT) |_| try std.testing.expect(backward.allow(1000).log_line);
    const earlier = backward.allow(500);
    try std.testing.expect(!earlier.log_line);
    try std.testing.expectEqual(@as(u64, 1), backward.suppressed);
}

// Valid records of every credential type pass the write-side assertions
// and round-trip through the store.
test "CredentialStore: valid records pass the write-side assertions" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    // SCRAM password credential.
    try store.setPassword(&ctx.ring, &ctx.work, "alice", "secret123");
    try std.testing.expect((try store.verifyPassword(allocator, &ctx.ring, "alice", "secret123")).?);

    // Argon2id PHC string.
    var buf: [crypto.ARGON2_PHC_MAX_LEN]u8 = undefined;
    const phc = try crypto.argon2Hash(allocator, "password", test_argon2_params, &buf);
    defer crypto.secureZero(&buf);
    try store.setArgon2Phc(&ctx.ring, &ctx.work, "alice", phc);
    const got_phc = (try store.getArgon2Phc(allocator, &ctx.ring, "alice")).?;
    defer {
        crypto.secureZero(got_phc);
        allocator.free(got_phc);
    }
    try std.testing.expectEqualStrings(phc, got_phc);

    // TOTP secret with no accepted step.
    _ = try store.setTotp(&ctx.ring, &ctx.work, "alice");
    try std.testing.expect(try store.hasTotp(allocator, "alice"));

    // WebAuthn credential layout.
    try store.setWebAuthn(&ctx.ring, &ctx.work, "alice", "cred-id", "pubkey");
    var data = (try store.getWebAuthn(allocator, &ctx.ring, "alice")).?;
    defer data.deinit();
    try std.testing.expectEqualStrings("cred-id", data.credentialId().?);
    try std.testing.expectEqualStrings("pubkey", data.publicKey().?);
}

test "CredentialStore: set and verify password" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.setPassword(&ctx.ring, &ctx.work, "alice", "secret123");

    const result = try store.verifyPassword(allocator, &ctx.ring, "alice", "secret123");
    try std.testing.expect(result != null);
    try std.testing.expect(result.? == true);

    const wrong = try store.verifyPassword(allocator, &ctx.ring, "alice", "wrong");
    try std.testing.expect(wrong != null);
    try std.testing.expect(wrong.? == false);
}

test "CredentialStore: verify nonexistent returns null" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const result = try store.verifyPassword(allocator, &ctx.ring, "nobody", "pass");
    try std.testing.expect(result == null);
}

test "CredentialStore: change password" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.setPassword(&ctx.ring, &ctx.work, "alice", "old_pass");
    try store.setPassword(&ctx.ring, &ctx.work, "alice", "new_pass");

    const old_check = try store.verifyPassword(allocator, &ctx.ring, "alice", "old_pass");
    try std.testing.expect(old_check.? == false);

    const new_check = try store.verifyPassword(allocator, &ctx.ring, "alice", "new_pass");
    try std.testing.expect(new_check.? == true);
}

test "CredentialStore: remove password" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.setPassword(&ctx.ring, &ctx.work, "alice", "secret");
    try store.removePassword("alice");

    const result = try store.verifyPassword(allocator, &ctx.ring, "alice", "secret");
    try std.testing.expect(result == null);
}

test "CredentialStore: hasPassword" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try std.testing.expect(!try store.hasPassword(allocator, "alice"));
    try store.setPassword(&ctx.ring, &ctx.work, "alice", "secret");
    try std.testing.expect(try store.hasPassword(allocator, "alice"));
}

test "CredentialStore: TOTP set and verify" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);

    const secret = try store.setTotp(&ctx.ring, &ctx.work, "alice");
    const time: u64 = 1717000000;
    const code = crypto.totpGenerate(&secret, time);

    const result = try store.verifyTotp(&ctx.ring, &ctx.work, "alice", code, time);
    try std.testing.expect(result != null);
    try std.testing.expect(result.? == true);

    // Wrong code
    const wrong = try store.verifyTotp(&ctx.ring, &ctx.work, "alice", 999999, time);
    try std.testing.expect(wrong.? == false);
}

test "CredentialStore: self-contained TOTP methods store and enforce steps" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();
    var store = CredentialStore(MemoryBackend).init(&db);
    var secret = "12345678901234567890".*;
    defer crypto.secureZero(&secret);
    const time: u64 = 30 * 1000;

    try store.setTotpSecret(&ctx.ring, &ctx.work, "alice", &secret);
    {
        var txn = try db.readTxn();
        defer txn.abort();
        var out: credential_crypto.PlaintextBuf = .{};
        defer out.wipe();
        const plain = (try CredentialStore(MemoryBackend).lookupIn(
            &txn,
            "alice",
            .totp,
            &ctx.ring,
            &out,
        )).?;
        try std.testing.expectEqual(TOTP_VALUE_LEN, plain.len);
        const initial_step = std.mem.readInt(
            u64,
            plain[crypto.TOTP_SECRET_LEN..][0..@sizeOf(u64)],
            .big,
        );
        try std.testing.expectEqual(@as(u64, 0), initial_step);
    }

    const code = crypto.totpGenerate(&secret, time);
    try std.testing.expect((try store.verifyTotp(&ctx.ring, &ctx.work, "alice", code, time)).?);
    try std.testing.expect(!(try store.verifyTotp(&ctx.ring, &ctx.work, "alice", code, time)).?);
}

test "CredentialStore: TOTP not configured returns null" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);

    const result = try store.verifyTotp(&ctx.ring, &ctx.work, "bob", 123456, 1717000000);
    try std.testing.expect(result == null);
}

test "CredentialStore: hasTotp" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try std.testing.expect(!try store.hasTotp(allocator, "alice"));
    _ = try store.setTotp(&ctx.ring, &ctx.work, "alice");
    try std.testing.expect(try store.hasTotp(allocator, "alice"));
}

test "CredentialStore: WebAuthn set and get" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const cred_id = "credential-abc-123";
    const pubkey = "fake-public-key-bytes-here";

    try store.setWebAuthn(&ctx.ring, &ctx.work, "alice", cred_id, pubkey);

    var wa = (try store.getWebAuthn(allocator, &ctx.ring, "alice")).?;
    defer wa.deinit();

    try std.testing.expectEqualStrings(cred_id, wa.credentialId().?);
    try std.testing.expectEqualStrings(pubkey, wa.publicKey().?);
}

test "CredentialStore: WebAuthn not configured returns null" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const result = try store.getWebAuthn(allocator, &ctx.ring, "nobody");
    try std.testing.expect(result == null);
}

test "CredentialStore: removeAll" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.setPassword(&ctx.ring, &ctx.work, "alice", "pass");
    _ = try store.setTotp(&ctx.ring, &ctx.work, "alice");
    try store.setWebAuthn(&ctx.ring, &ctx.work, "alice", "cred", "key");

    try store.removeAll("alice");

    try std.testing.expect(!try store.hasPassword(allocator, "alice"));
    try std.testing.expect(!try store.hasTotp(allocator, "alice"));
    const wa = try store.getWebAuthn(allocator, &ctx.ring, "alice");
    try std.testing.expect(wa == null);
}

test "CredentialStore: getScramCredential" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.setPasswordWithIterations(&ctx.ring, &ctx.work, "alice", "mypassword", 2000);

    const cred = (try store.getScramCredential(allocator, &ctx.ring, "alice")).?;
    try std.testing.expectEqual(@as(u32, 2000), cred.iteration_count);
    try std.testing.expect(try crypto.verifyPassword("mypassword", &cred));
}

test "CredentialStore: separate identities" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.setPassword(&ctx.ring, &ctx.work, "alice", "alice_pass");
    try store.setPassword(&ctx.ring, &ctx.work, "bob", "bob_pass");

    try std.testing.expect((try store.verifyPassword(
        allocator,
        &ctx.ring,
        "alice",
        "alice_pass",
    )).? == true);
    try std.testing.expect((try store.verifyPassword(
        allocator,
        &ctx.ring,
        "alice",
        "bob_pass",
    )).? == false);
    try std.testing.expect((try store.verifyPassword(
        allocator,
        &ctx.ring,
        "bob",
        "bob_pass",
    )).? == true);
}

const test_argon2_params = crypto.Argon2Params{
    .memory_kib = 64,
    .iterations = 1,
    .parallelism = 1,
};

test "CredentialStore: Argon2id set and verify" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.setPasswordArgon2(
        allocator,
        &ctx.ring,
        &ctx.work,
        "alice",
        "correct horse",
        test_argon2_params,
    );

    const ok = try store.verifyPasswordArgon2(allocator, &ctx.ring, "alice", "correct horse");
    try std.testing.expect(ok != null);
    try std.testing.expect(ok.? == true);

    const wrong = try store.verifyPasswordArgon2(allocator, &ctx.ring, "alice", "wrong");
    try std.testing.expect(wrong != null);
    try std.testing.expect(wrong.? == false);
}

test "CredentialStore: Argon2id verify nonexistent returns null" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const result = try store.verifyPasswordArgon2(allocator, &ctx.ring, "nobody", "pass");
    try std.testing.expect(result == null);
}

test "CredentialStore: Argon2 PHC round-trips through storage" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    var buf: [crypto.ARGON2_PHC_MAX_LEN]u8 = undefined;
    const phc = try crypto.argon2Hash(allocator, "password", test_argon2_params, &buf);
    defer crypto.secureZero(&buf);

    try store.setArgon2Phc(&ctx.ring, &ctx.work, "alice", phc);

    const got = try store.getArgon2Phc(allocator, &ctx.ring, "alice");
    try std.testing.expect(got != null);
    defer {
        if (got) |g| {
            crypto.secureZero(g);
            allocator.free(g);
        }
    }
    try std.testing.expectEqualStrings(phc, got.?);
}

test "CredentialStore: Argon2 PHC rejects invalid string" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try std.testing.expectError(
        error.InvalidPhc,
        store.setArgon2Phc(&ctx.ring, &ctx.work, "alice", "not-a-phc"),
    );

    const got = try store.getArgon2Phc(allocator, &ctx.ring, "alice");
    try std.testing.expect(got == null);
}

test "CredentialStore: SCRAM and Argon2 coexist" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.setPassword(&ctx.ring, &ctx.work, "alice", "scram-pass");
    try store.setPasswordArgon2(
        allocator,
        &ctx.ring,
        &ctx.work,
        "alice",
        "argon-pass",
        test_argon2_params,
    );

    try std.testing.expect((try store.verifyPassword(
        allocator,
        &ctx.ring,
        "alice",
        "scram-pass",
    )).? == true);
    try std.testing.expect(
        (try store.verifyPasswordArgon2(allocator, &ctx.ring, "alice", "argon-pass")).? == true,
    );
    try std.testing.expect(try store.hasScram(allocator, "alice"));

    try store.removePassword("alice");

    try std.testing.expect(
        (try store.verifyPasswordArgon2(allocator, &ctx.ring, "alice", "argon-pass")).? == true,
    );
    try std.testing.expect(!try store.hasScram(allocator, "alice"));
}

test "CredentialStore: removeAll removes Argon2" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();

    var store = CredentialStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.setPasswordArgon2(
        allocator,
        &ctx.ring,
        &ctx.work,
        "alice",
        "argon-pass",
        test_argon2_params,
    );
    try store.removeAll("alice");

    const got = try store.getArgon2Phc(allocator, &ctx.ring, "alice");
    try std.testing.expect(got == null);
}

test "CredentialStore: CredentialType numeric values" {
    try std.testing.expectEqual(@as(u8, 0x01), @intFromEnum(CredentialType.password));
    try std.testing.expectEqual(@as(u8, 0x02), @intFromEnum(CredentialType.totp));
    try std.testing.expectEqual(@as(u8, 0x03), @intFromEnum(CredentialType.webauthn));
    try std.testing.expectEqual(@as(u8, 0x04), @intFromEnum(CredentialType.argon2id));
}

test "CredentialStore: setTotpSecret requires the standard length" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();
    var store = CredentialStore(MemoryBackend).init(&db);

    try std.testing.expectError(
        error.InvalidTotpSecret,
        store.setTotpSecret(&ctx.ring, &ctx.work, "alice", "short"),
    );
    try std.testing.expectError(
        error.InvalidTotpSecret,
        store.setTotpSecret(&ctx.ring, &ctx.work, "alice", "123456789012345678901"),
    );
    try store.setTotpSecret(&ctx.ring, &ctx.work, "alice", "12345678901234567890");
    try std.testing.expect(try store.hasTotp(std.testing.allocator, "alice"));
}

const startup_namespaces = STARTUP_DB_NAMESPACES;

fn openStartupDb() !MemoryBackend {
    return MemoryBackend.open("", .{ .namespaces = &startup_namespaces });
}

fn startupTestKey(seed: u8) [credential_crypto.KEY_BYTES]u8 {
    var key: [credential_crypto.KEY_BYTES]u8 = undefined;
    for (&key, 0..) |*b, i| b.* = seed +% @as(u8, @intCast(i));
    return key;
}

fn buildStartupKeyFile(
    buf: []u8,
    active: u32,
    ids: []const u32,
    file_keys: []const [credential_crypto.KEY_BYTES]u8,
) ![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    try w.print("identityd-key-v1\nactive {x:0>8}\n", .{active});
    for (ids, file_keys) |id, key| {
        var payload: [credential_key.PAYLOAD_LEN]u8 = undefined;
        const encoded = std.base64.url_safe_no_pad.Encoder.encode(&payload, &key);
        try w.print("key {x:0>8} raw {s}\n", .{ id, encoded });
    }
    return w.buffered();
}

fn loadStartupRing(text: []const u8, ring: *credential_crypto.KeyRing) !void {
    var diag: credential_key.Diagnostic = .{};
    try credential_key.parseKeyFile(text, ring, &diag);
}

fn putStartupCheck(
    db: *MemoryBackend,
    key_id: u32,
    key: *const [credential_crypto.KEY_BYTES]u8,
) !void {
    var key_buf: [credential_key.CHECK_KEY_LEN]u8 = undefined;
    try credential_key.checkKey(key_id, &key_buf);
    var value: [credential_key.CHECK_VALUE_LEN]u8 = undefined;
    defer crypto.secureZero(&value);
    try credential_key.encodeCheck(key_id, key, &value);
    try db.put(NS_CREDENTIALS, &key_buf, &value);
}

fn putStartupCredential(
    db: *MemoryBackend,
    id: []const u8,
    t: CredentialType,
    key_id: u32,
    key: *const [credential_crypto.KEY_BYTES]u8,
) !void {
    var lmdb_key_buf: [256]u8 = undefined;
    const lmdb_key = buildKey(&lmdb_key_buf, id, t).?;
    var ring: credential_crypto.KeyRing = .{};
    defer ring.wipe();
    try ring.add(key_id, key);
    var record: credential_crypto.RecordBuf = .{};
    defer record.wipe();
    const sealed = try credential_crypto.seal(
        &ring,
        key_id,
        "fixture credential plaintext",
        NS_CREDENTIALS,
        lmdb_key,
        &record,
    );
    try db.put(NS_CREDENTIALS, lmdb_key, sealed);
}

fn runStartupIn(
    db: *MemoryBackend,
    ring: *const credential_crypto.KeyRing,
    out: *Startup,
    diag: *StartupDiagnostic,
) !void {
    var batch = try db.writeBatch();
    var active = true;
    defer if (active) batch.abort();
    CredentialStore(MemoryBackend).startupIn(&batch, ring, out, diag) catch |err| {
        active = false;
        batch.abort();
        return err;
    };
    if (diag.created_check or diag.created_schema_marker) {
        active = false;
        try batch.commit();
    } else {
        active = false;
        batch.abort();
    }
}

test "startup writes and validates the credential schema marker" {
    const k1 = startupTestKey(0x19);
    const id1: u32 = 0x12345678;
    var ring: credential_crypto.KeyRing = .{};
    defer ring.wipe();
    try ring.add(id1, &k1);
    ring.active_key_id = id1;
    {
        var db = try openStartupDb();
        defer db.close();
        var out: Startup = .{};
        var diag: StartupDiagnostic = .{};
        try runStartupIn(&db, &ring, &out, &diag);
        try std.testing.expect(diag.created_check);
        try std.testing.expect(diag.created_schema_marker);
        const marker = (try db.get(
            std.testing.allocator,
            NS_CREDENTIALS,
            audit_store.SCHEMA_MARKER_KEY,
        )).?;
        defer std.testing.allocator.free(marker);
        try std.testing.expectEqualStrings(audit_store.SCHEMA_MARKER_VALUE, marker);
        var out2: Startup = .{};
        var diag2: StartupDiagnostic = .{};
        try runStartupIn(&db, &ring, &out2, &diag2);
        try std.testing.expect(!diag2.created_check);
        try std.testing.expect(!diag2.created_schema_marker);
    }
    {
        var db = try openStartupDb();
        defer db.close();
        try putStartupCheck(&db, id1, &k1);
        var out: Startup = .{};
        var diag: StartupDiagnostic = .{};
        try runStartupIn(&db, &ring, &out, &diag);
        try std.testing.expect(!diag.created_check);
        try std.testing.expect(diag.created_schema_marker);
    }
    {
        var db = try openStartupDb();
        defer db.close();
        try db.put(NS_CREDENTIALS, audit_store.SCHEMA_MARKER_KEY, "2");
        var batch = try db.writeBatch();
        defer batch.abort();
        var out: Startup = .{};
        var diag: StartupDiagnostic = .{};
        try std.testing.expectError(
            error.CredentialHeaderCorrupt,
            CredentialStore(MemoryBackend).startupIn(&batch, &ring, &out, &diag),
        );
        try std.testing.expectEqualStrings("InvalidSchemaMarker", diag.reason);
    }
    {
        var db = try openStartupDb();
        defer db.close();
        try db.put(audit_store.NS_AUDIT_META, audit_store.KEY_STATE, "state");
        var batch = try db.writeBatch();
        defer batch.abort();
        var out: Startup = .{};
        var diag: StartupDiagnostic = .{};
        try std.testing.expectError(
            error.CredentialHeaderCorrupt,
            CredentialStore(MemoryBackend).startupIn(&batch, &ring, &out, &diag),
        );
        try std.testing.expectEqualStrings("MissingSchemaMarker", diag.reason);
    }
}

test "startup verifies checks and refuses wrong, missing, unlisted and corrupt records" {
    const k1 = startupTestKey(0x10);
    const k1_wrong = startupTestKey(0x20);
    const k2 = startupTestKey(0x60);
    const id1: u32 = 0x01020304;
    const id2: u32 = 0x0a0b0c0d;
    const check_key_1 = startupCheckKeyBuf(id1);

    {
        var db = try openStartupDb();
        defer db.close();
        try putStartupCheck(&db, id1, &k1);
        const value_before = (try db.get(std.testing.allocator, NS_CREDENTIALS, &check_key_1)).?;
        defer std.testing.allocator.free(value_before);
        try putStartupCredential(&db, "user:alice", .password, id1, &k1);
        var text_buf: [512]u8 = undefined;
        const ids = [_]u32{id1};
        const key_list = [_][credential_crypto.KEY_BYTES]u8{k1};
        const text = try buildStartupKeyFile(&text_buf, id1, &ids, &key_list);
        var ring: credential_crypto.KeyRing = .{};
        defer ring.wipe();
        try loadStartupRing(text, &ring);
        var out: Startup = .{};
        var diag: StartupDiagnostic = .{};
        try runStartupIn(&db, &ring, &out, &diag);
        try std.testing.expectEqual(@as(u32, id1), out.active_key_id);
        try std.testing.expectEqualSlices(u32, &[_]u32{id1}, out.idsSlice());
        try std.testing.expect(!diag.created_check);
    }

    {
        var db = try openStartupDb();
        defer db.close();
        try putStartupCheck(&db, id1, &k1);
        const before = (try db.get(std.testing.allocator, NS_CREDENTIALS, &check_key_1)).?;
        defer std.testing.allocator.free(before);
        var text_buf: [512]u8 = undefined;
        const ids = [_]u32{id1};
        const key_list = [_][credential_crypto.KEY_BYTES]u8{k1_wrong};
        const text = try buildStartupKeyFile(&text_buf, id1, &ids, &key_list);
        var ring: credential_crypto.KeyRing = .{};
        defer ring.wipe();
        try loadStartupRing(text, &ring);
        var out: Startup = .{};
        var diag: StartupDiagnostic = .{};
        try std.testing.expectError(
            error.CredentialCheckFailed,
            runStartupIn(&db, &ring, &out, &diag),
        );
        try std.testing.expectEqual(id1, diag.key_id);
        const after = (try db.get(std.testing.allocator, NS_CREDENTIALS, &check_key_1)).?;
        defer std.testing.allocator.free(after);
        try std.testing.expectEqualSlices(u8, before, after);
    }

    {
        var db = try openStartupDb();
        defer db.close();
        try putStartupCheck(&db, id1, &k1);
        var text_buf: [512]u8 = undefined;
        const ids = [_]u32{id2};
        const key_list = [_][credential_crypto.KEY_BYTES]u8{k2};
        const text = try buildStartupKeyFile(&text_buf, id2, &ids, &key_list);
        var ring: credential_crypto.KeyRing = .{};
        defer ring.wipe();
        try loadStartupRing(text, &ring);
        var out: Startup = .{};
        var diag: StartupDiagnostic = .{};
        try std.testing.expectError(
            error.MissingDatabaseKey,
            runStartupIn(&db, &ring, &out, &diag),
        );
        try std.testing.expectEqual(id1, diag.key_id);
    }

    {
        var db = try openStartupDb();
        defer db.close();
        try putStartupCheck(&db, id1, &k1);
        var text_buf: [512]u8 = undefined;
        const ids = [_]u32{ id1, id2 };
        const key_list = [_][credential_crypto.KEY_BYTES]u8{ k1, k2 };
        const text = try buildStartupKeyFile(&text_buf, id2, &ids, &key_list);
        var ring: credential_crypto.KeyRing = .{};
        defer ring.wipe();
        try loadStartupRing(text, &ring);
        var out: Startup = .{};
        var diag: StartupDiagnostic = .{};
        try std.testing.expectError(
            error.ActiveKeyNotInDatabase,
            runStartupIn(&db, &ring, &out, &diag),
        );
    }

    {
        var db = try openStartupDb();
        defer db.close();
        try putStartupCheck(&db, id1, &k1);
        const check_key = check_key_1;
        const original = (try db.get(std.testing.allocator, NS_CREDENTIALS, &check_key)).?;
        defer std.testing.allocator.free(original);
        var corrupted = try std.testing.allocator.dupe(u8, original);
        defer std.testing.allocator.free(corrupted);
        corrupted[0] = 'X';
        try db.put(NS_CREDENTIALS, &check_key, corrupted);
        var text_buf: [512]u8 = undefined;
        const ids = [_]u32{id1};
        const key_list = [_][credential_crypto.KEY_BYTES]u8{k1};
        const text = try buildStartupKeyFile(&text_buf, id1, &ids, &key_list);
        var ring: credential_crypto.KeyRing = .{};
        defer ring.wipe();
        try loadStartupRing(text, &ring);
        var out: Startup = .{};
        var diag: StartupDiagnostic = .{};
        try std.testing.expectError(
            error.CredentialHeaderCorrupt,
            runStartupIn(&db, &ring, &out, &diag),
        );
        const after = (try db.get(std.testing.allocator, NS_CREDENTIALS, &check_key)).?;
        defer std.testing.allocator.free(after);
        try std.testing.expectEqualSlices(u8, corrupted, after);
    }

    {
        var db = try openStartupDb();
        defer db.close();
        var bad_key: [19]u8 = undefined;
        bad_key[0] = 0;
        @memcpy(bad_key[1..], "malformed-reserved");
        try db.put(NS_CREDENTIALS, &bad_key, "x");
        var text_buf: [512]u8 = undefined;
        const ids = [_]u32{id1};
        const key_list = [_][credential_crypto.KEY_BYTES]u8{k1};
        const text = try buildStartupKeyFile(&text_buf, id1, &ids, &key_list);
        var ring: credential_crypto.KeyRing = .{};
        defer ring.wipe();
        try loadStartupRing(text, &ring);
        var out: Startup = .{};
        var diag: StartupDiagnostic = .{};
        try std.testing.expectError(
            error.CredentialHeaderCorrupt,
            runStartupIn(&db, &ring, &out, &diag),
        );
    }
}

fn startupCheckKeyBuf(key_id: u32) [credential_key.CHECK_KEY_LEN]u8 {
    var buf: [credential_key.CHECK_KEY_LEN]u8 = undefined;
    credential_key.checkKey(key_id, &buf) catch unreachable;
    return buf;
}

test "startup rejects every corrupt check record form as CredentialHeaderCorrupt" {
    const k1 = startupTestKey(0x77);
    const id1: u32 = 0x01020304;
    const Case = enum { bad_magic, bad_version, bad_algorithm, bad_key_id, short_value, short_key, zero_suffix_id };
    inline for (comptime std.enums.values(Case)) |case| {
        var db = try openStartupDb();
        defer db.close();
        try putStartupCheck(&db, id1, &k1);
        const check_key = startupCheckKeyBuf(id1);
        if (case == .short_key) {
            const old = (try db.get(std.testing.allocator, NS_CREDENTIALS, &check_key)).?;
            defer std.testing.allocator.free(old);
            try db.delete(NS_CREDENTIALS, &check_key);
            try db.put(NS_CREDENTIALS, credential_key.CHECK_KEY_PREFIX ++ "\x01\x02", old);
        } else if (case == .zero_suffix_id) {
            var bad_key = check_key;
            @memset(bad_key[credential_key.CHECK_KEY_PREFIX_LEN..], 0);
            const old = (try db.get(std.testing.allocator, NS_CREDENTIALS, &check_key)).?;
            defer std.testing.allocator.free(old);
            try db.delete(NS_CREDENTIALS, &check_key);
            try db.put(NS_CREDENTIALS, &bad_key, old);
        } else {
            const old = (try db.get(std.testing.allocator, NS_CREDENTIALS, &check_key)).?;
            defer std.testing.allocator.free(old);
            const bad = try std.testing.allocator.dupe(u8, old);
            defer std.testing.allocator.free(bad);
            switch (case) {
                .bad_magic => bad[0] ^= 1,
                .bad_version => bad[4] = 2,
                .bad_algorithm => bad[5] = 2,
                .bad_key_id => bad[6] ^= 1,
                .short_value => {},
                .short_key, .zero_suffix_id => unreachable,
            }
            if (case == .short_value) {
                try db.put(NS_CREDENTIALS, &check_key, bad[0 .. bad.len - 1]);
            } else {
                try db.put(NS_CREDENTIALS, &check_key, bad);
            }
        }
        var text_buf: [256]u8 = undefined;
        const ids = [_]u32{id1};
        const key_list = [_][credential_crypto.KEY_BYTES]u8{k1};
        const text = try buildStartupKeyFile(&text_buf, id1, &ids, &key_list);
        var ring: credential_crypto.KeyRing = .{};
        defer ring.wipe();
        try loadStartupRing(text, &ring);
        var out: Startup = .{};
        var diag: StartupDiagnostic = .{};
        try std.testing.expectError(
            error.CredentialHeaderCorrupt,
            runStartupIn(&db, &ring, &out, &diag),
        );
    }
}

test "startup distinguishes new, plaintext, identity-only and extra-key databases" {
    const k1 = startupTestKey(0x31);
    const k2 = startupTestKey(0x41);
    const id1: u32 = 0x11111111;
    const id2: u32 = 0x22222222;

    {
        var db = try openStartupDb();
        defer db.close();
        var text_buf: [512]u8 = undefined;
        const ids = [_]u32{ id1, id2 };
        const key_list = [_][credential_crypto.KEY_BYTES]u8{ k1, k2 };
        const text = try buildStartupKeyFile(&text_buf, id1, &ids, &key_list);
        var ring: credential_crypto.KeyRing = .{};
        defer ring.wipe();
        try loadStartupRing(text, &ring);
        var out: Startup = .{};
        var diag: StartupDiagnostic = .{};
        try runStartupIn(&db, &ring, &out, &diag);
        try std.testing.expect(diag.created_check);
        try std.testing.expectEqual(@as(u32, id1), out.active_key_id);
        try std.testing.expectEqualSlices(u32, &[_]u32{id1}, out.idsSlice());
        const ck1 = startupCheckKeyBuf(id1);
        const ck2 = startupCheckKeyBuf(id2);
        const stored = (try db.get(std.testing.allocator, NS_CREDENTIALS, &ck1)).?;
        defer std.testing.allocator.free(stored);
        try credential_key.verifyCheck(id1, &k1, stored);
        try std.testing.expect((try db.get(std.testing.allocator, NS_CREDENTIALS, &ck2)) == null);

        var out2: Startup = .{};
        var diag2: StartupDiagnostic = .{};
        try runStartupIn(&db, &ring, &out2, &diag2);
        try std.testing.expect(!diag2.created_check);
        try std.testing.expectEqualSlices(u32, &[_]u32{id1}, out2.idsSlice());
    }

    {
        var db = try openStartupDb();
        defer db.close();
        try db.put("identities", "user:alice", "identity");
        var text_buf: [512]u8 = undefined;
        const ids = [_]u32{id1};
        const key_list = [_][credential_crypto.KEY_BYTES]u8{k1};
        const text = try buildStartupKeyFile(&text_buf, id1, &ids, &key_list);
        var ring: credential_crypto.KeyRing = .{};
        defer ring.wipe();
        try loadStartupRing(text, &ring);
        var out: Startup = .{};
        var diag: StartupDiagnostic = .{};
        try std.testing.expectError(
            error.PlaintextDatabase,
            runStartupIn(&db, &ring, &out, &diag),
        );
        try std.testing.expect(diag.user_records);
        const kept = (try db.get(std.testing.allocator, "identities", "user:alice")).?;
        defer std.testing.allocator.free(kept);
        try std.testing.expectEqualStrings("identity", kept);
    }

    {
        var db = try openStartupDb();
        defer db.close();
        try db.put(NS_CREDENTIALS, "user:alice", "plaintext credential");
        var text_buf: [512]u8 = undefined;
        const ids = [_]u32{id1};
        const key_list = [_][credential_crypto.KEY_BYTES]u8{k1};
        const text = try buildStartupKeyFile(&text_buf, id1, &ids, &key_list);
        var ring: credential_crypto.KeyRing = .{};
        defer ring.wipe();
        try loadStartupRing(text, &ring);
        var out: Startup = .{};
        var diag: StartupDiagnostic = .{};
        try std.testing.expectError(
            error.PlaintextDatabase,
            runStartupIn(&db, &ring, &out, &diag),
        );
    }

    {
        var db = try openStartupDb();
        defer db.close();
        try putStartupCheck(&db, id1, &k1);
        try db.put("identities", "user:alice", "identity");
        var text_buf: [512]u8 = undefined;
        const ids = [_]u32{ id1, id2 };
        const key_list = [_][credential_crypto.KEY_BYTES]u8{ k1, k2 };
        const text = try buildStartupKeyFile(&text_buf, id1, &ids, &key_list);
        var ring: credential_crypto.KeyRing = .{};
        defer ring.wipe();
        try loadStartupRing(text, &ring);
        var out: Startup = .{};
        var diag: StartupDiagnostic = .{};
        try runStartupIn(&db, &ring, &out, &diag);
        try std.testing.expectEqualSlices(u32, &[_]u32{id1}, out.idsSlice());
        try std.testing.expectEqual(@as(u32, id1), out.active_key_id);
    }
}

test "startup with checks visits only the reserved check prefix" {
    const k1 = startupTestKey(0x37);
    const id1: u32 = 0x01020304;
    var db = try openStartupDb();
    defer db.close();
    try putStartupCheck(&db, id1, &k1);
    var id_buf: [32]u8 = undefined;
    var key_buf: [128]u8 = undefined;
    var i: u32 = 0;
    while (i < 2000) : (i += 1) {
        const id = try std.fmt.bufPrint(&id_buf, "user:row{d}", .{i});
        const key = buildKey(&key_buf, id, .password).?;
        try db.put(NS_CREDENTIALS, key, "row");
    }
    try db.put("identities", "user:row0", "identity");
    db.iterator_entries.store(0, .monotonic);

    var text_buf: [512]u8 = undefined;
    const ids = [_]u32{id1};
    const key_list = [_][credential_crypto.KEY_BYTES]u8{k1};
    const text = try buildStartupKeyFile(&text_buf, id1, &ids, &key_list);
    var ring: credential_crypto.KeyRing = .{};
    defer ring.wipe();
    try loadStartupRing(text, &ring);
    var out: Startup = .{};
    var diag: StartupDiagnostic = .{};
    try runStartupIn(&db, &ring, &out, &diag);
    try std.testing.expectEqual(@as(u32, id1), out.active_key_id);
    try std.testing.expectEqualSlices(u32, &[_]u32{id1}, out.idsSlice());
    try std.testing.expectEqual(@as(u64, 2), db.iterator_entries.load(.monotonic));
}

test "startup fixtures R0 through R7 start and admit only database keys" {
    const k1 = startupTestKey(0x51);
    const k2 = startupTestKey(0x61);
    const id1: u32 = 0x01010101;
    const id2: u32 = 0x02020202;
    const State = struct {
        name: []const u8,
        active: u32,
        key_ids: []const u32,
        checks: []const u32,
        records: []const u32,
        want_ids: []const u32,
    };
    const both_keys = [_]u32{ id1, id2 };
    const k1_ids = [_]u32{id1};
    const k2_ids = [_]u32{id2};
    const states = [_]State{
        .{ .name = "R0", .active = id1, .key_ids = &k1_ids, .checks = &k1_ids, .records = &k1_ids, .want_ids = &k1_ids },
        .{ .name = "R1", .active = id1, .key_ids = &both_keys, .checks = &k1_ids, .records = &k1_ids, .want_ids = &k1_ids },
        .{ .name = "R2", .active = id1, .key_ids = &both_keys, .checks = &both_keys, .records = &k1_ids, .want_ids = &both_keys },
        .{ .name = "R3", .active = id2, .key_ids = &both_keys, .checks = &both_keys, .records = &k1_ids, .want_ids = &both_keys },
        .{ .name = "R4", .active = id2, .key_ids = &both_keys, .checks = &both_keys, .records = &both_keys, .want_ids = &both_keys },
        .{ .name = "R5", .active = id2, .key_ids = &both_keys, .checks = &both_keys, .records = &k2_ids, .want_ids = &both_keys },
        .{ .name = "R6", .active = id2, .key_ids = &both_keys, .checks = &k2_ids, .records = &k2_ids, .want_ids = &k2_ids },
        .{ .name = "R7", .active = id2, .key_ids = &k2_ids, .checks = &k2_ids, .records = &k2_ids, .want_ids = &k2_ids },
    };
    for (states) |state| {
        var db = try openStartupDb();
        defer db.close();
        for (state.checks) |id| {
            try putStartupCheck(&db, id, if (id == id1) &k1 else &k2);
        }
        for (state.records) |id| {
            try putStartupCredential(&db, "user:alice", .password, id, if (id == id1) &k1 else &k2);
        }
        var keys_for_file: [2][credential_crypto.KEY_BYTES]u8 = undefined;
        for (state.key_ids, 0..) |id, i| keys_for_file[i] = if (id == id1) k1 else k2;
        var text_buf: [512]u8 = undefined;
        const text = try buildStartupKeyFile(
            &text_buf,
            state.active,
            state.key_ids,
            keys_for_file[0..state.key_ids.len],
        );
        var ring: credential_crypto.KeyRing = .{};
        defer ring.wipe();
        try loadStartupRing(text, &ring);
        var out: Startup = .{};
        var diag: StartupDiagnostic = .{};
        runStartupIn(&db, &ring, &out, &diag) catch |err| {
            std.debug.print("fixture {s} failed: {s}\n", .{ state.name, @errorName(err) });
            return err;
        };
        try std.testing.expectEqual(state.active, out.active_key_id);
        try std.testing.expectEqualSlices(u32, state.want_ids, out.idsSlice());
    }
}

test "CredentialStore: removeAllIn deletes every credential type in one batch" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();
    const Store = CredentialStore(MemoryBackend);
    var store = Store.init(&db);
    const allocator = std.testing.allocator;

    try store.setPassword(&ctx.ring, &ctx.work, "alice", "pass");
    _ = try store.setTotp(&ctx.ring, &ctx.work, "alice");
    try store.setWebAuthn(&ctx.ring, &ctx.work, "alice", "cred", "key");
    try store.setPasswordArgon2(
        allocator,
        &ctx.ring,
        &ctx.work,
        "alice",
        "argon-pass",
        test_argon2_params,
    );

    var batch = try db.writeBatch();
    try Store.removeAllIn(&batch, "alice");
    try std.testing.expectEqual(KEYS_MAX, batch.writes);
    try batch.commit();

    try std.testing.expect(!try store.hasPassword(allocator, "alice"));
    try std.testing.expect(!try store.hasTotp(allocator, "alice"));
    try std.testing.expect((try store.getWebAuthn(allocator, &ctx.ring, "alice")) == null);
    try std.testing.expect((try store.getArgon2Phc(allocator, &ctx.ring, "alice")) == null);
}

test "CredentialStore: removeAll commits atomically" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();
    var store = CredentialStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.setPassword(&ctx.ring, &ctx.work, "alice", "pass");
    _ = try store.setTotp(&ctx.ring, &ctx.work, "alice");
    db.fail_commit.store(1, .seq_cst);
    try std.testing.expectError(error.CommitFailed, store.removeAll("alice"));
    try std.testing.expect(try store.hasPassword(allocator, "alice"));
    try std.testing.expect(try store.hasTotp(allocator, "alice"));

    try store.removeAll("alice");
    try std.testing.expect(!try store.hasPassword(allocator, "alice"));
    try std.testing.expect(!try store.hasTotp(allocator, "alice"));
}

fn rawCredential(
    db: *MemoryBackend,
    id: []const u8,
    t: CredentialType,
) !?[]u8 {
    var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
    const key = buildKey(&key_buf, id, t) orelse return error.KeyTooLong;
    return db.get(std.testing.allocator, NS_CREDENTIALS, key);
}

fn credentialPresent(db: *MemoryBackend, id: []const u8, t: CredentialType) !bool {
    if (try rawCredential(db, id, t)) |data| {
        crypto.secureZero(data);
        std.testing.allocator.free(data);
        return true;
    }
    return false;
}

test "CredentialStore: lookupIn reads inside a caller transaction" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();
    const Store = CredentialStore(MemoryBackend);
    var store = Store.init(&db);

    try store.setPassword(&ctx.ring, &ctx.work, "alice", "secret");
    var txn = try db.readTxn();
    defer txn.abort();
    var out: credential_crypto.PlaintextBuf = .{};
    defer out.wipe();
    const stored = (try Store.lookupIn(&txn, "alice", .password, &ctx.ring, &out)).?;
    try std.testing.expectEqual(crypto.CREDENTIAL_LEN, stored.len);
    try std.testing.expect((try Store.lookupIn(
        &txn,
        "alice",
        .totp,
        &ctx.ring,
        &out,
    )) == null);
}

test "CredentialStore: getIn reads inside a caller batch" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();
    const Store = CredentialStore(MemoryBackend);
    var store = Store.init(&db);

    try store.setPassword(&ctx.ring, &ctx.work, "alice", "secret");
    var batch = try db.writeBatch();
    defer batch.abort();
    var out: credential_crypto.PlaintextBuf = .{};
    defer out.wipe();
    const stored = (try Store.getIn(&batch, "alice", .password, &ctx.ring, &out)).?;
    try std.testing.expectEqual(crypto.CREDENTIAL_LEN, stored.len);
    try std.testing.expect((try Store.getIn(
        &batch,
        "alice",
        .webauthn,
        &ctx.ring,
        &out,
    )) == null);
}

test "CredentialStore: setPasswordIn writes and removes both password forms" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();
    const Store = CredentialStore(MemoryBackend);
    var store = Store.init(&db);
    const allocator = std.testing.allocator;

    var phc_buf: [crypto.ARGON2_PHC_MAX_LEN]u8 = undefined;
    const phc = try crypto.argon2Hash(allocator, "password", test_argon2_params, &phc_buf);
    defer crypto.secureZero(&phc_buf);
    var cred = try crypto.generateCredential("password", 4096);
    defer crypto.secureZero(std.mem.asBytes(&cred));
    var scram = cred.toBytes();
    defer crypto.secureZero(&scram);

    var batch = try db.writeBatch();
    try Store.setPasswordIn(&batch, "alice", phc, &scram, &ctx.ring, &ctx.work);
    try std.testing.expectEqual(@as(u32, 2), batch.writes);
    try batch.commit();
    try std.testing.expect((try store.verifyPassword(
        allocator,
        &ctx.ring,
        "alice",
        "password",
    )).?);
    try std.testing.expect((try store.verifyPasswordArgon2(
        allocator,
        &ctx.ring,
        "alice",
        "password",
    )).?);

    var clear = try db.writeBatch();
    try Store.setPasswordIn(&clear, "alice", phc, null, &ctx.ring, &ctx.work);
    try std.testing.expectEqual(@as(u32, 2), clear.writes);
    try clear.commit();
    try std.testing.expect(!try store.hasScram(allocator, "alice"));
    try std.testing.expect((try store.verifyPasswordArgon2(
        allocator,
        &ctx.ring,
        "alice",
        "password",
    )).?);

    var invalid = try db.writeBatch();
    defer invalid.abort();
    try std.testing.expectError(
        error.InvalidPhc,
        Store.setPasswordIn(&invalid, "alice", "not-a-phc", &scram, &ctx.ring, &ctx.work),
    );
    try std.testing.expectEqual(@as(u32, 0), invalid.writes);
}

test "CredentialStore: upgradeScramIn requires the expected PHC and no SCRAM" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();
    const Store = CredentialStore(MemoryBackend);
    var store = Store.init(&db);
    const allocator = std.testing.allocator;

    var phc_buf: [crypto.ARGON2_PHC_MAX_LEN]u8 = undefined;
    const phc = try crypto.argon2Hash(allocator, "password", test_argon2_params, &phc_buf);
    defer crypto.secureZero(&phc_buf);
    try store.setArgon2Phc(&ctx.ring, &ctx.work, "alice", phc);
    var cred = try crypto.generateCredential("password", 4096);
    defer crypto.secureZero(std.mem.asBytes(&cred));
    var scram = cred.toBytes();
    defer crypto.secureZero(&scram);

    var wrong = try db.writeBatch();
    try std.testing.expect(!try Store.upgradeScramIn(
        &wrong,
        "alice",
        "other",
        &scram,
        &ctx.ring,
        &ctx.work,
    ));
    try std.testing.expectEqual(@as(u32, 0), wrong.writes);
    wrong.abort();

    var batch = try db.writeBatch();
    try std.testing.expect(try Store.upgradeScramIn(
        &batch,
        "alice",
        phc,
        &scram,
        &ctx.ring,
        &ctx.work,
    ));
    try std.testing.expectEqual(@as(u32, 1), batch.writes);
    try batch.commit();
    try std.testing.expect((try store.verifyPassword(
        allocator,
        &ctx.ring,
        "alice",
        "password",
    )).?);

    var existing = try db.writeBatch();
    defer existing.abort();
    try std.testing.expect(!try Store.upgradeScramIn(
        &existing,
        "alice",
        phc,
        &scram,
        &ctx.ring,
        &ctx.work,
    ));
    try std.testing.expectEqual(@as(u32, 0), existing.writes);
}

test "CredentialStore: setTotpIn writes a secret with step zero" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();
    const Store = CredentialStore(MemoryBackend);
    var secret = "12345678901234567890".*;
    defer crypto.secureZero(&secret);

    var batch = try db.writeBatch();
    try Store.setTotpIn(&batch, "alice", &secret, &ctx.ring, &ctx.work);
    try std.testing.expectEqual(@as(u32, 1), batch.writes);
    try batch.commit();

    var txn = try db.readTxn();
    defer txn.abort();
    var out: credential_crypto.PlaintextBuf = .{};
    defer out.wipe();
    const plain = (try Store.lookupIn(&txn, "alice", .totp, &ctx.ring, &out)).?;
    try std.testing.expectEqual(TOTP_VALUE_LEN, plain.len);
    try std.testing.expectEqualSlices(u8, &secret, plain[0..crypto.TOTP_SECRET_LEN]);
    const step = std.mem.readInt(u64, plain[crypto.TOTP_SECRET_LEN..][0..@sizeOf(u64)], .big);
    try std.testing.expectEqual(@as(u64, 0), step);
}

test "CredentialStore: verifyTotpIn accepts each step once" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();
    const Store = CredentialStore(MemoryBackend);
    var secret = "12345678901234567890".*;
    defer crypto.secureZero(&secret);
    const time: u64 = 30 * 1000;
    const code = crypto.totpGenerate(&secret, time);

    var setup = try db.writeBatch();
    try Store.setTotpIn(&setup, "alice", &secret, &ctx.ring, &ctx.work);
    try setup.commit();

    var first = try db.writeBatch();
    try std.testing.expect(try Store.verifyTotpIn(
        &first,
        "alice",
        code,
        time,
        &ctx.ring,
        &ctx.work,
    ));
    try std.testing.expectEqual(@as(u32, 1), first.writes);
    try first.commit();

    var replay = try db.writeBatch();
    try std.testing.expect(!try Store.verifyTotpIn(
        &replay,
        "alice",
        code,
        time,
        &ctx.ring,
        &ctx.work,
    ));
    try std.testing.expectEqual(@as(u32, 0), replay.writes);
    replay.abort();

    const next_time = time + crypto.TOTP_PERIOD;
    const next_code = crypto.totpGenerate(&secret, next_time);
    var next = try db.writeBatch();
    try std.testing.expect(try Store.verifyTotpIn(
        &next,
        "alice",
        next_code,
        next_time,
        &ctx.ring,
        &ctx.work,
    ));
    try next.commit();

    var older = try db.writeBatch();
    defer older.abort();
    try std.testing.expect(!try Store.verifyTotpIn(
        &older,
        "alice",
        code,
        time,
        &ctx.ring,
        &ctx.work,
    ));
}

test "CredentialStore: verifyTotpIn rejects a 20-byte encrypted legacy value" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();
    const Store = CredentialStore(MemoryBackend);
    var secret = "12345678901234567890".*;
    defer crypto.secureZero(&secret);
    var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
    const key = buildKey(&key_buf, "alice", .totp).?;
    var record: credential_crypto.RecordBuf = .{};
    defer record.wipe();
    const sealed = try credential_crypto.seal(
        &ctx.ring,
        ctx.ring.active_key_id,
        &secret,
        NS_CREDENTIALS,
        key,
        &record,
    );
    try db.put(NS_CREDENTIALS, key, sealed);

    var batch = try db.writeBatch();
    defer batch.abort();
    try std.testing.expectError(
        error.CredentialDamaged,
        Store.verifyTotpIn(&batch, "alice", 123456, 30 * 1000, &ctx.ring, &ctx.work),
    );
    try std.testing.expectEqual(@as(u32, 0), batch.writes);
    try std.testing.expectEqualStrings("InvalidPlaintext", lastDamage().reason);
}

test "CredentialStore: verifyTotpIn rejects a malformed stored value" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();
    const Store = CredentialStore(MemoryBackend);
    var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
    const key = buildKey(&key_buf, "alice", .totp).?;
    try db.put(NS_CREDENTIALS, key, "malformed");

    var batch = try db.writeBatch();
    defer batch.abort();
    try std.testing.expectError(
        error.CredentialDamaged,
        Store.verifyTotpIn(&batch, "alice", 123456, 30 * 1000, &ctx.ring, &ctx.work),
    );
    try std.testing.expectEqualStrings("BadLength", lastDamage().reason);
}

test "store wipes work and plaintext on success and damaged paths" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var ctx = TestCtx.init();
    defer ctx.deinit();
    const Store = CredentialStore(MemoryBackend);

    var plain: [crypto.CREDENTIAL_LEN]u8 = @splat('P');
    @memcpy(plain[0..16], "PLAINTEXT-MARKER");
    var batch = try db.writeBatch();
    try Store.putEncryptedIn(&batch, "alice", .password, &plain, &ctx.ring, &ctx.work);
    try batch.commit();
    try std.testing.expect(std.mem.allEqual(u8, &ctx.work.plain.data, 0));
    try std.testing.expect(std.mem.allEqual(u8, &ctx.work.record.data, 0));
    try std.testing.expect(std.mem.allEqual(u8, &ctx.work.aad.data, 0));
    try std.testing.expectEqual(@as(usize, 0), ctx.work.plain.len);

    var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
    const key = buildKey(&key_buf, "alice", .password).?;
    var damaged = [_]u8{0} ** 80;
    try db.put(NS_CREDENTIALS, key, &damaged);

    var totp_key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
    const totp_key = buildKey(&totp_key_buf, "alice", .totp).?;
    var legacy: [crypto.TOTP_SECRET_LEN]u8 = @splat('L');
    var record: credential_crypto.RecordBuf = .{};
    defer record.wipe();
    const sealed = try credential_crypto.seal(
        &ctx.ring,
        ctx.ring.active_key_id,
        &legacy,
        NS_CREDENTIALS,
        totp_key,
        &record,
    );
    try db.put(NS_CREDENTIALS, totp_key, sealed);

    var out: credential_crypto.PlaintextBuf = .{};
    var txn = try db.readTxn();
    defer txn.abort();
    @memset(&out.data, 0xA5);
    try std.testing.expectError(
        error.CredentialDamaged,
        Store.lookupIn(&txn, "alice", .password, &ctx.ring, &out),
    );
    try std.testing.expect(std.mem.allEqual(u8, &out.data, 0));
    try std.testing.expectEqual(@as(usize, 0), out.len);
    @memset(&out.data, 0xA5);
    try std.testing.expectError(
        error.CredentialDamaged,
        Store.lookupIn(&txn, "alice", .totp, &ctx.ring, &out),
    );
    try std.testing.expectEqualStrings("InvalidPlaintext", lastDamage().reason);
    try std.testing.expect(std.mem.allEqual(u8, &out.data, 0));
    try std.testing.expectEqual(@as(usize, 0), out.len);
}

test "CredentialStore: removeIn removes the requested kinds" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = CredentialStore(MemoryBackend);
    for ([_]CredentialType{ .password, .argon2id, .totp, .webauthn }) |t| {
        var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
        const key = buildKey(&key_buf, "alice", t).?;
        try db.put(NS_CREDENTIALS, key, "x");
    }

    var passwords = try db.writeBatch();
    try Store.removeIn(&passwords, "alice", .password);
    try std.testing.expectEqual(@as(u32, 2), passwords.writes);
    try passwords.commit();
    try std.testing.expect(!try credentialPresent(&db, "alice", .password));
    try std.testing.expect(!try credentialPresent(&db, "alice", .argon2id));
    try std.testing.expect(try credentialPresent(&db, "alice", .totp));
    try std.testing.expect(try credentialPresent(&db, "alice", .webauthn));

    var batch = try db.writeBatch();
    try Store.removeIn(&batch, "alice", .totp);
    try Store.removeIn(&batch, "alice", .webauthn);
    try std.testing.expectEqual(@as(u32, 2), batch.writes);
    try batch.commit();
    try std.testing.expect(!try credentialPresent(&db, "alice", .totp));
    try std.testing.expect(!try credentialPresent(&db, "alice", .webauthn));

    for ([_]CredentialType{ .password, .argon2id, .totp, .webauthn }) |t| {
        var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
        const key = buildKey(&key_buf, "bob", t).?;
        try db.put(NS_CREDENTIALS, key, "x");
    }
    var all = try db.writeBatch();
    try Store.removeIn(&all, "bob", .all);
    try std.testing.expectEqual(KEYS_MAX, all.writes);
    try all.commit();
    inline for (comptime std.enums.values(CredentialType)) |t| {
        try std.testing.expect(!try credentialPresent(&db, "bob", t));
    }
}
