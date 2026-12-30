//! # Credential record crypto
//!
//! Fixed-size authenticated-encrypted records for the `credentials` namespace.
//! Each record carries a version, key id, random 24-byte nonce, ciphertext and
//! 16-byte tag. Associated data binds the namespace, the full LMDB key and the
//! record header. The module allocates nothing; callers own the fixed buffers
//! and wipe them with `wipe`.

const std = @import("std");
const builtin = @import("builtin");
const crypto = @import("crypto");
const XChaCha20Poly1305 = std.crypto.aead.chacha_poly.XChaCha20Poly1305;

pub const NS_CREDENTIALS = "credentials";
pub const RECORD_VERSION: u8 = 1;
pub const AAD_VERSION: u8 = 1;
pub const ALGORITHM_ID: u8 = 1;

pub const WEBAUTHN_VALUE_MAX: usize = 4096;
pub const PLAINTEXT_MIN: usize = 1;
pub const PLAINTEXT_MAX: usize = 4096;
pub const NONCE_LEN: usize = 24;
pub const KEY_BYTES: usize = 32;
pub const TAG_LEN: usize = 16;
pub const HEADER_LEN: usize = 1 + 4 + NONCE_LEN; // 29
pub const RECORD_OVERHEAD: usize = HEADER_LEN + TAG_LEN; // 45
pub const RECORD_MIN: usize = PLAINTEXT_MIN + RECORD_OVERHEAD; // 46
pub const RECORD_MAX: usize = PLAINTEXT_MAX + RECORD_OVERHEAD; // 4141
pub const IDENTITY_ID_MAX: usize = 200;
pub const CREDENTIAL_KEY_MAX: usize = IDENTITY_ID_MAX + 1 + 1; // 202
pub const AAD_MAX: usize = 15 + CREDENTIAL_KEY_MAX + HEADER_LEN; // 246
pub const KEY_MAX: usize = 64;
pub const RING_PAGE_SIZE: usize = 4096;

comptime {
    std.debug.assert(RECORD_VERSION == 1);
    std.debug.assert(AAD_VERSION == 1);
    std.debug.assert(ALGORITHM_ID == 1);
    std.debug.assert(XChaCha20Poly1305.key_length == KEY_BYTES);
    std.debug.assert(XChaCha20Poly1305.nonce_length == NONCE_LEN);
    std.debug.assert(XChaCha20Poly1305.tag_length == TAG_LEN);
    std.debug.assert(HEADER_LEN == 29);
    std.debug.assert(RECORD_OVERHEAD == 45);
    std.debug.assert(RECORD_MIN == 46);
    std.debug.assert(RECORD_MAX == 4141);
    std.debug.assert(PLAINTEXT_MAX == @max(
        crypto.CREDENTIAL_LEN, // 100
        crypto.TOTP_SECRET_LEN + @sizeOf(u64), // 28
        crypto.ARGON2_PHC_MAX_LEN, // 160
        WEBAUTHN_VALUE_MAX, // 4096
    ));
    std.debug.assert(PLAINTEXT_MAX == 4096);
    std.debug.assert(CREDENTIAL_KEY_MAX == 202);
    std.debug.assert(AAD_MAX == 246);
    std.debug.assert(@sizeOf(KeyRing) <= RING_PAGE_SIZE);
}

pub const AadError = error{
    NamespaceTooLong,
    KeyTooLong,
    BadHeader,
    BufferTooSmall,
};

pub const SealError = AadError || error{
    PlaintextTooShort,
    PlaintextTooLong,
    UnknownKeyId,
};

pub const OpenError = AadError || error{
    BadLength,
    BadVersion,
    UnknownKeyId,
    AuthenticationFailed,
};

pub const AddKeyError = error{
    InvalidKeyId,
    DuplicateKeyId,
    KeyRingFull,
};

/// Entry for one admitted key id and its 32-byte DEK.
pub const KeyEntry = struct {
    key_id: u32,
    key: [KEY_BYTES]u8,
};

/// Immutable after startup: active key id selects new-record sealing; the
/// entries hold the database-admitted keys that can open records.
pub const KeyRing = struct {
    active_key_id: u32 = 0,
    count: u8 = 0,
    entries: [KEY_MAX]KeyEntry = undefined,

    pub fn add(self: *KeyRing, key_id: u32, key: *const [KEY_BYTES]u8) AddKeyError!void {
        if (key_id == 0) return error.InvalidKeyId;
        if (self.count >= KEY_MAX) return error.KeyRingFull;
        var i: usize = 0;
        while (i < self.count) : (i += 1) {
            if (self.entries[i].key_id == key_id) return error.DuplicateKeyId;
        }
        self.entries[self.count] = .{ .key_id = key_id, .key = key.* };
        self.count += 1;
    }

    pub fn lookup(self: *const KeyRing, key_id: u32) ?*const [KEY_BYTES]u8 {
        if (key_id == 0) return null;
        var i: usize = 0;
        while (i < self.count) : (i += 1) {
            const entry = &self.entries[i];
            if (entry.key_id == key_id) return &entry.key;
        }
        return null;
    }

    pub fn wipe(self: *KeyRing) void {
        crypto.secureZero(std.mem.asBytes(self));
    }
};

/// Caller-owned decrypted plaintext. `wipe` zeroes the whole buffer.
pub const PlaintextBuf = struct {
    data: [PLAINTEXT_MAX]u8 = undefined,
    len: usize = 0,

    pub fn slice(self: *const PlaintextBuf) []const u8 {
        std.debug.assert(self.len <= PLAINTEXT_MAX);
        return self.data[0..self.len];
    }

    pub fn wipe(self: *PlaintextBuf) void {
        crypto.secureZero(&self.data);
        self.len = 0;
    }
};

/// Caller-owned sealed record. `wipe` zeroes the whole buffer.
pub const RecordBuf = struct {
    data: [RECORD_MAX]u8 = undefined,
    len: usize = 0,

    pub fn slice(self: *const RecordBuf) []const u8 {
        std.debug.assert(self.len <= RECORD_MAX);
        return self.data[0..self.len];
    }

    pub fn wipe(self: *RecordBuf) void {
        crypto.secureZero(&self.data);
        self.len = 0;
    }
};

/// Caller-owned associated data buffer.
pub const AadBuf = struct {
    data: [AAD_MAX]u8 = undefined,
    len: usize = 0,

    pub fn slice(self: *const AadBuf) []const u8 {
        std.debug.assert(self.len <= AAD_MAX);
        return self.data[0..self.len];
    }

    pub fn wipe(self: *AadBuf) void {
        crypto.secureZero(&self.data);
        self.len = 0;
    }
};

/// Reusable scratch for one seal or open operation.
pub const Work = struct {
    record: RecordBuf = .{},
    aad: AadBuf = .{},
    plain: PlaintextBuf = .{},

    pub fn wipe(self: *Work) void {
        self.record.wipe();
        self.aad.wipe();
        self.plain.wipe();
    }
};

/// Build the exact AAD: version, bounded namespace, bounded LMDB key and the
/// 29-byte record header.
pub fn buildAad(
    out: []u8,
    namespace: []const u8,
    lmdb_key: []const u8,
    header: []const u8,
) AadError![]const u8 {
    if (namespace.len > std.math.maxInt(u8)) return error.NamespaceTooLong;
    if (lmdb_key.len > std.math.maxInt(u16)) return error.KeyTooLong;
    if (header.len != HEADER_LEN) return error.BadHeader;
    const needed = 1 + 1 + namespace.len + 2 + lmdb_key.len + header.len;
    if (needed > out.len) return error.BufferTooSmall;

    var pos: usize = 0;
    out[pos] = AAD_VERSION;
    pos += 1;
    out[pos] = @intCast(namespace.len);
    pos += 1;
    @memcpy(out[pos..][0..namespace.len], namespace);
    pos += namespace.len;
    std.mem.writeInt(u16, out[pos..][0..2], @intCast(lmdb_key.len), .big);
    pos += 2;
    @memcpy(out[pos..][0..lmdb_key.len], lmdb_key);
    pos += lmdb_key.len;
    @memcpy(out[pos..][0..header.len], header);
    pos += header.len;
    std.debug.assert(pos == needed);
    return out[0..pos];
}

/// Seal one record with the active key id. Draws a fresh random nonce.
pub fn seal(
    ring: *const KeyRing,
    key_id: u32,
    plaintext: []const u8,
    namespace: []const u8,
    lmdb_key: []const u8,
    out: *RecordBuf,
) SealError![]const u8 {
    var nonce: [NONCE_LEN]u8 = undefined;
    std.crypto.random.bytes(&nonce);
    return sealWithNonceInner(ring, key_id, plaintext, namespace, lmdb_key, nonce, out);
}

fn sealWithNonceInner(
    ring: *const KeyRing,
    key_id: u32,
    plaintext: []const u8,
    namespace: []const u8,
    lmdb_key: []const u8,
    nonce: [NONCE_LEN]u8,
    out: *RecordBuf,
) SealError![]const u8 {
    errdefer out.wipe();
    out.len = 0;
    if (key_id == 0) return error.UnknownKeyId;
    const key = ring.lookup(key_id) orelse return error.UnknownKeyId;
    if (plaintext.len < PLAINTEXT_MIN) return error.PlaintextTooShort;
    if (plaintext.len > PLAINTEXT_MAX) return error.PlaintextTooLong;

    out.data[0] = RECORD_VERSION;
    std.mem.writeInt(u32, out.data[1..5], key_id, .big);
    @memcpy(out.data[5..HEADER_LEN], &nonce);

    var aad_buf: [AAD_MAX]u8 = undefined;
    const aad = try buildAad(
        &aad_buf,
        namespace,
        lmdb_key,
        out.data[0..HEADER_LEN],
    );
    var tag: [TAG_LEN]u8 = undefined;
    const ct = out.data[HEADER_LEN..][0..plaintext.len];
    XChaCha20Poly1305.encrypt(ct, &tag, plaintext, aad, nonce, key.*);
    @memcpy(out.data[HEADER_LEN + plaintext.len ..][0..TAG_LEN], &tag);
    out.len = RECORD_OVERHEAD + plaintext.len;
    return out.slice();
}

/// Authenticate and decrypt one record into `out`. Clears `out` on every
/// failure.
pub fn open(
    ring: *const KeyRing,
    record: []const u8,
    namespace: []const u8,
    lmdb_key: []const u8,
    out: *PlaintextBuf,
) OpenError![]const u8 {
    out.wipe();
    errdefer out.wipe();
    if (record.len < RECORD_MIN or record.len > RECORD_MAX) return error.BadLength;
    if (record[0] != RECORD_VERSION) return error.BadVersion;
    const plain_len = record.len - RECORD_OVERHEAD;
    if (plain_len < PLAINTEXT_MIN or plain_len > PLAINTEXT_MAX) return error.BadLength;
    const key_id = std.mem.readInt(u32, record[1..5], .big);
    if (key_id == 0) return error.UnknownKeyId;
    const key = ring.lookup(key_id) orelse return error.UnknownKeyId;

    var aad_buf: [AAD_MAX]u8 = undefined;
    const aad = try buildAad(
        &aad_buf,
        namespace,
        lmdb_key,
        record[0..HEADER_LEN],
    );
    const nonce: [NONCE_LEN]u8 = record[5..HEADER_LEN].*;
    const tag: [TAG_LEN]u8 = record[HEADER_LEN + plain_len ..][0..TAG_LEN].*;
    XChaCha20Poly1305.decrypt(
        out.data[0..plain_len],
        record[HEADER_LEN..][0..plain_len],
        tag,
        aad,
        nonce,
        key.*,
    ) catch return error.AuthenticationFailed;
    out.len = plain_len;
    return out.slice();
}

/// Deterministic nonce entry point for tests only. Production callers use
/// `seal`, which always draws a fresh nonce.
pub const TestSeam = if (builtin.is_test) struct {
    pub fn sealWithNonce(
        ring: *const KeyRing,
        key_id: u32,
        plaintext: []const u8,
        namespace: []const u8,
        lmdb_key: []const u8,
        nonce: [NONCE_LEN]u8,
        out: *RecordBuf,
    ) SealError![]const u8 {
        return sealWithNonceInner(ring, key_id, plaintext, namespace, lmdb_key, nonce, out);
    }
} else struct {};

const testing = std.testing;

fn decodeHex(out: []u8, hex: []const u8) ![]u8 {
    return std.fmt.hexToBytes(out, hex);
}

fn schemaKey() [KEY_BYTES]u8 {
    var key: [KEY_BYTES]u8 = undefined;
    var i: usize = 0;
    while (i < KEY_BYTES) : (i += 1) key[i] = @intCast(0x80 + i);
    return key;
}

fn schemaNonce() [NONCE_LEN]u8 {
    var nonce: [NONCE_LEN]u8 = undefined;
    var i: usize = 0;
    while (i < NONCE_LEN) : (i += 1) nonce[i] = @intCast(0x40 + i);
    return nonce;
}

const lmdb_key_hex =
    "757365723a37626e6835616d7236766f6c626e627735753334796a756a776d0001";

fn lmdbKey(buf: []u8) ![]const u8 {
    return decodeHex(buf, lmdb_key_hex);
}

test "draft-irtf-cfrg-xchacha-03 A.3.1 published vector" {
    // Published AEAD_XChaCha20_Poly1305 test vector, not a Zig std test.
    var plain_buf: [114]u8 = undefined;
    var aad_buf: [12]u8 = undefined;
    var key_buf: [32]u8 = undefined;
    var nonce_buf: [24]u8 = undefined;
    var ct_expected: [114]u8 = undefined;
    var tag_expected: [16]u8 = undefined;
    const plain = try decodeHex(
        &plain_buf,
        "4c616469657320616e642047656e746c656d656e206f662074686520636c6173" ++
            "73206f66202739393a204966204920636f756c64206f6666657220796f75206f" ++
            "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73" ++
            "637265656e20776f756c642062652069742e",
    );
    const aad = try decodeHex(&aad_buf, "50515253c0c1c2c3c4c5c6c7");
    _ = try decodeHex(
        &key_buf,
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    );
    _ = try decodeHex(
        &nonce_buf,
        "404142434445464748494a4b4c4d4e4f5051525354555657",
    );
    _ = try decodeHex(
        &ct_expected,
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb" ++
            "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452" ++
            "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9" ++
            "21f9664c97637da9768812f615c68b13b52e",
    );
    _ = try decodeHex(&tag_expected, "c0875924c1c7987947deafd8780acf49");

    var ct: [114]u8 = undefined;
    var tag: [16]u8 = undefined;
    XChaCha20Poly1305.encrypt(ct[0..], &tag, plain, aad, nonce_buf, key_buf);
    try testing.expectEqualSlices(u8, &ct_expected, &ct);
    try testing.expectEqualSlices(u8, &tag_expected, &tag);
}

test "libsodium record vectors: 28, 100 and 160 bytes" {
    // Expected record bytes were computed independently with libsodium 1.0.22
    // through PyNaCl 1.6.2, not with Zig std. The generator script is kept out
    // of the repository and recorded in the change report.
    const Cases = struct {
        plain: []const u8,
        record: []const u8,
    };
    const cases = [_]Cases{
        .{
            .plain = "0726456483a2c1e0ff1e3d5c7b9ab9d8f71635547392b1d0ef0e2d4c",
            .record = "0101020304404142434445464748494a4b4c4d4e4f5051525354555657" ++
                "f62a3690d85235ba040c4a8f8d34248dc551473a76d62d3c25b4d840c551e4c16" ++
                "febb1ff6baf5cfee371eba7",
        },
        .{
            .plain = "0726456483a2c1e0ff1e3d5c7b9ab9d8f71635547392b1d0ef0e2d4c" ++
                "6b8aa9c8e70625446382a1c0dffe1d3c5b7a99b8d7f61534537291b0cfee0d" ++
                "2c4b6a89a8c7e60524436281a0bfdefd1c3b5a7998b7d6f51433527190afce" ++
                "ed0c2b4a6988a7c6e504",
            .record = "0101020304404142434445464748494a4b4c4d4e4f5051525354555657" ++
                "f62a3690d85235ba040c4a8f8d34248dc551473a76d62d3c25b4d84029dfa400" ++
                "e73a353948ef3ebdee2dfc7535e9c7e216e7bf20ff4935c0610a9a7b360c1d95" ++
                "8606e7a021b93dc57aace485dff4b026fc813c1f964e4d6aab19f9193decf802" ++
                "e54de62decd2f581819acd915f3075c3d5bea0c4",
        },
        .{
            .plain = "0726456483a2c1e0ff1e3d5c7b9ab9d8f71635547392b1d0ef0e2d4c" ++
                "6b8aa9c8e70625446382a1c0dffe1d3c5b7a99b8d7f61534537291b0cfee0d" ++
                "2c4b6a89a8c7e60524436281a0bfdefd1c3b5a7998b7d6f51433527190afce" ++
                "ed0c2b4a6988a7c6e504234261809fbeddfc1b3a597897b6d5f4133251708f" ++
                "aecdec0b2a496887a6c5e4032241607f9ebddcfb1a39587796b5d4f31231506" ++
                "f8eadcceb0a2948",
            .record = "0101020304404142434445464748494a4b4c4d4e4f5051525354555657" ++
                "f62a3690d85235ba040c4a8f8d34248dc551473a76d62d3c25b4d84029dfa400" ++
                "e73a353948ef3ebdee2dfc7535e9c7e216e7bf20ff4935c0610a9a7b360c1d95" ++
                "8606e7a021b93dc57aace485dff4b026fc813c1f964e4d6aab19f9193decf802" ++
                "e54de62dda016b469c5aab2a6c99f20256b61fc7a53d23361535725f20737c" ++
                "ffc1ecedc9765d90b3e4a76ddeae55bbf62a0c7c33a63af34d9752020a9cdc" ++
                "f89189ff995bc77be9eab90fb26ea6d80e8b",
        },
    };
    var ring: KeyRing = .{};
    ring.wipe();
    defer ring.wipe();
    const key = schemaKey();
    try ring.add(0x01020304, &key);

    var lmdb_buf: [256]u8 = undefined;
    const lmdb = try lmdbKey(&lmdb_buf);
    const nonce = schemaNonce();
    var plain_buf: [PLAINTEXT_MAX]u8 = undefined;
    defer crypto.secureZero(&plain_buf);
    var record_expected: [RECORD_MAX]u8 = undefined;
    var record_out: RecordBuf = .{};
    defer record_out.wipe();
    var plain_out: PlaintextBuf = .{};
    defer plain_out.wipe();

    for (cases) |case| {
        const plain = try decodeHex(&plain_buf, case.plain);
        const expected = try decodeHex(&record_expected, case.record);
        const sealed = try TestSeam.sealWithNonce(
            &ring,
            0x01020304,
            plain,
            NS_CREDENTIALS,
            lmdb,
            nonce,
            &record_out,
        );
        try testing.expectEqualSlices(u8, expected, sealed);
        const opened = try open(&ring, expected, NS_CREDENTIALS, lmdb, &plain_out);
        try testing.expectEqualSlices(u8, plain, opened);
    }
}

test "libsodium record vector: 4096 bytes exact digest" {
    // The full 4141-byte expected record was generated with libsodium 1.0.22
    // through PyNaCl 1.6.2; its SHA-256 is checked here so the literal stays
    // bounded while every byte is still verified.
    var ring: KeyRing = .{};
    ring.wipe();
    defer ring.wipe();
    const key = schemaKey();
    try ring.add(0x01020304, &key);
    var lmdb_buf: [256]u8 = undefined;
    const lmdb = try lmdbKey(&lmdb_buf);
    var plain: [4096]u8 = undefined;
    defer crypto.secureZero(&plain);
    for (&plain, 0..) |*b, i| b.* = @truncate(i * 31 + 7);
    var record_out: RecordBuf = .{};
    defer record_out.wipe();
    const record = try TestSeam.sealWithNonce(
        &ring,
        0x01020304,
        &plain,
        NS_CREDENTIALS,
        lmdb,
        schemaNonce(),
        &record_out,
    );
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(record, &digest, .{});
    var expected_digest: [32]u8 = undefined;
    _ = try decodeHex(
        &expected_digest,
        "40b67477556930954749ff2e64062445855237ab4353e6b9bbd8c96f63325cc0",
    );
    try testing.expectEqualSlices(u8, &expected_digest, &digest);
    try testing.expectEqual(@as(usize, 4141), record.len);
    var out: PlaintextBuf = .{};
    defer out.wipe();
    const opened = try open(&ring, record, NS_CREDENTIALS, lmdb, &out);
    try testing.expectEqualSlices(u8, &plain, opened);
}

test "associated data exact bytes and bounds" {
    var lmdb_buf: [256]u8 = undefined;
    const lmdb = try lmdbKey(&lmdb_buf);
    var expected_buf: [AAD_MAX]u8 = undefined;
    const expected = try decodeHex(
        &expected_buf,
        "010b63726564656e7469616c730021757365723a37626e6835616d7236766f6c" ++
            "626e627735753334796a756a776d00010101020304404142434445464748494a" ++
            "4b4c4d4e4f5051525354555657",
    );
    const header = expected[expected.len - HEADER_LEN ..];
    var out_buf: [AAD_MAX]u8 = undefined;
    const aad = try buildAad(&out_buf, NS_CREDENTIALS, lmdb, header);
    try testing.expectEqualSlices(u8, expected, aad);
    try testing.expectEqual(@as(usize, 77), aad.len);

    var short: [16]u8 = undefined;
    try testing.expectError(
        error.BufferTooSmall,
        buildAad(&short, NS_CREDENTIALS, lmdb, header),
    );
    try testing.expectError(error.BadHeader, buildAad(&out_buf, NS_CREDENTIALS, lmdb, header[1..]));
    var long_ns: [256]u8 = undefined;
    @memset(&long_ns, 'a');
    var big_aad: [512]u8 = undefined;
    try testing.expectError(
        error.NamespaceTooLong,
        buildAad(&big_aad, &long_ns, lmdb, header),
    );
}

test "record swap across identity, type, namespace and fields fails" {
    var ring: KeyRing = .{};
    ring.wipe();
    defer ring.wipe();
    const key = schemaKey();
    try ring.add(0x01020304, &key);
    var lmdb_a: [64]u8 = undefined;
    var lmdb_b: [64]u8 = undefined;
    const a = try decodeHex(&lmdb_a, "757365723a616c6963650001");
    const b = try decodeHex(&lmdb_b, "757365723a626f620002");
    const plain_a = "0123456789012345678901234567";
    const plain_b = "abcdefghabcdefghabcdefghabcd";
    var record_a: RecordBuf = .{};
    var record_b: RecordBuf = .{};
    defer record_a.wipe();
    defer record_b.wipe();
    const n1 = schemaNonce();
    var n2 = schemaNonce();
    n2[0] ^= 1;
    const ra = try TestSeam.sealWithNonce(
        &ring,
        0x01020304,
        plain_a,
        NS_CREDENTIALS,
        a,
        n1,
        &record_a,
    );
    const rb = try TestSeam.sealWithNonce(
        &ring,
        0x01020304,
        plain_b,
        NS_CREDENTIALS,
        b,
        n2,
        &record_b,
    );
    var out: PlaintextBuf = .{};
    defer out.wipe();

    try testing.expectError(error.AuthenticationFailed, open(&ring, ra, NS_CREDENTIALS, b, &out));
    try testing.expectError(error.AuthenticationFailed, open(&ring, ra, "other", a, &out));

    // Swap ciphertext+tag between the two records; nonce and header stay.
    var swapped: [73]u8 = undefined;
    @memcpy(swapped[0..HEADER_LEN], ra[0..HEADER_LEN]);
    @memcpy(swapped[HEADER_LEN..], rb[HEADER_LEN..]);
    try testing.expectError(
        error.AuthenticationFailed,
        open(&ring, swapped[0..], NS_CREDENTIALS, a, &out),
    );

    // Swap nonces and tags as single fields.
    var nonce_changed: [73]u8 = undefined;
    @memcpy(&nonce_changed, ra);
    nonce_changed[5] ^= 1;
    try testing.expectError(
        error.AuthenticationFailed,
        open(&ring, &nonce_changed, NS_CREDENTIALS, a, &out),
    );
    var tag_changed: [73]u8 = undefined;
    @memcpy(&tag_changed, ra);
    tag_changed[ra.len - 1] ^= 1;
    try testing.expectError(
        error.AuthenticationFailed,
        open(&ring, &tag_changed, NS_CREDENTIALS, a, &out),
    );
}

test "truncation at every length fails and clears output" {
    var ring: KeyRing = .{};
    ring.wipe();
    defer ring.wipe();
    const key = schemaKey();
    try ring.add(0x01020304, &key);
    var lmdb_buf: [256]u8 = undefined;
    const lmdb = try lmdbKey(&lmdb_buf);
    var record_out: RecordBuf = .{};
    defer record_out.wipe();
    const record = try TestSeam.sealWithNonce(
        &ring,
        0x01020304,
        &([_]u8{0x5a} ** 28),
        NS_CREDENTIALS,
        lmdb,
        schemaNonce(),
        &record_out,
    );
    var out: PlaintextBuf = .{};
    defer out.wipe();
    var len: usize = 0;
    while (len < record.len) : (len += 1) {
        @memset(&out.data, 0xA5);
        if (open(&ring, record[0..len], NS_CREDENTIALS, lmdb, &out)) |_| {
            return error.TestUnexpectedResult;
        } else |_| {}
        try testing.expectEqual(@as(usize, 0), out.len);
        try testing.expectEqualSlices(u8, &([_]u8{0} ** PLAINTEXT_MAX), &out.data);
    }
    // Append bytes and reject trailing data.
    var extended: [RECORD_MAX + 1]u8 = undefined;
    @memcpy(extended[0..record.len], record);
    extended[record.len] = 0;
    @memset(&out.data, 0xA5);
    try testing.expectError(
        error.AuthenticationFailed,
        open(&ring, extended[0 .. record.len + 1], NS_CREDENTIALS, lmdb, &out),
    );
}

test "exhaustive bit flips on a short record fail and clear output" {
    var ring: KeyRing = .{};
    ring.wipe();
    defer ring.wipe();
    const key = schemaKey();
    try ring.add(0x01020304, &key);
    var lmdb_buf: [256]u8 = undefined;
    const lmdb = try lmdbKey(&lmdb_buf);
    var record_buf: RecordBuf = .{};
    defer record_buf.wipe();
    const record = try TestSeam.sealWithNonce(
        &ring,
        0x01020304,
        &([_]u8{0x3c} ** 28),
        NS_CREDENTIALS,
        lmdb,
        schemaNonce(),
        &record_buf,
    );
    var modified: [73]u8 = undefined;
    try testing.expectEqual(@as(usize, modified.len), record.len);
    @memcpy(&modified, record);
    var out: PlaintextBuf = .{};
    defer out.wipe();
    for (0..modified.len) |byte_index| {
        for (0..8) |bit_index| {
            modified[byte_index] ^= @as(u8, 1) << @intCast(bit_index);
            @memset(&out.data, 0xA5);
            if (open(&ring, &modified, NS_CREDENTIALS, lmdb, &out)) |_| {
                return error.TestUnexpectedResult;
            } else |_| {}
            try testing.expectEqual(@as(usize, 0), out.len);
            try testing.expectEqualSlices(
                u8,
                &([_]u8{0} ** PLAINTEXT_MAX),
                &out.data,
            );
            modified[byte_index] ^= @as(u8, 1) << @intCast(bit_index);
        }
    }
}

test "wrong key, unknown key and field checks fail" {
    var ring: KeyRing = .{};
    ring.wipe();
    defer ring.wipe();
    const right_key = schemaKey();
    var wrong_key = right_key;
    wrong_key[0] ^= 1;
    try ring.add(0x01020304, &right_key);
    var lmdb_buf: [256]u8 = undefined;
    const lmdb = try lmdbKey(&lmdb_buf);
    var record_buf: RecordBuf = .{};
    defer record_buf.wipe();
    const record = try TestSeam.sealWithNonce(
        &ring,
        0x01020304,
        &([_]u8{7} ** 28),
        NS_CREDENTIALS,
        lmdb,
        schemaNonce(),
        &record_buf,
    );
    var wrong_ring: KeyRing = .{};
    wrong_ring.wipe();
    defer wrong_ring.wipe();
    try wrong_ring.add(0x01020304, &wrong_key);
    var empty_ring: KeyRing = .{};
    empty_ring.wipe();
    defer empty_ring.wipe();
    var out: PlaintextBuf = .{};
    defer out.wipe();

    @memset(&out.data, 0xA5);
    try testing.expectError(
        error.AuthenticationFailed,
        open(&wrong_ring, record, NS_CREDENTIALS, lmdb, &out),
    );
    try testing.expectEqualSlices(u8, &([_]u8{0} ** PLAINTEXT_MAX), &out.data);

    @memset(&out.data, 0xA5);
    try testing.expectError(
        error.UnknownKeyId,
        open(&empty_ring, record, NS_CREDENTIALS, lmdb, &out),
    );
    try testing.expectEqualSlices(u8, &([_]u8{0} ** PLAINTEXT_MAX), &out.data);

    var bad_version: [73]u8 = undefined;
    @memcpy(&bad_version, record);
    bad_version[0] = 2;
    @memset(&out.data, 0xA5);
    try testing.expectError(
        error.BadVersion,
        open(&ring, &bad_version, NS_CREDENTIALS, lmdb, &out),
    );
    try testing.expectEqualSlices(u8, &([_]u8{0} ** PLAINTEXT_MAX), &out.data);

    var bad_key_id: [73]u8 = undefined;
    @memcpy(&bad_key_id, record);
    std.mem.writeInt(u32, bad_key_id[1..5], 0x09090909, .big);
    @memset(&out.data, 0xA5);
    try testing.expectError(
        error.UnknownKeyId,
        open(&ring, &bad_key_id, NS_CREDENTIALS, lmdb, &out),
    );
    try testing.expectEqualSlices(u8, &([_]u8{0} ** PLAINTEXT_MAX), &out.data);

    try testing.expectError(
        error.PlaintextTooShort,
        seal(&ring, 0x01020304, &.{}, NS_CREDENTIALS, lmdb, &record_buf),
    );
    try testing.expectError(error.PlaintextTooLong, seal(
        &ring,
        0x01020304,
        &([_]u8{0} ** 4097),
        NS_CREDENTIALS,
        lmdb,
        &record_buf,
    ));
    try testing.expectError(
        error.UnknownKeyId,
        seal(&ring, 0, &([_]u8{0} ** 28), NS_CREDENTIALS, lmdb, &record_buf),
    );
}

test "production seal draws fresh nonces and round-trips" {
    var ring: KeyRing = .{};
    ring.wipe();
    defer ring.wipe();
    const key = schemaKey();
    try ring.add(0x01020304, &key);
    var lmdb_buf: [256]u8 = undefined;
    const lmdb = try lmdbKey(&lmdb_buf);
    var plain: [160]u8 = undefined;
    for (&plain, 0..) |*b, i| b.* = @truncate(i * 17 + 3);
    var records: [8]RecordBuf = undefined;
    defer for (&records) |*r| r.wipe();
    var one: RecordBuf = .{};
    defer one.wipe();
    var out: PlaintextBuf = .{};
    defer out.wipe();
    for (0..records.len) |i| {
        const r = try seal(&ring, 0x01020304, &plain, NS_CREDENTIALS, lmdb, &records[i]);
        try testing.expectEqual(@as(usize, 160 + 45), r.len);
        try testing.expectEqualSlices(u8, &plain, try open(&ring, r, NS_CREDENTIALS, lmdb, &out));
        // A pair of seals differs at least in the 24-byte nonce.
        _ = try seal(&ring, 0x01020304, &plain, NS_CREDENTIALS, lmdb, &one);
        try testing.expect(!std.mem.eql(u8, records[i].data[5..29], one.data[5..29]));
    }
}

test "fixed buffers and key ring wipe clear all bytes" {
    var plain_buf: PlaintextBuf = .{};
    @memset(&plain_buf.data, 0xA5);
    plain_buf.len = 100;
    plain_buf.wipe();
    try testing.expectEqualSlices(u8, &([_]u8{0} ** PLAINTEXT_MAX), &plain_buf.data);
    try testing.expectEqual(@as(usize, 0), plain_buf.len);

    var record_buf: RecordBuf = .{};
    @memset(&record_buf.data, 0x5A);
    record_buf.len = 100;
    record_buf.wipe();
    try testing.expectEqualSlices(u8, &([_]u8{0} ** RECORD_MAX), &record_buf.data);
    try testing.expectEqual(@as(usize, 0), record_buf.len);

    var aad_buf: AadBuf = .{};
    @memset(&aad_buf.data, 0x3C);
    aad_buf.wipe();
    try testing.expectEqualSlices(u8, &([_]u8{0} ** AAD_MAX), &aad_buf.data);

    var work: Work = .{};
    @memset(work.record.data[0..], 1);
    @memset(work.aad.data[0..], 2);
    @memset(work.plain.data[0..], 3);
    work.plain.len = 100;
    work.wipe();
    try testing.expectEqualSlices(u8, &([_]u8{0} ** RECORD_MAX), &work.record.data);
    try testing.expectEqualSlices(u8, &([_]u8{0} ** AAD_MAX), &work.aad.data);
    try testing.expectEqualSlices(u8, &([_]u8{0} ** PLAINTEXT_MAX), &work.plain.data);
    try testing.expectEqual(@as(usize, 0), work.plain.len);

    var ring: KeyRing = .{};
    ring.wipe();
    const key = schemaKey();
    try ring.add(1, &key);
    try testing.expectError(error.DuplicateKeyId, ring.add(1, &key));
    try testing.expectError(error.InvalidKeyId, ring.add(0, &key));
    try testing.expect(ring.lookup(1) != null);
    try testing.expect(ring.lookup(2) == null);
    var i: usize = ring.count;
    while (i < KEY_MAX) : (i += 1) {
        const id: u32 = @intCast(i + 2);
        var k = key;
        k[0] ^= @truncate(i);
        try ring.add(id, &k);
    }
    try testing.expectError(error.KeyRingFull, ring.add(999, &key));
    ring.wipe();
    try testing.expectEqualSlices(u8, &([_]u8{0} ** @sizeOf(KeyRing)), std.mem.asBytes(&ring));
    try testing.expectEqual(@as(u8, 0), ring.count);
    try testing.expect(ring.lookup(1) == null);
}
