//! # Cryptographic Primitives
//!
//! SCRAM-SHA-256 credential generation, TOTP (RFC 6238), Argon2id and
//! helpers. HMAC-SHA-1, HMAC-SHA-256, SHA-1 and SHA-256 run on local
//! compression code so key blocks, pads, message buffers and hash states
//! are wiped with `secureZero`. Argon2id uses `std.crypto.pwhash`.
//!
//! ## SCRAM-SHA-256 (RFC 5802)
//!
//! Credential format (100 bytes):
//!   salt(32) | stored_key(32) | server_key(32) | iteration_count_be(4)
//!
//! Generation:
//!   SaltedPassword = PBKDF2-SHA256(password, salt, iterations)
//!   ClientKey = HMAC-SHA256(SaltedPassword, "Client Key")
//!   StoredKey = SHA256(ClientKey)
//!   ServerKey = HMAC-SHA256(SaltedPassword, "Server Key")
//!
//! Verification:
//!   Recompute StoredKey from supplied password + stored salt/iterations,
//!   compare against stored StoredKey.
//!
//! ## TOTP (RFC 6238)
//!
//! 6-digit HMAC-SHA1 codes with 30-second period.
//! Accepts ±1 window for clock skew tolerance.

const std = @import("std");

pub const SALT_LEN = 32;
pub const KEY_LEN = 32; // SHA-256 output
pub const CREDENTIAL_LEN = SALT_LEN + KEY_LEN + KEY_LEN + 4; // 100 bytes
pub const DEFAULT_ITERATIONS: u32 = 4096;
pub const SCRAM_ITERATIONS_MAX: u32 = 10_000_000;

pub const ScramError = error{IterationsOutOfBounds};

pub const TOTP_SECRET_LEN = 20; // 160-bit TOTP secret (RFC 4226 recommends 160)
pub const TOTP_PERIOD: u64 = 30;
pub const TOTP_DIGITS: u8 = 6;

/// SCRAM-SHA-256 stored credential.
pub const ScramCredential = struct {
    salt: [SALT_LEN]u8,
    stored_key: [KEY_LEN]u8,
    server_key: [KEY_LEN]u8,
    iteration_count: u32,

    /// Serialize to 100-byte binary format into `buf`.
    pub fn toBytesInto(self: *const ScramCredential, buf: *[CREDENTIAL_LEN]u8) void {
        @memcpy(buf[0..SALT_LEN], &self.salt);
        @memcpy(buf[SALT_LEN..][0..KEY_LEN], &self.stored_key);
        @memcpy(buf[SALT_LEN + KEY_LEN ..][0..KEY_LEN], &self.server_key);
        std.mem.writeInt(
            u32,
            buf[SALT_LEN + KEY_LEN + KEY_LEN ..][0..4],
            self.iteration_count,
            .big,
        );
    }

    /// Serialize to 100-byte binary format.
    pub fn toBytes(self: *const ScramCredential) [CREDENTIAL_LEN]u8 {
        var buf: [CREDENTIAL_LEN]u8 = undefined;
        self.toBytesInto(&buf);
        return buf;
    }

    /// Deserialize from 100-byte binary format.
    pub fn fromBytes(data: *const [CREDENTIAL_LEN]u8) ScramCredential {
        var cred: ScramCredential = undefined;
        @memcpy(&cred.salt, data[0..SALT_LEN]);
        @memcpy(&cred.stored_key, data[SALT_LEN..][0..KEY_LEN]);
        @memcpy(&cred.server_key, data[SALT_LEN + KEY_LEN ..][0..KEY_LEN]);
        cred.iteration_count = std.mem.readInt(
            u32,
            data[SALT_LEN + KEY_LEN + KEY_LEN ..][0..4],
            .big,
        );
        return cred;
    }
};

fn checkScramIterations(iterations: u32) ScramError!void {
    if (iterations == 0 or iterations > SCRAM_ITERATIONS_MAX)
        return error.IterationsOutOfBounds;
}

// FIPS 180-4 section 5.3.3.
const SHA256_IV = [8]u32{
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
};

// FIPS 180-4 section 4.2.2.
const SHA256_K = [64]u32{
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
};

const Sha256State = struct {
    state: [8]u32,
    buf: [64]u8 = [_]u8{0} ** 64,
    buf_len: usize = 0,
    total_len: u64 = 0,

    fn init() Sha256State {
        return .{ .state = SHA256_IV };
    }

    fn wipe(self: *Sha256State) void {
        secureZero(std.mem.asBytes(self));
    }

    fn update(self: *Sha256State, data: []const u8) void {
        var off: usize = 0;
        if (self.buf_len != 0 and self.buf_len + data.len >= 64) {
            const take = 64 - self.buf_len;
            @memcpy(self.buf[self.buf_len..][0..take], data[0..take]);
            sha256CompressBytes(&self.state, &self.buf);
            self.buf_len = 0;
            off += take;
        }
        while (off + 64 <= data.len) : (off += 64) {
            sha256CompressBytes(&self.state, data[off..][0..64]);
        }
        const rest = data[off..];
        @memcpy(self.buf[self.buf_len..][0..rest.len], rest);
        self.buf_len += rest.len;
        self.total_len += data.len;
    }

    fn final(self: *Sha256State, out: *[32]u8) void {
        @memset(self.buf[self.buf_len..], 0);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if (64 - self.buf_len < 8) {
            sha256CompressBytes(&self.state, &self.buf);
            @memset(&self.buf, 0);
        }
        var len = self.total_len >> 5;
        self.buf[63] = @as(u8, @intCast(self.total_len & 0x1f)) << 3;
        var i: usize = 1;
        while (i < 8) : (i += 1) {
            self.buf[63 - i] = @as(u8, @intCast(len & 0xff));
            len >>= 8;
        }
        sha256CompressBytes(&self.state, &self.buf);
        for (self.state, 0..) |s, j| {
            std.mem.writeInt(u32, out[j * 4 ..][0..4], s, .big);
        }
    }
};

fn sha256Hash(out: *[32]u8, msg: []const u8) void {
    var st = Sha256State.init();
    defer st.wipe();
    st.update(msg);
    st.final(out);
}

fn hmacSha256(out: *[32]u8, msg: []const u8, key: []const u8) void {
    var key_block: [64]u8 = [_]u8{0} ** 64;
    defer secureZero(&key_block);
    if (key.len > 64) {
        var digest: [32]u8 = undefined;
        defer secureZero(&digest);
        sha256Hash(&digest, key);
        @memcpy(key_block[0..32], &digest);
    } else {
        @memcpy(key_block[0..key.len], key);
    }
    var ipad: [64]u8 = undefined;
    defer secureZero(&ipad);
    var opad: [64]u8 = undefined;
    defer secureZero(&opad);
    for (0..64) |i| {
        ipad[i] = key_block[i] ^ 0x36;
        opad[i] = key_block[i] ^ 0x5c;
    }
    var inner_hash: [32]u8 = undefined;
    defer secureZero(&inner_hash);
    var inner = Sha256State.init();
    defer inner.wipe();
    inner.update(&ipad);
    inner.update(msg);
    inner.final(&inner_hash);
    var outer = Sha256State.init();
    defer outer.wipe();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.final(out);
}

/// SHA-256 compression of one block given as 16 message words, updating
/// the schedule in place. The schedule lives in a rolling 16-word window
/// indexed at comptime: a runtime index into a local array value copies
/// the whole array.
fn sha256CompressInPlace(state: *[8]u32, w: *[16]u32) void {
    const rotr = std.math.rotr;
    var a = state[0];
    var b = state[1];
    var c = state[2];
    var d = state[3];
    var e = state[4];
    var f = state[5];
    var g = state[6];
    var h = state[7];
    inline for (0..64) |i| {
        if (i >= 16) {
            const w15 = w[(i - 15) & 15];
            const w2 = w[(i - 2) & 15];
            const s0 = rotr(u32, w15, 7) ^ rotr(u32, w15, 18) ^ (w15 >> 3);
            const s1 = rotr(u32, w2, 17) ^ rotr(u32, w2, 19) ^ (w2 >> 10);
            w[i & 15] = w[i & 15] +% s0 +% w[(i - 7) & 15] +% s1;
        }
        const big_s1 = rotr(u32, e, 6) ^ rotr(u32, e, 11) ^ rotr(u32, e, 25);
        const ch = g ^ (e & (f ^ g));
        const t1 = h +% big_s1 +% ch +% SHA256_K[i] +% w[i & 15];
        const big_s0 = rotr(u32, a, 2) ^ rotr(u32, a, 13) ^ rotr(u32, a, 22);
        const maj = (a & (b | c)) | (b & c);
        h = g;
        g = f;
        f = e;
        e = d +% t1;
        d = c;
        c = b;
        b = a;
        a = t1 +% big_s0 +% maj;
    }
    state[0] +%= a;
    state[1] +%= b;
    state[2] +%= c;
    state[3] +%= d;
    state[4] +%= e;
    state[5] +%= f;
    state[6] +%= g;
    state[7] +%= h;
}

fn sha256Compress(state: *[8]u32, block: *const [16]u32) void {
    var w = block.*;
    defer secureZero(std.mem.asBytes(&w));
    sha256CompressInPlace(state, &w);
}

/// `sha256Compress` on a 64-byte block.
fn sha256CompressBytes(state: *[8]u32, block: *const [64]u8) void {
    var w: [16]u32 = undefined;
    defer secureZero(std.mem.asBytes(&w));
    inline for (0..16) |i| w[i] = std.mem.readInt(u32, block[i * 4 ..][0..4], .big);
    sha256CompressInPlace(state, &w);
}

fn fillSha256Block(msg: *[16]u32, words: *const [8]u32) void {
    inline for (0..8) |j| msg[j] = words[j];
    msg[8] = 0x80000000;
    inline for (9..15) |j| msg[j] = 0;
    msg[15] = 768;
}

/// PBKDF2-HMAC-SHA256 (RFC 8018) for one 32-byte block, the SCRAM
/// SaltedPassword. The keyed HMAC inner and outer states are compressed
/// once per derivation; std's software SHA-256 is several times slower on
/// CPUs without the SHA extensions. Constant time: round numbers and
/// table indices are comptime, no branch depends on secret data.
fn pbkdf2HmacSha256(
    out: *[KEY_LEN]u8,
    password: []const u8,
    salt: []const u8,
    iterations: u32,
) void {
    std.debug.assert(iterations >= 1);

    // RFC 2104 key block: the zero-padded password, or its SHA-256 when
    // it is longer than one block.
    var key: [64]u8 = @splat(0);
    defer secureZero(&key);
    if (password.len > key.len) {
        sha256Hash(key[0..32], password);
    } else {
        @memcpy(key[0..password.len], password);
    }

    var pad: [64]u8 = undefined;
    defer secureZero(&pad);
    var inner_state = SHA256_IV;
    defer secureZero(std.mem.asBytes(&inner_state));
    for (&pad, key) |*p, k| p.* = k ^ 0x36;
    sha256CompressBytes(&inner_state, &pad);
    var outer_state = SHA256_IV;
    defer secureZero(std.mem.asBytes(&outer_state));
    for (&pad, key) |*p, k| p.* = k ^ 0x5c;
    sha256CompressBytes(&outer_state, &pad);

    // U_1 uses the precomputed inner and outer pad states.
    var u_bytes: [KEY_LEN]u8 = undefined;
    defer secureZero(&u_bytes);
    var counter: [4]u8 = .{ 0, 0, 0, 1 };
    defer secureZero(&counter);
    var inner_hash: [KEY_LEN]u8 = undefined;
    defer secureZero(&inner_hash);
    var inner_stream = Sha256State{
        .state = inner_state,
        .total_len = 64,
    };
    defer inner_stream.wipe();
    inner_stream.update(salt);
    inner_stream.update(&counter);
    inner_stream.final(&inner_hash);
    var outer_stream = Sha256State{
        .state = outer_state,
        .total_len = 64,
    };
    defer outer_stream.wipe();
    outer_stream.update(&inner_hash);
    outer_stream.final(&u_bytes);

    // One 64-byte block holds a 32-byte digest after a 64-byte pad:
    // 0x80, zeros, and the bit length 768 in the last word. The message
    // buffer is also the compression schedule; it is wiped once at the end
    // of the derivation rather than after every compression.
    var msg: [16]u32 = .{0} ** 16;
    defer secureZero(std.mem.asBytes(&msg));
    var t: [8]u32 = undefined;
    defer secureZero(std.mem.asBytes(&t));
    inline for (0..8) |j| t[j] = std.mem.readInt(u32, u_bytes[j * 4 ..][0..4], .big);
    var u = t;
    defer secureZero(std.mem.asBytes(&u));
    var st: [8]u32 = undefined;
    defer secureZero(std.mem.asBytes(&st));
    var i: u32 = 1;
    while (i < iterations) : (i += 1) {
        fillSha256Block(&msg, &u);
        st = inner_state;
        sha256CompressInPlace(&st, &msg);
        fillSha256Block(&msg, &st);
        st = outer_state;
        sha256CompressInPlace(&st, &msg);
        u = st;
        inline for (0..8) |j| t[j] ^= u[j];
    }
    inline for (0..8) |j| std.mem.writeInt(u32, out[j * 4 ..][0..4], t[j], .big);
}

const Keys = struct {
    stored_key: [KEY_LEN]u8,
    server_key: [KEY_LEN]u8,
};

fn deriveKeys(
    out: *Keys,
    password: []const u8,
    salt: []const u8,
    iterations: u32,
) ScramError!void {
    try checkScramIterations(iterations);
    var salted_password: [KEY_LEN]u8 = undefined;
    defer secureZero(&salted_password);
    pbkdf2HmacSha256(&salted_password, password, salt, iterations);

    var client_key: [KEY_LEN]u8 = undefined;
    defer secureZero(&client_key);
    hmacSha256(&client_key, "Client Key", &salted_password);

    sha256Hash(&out.stored_key, &client_key);
    hmacSha256(&out.server_key, "Server Key", &salted_password);
}

/// Generate a SCRAM-SHA-256 credential from a password into `out`.
/// Uses OS random for salt generation.
pub fn generateCredentialInto(
    out: *ScramCredential,
    password: []const u8,
    iterations: u32,
) ScramError!void {
    var salt: [SALT_LEN]u8 = undefined;
    defer secureZero(&salt);
    std.crypto.random.bytes(&salt);
    return generateCredentialWithSaltInto(out, password, &salt, iterations);
}

/// Generate a SCRAM-SHA-256 credential with an explicit salt into `out`.
pub fn generateCredentialWithSaltInto(
    out: *ScramCredential,
    password: []const u8,
    salt: *const [SALT_LEN]u8,
    iterations: u32,
) ScramError!void {
    var keys: Keys = undefined;
    defer secureZero(std.mem.asBytes(&keys));
    try deriveKeys(&keys, password, salt, iterations);
    out.* = .{
        .salt = salt.*,
        .stored_key = keys.stored_key,
        .server_key = keys.server_key,
        .iteration_count = iterations,
    };
}

/// Generate a SCRAM-SHA-256 credential from a password.
pub fn generateCredential(password: []const u8, iterations: u32) ScramError!ScramCredential {
    var cred: ScramCredential = undefined;
    errdefer secureZero(std.mem.asBytes(&cred));
    try generateCredentialInto(&cred, password, iterations);
    return cred;
}

/// Generate a SCRAM-SHA-256 credential with an explicit salt (for testing).
pub fn generateCredentialWithSalt(
    password: []const u8,
    salt: *const [SALT_LEN]u8,
    iterations: u32,
) ScramError!ScramCredential {
    var cred: ScramCredential = undefined;
    errdefer secureZero(std.mem.asBytes(&cred));
    try generateCredentialWithSaltInto(&cred, password, salt, iterations);
    return cred;
}

/// Verify a password against a stored SCRAM credential.
/// Returns true if the password matches.
pub fn verifyPassword(password: []const u8, credential: *const ScramCredential) ScramError!bool {
    var keys: Keys = undefined;
    defer secureZero(std.mem.asBytes(&keys));
    try deriveKeys(&keys, password, &credential.salt, credential.iteration_count);
    return std.crypto.timing_safe.eql([KEY_LEN]u8, keys.stored_key, credential.stored_key);
}

// ============================================================================
// Argon2id (PHC string format)
// ============================================================================

/// Upper bound of an Argon2id PHC string produced or accepted by identityd.
pub const ARGON2_PHC_MAX_LEN = 160;

/// Argon2id cost parameters. Defaults follow the OWASP recommendation.
pub const Argon2Params = struct {
    memory_kib: u32 = 19456,
    iterations: u32 = 2,
    parallelism: u24 = 1,
};

/// Bounds applied to parameters embedded in stored or imported PHC strings,
/// so a hostile record cannot demand unbounded memory or time.
pub const ARGON2_MAX_MEMORY_KIB: u32 = 1024 * 1024;
pub const ARGON2_MAX_ITERATIONS: u32 = 16;
pub const ARGON2_MAX_PARALLELISM: u24 = 8;

pub const Argon2Error = error{
    OutOfMemory,
    SystemResources,
    InvalidPhc,
    ParametersOutOfBounds,
    PhcTooLong,
};

pub const Error = Argon2Error || ScramError;

/// Validate Argon2id cost parameters against the accepted bounds.
pub fn checkArgon2Params(params: *const Argon2Params) error{ParametersOutOfBounds}!void {
    return checkArgon2Bounds(params.memory_kib, params.iterations, params.parallelism);
}

/// Hash `password` with Argon2id into `out` and return the PHC string slice.
pub fn argon2Hash(
    allocator: std.mem.Allocator,
    password: []const u8,
    params: Argon2Params,
    out: *[ARGON2_PHC_MAX_LEN]u8,
) Argon2Error![]const u8 {
    try checkArgon2Bounds(params.memory_kib, params.iterations, params.parallelism);
    return std.crypto.pwhash.argon2.strHash(password, .{
        .allocator = allocator,
        .params = .{ .t = params.iterations, .m = params.memory_kib, .p = params.parallelism },
        .mode = .argon2id,
    }, out) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.NoSpaceLeft => error.PhcTooLong,
        error.SystemResources,
        error.ThreadQuotaExceeded,
        error.LockedMemoryLimitExceeded,
        error.Unexpected,
        => error.SystemResources,
        else => error.InvalidPhc,
    };
}

/// Verify `password` against an Argon2id PHC string. Returns false on a
/// wrong password, an error when the string is malformed or out of bounds.
pub fn argon2Verify(
    allocator: std.mem.Allocator,
    phc: []const u8,
    password: []const u8,
) Argon2Error!bool {
    if (phc.len > ARGON2_PHC_MAX_LEN) return error.PhcTooLong;
    const params = try parseArgon2Params(phc);
    try checkArgon2Bounds(params.memory_kib, params.iterations, params.parallelism);
    std.crypto.pwhash.argon2.strVerify(
        phc,
        password,
        .{ .allocator = allocator },
    ) catch |err| switch (err) {
        error.PasswordVerificationFailed => return false,
        error.OutOfMemory => return error.OutOfMemory,
        error.SystemResources,
        error.ThreadQuotaExceeded,
        error.LockedMemoryLimitExceeded,
        error.Unexpected,
        => return error.SystemResources,
        else => return error.InvalidPhc,
    };
    return true;
}

/// Extract m, t and p from `$argon2id$v=19$m=<m>,t=<t>,p=<p>$<salt>$<hash>`.
pub fn parseArgon2Params(phc: []const u8) Argon2Error!Argon2Params {
    var parts = std.mem.splitScalar(u8, phc, '$');
    if (parts.next()) |lead| {
        if (lead.len != 0) return error.InvalidPhc;
    } else return error.InvalidPhc;
    const alg = parts.next() orelse return error.InvalidPhc;
    if (!std.mem.eql(u8, alg, "argon2id")) return error.InvalidPhc;
    const version = parts.next() orelse return error.InvalidPhc;
    if (!std.mem.eql(u8, version, "v=19")) return error.InvalidPhc;
    const costs = parts.next() orelse return error.InvalidPhc;

    var params: Argon2Params = .{};
    var seen: u3 = 0;
    var it = std.mem.splitScalar(u8, costs, ',');
    while (it.next()) |kv| {
        if (kv.len < 3 or kv[1] != '=') return error.InvalidPhc;
        const value = std.fmt.parseInt(u32, kv[2..], 10) catch return error.InvalidPhc;
        switch (kv[0]) {
            'm' => {
                params.memory_kib = value;
                seen |= 1;
            },
            't' => {
                params.iterations = value;
                seen |= 2;
            },
            'p' => {
                params.parallelism = std.math.cast(u24, value) orelse return error.InvalidPhc;
                seen |= 4;
            },
            else => return error.InvalidPhc,
        }
    }
    if (seen != 7) return error.InvalidPhc;
    return params;
}

fn checkArgon2Bounds(
    memory_kib: u32,
    iterations: u32,
    parallelism: u24,
) error{ParametersOutOfBounds}!void {
    if (memory_kib < 8 * @as(u32, parallelism) or
        memory_kib > ARGON2_MAX_MEMORY_KIB) return error.ParametersOutOfBounds;
    if (iterations == 0 or iterations > ARGON2_MAX_ITERATIONS) return error.ParametersOutOfBounds;
    if (parallelism == 0 or
        parallelism > ARGON2_MAX_PARALLELISM) return error.ParametersOutOfBounds;
}

/// Overwrite `buf` with zeros in a way the optimizer cannot remove.
pub fn secureZero(buf: []u8) void {
    std.crypto.secureZero(u8, buf);
}

/// Length of an unpadded RFC 4648 base32 encoding of `n` bytes.
pub fn base32Len(n: usize) usize {
    return (8 * n + 4) / 5;
}

/// Encode bytes with the RFC 4648 base32 alphabet, without padding.
pub fn base32Encode(out: []u8, bytes: []const u8) []const u8 {
    const len = base32Len(bytes.len);
    std.debug.assert(out.len >= len);
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    var accumulator: u16 = 0;
    var bits: u4 = 0;
    var out_len: usize = 0;
    for (bytes) |byte| {
        accumulator = (accumulator << 8) | byte;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            const index: usize = @intCast((accumulator >> bits) & 0x1f);
            out[out_len] = alphabet[index];
            out_len += 1;
            accumulator &= (@as(u16, 1) << bits) - 1;
        }
    }
    if (bits > 0) {
        const index: usize = @intCast((accumulator << (5 - bits)) & 0x1f);
        out[out_len] = alphabet[index];
        out_len += 1;
    }
    std.debug.assert(out_len == len);
    return out[0..out_len];
}

// ============================================================================
// TOTP (RFC 6238)
// ============================================================================

/// Generate a TOTP code for the given secret and time.
pub fn totpGenerate(secret: []const u8, time: u64) u32 {
    const counter = time / TOTP_PERIOD;
    return hotpGenerate(secret, counter);
}

fn hotpBytes(secret: []const u8, counter: u64) [4]u8 {
    var out: [4]u8 = undefined;
    std.mem.writeInt(u32, &out, hotpGenerate(secret, counter), .big);
    return out;
}

fn newestMatch(matches: [3]bool, counters: [3]u64) ?u64 {
    var newest: u64 = 0;
    var any: u64 = 0;
    for (matches, counters) |match, counter| {
        const bit: u64 = @intFromBool(match);
        const mask = 0 -% bit;
        newest = (newest & ~mask) | (counter & mask);
        any |= bit;
    }
    return if (any == 1) newest else null;
}

/// Return the newest matching time step within ±1 of `time`, or null.
pub fn totpMatchCounter(secret: []const u8, code: u32, time: u64) ?u64 {
    const counter = time / TOTP_PERIOD;
    var previous: [4]u8 = @splat(0);
    if (counter > 0) previous = hotpBytes(secret, counter - 1);
    const current = hotpBytes(secret, counter);
    const next = hotpBytes(secret, counter + 1);
    var wanted: [4]u8 = undefined;
    std.mem.writeInt(u32, &wanted, code, .big);

    const eql = std.crypto.timing_safe.eql;
    const matches = [3]bool{
        counter > 0 and eql([4]u8, previous, wanted),
        eql([4]u8, current, wanted),
        eql([4]u8, next, wanted),
    };
    return newestMatch(matches, .{ counter -| 1, counter, counter + 1 });
}

/// Verify a TOTP code with ±1 window tolerance.
pub fn totpVerify(secret: []const u8, code: u32, time: u64) bool {
    return totpMatchCounter(secret, code, time) != null;
}

const totp_modulus = blk: {
    var modulus: u32 = 1;
    for (0..TOTP_DIGITS) |_| modulus *= 10;
    break :blk modulus;
};

const SHA1_IV = [5]u32{
    0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0,
};

const Sha1State = struct {
    state: [5]u32,
    buf: [64]u8 = [_]u8{0} ** 64,
    w: [16]u32 = undefined,
    buf_len: usize = 0,
    total_len: u64 = 0,

    fn init() Sha1State {
        return .{ .state = SHA1_IV };
    }

    fn wipe(self: *Sha1State) void {
        secureZero(std.mem.asBytes(self));
    }

    fn compress(self: *Sha1State, block: *const [64]u8) void {
        var v: [5]u32 = .{ self.state[0], self.state[1], self.state[2], self.state[3], self.state[4] };
        defer secureZero(std.mem.asBytes(&v));
        inline for (0..80) |i| {
            if (i < 16) {
                self.w[i] = std.mem.readInt(u32, block[i * 4 ..][0..4], .big);
            } else {
                const t = self.w[(i - 3) & 15] ^ self.w[(i - 8) & 15] ^
                    self.w[(i - 14) & 15] ^ self.w[(i - 16) & 15];
                self.w[i & 15] = std.math.rotl(u32, t, 1);
            }
            const f: u32 = if (i < 20)
                (v[1] & v[2]) | (~v[1] & v[3])
            else if (i < 40)
                v[1] ^ v[2] ^ v[3]
            else if (i < 60)
                (v[1] & v[2]) | (v[1] & v[3]) | (v[2] & v[3])
            else
                v[1] ^ v[2] ^ v[3];
            const k: u32 = if (i < 20)
                0x5A827999
            else if (i < 40)
                0x6ED9EBA1
            else if (i < 60)
                0x8F1BBCDC
            else
                0xCA62C1D6;
            const step = std.math.rotl(u32, v[0], 5) +% f +% v[4] +% k +% self.w[i & 15];
            v[4] = v[3];
            v[3] = v[2];
            v[2] = std.math.rotl(u32, v[1], 30);
            v[1] = v[0];
            v[0] = step;
        }
        inline for (0..5) |i| self.state[i] +%= v[i];
    }

    fn update(self: *Sha1State, data: []const u8) void {
        var off: usize = 0;
        if (self.buf_len != 0 and self.buf_len + data.len >= 64) {
            const take = 64 - self.buf_len;
            @memcpy(self.buf[self.buf_len..][0..take], data[0..take]);
            self.compress(&self.buf);
            self.buf_len = 0;
            off += take;
        }
        while (off + 64 <= data.len) : (off += 64) {
            self.compress(data[off..][0..64]);
        }
        const rest = data[off..];
        @memcpy(self.buf[self.buf_len..][0..rest.len], rest);
        self.buf_len += rest.len;
        self.total_len += data.len;
    }

    fn final(self: *Sha1State, out: *[20]u8) void {
        @memset(self.buf[self.buf_len..], 0);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if (64 - self.buf_len < 8) {
            self.compress(&self.buf);
            @memset(&self.buf, 0);
        }
        var len = self.total_len >> 5;
        self.buf[63] = @as(u8, @intCast(self.total_len & 0x1f)) << 3;
        var i: usize = 1;
        while (i < 8) : (i += 1) {
            self.buf[63 - i] = @as(u8, @intCast(len & 0xff));
            len >>= 8;
        }
        self.compress(&self.buf);
        for (self.state, 0..) |s, j| {
            std.mem.writeInt(u32, out[j * 4 ..][0..4], s, .big);
        }
    }
};

fn hmacSha1(out: *[20]u8, msg: []const u8, key: []const u8) void {
    var key_block: [64]u8 = [_]u8{0} ** 64;
    defer secureZero(&key_block);
    if (key.len > 64) {
        var digest: [20]u8 = undefined;
        defer secureZero(&digest);
        var st = Sha1State.init();
        defer st.wipe();
        st.update(key);
        st.final(&digest);
        @memcpy(key_block[0..20], &digest);
    } else {
        @memcpy(key_block[0..key.len], key);
    }
    var ipad: [64]u8 = undefined;
    defer secureZero(&ipad);
    var opad: [64]u8 = undefined;
    defer secureZero(&opad);
    for (0..64) |i| {
        ipad[i] = key_block[i] ^ 0x36;
        opad[i] = key_block[i] ^ 0x5c;
    }
    var inner_hash: [20]u8 = undefined;
    defer secureZero(&inner_hash);
    var inner = Sha1State.init();
    defer inner.wipe();
    inner.update(&ipad);
    inner.update(msg);
    inner.final(&inner_hash);
    var outer = Sha1State.init();
    defer outer.wipe();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.final(out);
}

/// HOTP (RFC 4226): base algorithm for TOTP.
fn hotpGenerate(secret: []const u8, counter: u64) u32 {
    var counter_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &counter_bytes, counter, .big);

    var hash: [20]u8 = undefined;
    defer secureZero(&hash);
    hmacSha1(&hash, &counter_bytes, secret);

    // Dynamic truncation (RFC 4226 Section 5.4)
    const offset: u4 = @intCast(hash[hash.len - 1] & 0x0f);
    const code_bytes = hash[offset..][0..4];
    const raw: u32 = (std.mem.readInt(u32, code_bytes, .big)) & 0x7fffffff;

    // Modulo 10^digits
    return raw % totp_modulus;
}

/// Generate a random TOTP secret.
pub fn generateTotpSecret() [TOTP_SECRET_LEN]u8 {
    var secret: [TOTP_SECRET_LEN]u8 = undefined;
    std.crypto.random.bytes(&secret);
    return secret;
}

// ============================================================================
// Tests
// ============================================================================

test "SCRAM credential: generate and verify" {
    const password = "correct horse battery staple";
    const cred = try generateCredential(password, DEFAULT_ITERATIONS);

    try std.testing.expect(try verifyPassword(password, &cred));
    try std.testing.expect(!(try verifyPassword("wrong password", &cred)));
}

test "SCRAM credential: serialize roundtrip" {
    const password = "test123";
    const cred = try generateCredential(password, 1000);
    const bytes = cred.toBytes();
    const restored = ScramCredential.fromBytes(&bytes);

    try std.testing.expectEqualSlices(u8, &cred.salt, &restored.salt);
    try std.testing.expectEqualSlices(u8, &cred.stored_key, &restored.stored_key);
    try std.testing.expectEqualSlices(u8, &cred.server_key, &restored.server_key);
    try std.testing.expectEqual(cred.iteration_count, restored.iteration_count);
}

test "SCRAM credential: deterministic with same salt" {
    const password = "hello";
    var salt: [SALT_LEN]u8 = undefined;
    @memset(&salt, 0xAB);

    const cred1 = try generateCredentialWithSalt(password, &salt, 1000);
    const cred2 = try generateCredentialWithSalt(password, &salt, 1000);

    try std.testing.expectEqualSlices(u8, &cred1.stored_key, &cred2.stored_key);
    try std.testing.expectEqualSlices(u8, &cred1.server_key, &cred2.server_key);
}

test "SCRAM credential: different salt produces different keys" {
    const password = "hello";
    var salt1: [SALT_LEN]u8 = undefined;
    @memset(&salt1, 0x01);
    var salt2: [SALT_LEN]u8 = undefined;
    @memset(&salt2, 0x02);

    const cred1 = try generateCredentialWithSalt(password, &salt1, 1000);
    const cred2 = try generateCredentialWithSalt(password, &salt2, 1000);

    try std.testing.expect(!std.mem.eql(u8, &cred1.stored_key, &cred2.stored_key));
}

test "PBKDF2-SHA256: consistency via SCRAM roundtrip" {
    // Verify PBKDF2 produces consistent results by generating
    // two credentials with the same inputs and comparing
    var salt: [SALT_LEN]u8 = undefined;
    @memset(&salt, 0x42);
    const cred1 = try generateCredentialWithSalt("password", &salt, 100);
    const cred2 = try generateCredentialWithSalt("password", &salt, 100);
    try std.testing.expectEqualSlices(u8, &cred1.stored_key, &cred2.stored_key);
    try std.testing.expectEqualSlices(u8, &cred1.server_key, &cred2.server_key);
}

/// Test helper: hash with `sha256CompressBytes` from SHA256_IV, padding
/// with 0x80, zeros and the 64-bit big-endian bit length (one or two
/// final blocks).
fn testSha256(msg: []const u8) [32]u8 {
    var state = SHA256_IV;
    var off: usize = 0;
    while (off + 64 <= msg.len) : (off += 64) sha256CompressBytes(&state, msg[off..][0..64]);
    var tail: [128]u8 = @splat(0);
    const rem = msg.len - off;
    @memcpy(tail[0..rem], msg[off..]);
    tail[rem] = 0x80;
    const final_len: usize = if (rem < 56) 64 else 128;
    std.mem.writeInt(u64, tail[final_len - 8 ..][0..8], @as(u64, msg.len) * 8, .big);
    sha256CompressBytes(&state, tail[0..64]);
    if (final_len == 128) sha256CompressBytes(&state, tail[64..128]);
    var out: [32]u8 = undefined;
    inline for (0..8) |j| std.mem.writeInt(u32, out[j * 4 ..][0..4], state[j], .big);
    return out;
}

test "sha256Compress matches std Sha256 for every padding case" {
    var pattern: [300]u8 = undefined;
    for (&pattern, 0..) |*b, i| b.* = @truncate(i *% 7 +% 3);
    for (0..301) |len| {
        var want: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(pattern[0..len], &want, .{});
        try std.testing.expectEqualSlices(u8, &want, &testSha256(pattern[0..len]));
    }
    // FIPS 180-4 example.
    var fips: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(
        &fips,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
    try std.testing.expectEqualSlices(u8, &fips, &testSha256("abc"));
}

fn testPattern(n: usize, buf: []u8) []const u8 {
    for (buf[0..n], 0..) |*b, i| b.* = @truncate(i *% 7 +% 3);
    return buf[0..n];
}

fn expectDk(pass: []const u8, salt: []const u8, c: u32, hex: []const u8) !void {
    var want: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want, hex);
    var got: [KEY_LEN]u8 = undefined;
    pbkdf2HmacSha256(&got, pass, salt, c);
    try std.testing.expectEqualSlices(u8, &want, &got);
}

test "pbkdf2HmacSha256 known answers" {
    try expectDk(
        "passwd",
        "salt",
        1,
        "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc",
    );
    try expectDk(
        "Password",
        "NaCl",
        80000,
        "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56",
    );
    try expectDk(
        "password",
        "salt",
        1,
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
    );
    try expectDk(
        "password",
        "salt",
        2,
        "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
    );
    try expectDk(
        "password",
        "salt",
        4096,
        "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
    );
    try expectDk(
        "",
        "",
        1,
        "f7ce0b653d2d72a4108cf5abe912ffdd777616dbbb27a70e8204f3ae2d0f6fad",
    );

    // The pattern-input vectors. pattern(n) is bytes (i * 7 + 3) & 0xff.
    var pw: [200]u8 = undefined;
    var sl: [100]u8 = undefined;
    try expectDk(
        testPattern(64, &pw),
        "salt",
        4096,
        "bfd1416cb00ad8c41eadba607a86b3b44ea195b03e17d0c087a18d7519ceadf4",
    );
    try expectDk(
        testPattern(65, &pw),
        "salt",
        4096,
        "8dc296ec468f66480bf04242f98874a27a19cf05e7b5bc58ca9415145b963112",
    );
    try expectDk(
        testPattern(200, &pw),
        testPattern(100, &sl),
        1000,
        "95df2df4a2db347c62a6a5a85832e54a66027927007ddf63a9cb3566a90ac274",
    );
}

test "pbkdf2HmacSha256 matches std pbkdf2" {
    var prng = std.Random.DefaultPrng.init(0x66);
    const random = prng.random();
    var pw: [200]u8 = undefined;
    var sl: [100]u8 = undefined;
    for (0..200) |_| {
        const plen = random.uintLessThan(usize, 201);
        const slen = random.uintLessThan(usize, 101);
        const iterations = random.uintLessThan(u32, 64) + 1;
        random.bytes(pw[0..plen]);
        random.bytes(sl[0..slen]);
        var want: [32]u8 = undefined;
        try std.crypto.pwhash.pbkdf2(
            &want,
            pw[0..plen],
            sl[0..slen],
            iterations,
            std.crypto.auth.hmac.sha2.HmacSha256,
        );
        var got: [KEY_LEN]u8 = undefined;
        pbkdf2HmacSha256(&got, pw[0..plen], sl[0..slen], iterations);
        try std.testing.expectEqualSlices(u8, &want, &got);
    }
    for (0..4) |_| {
        const plen = random.uintLessThan(usize, 201);
        const slen = random.uintLessThan(usize, 101);
        random.bytes(pw[0..plen]);
        random.bytes(sl[0..slen]);
        var want: [32]u8 = undefined;
        try std.crypto.pwhash.pbkdf2(
            &want,
            pw[0..plen],
            sl[0..slen],
            4096,
            std.crypto.auth.hmac.sha2.HmacSha256,
        );
        var got: [KEY_LEN]u8 = undefined;
        pbkdf2HmacSha256(&got, pw[0..plen], sl[0..slen], 4096);
        try std.testing.expectEqualSlices(u8, &want, &got);
    }
}

test "TOTP: generate and verify" {
    var secret: [TOTP_SECRET_LEN]u8 = undefined;
    @memset(&secret, 0x42);

    const time: u64 = 1717000000;
    const code = totpGenerate(&secret, time);

    // Same time should verify
    try std.testing.expect(totpVerify(&secret, code, time));

    // ±30s should still verify (window tolerance)
    try std.testing.expect(totpVerify(&secret, code, time + 15));

    // Far future should NOT verify
    try std.testing.expect(!totpVerify(&secret, code, time + 120));
}

test "TOTP: different secrets produce different codes" {
    var secret1: [TOTP_SECRET_LEN]u8 = undefined;
    @memset(&secret1, 0x01);
    var secret2: [TOTP_SECRET_LEN]u8 = undefined;
    @memset(&secret2, 0x02);

    const time: u64 = 1717000000;
    const code1 = totpGenerate(&secret1, time);
    const code2 = totpGenerate(&secret2, time);

    try std.testing.expect(code1 != code2);
}

test "TOTP: code is 6 digits" {
    var secret: [TOTP_SECRET_LEN]u8 = undefined;
    @memset(&secret, 0xFF);

    const code = totpGenerate(&secret, 1717000000);
    try std.testing.expect(code < 1000000);
}

test "HOTP: deterministic" {
    var secret: [TOTP_SECRET_LEN]u8 = undefined;
    @memset(&secret, 0x31);

    const code1 = hotpGenerate(&secret, 100);
    const code2 = hotpGenerate(&secret, 100);
    try std.testing.expectEqual(code1, code2);

    // Different counter produces different code
    const code3 = hotpGenerate(&secret, 101);
    try std.testing.expect(code1 != code3);
}

const test_argon2: Argon2Params = .{ .memory_kib = 64, .iterations = 1, .parallelism = 1 };

test "Argon2id: hash then verify" {
    var buf: [ARGON2_PHC_MAX_LEN]u8 = undefined;
    const phc = try argon2Hash(std.testing.allocator, "s3cret", test_argon2, &buf);
    try std.testing.expect(std.mem.startsWith(u8, phc, "$argon2id$v=19$m=64,t=1,p=1$"));
    try std.testing.expect(try argon2Verify(std.testing.allocator, phc, "s3cret"));
    try std.testing.expect(!try argon2Verify(std.testing.allocator, phc, "S3cret"));
}

test "Argon2id: parameters are read back from the PHC string" {
    const params = try parseArgon2Params("$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2g");
    try std.testing.expectEqual(@as(u32, 19456), params.memory_kib);
    try std.testing.expectEqual(@as(u32, 2), params.iterations);
    try std.testing.expectEqual(@as(u24, 1), params.parallelism);
}

test "Argon2id: malformed and foreign PHC strings are rejected" {
    const cases = [_][]const u8{
        "",
        "argon2id$v=19$m=64,t=1,p=1$c2FsdA$aGFzaA",
        "$argon2i$v=19$m=64,t=1,p=1$c2FsdA$aGFzaA",
        "$argon2id$v=16$m=64,t=1,p=1$c2FsdA$aGFzaA",
        "$argon2id$v=19$m=64,t=1$c2FsdA$aGFzaA",
        "$argon2id$v=19$m=64,t=1,p=1,x=2$c2FsdA$aGFzaA",
        "$argon2id$v=19$m=abc,t=1,p=1$c2FsdA$aGFzaA",
    };
    for (cases) |phc| {
        try std.testing.expectError(
            error.InvalidPhc,
            argon2Verify(std.testing.allocator, phc, "x"),
        );
    }
}

test "Argon2id: parameter validation accepts defaults and rejects each bound" {
    const defaults: Argon2Params = .{};
    try checkArgon2Params(&defaults);

    const invalid = [_]Argon2Params{
        .{ .memory_kib = 15, .iterations = 1, .parallelism = 2 },
        .{ .memory_kib = ARGON2_MAX_MEMORY_KIB + 1, .iterations = 1, .parallelism = 1 },
        .{ .memory_kib = 64, .iterations = 0, .parallelism = 1 },
        .{ .memory_kib = 64, .iterations = ARGON2_MAX_ITERATIONS + 1, .parallelism = 1 },
        .{ .memory_kib = 64, .iterations = 1, .parallelism = 0 },
        .{ .memory_kib = 64, .iterations = 1, .parallelism = ARGON2_MAX_PARALLELISM + 1 },
    };
    for (&invalid) |*params| {
        try std.testing.expectError(error.ParametersOutOfBounds, checkArgon2Params(params));
    }
}

test "Argon2id: out-of-bounds parameters are rejected before hashing" {
    try std.testing.expectError(
        error.ParametersOutOfBounds,
        argon2Verify(std.testing.allocator, "$argon2id$v=19$m=4194304,t=1,p=1$c2FsdA$aGFzaA", "x"),
    );
    try std.testing.expectError(
        error.ParametersOutOfBounds,
        argon2Verify(std.testing.allocator, "$argon2id$v=19$m=64,t=99,p=1$c2FsdA$aGFzaA", "x"),
    );
    var buf: [ARGON2_PHC_MAX_LEN]u8 = undefined;
    try std.testing.expectError(
        error.ParametersOutOfBounds,
        argon2Hash(
            std.testing.allocator,
            "x",
            .{ .memory_kib = 64, .iterations = 0, .parallelism = 1 },
            &buf,
        ),
    );
}

test "secureZero clears the buffer" {
    var buf = [_]u8{ 1, 2, 3, 4, 5 };
    secureZero(&buf);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0, 0, 0, 0, 0 }, &buf);
}

test "base32Encode uses the RFC 4648 vectors" {
    const cases = [_]struct { input: []const u8, expected: []const u8 }{
        .{ .input = "", .expected = "" },
        .{ .input = "f", .expected = "MY" },
        .{ .input = "fo", .expected = "MZXQ" },
        .{ .input = "foo", .expected = "MZXW6" },
        .{ .input = "foob", .expected = "MZXW6YQ" },
        .{ .input = "fooba", .expected = "MZXW6YTB" },
        .{ .input = "foobar", .expected = "MZXW6YTBOI" },
    };
    for (cases) |case| {
        var out: [16]u8 = undefined;
        const encoded = base32Encode(&out, case.input);
        try std.testing.expectEqualStrings(case.expected, encoded);
    }
}

test "base32Encode produces 32 characters for a TOTP secret" {
    var secret: [TOTP_SECRET_LEN]u8 = undefined;
    for (&secret, 0..) |*byte, i| byte.* = @intCast(i);
    var out: [33]u8 = undefined;
    const encoded = base32Encode(&out, &secret);
    try std.testing.expectEqual(@as(usize, 32), base32Len(secret.len));
    try std.testing.expectEqual(@as(usize, 32), encoded.len);
}

test "base32Encode uses only the input slice length" {
    const backing = "fxxxxx";
    var out: [8]u8 = undefined;
    const encoded = base32Encode(&out, backing[0..1]);
    try std.testing.expectEqualStrings("MY", encoded);
}

test "SCRAM iteration bounds are enforced before hashing" {
    try std.testing.expectError(error.IterationsOutOfBounds, generateCredential("pw", 0));
    try std.testing.expectError(
        error.IterationsOutOfBounds,
        generateCredential("pw", SCRAM_ITERATIONS_MAX + 1),
    );

    var cred = ScramCredential{
        .salt = @splat(0),
        .stored_key = @splat(0),
        .server_key = @splat(0),
        .iteration_count = 0,
    };
    try std.testing.expectError(error.IterationsOutOfBounds, verifyPassword("pw", &cred));
    cred.iteration_count = SCRAM_ITERATIONS_MAX + 1;
    try std.testing.expectError(error.IterationsOutOfBounds, verifyPassword("pw", &cred));
}

test "SCRAM RFC 7677 known answer" {
    var salt: [16]u8 = undefined;
    try std.base64.standard.Decoder.decode(&salt, "W22ZaJ0SNY7soEsUEjb6gQ==");
    var keys: Keys = undefined;
    defer secureZero(std.mem.asBytes(&keys));
    try deriveKeys(&keys, "pencil", &salt, 4096);
    const auth_message = "n=user,r=rOprNGfwEbeRWgbNEkqO," ++
        "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0," ++
        "s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,c=biws," ++
        "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";

    var expected_server_signature: [KEY_LEN]u8 = undefined;
    try std.base64.standard.Decoder.decode(
        &expected_server_signature,
        "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=",
    );
    var server_signature: [KEY_LEN]u8 = undefined;
    hmacSha256(&server_signature, auth_message, &keys.server_key);
    try std.testing.expectEqualSlices(u8, &expected_server_signature, &server_signature);

    var client_proof: [KEY_LEN]u8 = undefined;
    try std.base64.standard.Decoder.decode(
        &client_proof,
        "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
    );
    var client_signature: [KEY_LEN]u8 = undefined;
    hmacSha256(&client_signature, auth_message, &keys.stored_key);
    var client_key: [KEY_LEN]u8 = undefined;
    for (&client_key, client_proof, client_signature) |*out, proof, signature|
        out.* = proof ^ signature;
    var computed_stored_key: [KEY_LEN]u8 = undefined;
    sha256Hash(&computed_stored_key, &client_key);
    try std.testing.expectEqualSlices(u8, &keys.stored_key, &computed_stored_key);
}

test "HMAC-SHA-1 RFC 2202 known answers" {
    var key20: [20]u8 = @splat(0x0b);
    var mac1: [20]u8 = undefined;
    hmacSha1(&mac1, "Hi There", &key20);
    var want1: [20]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want1, "b617318655057264e28bc0b6fb378c8ef146be00");
    try std.testing.expectEqualSlices(u8, &want1, &mac1);

    var mac2: [20]u8 = undefined;
    hmacSha1(&mac2, "what do ya want for nothing?", "Jefe");
    var want2: [20]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want2, "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    try std.testing.expectEqualSlices(u8, &want2, &mac2);

    var key80: [80]u8 = @splat(0xaa);
    var mac3: [20]u8 = undefined;
    hmacSha1(
        &mac3,
        "Test Using Larger Than Block-Size Key - Hash Key First",
        &key80,
    );
    var want3: [20]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want3, "aa4ae5e15272d00e95705637ce8a3b55ed402112");
    try std.testing.expectEqualSlices(u8, &want3, &mac3);
}

test "HMAC-SHA-256 RFC 4231 known answers" {
    var key20: [20]u8 = @splat(0x0b);
    var mac1: [32]u8 = undefined;
    hmacSha256(&mac1, "Hi There", &key20);
    var want1: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(
        &want1,
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
    );
    try std.testing.expectEqualSlices(u8, &want1, &mac1);

    var mac2: [32]u8 = undefined;
    hmacSha256(&mac2, "what do ya want for nothing?", "Jefe");
    var want2: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(
        &want2,
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    );
    try std.testing.expectEqualSlices(u8, &want2, &mac2);

    var key131: [131]u8 = @splat(0xaa);
    var mac3: [32]u8 = undefined;
    hmacSha256(
        &mac3,
        "Test Using Larger Than Block-Size Key - Hash Key First",
        &key131,
    );
    var want3: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(
        &want3,
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
    );
    try std.testing.expectEqualSlices(u8, &want3, &mac3);
}

test "HOTP RFC 4226 known answers" {
    const expected = [_]u32{
        755224, 287082, 359152, 969429, 338314,
        254676, 287922, 162583, 399871, 520489,
    };
    for (expected, 0..) |code, counter|
        try std.testing.expectEqual(code, hotpGenerate("12345678901234567890", counter));
}

test "totpMatchCounter returns the matching step" {
    const secret = "12345678901234567890";
    const step: u64 = 1000;
    const time = step * TOTP_PERIOD + 5;
    for ([_]i8{ -1, 0, 1 }) |offset| {
        const matching_step: u64 = @intCast(@as(i64, @intCast(step)) + offset);
        const code = hotpGenerate(secret, matching_step);
        try std.testing.expectEqual(matching_step, totpMatchCounter(secret, code, time).?);
    }

    const current = hotpGenerate(secret, step);
    var wrong = current + 1;
    for (0..10) |_| {
        if (wrong != hotpGenerate(secret, step - 1) and
            wrong != hotpGenerate(secret, step + 1)) break;
        wrong += 1;
    }
    try std.testing.expect(totpMatchCounter(secret, wrong, time) == null);
}
