//! # Wire field validation
//!
//! Pure checks applied to request fields before they reach a store.
//! No allocation.

const std = @import("std");
const cbor = @import("cbor");

pub const MAX_ID_LEN = 200;
pub const MAX_DISPLAY_NAME_LEN = 1024;
pub const MAX_EMAIL_LEN = 320;
pub const MAX_ATTRIBUTES_LEN = 16 * 1024;
pub const MAX_HANDLE_LEN = 64;
pub const MAX_EDGE_TYPE_LEN = 64;

pub const Error = error{
    Empty,
    TooLong,
    InvalidUtf8,
    ContainsNul,
    InvalidEmail,
    InvalidCbor,
    InvalidHandle,
};

/// Identity, group or edge-endpoint id: 1..MAX_ID_LEN bytes, valid UTF-8,
/// no NUL byte (NUL is the composite-key separator).
pub fn id(value: []const u8) Error!void {
    if (value.len == 0) return error.Empty;
    if (value.len > MAX_ID_LEN) return error.TooLong;
    if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidUtf8;
    if (std.mem.indexOfScalar(u8, value, 0) != null) return error.ContainsNul;
}

/// Edge type: 1..MAX_EDGE_TYPE_LEN bytes, valid UTF-8, no NUL.
pub fn edgeType(value: []const u8) Error!void {
    if (value.len == 0) return error.Empty;
    if (value.len > MAX_EDGE_TYPE_LEN) return error.TooLong;
    if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidUtf8;
    if (std.mem.indexOfScalar(u8, value, 0) != null) return error.ContainsNul;
}

/// Display name: 0..MAX_DISPLAY_NAME_LEN bytes, valid UTF-8, no NUL.
pub fn displayName(value: []const u8) Error!void {
    if (value.len > MAX_DISPLAY_NAME_LEN) return error.TooLong;
    if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidUtf8;
    if (std.mem.indexOfScalar(u8, value, 0) != null) return error.ContainsNul;
}

/// Email: 3..MAX_EMAIL_LEN bytes, valid UTF-8, no NUL, exactly one `@`
/// with at least one byte on each side, no ASCII whitespace or control bytes.
pub fn email(value: []const u8) Error!void {
    if (value.len == 0) return error.Empty;
    if (value.len > MAX_EMAIL_LEN) return error.TooLong;
    if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidUtf8;
    if (std.mem.indexOfScalar(u8, value, 0) != null) return error.ContainsNul;
    if (value.len < 3) return error.InvalidEmail;
    var count: usize = 0;
    var at_idx: ?usize = null;
    for (value, 0..) |b, i| {
        if (b == '@') {
            count += 1;
            at_idx = i;
        }
        if (b <= 0x20 or b == 0x7f) return error.InvalidEmail;
    }
    if (count != 1) return error.InvalidEmail;
    const i = at_idx.?;
    if (i == 0 or i == value.len - 1) return error.InvalidEmail;
}

/// Login handle grammar `[a-z0-9][a-z0-9._-]{0,63}` after ASCII case
/// folding: the part of PRECIS UsernameCaseMapped (RFC 8265) that applies
/// to an ASCII-only grammar. Non-ASCII input fails the grammar. Writes
/// the normalized handle into `buf` and returns it.
pub fn normalizeHandle(buf: []u8, value: []const u8) Error![]const u8 {
    if (value.len == 0) return error.Empty;
    if (value.len > MAX_HANDLE_LEN or value.len > buf.len) return error.TooLong;
    for (value, 0..) |b, i| buf[i] = std.ascii.toLower(b);
    const norm = buf[0..value.len];
    for (norm, 0..) |b, i| {
        const ok = switch (b) {
            'a'...'z', '0'...'9' => true,
            '.', '_', '-' => i != 0,
            else => false,
        };
        if (!ok) return error.InvalidHandle;
    }
    return norm;
}

/// Attributes blob: 1..MAX_ATTRIBUTES_LEN bytes that decode as exactly one
/// CBOR map with text keys and byte-string values, with no trailing bytes.
pub fn cborAttributes(value: []const u8) Error!void {
    if (value.len == 0) return error.Empty;
    if (value.len > MAX_ATTRIBUTES_LEN) return error.TooLong;
    var r = cbor.Reader.init(value);
    const len = r.readMapLen() catch return error.InvalidCbor;
    var index: u64 = 0;
    while (index < len) : (index += 1) {
        _ = r.readText() catch return error.InvalidCbor;
        _ = r.readBytes() catch return error.InvalidCbor;
    }
    if (!r.atEnd()) return error.InvalidCbor;
}

test "declarations compile" {
    std.testing.refAllDecls(@This());
}

test "id accepts alice" {
    try id("alice");
}

test "id accepts UTF-8" {
    try id("Jos\xc3\xa9");
}

test "id empty" {
    try std.testing.expectError(Error.Empty, id(""));
}

test "id at max length" {
    var value: [MAX_ID_LEN]u8 = undefined;
    @memset(&value, 'a');
    try id(&value);
}

test "id one byte over max length" {
    var value: [MAX_ID_LEN + 1]u8 = undefined;
    @memset(&value, 'a');
    try std.testing.expectError(Error.TooLong, id(&value));
}

test "id invalid UTF-8" {
    try std.testing.expectError(Error.InvalidUtf8, id("\xff"));
}

test "id contains NUL" {
    try std.testing.expectError(Error.ContainsNul, id("a\x00b"));
}

test "id boundary: 200 accepted, 201 refused" {
    var ok: [200]u8 = undefined;
    @memset(&ok, 'a');
    try id(&ok);
    var long: [201]u8 = undefined;
    @memset(&long, 'a');
    try std.testing.expectError(Error.TooLong, id(&long));
}

test "edgeType accepts member_of" {
    try edgeType("member_of");
}

test "edgeType boundary: 64 accepted, 65 refused" {
    var ok: [64]u8 = undefined;
    @memset(&ok, 'a');
    try edgeType(&ok);
    var long: [65]u8 = undefined;
    @memset(&long, 'a');
    try std.testing.expectError(Error.TooLong, edgeType(&long));
}

test "edgeType empty invalid UTF-8 and NUL" {
    try std.testing.expectError(Error.Empty, edgeType(""));
    try std.testing.expectError(Error.InvalidUtf8, edgeType("\xff"));
    try std.testing.expectError(Error.ContainsNul, edgeType("a\x00b"));
}

test "displayName empty is valid" {
    try displayName("");
}

test "displayName at max length" {
    var value: [MAX_DISPLAY_NAME_LEN]u8 = undefined;
    @memset(&value, 'a');
    try displayName(&value);
}

test "displayName one byte over max length" {
    var value: [MAX_DISPLAY_NAME_LEN + 1]u8 = undefined;
    @memset(&value, 'a');
    try std.testing.expectError(Error.TooLong, displayName(&value));
}

test "displayName invalid UTF-8" {
    try std.testing.expectError(Error.InvalidUtf8, displayName("\xc3\x28"));
}

test "displayName contains NUL" {
    try std.testing.expectError(Error.ContainsNul, displayName("x\x00"));
}

test "email short address" {
    try email("a@b");
}

test "email full address" {
    try email("alice@example.com");
}

test "email empty" {
    try std.testing.expectError(Error.Empty, email(""));
}

test "email without at sign" {
    try std.testing.expectError(Error.InvalidEmail, email("ab"));
}

test "email with two at signs" {
    try std.testing.expectError(Error.InvalidEmail, email("a@@b"));
}

test "email with leading at sign" {
    try std.testing.expectError(Error.InvalidEmail, email("@b.c"));
}

test "email with trailing at sign" {
    try std.testing.expectError(Error.InvalidEmail, email("a@"));
}

test "email with space" {
    try std.testing.expectError(Error.InvalidEmail, email("a b@c"));
}

test "email with tab" {
    try std.testing.expectError(Error.InvalidEmail, email("a\t@c"));
}

test "email over max length" {
    var value: [321]u8 = undefined;
    @memset(value[0..316], 'a');
    @memcpy(value[316..], "@b.cd");
    try std.testing.expectError(Error.TooLong, email(&value));
}

test "email contains NUL" {
    try std.testing.expectError(Error.ContainsNul, email("a@b\x00"));
}

test "email invalid UTF-8" {
    try std.testing.expectError(Error.InvalidUtf8, email("\xff@b"));
}

test "cborAttributes empty map" {
    const value = [_]u8{0xa0};
    try cborAttributes(&value);
}

test "cborAttributes one-entry map" {
    const value = [_]u8{ 0xa1, 0x61, 0x61, 0x41, 0x62 };
    try cborAttributes(&value);
}

test "cborAttributes two-entry map" {
    const value = [_]u8{ 0xa2, 0x61, 0x61, 0x41, 0x62, 0x61, 0x63, 0x41, 0x64 };
    try cborAttributes(&value);
}

test "cborAttributes empty input" {
    try std.testing.expectError(Error.Empty, cborAttributes(""));
}

test "cborAttributes over max length" {
    const value = try std.testing.allocator.alloc(u8, MAX_ATTRIBUTES_LEN + 1);
    defer std.testing.allocator.free(value);
    @memset(value, 0xa0);
    try std.testing.expectError(Error.TooLong, cborAttributes(value));
}

test "cborAttributes array is rejected" {
    const value = [_]u8{0x80};
    try std.testing.expectError(Error.InvalidCbor, cborAttributes(&value));
}

test "cborAttributes text value is rejected" {
    const value = [_]u8{ 0xa1, 0x61, 0x61, 0x61, 0x62 };
    try std.testing.expectError(Error.InvalidCbor, cborAttributes(&value));
}

test "cborAttributes nested map value is rejected" {
    const value = [_]u8{ 0xa1, 0x61, 0x61, 0xa0 };
    try std.testing.expectError(Error.InvalidCbor, cborAttributes(&value));
}

test "cborAttributes non-text key is rejected" {
    const value = [_]u8{ 0xa1, 0x01, 0x41, 0x62 };
    try std.testing.expectError(Error.InvalidCbor, cborAttributes(&value));
}

test "cborAttributes trailing byte is rejected" {
    const value = [_]u8{ 0xa0, 0x00 };
    try std.testing.expectError(Error.InvalidCbor, cborAttributes(&value));
}

test "cborAttributes truncated item is rejected" {
    const value = [_]u8{ 0xa1, 0x61 };
    try std.testing.expectError(Error.InvalidCbor, cborAttributes(&value));
}

test "normalizeHandle folds ASCII case and keeps the grammar" {
    var buf: [MAX_HANDLE_LEN]u8 = undefined;
    try std.testing.expectEqualStrings("alice", try normalizeHandle(&buf, "Alice"));
    try std.testing.expectEqualStrings("alice", try normalizeHandle(&buf, "ALICE"));
    try std.testing.expectEqualStrings("a_b-c.d9", try normalizeHandle(&buf, "a_b-c.d9"));
    try std.testing.expectEqualStrings("0zero", try normalizeHandle(&buf, "0zero"));
}

test "normalizeHandle rejects outside the grammar" {
    var buf: [MAX_HANDLE_LEN]u8 = undefined;
    try std.testing.expectError(Error.Empty, normalizeHandle(&buf, ""));
    try std.testing.expectError(Error.InvalidHandle, normalizeHandle(&buf, "-lead"));
    try std.testing.expectError(Error.InvalidHandle, normalizeHandle(&buf, ".lead"));
    try std.testing.expectError(Error.InvalidHandle, normalizeHandle(&buf, "_lead"));
    try std.testing.expectError(Error.InvalidHandle, normalizeHandle(&buf, "white space"));
    try std.testing.expectError(Error.InvalidHandle, normalizeHandle(&buf, "bad$"));
    try std.testing.expectError(Error.InvalidHandle, normalizeHandle(&buf, "jos\xc3\xa9"));
}

// Literal bounds, not derived from the constant: a 64-byte handle is
// accepted, a 65-byte one is TooLong.
test "normalizeHandle boundary: 64 accepted, 65 refused" {
    var buf: [MAX_HANDLE_LEN]u8 = undefined;
    var ok: [64]u8 = undefined;
    @memset(&ok, 'a');
    try std.testing.expectEqual(@as(usize, 64), (try normalizeHandle(&buf, &ok)).len);
    var long: [65]u8 = undefined;
    @memset(&long, 'a');
    try std.testing.expectError(Error.TooLong, normalizeHandle(&buf, &long));
}

test "normalizeHandle rejects overlong input" {
    var buf: [MAX_HANDLE_LEN]u8 = undefined;
    var long: [MAX_HANDLE_LEN + 1]u8 = undefined;
    @memset(&long, 'a');
    try std.testing.expectError(Error.TooLong, normalizeHandle(&buf, &long));
}
