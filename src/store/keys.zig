//! Shared store key layout limits and helpers.
//!
//! `KEY_LEN_MAX` is the longest key every backend stores. Ids never contain
//! NUL, the composite-key separator; the wire validator enforces that for
//! requests. Key builders assert that invariant for ids and field names and
//! return null when a key does not fit, which callers map to
//! `error.KeyTooLong`. Unique-index values from stored records are copied
//! as-is so corrupt data cannot panic a delete.

const std = @import("std");
const backend = @import("backend");
const cbor = @import("cbor");
const validate = @import("validate");

pub const KEY_LEN_MAX = backend.KEY_LEN_MAX;
pub const ID_LEN_MAX: usize = 200;
pub const EDGE_TYPE_LEN_MAX: usize = 64;
pub const INDEX_VALUE_LEN_MAX: usize = 320;

comptime {
    std.debug.assert(2 * ID_LEN_MAX + EDGE_TYPE_LEN_MAX + 2 <= KEY_LEN_MAX);
    std.debug.assert("status".len + 1 + 1 + 1 + ID_LEN_MAX <= KEY_LEN_MAX);
    std.debug.assert(ID_LEN_MAX + 2 <= KEY_LEN_MAX);
    std.debug.assert("handle".len + 1 + INDEX_VALUE_LEN_MAX <= KEY_LEN_MAX);
}

pub const Attribute = struct {
    key: []const u8,
    value: []const u8,
};

pub fn optEql(a: ?[]const u8, b: ?[]const u8) bool {
    if (a == null or b == null) return a == null and b == null;
    return std.mem.eql(u8, a.?, b.?);
}

pub fn readEnum(comptime E: type, r: *cbor.Reader) cbor.ReadError!E {
    const raw = std.math.cast(u8, try r.readUint()) orelse return error.InvalidCbor;
    return std.meta.intToEnum(E, raw) catch error.InvalidCbor;
}

/// Decode one attributes map (text keys, byte-string values) from `r`.
/// The returned slice and every key and value are owned by `allocator`.
pub fn decodeAttributes(
    allocator: std.mem.Allocator,
    r: *cbor.Reader,
) (cbor.ReadError || std.mem.Allocator.Error)![]Attribute {
    const count_raw = r.readMapLen() catch |err| return if (err == error.UnexpectedEof)
        error.InvalidCbor
    else
        err;
    const count = std.math.cast(usize, count_raw) orelse return error.InvalidCbor;
    if (count == 0) return &.{};

    const attrs = try allocator.alloc(Attribute, count);
    var filled: usize = 0;
    errdefer {
        for (attrs[0..filled]) |attr| {
            allocator.free(attr.key);
            allocator.free(attr.value);
        }
        allocator.free(attrs);
    }

    while (filled < count) : (filled += 1) {
        const key = r.readText() catch |err| return if (err == error.UnexpectedEof)
            error.InvalidCbor
        else
            err;
        const value = r.readBytes() catch |err| return if (err == error.UnexpectedEof)
            error.InvalidCbor
        else
            err;
        const key_copy = try allocator.dupe(u8, key);
        errdefer allocator.free(key_copy);
        const value_copy = try allocator.dupe(u8, value);
        attrs[filled] = .{ .key = key_copy, .value = value_copy };
    }
    return attrs;
}

pub fn freeAttributes(allocator: std.mem.Allocator, attrs: []const Attribute) void {
    for (attrs) |attr| {
        allocator.free(attr.key);
        allocator.free(attr.value);
    }
    if (attrs.len > 0) allocator.free(attrs);
}

/// Build a unique index key: `{field}\x00{value}`.
pub fn uniqueIndexKey(
    buf: *[KEY_LEN_MAX]u8,
    field: []const u8,
    value: []const u8,
) ?[]const u8 {
    assertNoNul(field);
    const needed = field.len + 1 + value.len;
    if (needed > buf.len) return null;
    @memcpy(buf[0..field.len], field);
    buf[field.len] = 0;
    @memcpy(buf[field.len + 1 ..][0..value.len], value);
    return buf[0..needed];
}

/// Build a non-unique index key: `{field}\x00{value}\x00{id}`.
pub fn nonUniqueKey(
    buf: *[KEY_LEN_MAX]u8,
    field: []const u8,
    value: []const u8,
    id: []const u8,
) ?[]const u8 {
    assertNoNul(field);
    assertNoNul(id);
    const needed = field.len + 1 + value.len + 1 + id.len;
    if (needed > buf.len) return null;
    var pos: usize = 0;
    @memcpy(buf[pos..][0..field.len], field);
    pos += field.len;
    buf[pos] = 0;
    pos += 1;
    @memcpy(buf[pos..][0..value.len], value);
    pos += value.len;
    buf[pos] = 0;
    pos += 1;
    @memcpy(buf[pos..][0..id.len], id);
    pos += id.len;
    return buf[0..pos];
}

/// Build a non-unique index prefix: `{field}\x00{value}\x00`.
pub fn nonUniquePrefix(
    buf: *[KEY_LEN_MAX]u8,
    field: []const u8,
    value: []const u8,
) []const u8 {
    assertNoNul(field);
    const needed = field.len + 1 + value.len + 1;
    std.debug.assert(needed <= buf.len);
    var pos: usize = 0;
    @memcpy(buf[pos..][0..field.len], field);
    pos += field.len;
    buf[pos] = 0;
    pos += 1;
    @memcpy(buf[pos..][0..value.len], value);
    pos += value.len;
    buf[pos] = 0;
    pos += 1;
    return buf[0..pos];
}

fn assertNoNul(component: []const u8) void {
    std.debug.assert(std.mem.indexOfScalar(u8, component, 0) == null);
}

/// Assert the id shape the wire validator establishes: 1..MAX_ID_LEN
/// bytes, no NUL (the composite-key separator). Write paths assert this
/// before encoding a record; key builders already assert the NUL half.
pub fn assertIdShape(id: []const u8) void {
    std.debug.assert(id.len >= 1);
    std.debug.assert(id.len <= validate.MAX_ID_LEN);
    std.debug.assert(std.mem.indexOfScalar(u8, id, 0) == null);
}
