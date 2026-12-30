//! Encoder and non-allocating pull reader for the CBOR subset the
//! documents use: unsigned integers, byte strings, text strings, maps and
//! null/true/false. Arrays are skipped, not produced.

const std = @import("std");

// ============================================================================
// Encoder
// ============================================================================

pub const Encoder = struct {
    buf: std.ArrayList(u8),
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) Encoder {
        return .{ .buf = .empty, .allocator = allocator };
    }

    pub fn deinit(self: *Encoder) void {
        self.buf.deinit(self.allocator);
    }

    pub fn toOwnedSlice(self: *Encoder) ![]u8 {
        return self.buf.toOwnedSlice(self.allocator);
    }

    /// Encode an unsigned integer (major type 0).
    pub fn writeUint(self: *Encoder, val: u64) !void {
        try self.writeHead(0, val);
    }

    /// Encode a byte string (major type 2).
    pub fn writeBytes(self: *Encoder, data: []const u8) !void {
        try self.writeHead(2, data.len);
        try self.buf.appendSlice(self.allocator, data);
    }

    /// Encode a text string (major type 3).
    pub fn writeText(self: *Encoder, text: []const u8) !void {
        try self.writeHead(3, text.len);
        try self.buf.appendSlice(self.allocator, text);
    }

    /// Begin an array of known length (major type 4).
    pub fn writeArrayHeader(self: *Encoder, len: usize) !void {
        try self.writeHead(4, len);
    }

    /// Begin a map of known length (major type 5).
    pub fn writeMapHeader(self: *Encoder, len: usize) !void {
        try self.writeHead(5, len);
    }

    /// Encode null (major type 7, value 22).
    pub fn writeNull(self: *Encoder) !void {
        try self.buf.append(self.allocator, 0xf6);
    }

    /// Encode a boolean (major type 7, values 20/21).
    pub fn writeBool(self: *Encoder, val: bool) !void {
        try self.buf.append(self.allocator, if (val) @as(u8, 0xf5) else @as(u8, 0xf4));
    }

    /// Encode an optional text string: writes text or null.
    pub fn writeOptionalText(self: *Encoder, text: ?[]const u8) !void {
        if (text) |t| {
            try self.writeText(t);
        } else {
            try self.writeNull();
        }
    }

    fn writeHead(self: *Encoder, major: u3, val: u64) !void {
        const mt: u8 = @as(u8, major) << 5;
        if (val < 24) {
            try self.buf.append(self.allocator, mt | @as(u8, @intCast(val)));
        } else if (val <= 0xFF) {
            try self.buf.append(self.allocator, mt | 24);
            try self.buf.append(self.allocator, @intCast(val));
        } else if (val <= 0xFFFF) {
            try self.buf.append(self.allocator, mt | 25);
            const v16: u16 = @intCast(val);
            const be = std.mem.nativeToBig(u16, v16);
            try self.buf.appendSlice(self.allocator, &std.mem.toBytes(be));
        } else if (val <= 0xFFFFFFFF) {
            try self.buf.append(self.allocator, mt | 26);
            const v32: u32 = @intCast(val);
            const be = std.mem.nativeToBig(u32, v32);
            try self.buf.appendSlice(self.allocator, &std.mem.toBytes(be));
        } else {
            try self.buf.append(self.allocator, mt | 27);
            const be = std.mem.nativeToBig(u64, val);
            try self.buf.appendSlice(self.allocator, &std.mem.toBytes(be));
        }
    }
};

// ============================================================================
// Reader (no allocation)
// ============================================================================

pub const ReadError = error{ UnexpectedEof, UnsupportedType, InvalidCbor };

/// Pull reader over encoded CBOR that allocates nothing: strings are
/// returned as slices of the input, containers as their lengths. Every
/// length is checked against the bytes left before it is used, and `skip`
/// walks nested values with a counter instead of recursion.
pub const Reader = struct {
    data: []const u8,
    pos: usize = 0,

    /// Major type and argument of one data item. For major type 7 the
    /// argument is the simple value (20 false, 21 true, 22 null).
    pub const Head = struct { major: u3, arg: u64 };

    pub fn init(data: []const u8) Reader {
        return .{ .data = data };
    }

    pub fn atEnd(self: *const Reader) bool {
        return self.pos == self.data.len;
    }

    fn left(self: *const Reader) usize {
        std.debug.assert(self.pos <= self.data.len);
        return self.data.len - self.pos;
    }

    pub fn readHead(self: *Reader) ReadError!Head {
        if (self.left() == 0) return error.UnexpectedEof;
        const initial = self.data[self.pos];
        self.pos += 1;
        const major: u3 = @intCast(initial >> 5);
        const additional: u5 = @intCast(initial & 0x1f);
        if (major == 7) {
            return switch (additional) {
                20, 21, 22 => .{ .major = 7, .arg = additional },
                else => error.UnsupportedType,
            };
        }
        if (additional < 24) return .{ .major = major, .arg = additional };
        const width: usize = switch (additional) {
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            else => return error.InvalidCbor,
        };
        if (self.left() < width) return error.UnexpectedEof;
        var arg: u64 = 0;
        for (self.data[self.pos..][0..width]) |b| arg = (arg << 8) | b;
        self.pos += width;
        return .{ .major = major, .arg = arg };
    }

    /// Bytes of a string item whose head was read.
    fn take(self: *Reader, len: u64) ReadError![]const u8 {
        if (len > self.left()) return error.UnexpectedEof;
        const n: usize = @intCast(len);
        const out = self.data[self.pos..][0..n];
        self.pos += n;
        return out;
    }

    pub fn readUint(self: *Reader) ReadError!u64 {
        const h = try self.readHead();
        if (h.major != 0) return error.InvalidCbor;
        return h.arg;
    }

    pub fn readBytes(self: *Reader) ReadError![]const u8 {
        const h = try self.readHead();
        if (h.major != 2) return error.InvalidCbor;
        return self.take(h.arg);
    }

    pub fn readText(self: *Reader) ReadError![]const u8 {
        const h = try self.readHead();
        if (h.major != 3) return error.InvalidCbor;
        return self.take(h.arg);
    }

    /// A text string or null.
    pub fn readOptionalText(self: *Reader) ReadError!?[]const u8 {
        const h = try self.readHead();
        if (h.major == 7 and h.arg == 22) return null;
        if (h.major != 3) return error.InvalidCbor;
        return try self.take(h.arg);
    }

    /// Entry count of a map.
    pub fn readMapLen(self: *Reader) ReadError!u64 {
        const h = try self.readHead();
        if (h.major != 5) return error.InvalidCbor;
        // Every entry takes at least two bytes.
        if (h.arg > self.left() / 2) return error.UnexpectedEof;
        return h.arg;
    }

    /// Skip one complete item, containers included.
    pub fn skip(self: *Reader) ReadError!void {
        var pending: u64 = 1;
        while (pending > 0) {
            pending -= 1;
            const h = try self.readHead();
            switch (h.major) {
                0, 7 => {},
                2, 3 => _ = try self.take(h.arg),
                4 => pending = std.math.add(u64, pending, h.arg) catch return error.InvalidCbor,
                5 => {
                    const items = std.math.mul(u64, h.arg, 2) catch return error.InvalidCbor;
                    pending = std.math.add(u64, pending, items) catch return error.InvalidCbor;
                },
                else => return error.UnsupportedType,
            }
            // Every pending item takes at least one byte.
            if (pending > self.left()) return error.UnexpectedEof;
        }
    }
};

// ============================================================================
// Tests
// ============================================================================

// The reader returns what the encoder wrote, with strings as slices of
// the input, and skips nested containers without allocating.
test "Reader reads encoder output and skips nested values" {
    const allocator = std.testing.allocator;
    var enc = Encoder.init(allocator);
    defer enc.deinit();
    try enc.writeMapHeader(4);
    try enc.writeUint(0);
    try enc.writeText("Alice");
    try enc.writeUint(1);
    try enc.writeOptionalText(null);
    try enc.writeUint(2);
    try enc.writeUint(0x1_0000_0000);
    try enc.writeUint(6);
    try enc.writeMapHeader(2);
    try enc.writeText("k");
    try enc.writeBytes("v");
    try enc.writeText("list");
    try enc.writeArrayHeader(3);
    try enc.writeBool(true);
    try enc.writeUint(300);
    try enc.writeNull();
    const data = try enc.toOwnedSlice();
    defer allocator.free(data);

    var r = Reader.init(data);
    try std.testing.expectEqual(@as(u64, 4), try r.readMapLen());
    try std.testing.expectEqual(@as(u64, 0), try r.readUint());
    const name = try r.readText();
    try std.testing.expectEqualStrings("Alice", name);
    try std.testing.expect(@intFromPtr(name.ptr) >= @intFromPtr(data.ptr));
    try std.testing.expectEqual(@as(u64, 1), try r.readUint());
    try std.testing.expect((try r.readOptionalText()) == null);
    try std.testing.expectEqual(@as(u64, 2), try r.readUint());
    try std.testing.expectEqual(@as(u64, 0x1_0000_0000), try r.readUint());
    try std.testing.expectEqual(@as(u64, 6), try r.readUint());
    try r.skip();
    try std.testing.expect(r.atEnd());
}

// Corrupt lengths and counts fail with an error before any read past the
// end; a length near u64 max cannot overflow the position.
test "Reader rejects truncated and oversized items" {
    const cases = [_]struct { bytes: []const u8, err: ReadError }{
        .{ .bytes = &.{}, .err = error.UnexpectedEof },
        .{ .bytes = &.{ 0x65, 'a', 'b' }, .err = error.UnexpectedEof },
        .{ .bytes = &([_]u8{0x7b} ++ [_]u8{0xff} ** 8), .err = error.UnexpectedEof },
        .{ .bytes = &([_]u8{0x9b} ++ [_]u8{0xff} ** 8), .err = error.UnexpectedEof },
        .{ .bytes = &.{ 0xbb, 0x80, 0, 0, 0, 0, 0, 0, 0 }, .err = error.InvalidCbor },
        .{ .bytes = &.{0x1c}, .err = error.InvalidCbor },
        .{ .bytes = &.{0x20}, .err = error.UnsupportedType },
        .{ .bytes = &.{0xf9}, .err = error.UnsupportedType },
        .{ .bytes = &.{ 0x19, 0x01 }, .err = error.UnexpectedEof },
    };
    for (cases) |case| {
        var r = Reader.init(case.bytes);
        try std.testing.expectError(case.err, r.skip());
    }
    var short = Reader.init(&.{ 0xa3, 0x00 });
    try std.testing.expectError(error.UnexpectedEof, short.readMapLen());
    var not_text = Reader.init(&.{0x01});
    try std.testing.expectError(error.InvalidCbor, not_text.readText());
}

// A deeply nested container is walked iteratively, so skipping it cannot
// overflow the call stack.
test "Reader skips ten thousand nested arrays" {
    var data: [10_001]u8 = undefined;
    @memset(data[0..10_000], 0x81);
    data[10_000] = 0xf6;
    var r = Reader.init(&data);
    try r.skip();
    try std.testing.expect(r.atEnd());
}
