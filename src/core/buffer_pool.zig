//! # Connection buffer pool
//!
//! Fixed-class buffers for one worker thread. Buffers are acquired only while
//! a connection holds input or output bytes and returned here when empty. A
//! bounded number of buffers per class is retained for reuse; anything beyond
//! that budget returns to the backing allocator. The pool is not thread-safe:
//! each worker owns one and no other thread touches it.

const std = @import("std");
const builtin = @import("builtin");
const protocol = @import("protocol");

pub const CLASS_SIZES = [_]usize{
    4096,
    8192,
    16384,
    32768,
    protocol.MAX_WIRE_LEN,
    2 * protocol.MAX_WIRE_LEN,
};
pub const CLASS_COUNT = CLASS_SIZES.len;
pub const RETAIN_BYTES_PER_CLASS = 4 * 1024 * 1024;

fn retainCount(size: usize) usize {
    return RETAIN_BYTES_PER_CLASS / size;
}

const CLASS_RETAIN_COUNTS = blk: {
    var counts: [CLASS_COUNT]usize = undefined;
    for (CLASS_SIZES, 0..) |size, i| counts[i] = retainCount(size);
    break :blk counts;
};

const CLASS_OFFSETS = blk: {
    var offsets: [CLASS_COUNT]usize = undefined;
    var total: usize = 0;
    for (CLASS_RETAIN_COUNTS, 0..) |count, i| {
        offsets[i] = total;
        total += count;
    }
    break :blk offsets;
};

const RETAIN_SLOT_COUNT = blk: {
    var total: usize = 0;
    for (CLASS_RETAIN_COUNTS) |count| total += count;
    break :blk total;
};

comptime {
    std.debug.assert(CLASS_COUNT == 6);
    for (CLASS_SIZES[0 .. CLASS_COUNT - 1], 0..) |size, i| {
        std.debug.assert(size < CLASS_SIZES[i + 1]);
    }
    std.debug.assert(CLASS_SIZES[CLASS_COUNT - 2] == protocol.MAX_WIRE_LEN);
    std.debug.assert(CLASS_SIZES[CLASS_COUNT - 1] == 2 * protocol.MAX_WIRE_LEN);
    // The assertions against connection's read and write limits belong in
    // connection.zig; importing connection here would create a module cycle.
    for (CLASS_RETAIN_COUNTS) |count| std.debug.assert(count > 0);
}

/// Smallest class holding `len` bytes.
pub fn classFor(len: usize) u8 {
    std.debug.assert(len <= CLASS_SIZES[CLASS_COUNT - 1]);
    inline for (CLASS_SIZES, 0..) |size, i| {
        if (len <= size) return @intCast(i);
    }
    return CLASS_COUNT - 1;
}

pub const BufferPool = struct {
    allocator: std.mem.Allocator,
    free_entries: [RETAIN_SLOT_COUNT][]u8 = undefined,
    free_lens: [CLASS_COUNT]usize = @splat(0),

    /// Buffers acquired and not yet released.
    outstanding_buffers: usize = 0,
    /// Bytes currently sitting in the free lists.
    retained_bytes: usize = 0,
    /// Successful backing allocations over the pool's lifetime.
    allocations: usize = 0,
    /// High-water mark of `outstanding_buffers`.
    peak_outstanding_buffers: usize = 0,

    pub fn init(allocator: std.mem.Allocator) BufferPool {
        return .{ .allocator = allocator };
    }

    /// Free every retained buffer. Buffers still acquired belong to their
    /// connections; releasing the pool before them is a programmer error.
    pub fn deinit(self: *BufferPool) void {
        std.debug.assert(self.outstanding_buffers == 0);
        for (0..CLASS_COUNT) |class| {
            const start = CLASS_OFFSETS[class];
            const len = self.free_lens[class];
            for (self.free_entries[start .. start + len]) |buf| self.allocator.free(buf);
            self.free_lens[class] = 0;
        }
        self.retained_bytes = 0;
    }

    /// Take a retained buffer of `class`, or allocate one when none is retained.
    pub fn acquire(self: *BufferPool, class: u8) error{OutOfMemory}![]u8 {
        std.debug.assert(class < CLASS_COUNT);
        const size = CLASS_SIZES[class];
        const start = CLASS_OFFSETS[class];
        var buf: []u8 = undefined;
        if (self.free_lens[class] > 0) {
            self.free_lens[class] -= 1;
            buf = self.free_entries[start + self.free_lens[class]];
            self.free_entries[start + self.free_lens[class]] = undefined;
            self.retained_bytes -= size;
        } else {
            buf = try self.allocator.alloc(u8, size);
            self.allocations += 1;
        }
        self.outstanding_buffers += 1;
        self.peak_outstanding_buffers = @max(
            self.peak_outstanding_buffers,
            self.outstanding_buffers,
        );
        return buf;
    }

    /// Return a buffer. It is retained while its class is below its byte
    /// budget and freed otherwise; this function never allocates.
    pub fn release(self: *BufferPool, buf: []u8) void {
        const class = classFor(buf.len);
        std.debug.assert(CLASS_SIZES[class] == buf.len);
        std.debug.assert(self.outstanding_buffers > 0);
        self.outstanding_buffers -= 1;

        const start = CLASS_OFFSETS[class];
        const len = self.free_lens[class];
        if (len == CLASS_RETAIN_COUNTS[class]) {
            self.allocator.free(buf);
            return;
        }
        self.free_entries[start + len] = buf;
        self.free_lens[class] = len + 1;
        self.retained_bytes += buf.len;
    }

    /// Retained buffers of one class, for tests inspecting returned bytes.
    pub fn retained(self: *const BufferPool, class: u8) []const []u8 {
        comptime if (!builtin.is_test) @compileError("retained is test-only");
        std.debug.assert(class < CLASS_COUNT);
        const start = CLASS_OFFSETS[class];
        return self.free_entries[start .. start + self.free_lens[class]];
    }
};

const testing = std.testing;

test "acquire and release reuse the same memory" {
    var pool = BufferPool.init(testing.allocator);
    defer pool.deinit();

    const first = try pool.acquire(0);
    const first_ptr = first.ptr;
    pool.release(first);

    const second = try pool.acquire(0);
    try testing.expect(first_ptr == second.ptr);
    try testing.expectEqual(CLASS_SIZES[0], second.len);
    try testing.expectEqual(@as(usize, 1), pool.allocations);
    pool.release(second);
}

test "a growth copy preserves the live bytes" {
    var pool = BufferPool.init(testing.allocator);
    defer pool.deinit();

    const small = try pool.acquire(0);
    @memcpy(small[0..6], "abcdef");
    const large = try pool.acquire(1);
    @memcpy(large[0..6], small[0..6]);
    pool.release(small);

    try testing.expectEqualStrings("abcdef", large[0..6]);
    pool.release(large);
}

test "release retains only the per-class byte budget" {
    var pool = BufferPool.init(testing.allocator);
    defer pool.deinit();

    const class: u8 = 0;
    const keep = CLASS_RETAIN_COUNTS[class];
    var buffers: [keep + 1][]u8 = undefined;
    for (&buffers) |*buf| buf.* = try pool.acquire(class);
    for (buffers) |buf| pool.release(buf);

    try testing.expectEqual(keep, pool.retained(class).len);
    try testing.expectEqual(keep * CLASS_SIZES[class], pool.retained_bytes);
}

test "classFor returns the smallest class at every boundary" {
    try testing.expectEqual(@as(u8, 0), classFor(0));
    try testing.expectEqual(@as(u8, 0), classFor(1));
    for (CLASS_SIZES, 0..) |size, i| {
        const class: u8 = @intCast(i);
        try testing.expectEqual(class, classFor(size));
        if (i == 0) try testing.expectEqual(class, classFor(size - 1));
        if (i + 1 < CLASS_COUNT) try testing.expectEqual(class + 1, classFor(size + 1));
    }
}

test "counters track outstanding, retained and peak buffers" {
    var pool = BufferPool.init(testing.allocator);
    defer pool.deinit();

    const first = try pool.acquire(0);
    const second = try pool.acquire(1);
    try testing.expectEqual(@as(usize, 2), pool.outstanding_buffers);
    try testing.expectEqual(@as(usize, 2), pool.peak_outstanding_buffers);
    try testing.expectEqual(@as(usize, 2), pool.allocations);

    pool.release(first);
    try testing.expectEqual(@as(usize, 1), pool.outstanding_buffers);
    try testing.expectEqual(CLASS_SIZES[0], pool.retained_bytes);

    const reused = try pool.acquire(0);
    try testing.expectEqual(@as(usize, 2), pool.outstanding_buffers);
    try testing.expectEqual(@as(usize, 2), pool.allocations);
    try testing.expectEqual(@as(usize, 0), pool.retained_bytes);

    pool.release(second);
    pool.release(reused);
    try testing.expectEqual(@as(usize, 0), pool.outstanding_buffers);
    try testing.expectEqual(CLASS_SIZES[0] + CLASS_SIZES[1], pool.retained_bytes);
    try testing.expectEqual(@as(usize, 2), pool.peak_outstanding_buffers);
}

test "deinit frees every retained buffer" {
    var pool = BufferPool.init(testing.allocator);
    for (0..CLASS_COUNT) |class| {
        const buf = try pool.acquire(@intCast(class));
        pool.release(buf);
    }
    try testing.expect(pool.retained_bytes > 0);
    pool.deinit();

    try testing.expectEqual(@as(usize, 0), pool.retained_bytes);
    for (0..CLASS_COUNT) |class| {
        try testing.expectEqual(@as(usize, 0), pool.retained(@intCast(class)).len);
    }
}

test "a failed acquire leaves the pool consistent" {
    var failing_state = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    var pool = BufferPool.init(failing_state.allocator());
    defer pool.deinit();

    try testing.expectError(error.OutOfMemory, pool.acquire(0));
    try testing.expectEqual(@as(usize, 0), pool.outstanding_buffers);
    try testing.expectEqual(@as(usize, 0), pool.peak_outstanding_buffers);
    try testing.expectEqual(@as(usize, 0), pool.allocations);
    try testing.expectEqual(@as(usize, 0), pool.retained_bytes);

    failing_state.fail_index = 1;
    const buf = try pool.acquire(0);
    try testing.expectEqual(@as(usize, 1), pool.outstanding_buffers);
    try testing.expectEqual(@as(usize, 1), pool.allocations);
    pool.release(buf);
}
