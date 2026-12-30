//! # Connection state
//!
//! One `Connection` per slot of the server's slot table: the socket, its read
//! and write buffers, and the flags the event loop needs. The server owns
//! the event port and decides when to read, write and close; this module only
//! moves bytes on a non-blocking socket.
//!
//! ## Write space accounting
//!
//! Logical write space is still bounded by two maximal frames. A request is
//! dispatched only when the free space, minus what outstanding deferred
//! replies have reserved, still fits a maximal frame (`canDispatch`). The
//! physical buffer starts small and grows within that bound, so a deferred
//! reply always finds its reserved logical space when it completes.

const std = @import("std");
const posix = std.posix;
const protocol = @import("protocol");
const buffer_pool = @import("buffer_pool");
const tls = @import("tls");

comptime {
    std.debug.assert(buffer_pool.CLASS_SIZES.len >= 2);
    std.debug.assert(buffer_pool.CLASS_SIZES[buffer_pool.CLASS_SIZES.len - 2] == READ_BUF_LEN);
    std.debug.assert(buffer_pool.CLASS_SIZES[buffer_pool.CLASS_SIZES.len - 1] == WRITE_BUF_LEN);
}

/// One maximal frame including its length prefix.
pub const READ_BUF_LEN: usize = protocol.MAX_WIRE_LEN;
/// Two maximal frames (128 KiB + 8 bytes).
pub const WRITE_BUF_LEN: usize = 2 * protocol.MAX_WIRE_LEN;
/// Write space reserved for each outstanding deferred reply. Deferred
/// replies are small (a bool, a PHC string, a SCRAM credential, a write's
/// `ok` or error frame with at most 128 message bytes).
pub const DEFERRED_REPLY_MAX: usize = 1024;

pub const QueueError = error{ NoSpace, PayloadTooLarge, OutOfMemory };
pub const FillError = posix.ReadError || protocol.FrameError || error{
    OutOfMemory,
    ReadBufferFull,
    PeerKeyUpdate,
    TlsReadFailed,
};
pub const FlushError = posix.SendError;

pub const ReadResult = enum {
    /// Bytes were appended to the read buffer.
    progress,
    /// The socket has nothing more to read right now.
    again,
    /// SSL_read needs a writable event before the next read.
    want_write,
    /// The peer closed its side (or sent close_notify).
    eof,
};

pub const FlushResult = enum {
    /// The write buffer is empty.
    done,
    /// The socket stopped accepting bytes; data remains queued.
    again,
};

pub const Connection = struct {
    fd: posix.fd_t = -1,
    /// Incremented each time the slot takes a new connection, so work
    /// addressed to an earlier connection in this slot can be recognized.
    generation: u32 = 0,
    /// Index of the authenticated client this connection belongs to, into
    /// the daemon's `[client.<name>]` list. Set at attach from the peer's
    /// identity, the Unix uid or the TLS certificate URI; never read back
    /// for access control yet.
    client: u32 = 0,
    /// Effective uid captured with getpeereid for a Unix connection.
    peer_uid: u64 = 0,
    /// Numeric peer family, port and address for a TLS connection.
    peer_bytes: [tls.PEER_BYTES_MAX]u8 = [_]u8{0} ** tls.PEER_BYTES_MAX,
    peer_len: u8 = 0,
    is_tls: bool = false,
    open: bool = false,
    /// TLS connection state for a TCP connection; null on the Unix socket.
    tls: ?*tls.ServerConn = null,
    /// Pooled 16 KiB output chunk held while a TLS write is pending.
    tls_chunk: []u8 = &.{},
    /// SSL_read returned WANT_WRITE; retry the read on the next write event.
    tls_read_want_write: bool = false,
    /// close_notify was started and needs writable retries.
    tls_shutdown_pending: bool = false,
    /// The sent-record bound was reached; stop dispatching new requests.
    tls_draining: bool = false,

    /// Pool allocations held only while they carry input or output bytes.
    read_buf: []u8 = &.{},
    read_len: usize = 0,
    write_buf: []u8 = &.{},
    write_start: usize = 0,
    write_end: usize = 0,
    /// Highest buffer occupancy since the current buffer was acquired.
    read_high_water: u32 = 0,
    write_high_water: u32 = 0,
    /// Class at which the next empty buffer acquisition starts.
    read_class_hint: u8 = 0,
    write_class_hint: u8 = 0,

    /// Deferred replies not yet queued.
    deferred: u32 = 0,
    /// Bytes reserved for all outstanding deferred replies.
    deferred_bytes: usize = 0,
    /// Backup jobs in flight on this connection (at most one).
    backup_jobs: u32 = 0,
    /// Deferred replies that belong to writes (counted in `deferred` too).
    /// While non-zero, reads of this connection wait.
    writes: u32 = 0,
    /// Password jobs in flight.
    crypto_jobs: u32 = 0,
    /// Writes still in their crypto stage (counted in `crypto_jobs` too).
    staged_writes: u32 = 0,
    /// Parsing stopped until one of this connection's deferred completions arrives.
    waiting: bool = false,
    /// Worker batch whose frames `dispatched` counts.
    budget_seq: u64 = 0,
    /// Frames dispatched while `budget_seq` was current.
    dispatched: u32 = 0,
    /// Parsing stopped for backpressure; input may still be unread.
    paused: bool = false,
    /// The peer closed its write side; nothing more will be read.
    peer_eof: bool = false,
    /// Marked for closing at the end of the current event batch.
    closing: bool = false,
    /// Write interest is registered on the event port.
    write_armed: bool = false,
    /// On the worker's flush list: replies queued in this batch are
    /// written once at its end.
    flush_queued: bool = false,
    /// On the worker's resume ring: input dispatch used its budget and
    /// continues once in a later batch.
    resume_queued: bool = false,
    /// A queued reply carried a TOTP secret or a SCRAM credential.
    sensitive: bool = false,

    /// Take ownership of `fd` on behalf of client index `client`. Buffers
    /// are acquired later, on first use.
    pub fn attachUnix(
        self: *Connection,
        fd: posix.fd_t,
        client: u32,
        peer_uid: u64,
    ) void {
        std.debug.assert(!self.open);
        self.* = .{
            .fd = fd,
            .generation = self.generation +% 1,
            .client = client,
            .peer_uid = peer_uid,
            .open = true,
        };
    }

    /// Take ownership of an authorized TLS connection. Buffers and the
    /// output chunk are acquired later, on first use.
    pub fn attachTls(self: *Connection, conn: *tls.ServerConn, client: u32) void {
        std.debug.assert(!self.open);
        self.* = .{
            .fd = conn.fd,
            .generation = self.generation +% 1,
            .client = client,
            .peer_bytes = conn.peer_bytes,
            .peer_len = conn.peer_len,
            .is_tls = true,
            .open = true,
            .tls = conn,
        };
    }

    /// Return the buffers and any output chunk to the pool, free the SSL
    /// object and return to the unused state. The caller closes the fd. The
    /// generation is kept.
    pub fn detach(self: *Connection, pool: *buffer_pool.BufferPool) void {
        std.debug.assert(self.open);
        if (self.tls_chunk.len != 0) {
            if (self.sensitive) std.crypto.secureZero(u8, self.tls_chunk);
            pool.release(self.tls_chunk);
            self.tls_chunk = &.{};
        }
        if (self.tls) |conn| {
            conn.destroy();
            self.tls = null;
        }
        std.crypto.secureZero(u8, self.read_buf[0..self.read_len]);
        if (self.read_buf.len != 0) self.releaseReadBuffer(pool);
        if (self.write_buf.len != 0) {
            if (self.sensitive) {
                std.crypto.secureZero(u8, self.write_buf[0..@as(usize, self.write_high_water)]);
            }
            self.releaseWriteBuffer(pool, true);
        }
        self.* = .{ .generation = self.generation };
    }

    fn hintForRelease(capacity: usize, high_water: u32) u8 {
        const held = buffer_pool.classFor(capacity);
        if (@as(usize, high_water) == capacity) {
            if (held + 1 < buffer_pool.CLASS_COUNT) return held + 1;
            return held;
        }
        const fits = buffer_pool.classFor(high_water);
        if (fits < held) return @max(fits, held - 1);
        return held;
    }

    fn releaseReadBuffer(self: *Connection, pool: *buffer_pool.BufferPool) void {
        // An empty read probe carries no traffic information.
        if (self.read_high_water != 0) {
            self.read_class_hint = hintForRelease(self.read_buf.len, self.read_high_water);
        }
        pool.release(self.read_buf);
        self.read_buf = &.{};
        self.read_len = 0;
    }

    fn releaseWriteBuffer(
        self: *Connection,
        pool: *buffer_pool.BufferPool,
        clear_sensitive: bool,
    ) void {
        self.write_class_hint = hintForRelease(self.write_buf.len, self.write_high_water);
        pool.release(self.write_buf);
        self.write_buf = &.{};
        self.write_start = 0;
        self.write_end = 0;
        if (clear_sensitive) self.sensitive = false;
    }

    /// Bytes queued and not yet written.
    pub fn pending(self: *const Connection) usize {
        return self.write_end - self.write_start;
    }

    /// Nothing left to send now or later.
    pub fn idle(self: *const Connection) bool {
        return self.pending() == 0 and self.deferred == 0 and self.tls_chunk.len == 0;
    }

    /// Release the logical write buffer once it holds no bytes. TLS callers
    /// use this after the output chunk drained.
    pub fn releaseWriteIfEmpty(self: *Connection, pool: *buffer_pool.BufferPool) void {
        if (self.pending() != 0 or self.write_buf.len == 0 or self.tls_chunk.len != 0) return;
        if (self.sensitive) {
            std.crypto.secureZero(u8, self.write_buf[0..@as(usize, self.write_high_water)]);
        }
        self.releaseWriteBuffer(pool, true);
    }

    fn reserved(self: *const Connection) usize {
        return self.deferred_bytes;
    }

    fn available(self: *const Connection) usize {
        return WRITE_BUF_LEN - self.pending() - self.reserved();
    }

    /// The next request may be dispatched: its response, maximal or
    /// deferred, is guaranteed to fit.
    pub fn canDispatch(self: *const Connection) bool {
        return self.available() >= protocol.MAX_WIRE_LEN;
    }

    fn acquireReadBuffer(self: *Connection, pool: *buffer_pool.BufferPool) error{OutOfMemory}!void {
        if (self.read_buf.len != 0) return;
        self.read_buf = try pool.acquire(self.read_class_hint);
        self.read_len = 0;
        self.read_high_water = 0;
    }

    fn acquireWriteBuffer(
        self: *Connection,
        pool: *buffer_pool.BufferPool,
    ) error{OutOfMemory}!void {
        if (self.write_buf.len != 0) return;
        self.write_buf = try pool.acquire(self.write_class_hint);
        self.write_start = 0;
        self.write_end = 0;
        self.write_high_water = 0;
    }

    fn noteReadHighWater(self: *Connection) void {
        if (self.read_len > @as(usize, self.read_high_water)) {
            self.read_high_water = @intCast(self.read_len);
        }
    }

    fn noteWriteHighWater(self: *Connection) void {
        if (self.write_end > @as(usize, self.write_high_water)) {
            self.write_high_water = @intCast(self.write_end);
        }
    }

    fn growReadBuffer(
        self: *Connection,
        pool: *buffer_pool.BufferPool,
        target: u8,
    ) error{OutOfMemory}!void {
        const old = self.read_buf;
        if (target <= buffer_pool.classFor(old.len)) return;
        const new_buf = try pool.acquire(target);
        @memcpy(new_buf[0..self.read_len], old[0..self.read_len]);
        std.crypto.secureZero(u8, old[0..@as(usize, self.read_high_water)]);
        self.read_class_hint = hintForRelease(old.len, self.read_high_water);
        pool.release(old);
        self.read_buf = new_buf;
        self.read_high_water = @intCast(self.read_len);
    }

    fn growWriteBuffer(
        self: *Connection,
        pool: *buffer_pool.BufferPool,
        target: u8,
    ) error{OutOfMemory}!void {
        const old = self.write_buf;
        if (target <= buffer_pool.classFor(old.len)) return;
        const new_buf = try pool.acquire(target);
        const n = self.pending();
        @memcpy(new_buf[0..n], old[self.write_start..self.write_end]);
        std.crypto.secureZero(u8, old[0..@as(usize, self.write_high_water)]);
        self.write_class_hint = hintForRelease(old.len, self.write_high_water);
        pool.release(old);
        self.write_buf = new_buf;
        self.write_start = 0;
        self.write_end = n;
        self.write_high_water = @intCast(n);
    }

    fn ensureWriteCapacity(
        self: *Connection,
        pool: *buffer_pool.BufferPool,
        needed: usize,
    ) error{OutOfMemory}!void {
        try self.acquireWriteBuffer(pool);
        if (self.write_buf.len - self.write_end >= needed) return;
        self.compactWrite();
        if (self.write_buf.len - self.write_end >= needed) return;
        try self.growWriteBuffer(pool, buffer_pool.classFor(self.pending() + needed));
        std.debug.assert(self.write_buf.len - self.write_end >= needed);
    }

    /// Queue one response frame.
    pub fn queueFrame(
        self: *Connection,
        pool: *buffer_pool.BufferPool,
        request_id: u32,
        tag: protocol.Tag,
        payload: []const u8,
    ) QueueError!void {
        if (payload.len > protocol.MAX_PAYLOAD_LEN) return error.PayloadTooLarge;
        const needed = protocol.HEADER_LEN + payload.len;
        if (needed > self.available()) return error.NoSpace;
        try self.ensureWriteCapacity(pool, needed);
        const out = self.write_buf[self.write_end..][0..needed];
        protocol.encodeHeader(out[0..protocol.HEADER_LEN], request_id, tag, payload.len);
        @memcpy(out[protocol.HEADER_LEN..], payload);
        self.write_end += needed;
        self.noteWriteHighWater();
    }

    /// Record an outstanding deferred reply and reserve its space. The
    /// caller checked `canDispatch`.
    pub fn beginDeferred(self: *Connection) void {
        self.beginDeferredSized(DEFERRED_REPLY_MAX);
    }

    /// Reserve `bytes` for one deferred reply (for example a backup path).
    pub fn beginDeferredSized(self: *Connection, bytes: usize) void {
        std.debug.assert(self.canDispatch());
        self.deferred += 1;
        self.deferred_bytes += bytes;
    }

    /// Release the reservation of one deferred reply, before queueing it.
    pub fn endDeferred(self: *Connection) void {
        self.endDeferredSized(DEFERRED_REPLY_MAX);
    }

    pub fn endDeferredSized(self: *Connection, bytes: usize) void {
        std.debug.assert(self.deferred > 0);
        std.debug.assert(self.deferred_bytes >= bytes);
        self.deferred -= 1;
        self.deferred_bytes -= bytes;
    }

    fn compactWrite(self: *Connection) void {
        const n = self.pending();
        if (self.write_start != 0) {
            std.mem.copyForwards(
                u8,
                self.write_buf[0..n],
                self.write_buf[self.write_start..self.write_end],
            );
        }
        self.write_start = 0;
        self.write_end = n;
    }

    /// One non-blocking read into the free end of the read buffer.
    pub fn fill(self: *Connection, pool: *buffer_pool.BufferPool) FillError!ReadResult {
        try self.acquireReadBuffer(pool);
        if (self.read_len == self.read_buf.len) {
            const held = buffer_pool.classFor(self.read_buf.len);
            const wire = try protocol.frameWireLen(self.input());
            const target = if (wire) |wire_len| target: {
                break :target buffer_pool.classFor(wire_len);
            } else target: {
                if (held + 1 >= buffer_pool.CLASS_COUNT) return error.ReadBufferFull;
                break :target held + 1;
            };
            if (target <= held) return error.ReadBufferFull;
            try self.growReadBuffer(pool, target);
        }
        if (self.tls) |conn| {
            const step = conn.read(self.read_buf[self.read_len..]) catch |err| switch (err) {
                error.PeerKeyUpdate => return error.PeerKeyUpdate,
                error.ReadFailed => return error.TlsReadFailed,
            };
            switch (step) {
                .data => |n| {
                    self.read_len += n;
                    self.noteReadHighWater();
                    return .progress;
                },
                .want_read => {
                    if (self.read_len == 0) self.releaseReadBuffer(pool);
                    return .again;
                },
                .want_write => {
                    if (self.read_len == 0) self.releaseReadBuffer(pool);
                    return .want_write;
                },
                .closed => {
                    if (self.read_len == 0) self.releaseReadBuffer(pool);
                    return .eof;
                },
            }
        }
        const n = posix.read(self.fd, self.read_buf[self.read_len..]) catch |err| switch (err) {
            error.WouldBlock => {
                if (self.read_len == 0) self.releaseReadBuffer(pool);
                return .again;
            },
            else => return err,
        };
        if (n == 0) {
            if (self.read_len == 0) self.releaseReadBuffer(pool);
            return .eof;
        }
        self.read_len += n;
        self.noteReadHighWater();
        return .progress;
    }

    /// Unparsed input bytes, from the start of the read buffer.
    pub fn input(self: *const Connection) []const u8 {
        return self.read_buf[0..self.read_len];
    }

    /// Drop the first `n` input bytes (frames already dispatched) and move
    /// the rest to the front.
    /// Requests can carry passwords; compaction must not leave copies behind.
    pub fn discardInput(self: *Connection, pool: *buffer_pool.BufferPool, n: usize) void {
        std.debug.assert(n <= self.read_len);
        if (n == 0) return;
        const old_read_len = self.read_len;
        const rest = old_read_len - n;
        if (rest > 0) {
            std.mem.copyForwards(u8, self.read_buf[0..rest], self.read_buf[n..old_read_len]);
        }
        std.crypto.secureZero(u8, self.read_buf[rest..old_read_len]);
        self.read_len = rest;
        if (rest == 0) self.releaseReadBuffer(pool);
    }

    /// Write queued bytes until the buffer is empty or the socket would
    /// block. SIGPIPE is suppressed; a closed peer returns an error.
    pub fn flush(self: *Connection, pool: *buffer_pool.BufferPool) FlushError!FlushResult {
        while (self.write_start < self.write_end) {
            const n = posix.send(
                self.fd,
                self.write_buf[self.write_start..self.write_end],
                posix.MSG.NOSIGNAL,
            ) catch |err| switch (err) {
                error.WouldBlock => return .again,
                else => return err,
            };
            self.write_start += n;
        }
        self.write_start = 0;
        self.write_end = 0;
        if (self.write_buf.len != 0) {
            if (self.sensitive) {
                std.crypto.secureZero(u8, self.write_buf[0..@as(usize, self.write_high_water)]);
            }
            self.releaseWriteBuffer(pool, true);
        }
        return .done;
    }
};

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;

fn socketPair() ![2]posix.fd_t {
    var fds: [2]posix.fd_t = undefined;
    const rc = std.c.socketpair(
        posix.AF.UNIX,
        posix.SOCK.STREAM | posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC,
        0,
        &fds,
    );
    if (rc != 0) return error.SocketPairFailed;
    return fds;
}

fn occurrences(haystack: []const u8, needle: []const u8) usize {
    var count: usize = 0;
    var start: usize = 0;
    while (std.mem.indexOfPos(u8, haystack, start, needle)) |pos| {
        count += 1;
        start = pos + 1;
    }
    return count;
}

fn retainedOccurrences(pool: *const buffer_pool.BufferPool, needle: []const u8) usize {
    var count: usize = 0;
    for (0..buffer_pool.CLASS_COUNT) |i| {
        const class: u8 = @intCast(i);
        for (pool.retained(class)) |buf| count += occurrences(buf, needle);
    }
    return count;
}

fn retainedBuffer(
    pool: *const buffer_pool.BufferPool,
    class: u8,
    ptr: [*]u8,
) ?[]const u8 {
    for (pool.retained(class)) |buf| {
        if (buf.ptr == ptr) return buf;
    }
    return null;
}

fn allZero(bytes: []const u8) bool {
    for (bytes) |b| {
        if (b != 0) return false;
    }
    return true;
}

fn drainPeer(fd: posix.fd_t) !void {
    var buf: [8192]u8 = undefined;
    while (true) {
        const n = posix.read(fd, &buf) catch |err| switch (err) {
            error.WouldBlock => return,
            else => return err,
        };
        if (n == 0) return;
    }
}

fn flushToPeer(c: *Connection, pool: *buffer_pool.BufferPool, peer: posix.fd_t) !void {
    while (true) {
        const result = try c.flush(pool);
        if (result == .done) return;
        try drainPeer(peer);
    }
}

fn testPool() buffer_pool.BufferPool {
    return buffer_pool.BufferPool.init(testing.allocator);
}

test "attach increments the generation; detach keeps it" {
    var pool = testPool();
    defer pool.deinit();
    var c = Connection{};
    c.attachUnix(-1, 0, 0);
    try testing.expectEqual(@as(u32, 1), c.generation);
    c.detach(&pool);
    try testing.expect(!c.open);
    c.attachUnix(-1, 0, 0);
    try testing.expectEqual(@as(u32, 2), c.generation);
    c.detach(&pool);
}

test "an attached idle connection holds no buffer" {
    var pool = testPool();
    defer pool.deinit();
    const fds = try socketPair();
    defer posix.close(fds[1]);
    var c = Connection{};
    c.attachUnix(fds[0], 0, 0);
    defer {
        posix.close(c.fd);
        c.detach(&pool);
    }

    try testing.expectEqual(@as(usize, 0), c.read_buf.len);
    try testing.expectEqual(@as(usize, 0), c.write_buf.len);
    try testing.expectEqual(@as(usize, 0), pool.outstanding_buffers);
    try testing.expectEqual(ReadResult.again, try c.fill(&pool));
    try testing.expectEqual(@as(usize, 0), c.read_buf.len);
    try testing.expectEqual(@as(usize, 0), pool.outstanding_buffers);

    var frame: [protocol.HEADER_LEN]u8 = undefined;
    protocol.encodeHeader(&frame, 1, .ok, 0);
    try testing.expectEqual(frame.len, try posix.write(fds[1], &frame));
    try testing.expectEqual(ReadResult.progress, try c.fill(&pool));
    const parsed = (try protocol.parseFrame(c.input())).?;
    c.discardInput(&pool, parsed.consumed);
    try testing.expectEqual(@as(usize, 0), c.read_buf.len);
    try testing.expectEqual(@as(usize, 0), pool.outstanding_buffers);
}

test "an empty read probe keeps the read class hint" {
    var pool = testPool();
    defer pool.deinit();
    const fds = try socketPair();
    defer posix.close(fds[1]);
    var c = Connection{};
    c.attachUnix(fds[0], 0, 0);
    defer {
        posix.close(c.fd);
        c.detach(&pool);
    }

    c.read_class_hint = 2;
    try testing.expectEqual(ReadResult.again, try c.fill(&pool));
    try testing.expectEqual(@as(usize, 0), c.read_buf.len);
    try testing.expectEqual(@as(u8, 2), c.read_class_hint);
}

test "a request and its reply acquire and release their buffers" {
    var pool = testPool();
    defer pool.deinit();
    const fds = try socketPair();
    defer posix.close(fds[1]);
    var c = Connection{};
    c.attachUnix(fds[0], 0, 0);
    defer {
        posix.close(c.fd);
        c.detach(&pool);
    }

    var frame: [protocol.HEADER_LEN + 3]u8 = undefined;
    protocol.encodeHeader(frame[0..protocol.HEADER_LEN], 1, .get_identity, 3);
    @memcpy(frame[protocol.HEADER_LEN..], "abc");
    try testing.expectEqual(frame.len, try posix.write(fds[1], &frame));
    try testing.expectEqual(ReadResult.progress, try c.fill(&pool));
    try testing.expectEqual(@as(usize, 1), pool.outstanding_buffers);

    const parsed = (try protocol.parseFrame(c.input())).?;
    c.discardInput(&pool, parsed.consumed);
    try testing.expectEqual(@as(usize, 0), c.read_buf.len);
    try c.queueFrame(&pool, 1, .ok, "reply");
    try testing.expectEqual(@as(usize, 1), pool.outstanding_buffers);
    try testing.expectEqual(FlushResult.done, try c.flush(&pool));
    try testing.expectEqual(@as(usize, 0), c.write_buf.len);
    try testing.expectEqual(@as(usize, 0), pool.outstanding_buffers);
}

test "the read hint keeps the class holding a batch" {
    var pool = testPool();
    defer pool.deinit();
    const fds = try socketPair();
    defer posix.close(fds[1]);
    var c = Connection{};
    c.attachUnix(fds[0], 0, 0);
    defer {
        posix.close(c.fd);
        c.detach(&pool);
    }

    const payload_len = 6000;
    const wire = try testing.allocator.alloc(u8, protocol.HEADER_LEN + payload_len);
    defer testing.allocator.free(wire);
    protocol.encodeHeader(wire[0..protocol.HEADER_LEN], 3, .ok, payload_len);
    @memset(wire[protocol.HEADER_LEN..], 'r');
    try testing.expectEqual(wire.len, try posix.write(fds[1], wire));
    while (c.read_len < wire.len) {
        try testing.expectEqual(ReadResult.progress, try c.fill(&pool));
    }
    const frame = (try protocol.parseFrame(c.input())).?;
    c.discardInput(&pool, frame.consumed);
    try testing.expectEqual(@as(u8, 1), c.read_class_hint);

    try testing.expectEqual(ReadResult.again, try c.fill(&pool));
    try testing.expectEqual(@as(u8, 1), c.read_class_hint);
}

test "canDispatch holds while a maximal frame fits beside reservations" {
    var pool = testPool();
    defer pool.deinit();
    var c = Connection{};
    c.attachUnix(-1, 0, 0);
    defer c.detach(&pool);

    try testing.expect(c.canDispatch());
    const big = try testing.allocator.alloc(u8, protocol.MAX_PAYLOAD_LEN);
    defer testing.allocator.free(big);
    @memset(big, 'x');

    try c.queueFrame(&pool, 1, .ok, big);
    try testing.expect(c.canDispatch());

    c.beginDeferred();
    try testing.expect(!c.canDispatch());
    try testing.expectError(error.NoSpace, c.queueFrame(&pool, 2, .ok, big));

    c.endDeferred();
    try c.queueFrame(&pool, 3, .bool_result, &[_]u8{1});
    try testing.expectEqual(protocol.MAX_WIRE_LEN + protocol.HEADER_LEN + 1, c.pending());
}

test "fill on a full largest read buffer answers ReadBufferFull" {
    var pool = testPool();
    defer pool.deinit();
    const fds = try socketPair();
    defer posix.close(fds[1]);
    var c = Connection{};
    c.attachUnix(fds[0], 0, 0);
    defer {
        posix.close(c.fd);
        c.detach(&pool);
    }

    const largest: u8 = buffer_pool.CLASS_COUNT - 1;
    c.read_buf = try pool.acquire(largest);
    c.read_len = c.read_buf.len;
    c.read_high_water = @intCast(c.read_len);
    std.mem.writeInt(u32, c.read_buf[0..4], protocol.MAX_FRAME_LEN, .little);
    try testing.expectError(error.ReadBufferFull, c.fill(&pool));
}

test "a frame split inside its header and payload completes across fills" {
    var pool = testPool();
    defer pool.deinit();
    const fds = try socketPair();
    defer posix.close(fds[1]);
    var c = Connection{};
    c.attachUnix(fds[0], 0, 0);
    defer {
        posix.close(c.fd);
        c.detach(&pool);
    }

    const payload = "abcdef";
    var frame: [protocol.HEADER_LEN + payload.len]u8 = undefined;
    protocol.encodeHeader(frame[0..protocol.HEADER_LEN], 9, .ok, payload.len);
    @memcpy(frame[protocol.HEADER_LEN..], payload);

    var n = try posix.write(fds[1], frame[0..3]);
    try testing.expectEqual(@as(usize, 3), n);
    try testing.expectEqual(ReadResult.progress, try c.fill(&pool));
    try testing.expect((try protocol.parseFrame(c.input())) == null);
    n = try posix.write(fds[1], frame[3..]);
    try testing.expectEqual(frame.len - 3, n);
    try testing.expectEqual(ReadResult.progress, try c.fill(&pool));
    const first = (try protocol.parseFrame(c.input())).?;
    try testing.expectEqualSlices(u8, payload, first.payload);
    c.discardInput(&pool, first.consumed);

    n = try posix.write(fds[1], frame[0 .. protocol.HEADER_LEN + 2]);
    try testing.expectEqual(protocol.HEADER_LEN + 2, n);
    try testing.expectEqual(ReadResult.progress, try c.fill(&pool));
    try testing.expect((try protocol.parseFrame(c.input())) == null);
    n = try posix.write(fds[1], frame[protocol.HEADER_LEN + 2 ..]);
    try testing.expectEqual(payload.len - 2, n);
    try testing.expectEqual(ReadResult.progress, try c.fill(&pool));
    const second = (try protocol.parseFrame(c.input())).?;
    try testing.expectEqual(@as(u32, 9), second.request_id);
    try testing.expectEqualSlices(u8, payload, second.payload);
}

test "a maximal frame arriving in 4 KiB writes grows and parses intact" {
    var pool = testPool();
    defer pool.deinit();
    const fds = try socketPair();
    defer posix.close(fds[1]);
    var c = Connection{};
    c.attachUnix(fds[0], 0, 0);
    defer {
        posix.close(c.fd);
        c.detach(&pool);
    }

    const wire = try testing.allocator.alloc(u8, protocol.MAX_WIRE_LEN);
    defer testing.allocator.free(wire);
    protocol.encodeHeader(
        wire[0..protocol.HEADER_LEN],
        42,
        .get_identity,
        protocol.MAX_PAYLOAD_LEN,
    );
    for (wire[protocol.HEADER_LEN..], 0..) |*b, i| b.* = @truncate(i *% 31);

    var pos: usize = 0;
    while (pos < wire.len) {
        const end = @min(pos + 4096, wire.len);
        try testing.expectEqual(end - pos, try posix.write(fds[1], wire[pos..end]));
        while (c.read_len < end) {
            try testing.expectEqual(ReadResult.progress, try c.fill(&pool));
        }
        if (pos == 0) try testing.expectEqual(buffer_pool.CLASS_SIZES[0], c.read_buf.len);
        pos = end;
    }

    try testing.expectEqual(READ_BUF_LEN, c.read_buf.len);
    const frame = (try protocol.parseFrame(c.input())).?;
    try testing.expectEqual(@as(u32, 42), frame.request_id);
    try testing.expectEqualSlices(u8, wire[protocol.HEADER_LEN..], frame.payload);
    c.discardInput(&pool, frame.consumed);
    try testing.expectEqual(@as(usize, 0), pool.outstanding_buffers);
}

test "queueFrame rejects a payload above MAX_PAYLOAD_LEN" {
    var pool = testPool();
    defer pool.deinit();
    var c = Connection{};
    c.attachUnix(-1, 0, 0);
    defer c.detach(&pool);
    const big = try testing.allocator.alloc(u8, protocol.MAX_PAYLOAD_LEN + 1);
    defer testing.allocator.free(big);
    try testing.expectError(error.PayloadTooLarge, c.queueFrame(&pool, 1, .ok, big));
    try testing.expectEqual(@as(usize, 0), pool.outstanding_buffers);
}

test "a maximal reply grows the write buffer and flush releases it" {
    var pool = testPool();
    defer pool.deinit();
    const fds = try socketPair();
    defer posix.close(fds[1]);
    var c = Connection{};
    c.attachUnix(fds[0], 0, 0);
    defer {
        posix.close(c.fd);
        c.detach(&pool);
    }

    const payload = try testing.allocator.alloc(u8, protocol.MAX_PAYLOAD_LEN);
    defer testing.allocator.free(payload);
    @memset(payload, 'm');
    try c.queueFrame(&pool, 7, .ok, payload);
    try testing.expectEqual(READ_BUF_LEN, c.write_buf.len);

    try flushToPeer(&c, &pool, fds[1]);
    try testing.expectEqual(@as(usize, 0), c.write_buf.len);
    try testing.expectEqual(@as(usize, 0), pool.outstanding_buffers);
}

test "flush writes everything a peer reads; partial writes advance" {
    var pool = testPool();
    defer pool.deinit();
    const fds = try socketPair();
    defer posix.close(fds[1]);

    var c = Connection{};
    c.attachUnix(fds[0], 0, 0);
    defer {
        posix.close(c.fd);
        c.detach(&pool);
    }

    const chunk = try testing.allocator.alloc(u8, protocol.MAX_PAYLOAD_LEN);
    defer testing.allocator.free(chunk);
    for (chunk, 0..) |*b, i| b.* = @truncate(i);

    try c.queueFrame(&pool, 11, .ok, chunk);
    try c.queueFrame(&pool, 12, .ok, chunk);
    const total = c.pending();
    try testing.expectEqual(WRITE_BUF_LEN, c.write_buf.len);

    try testing.expectEqual(FlushResult.again, try c.flush(&pool));
    try testing.expect(c.pending() > 0 and c.pending() < total);

    var got = std.ArrayList(u8).empty;
    defer got.deinit(testing.allocator);
    var rbuf: [8192]u8 = undefined;
    while (got.items.len < total) {
        const n = posix.read(fds[1], &rbuf) catch |err| switch (err) {
            error.WouldBlock => {
                try testing.expect(c.pending() > 0);
                _ = try c.flush(&pool);
                continue;
            },
            else => return err,
        };
        try got.appendSlice(testing.allocator, rbuf[0..n]);
    }
    try testing.expectEqual(@as(usize, 0), c.pending());
    try testing.expectEqual(total, got.items.len);

    const first = (try protocol.parseFrame(got.items)).?;
    try testing.expectEqual(@as(u32, 11), first.request_id);
    try testing.expectEqualSlices(u8, chunk, first.payload);
    const second = (try protocol.parseFrame(got.items[first.consumed..])).?;
    try testing.expectEqual(@as(u32, 12), second.request_id);
    try testing.expectEqualSlices(u8, chunk, second.payload);
}

test "the write class hint falls at most one class per release" {
    var pool = testPool();
    defer pool.deinit();
    const fds = try socketPair();
    defer posix.close(fds[1]);
    var c = Connection{};
    c.attachUnix(fds[0], 0, 0);
    defer {
        posix.close(c.fd);
        c.detach(&pool);
    }

    c.write_class_hint = 4;
    try c.queueFrame(&pool, 1, .ok, "x");
    try testing.expectEqual(buffer_pool.CLASS_SIZES[4], c.write_buf.len);
    try testing.expectEqual(FlushResult.done, try c.flush(&pool));
    try testing.expectEqual(@as(u8, 3), c.write_class_hint);

    try c.queueFrame(&pool, 2, .ok, "x");
    try testing.expectEqual(buffer_pool.CLASS_SIZES[3], c.write_buf.len);
    try testing.expectEqual(FlushResult.done, try c.flush(&pool));
    try testing.expectEqual(@as(u8, 2), c.write_class_hint);
}

test "fill reads available bytes, reports again and eof; discardInput compacts" {
    var pool = testPool();
    defer pool.deinit();
    const fds = try socketPair();

    var c = Connection{};
    c.attachUnix(fds[0], 0, 0);
    defer {
        posix.close(c.fd);
        c.detach(&pool);
    }

    try testing.expectEqual(ReadResult.again, try c.fill(&pool));
    _ = try posix.write(fds[1], "abcdef");
    try testing.expectEqual(ReadResult.progress, try c.fill(&pool));
    try testing.expectEqualStrings("abcdef", c.input());

    c.discardInput(&pool, 2);
    try testing.expectEqualStrings("cdef", c.input());

    posix.close(fds[1]);
    try testing.expectEqual(ReadResult.eof, try c.fill(&pool));
}

test "discardInput wipes consumed and vacated frame bytes" {
    var pool = testPool();
    defer pool.deinit();
    const first_payload = "first-frame-padding-0123456789abcdef0123456789abcdef0123456789";
    const marker = "password-marker-6f3c";
    const first_len = protocol.HEADER_LEN + first_payload.len;
    const second_len = protocol.HEADER_LEN + marker.len;
    var wire: [first_len + second_len]u8 = undefined;
    protocol.encodeHeader(wire[0..protocol.HEADER_LEN], 1, .ok, first_payload.len);
    @memcpy(wire[protocol.HEADER_LEN..][0..first_payload.len], first_payload);
    protocol.encodeHeader(wire[first_len..][0..protocol.HEADER_LEN], 2, .ok, marker.len);
    @memcpy(wire[first_len + protocol.HEADER_LEN ..][0..marker.len], marker);

    const fds = try socketPair();
    defer posix.close(fds[1]);
    var c = Connection{};
    c.attachUnix(fds[0], 0, 0);
    defer {
        posix.close(c.fd);
        c.detach(&pool);
    }

    const written = try posix.write(fds[1], &wire);
    try testing.expectEqual(wire.len, written);
    try testing.expectEqual(ReadResult.progress, try c.fill(&pool));
    try testing.expectEqual(wire.len, c.read_len);

    c.discardInput(&pool, first_len);
    try testing.expectEqualSlices(u8, wire[first_len..], c.input());
    try testing.expectEqual(@as(usize, 1), occurrences(c.read_buf, marker));

    c.discardInput(&pool, c.read_len);
    try testing.expectEqual(@as(usize, 0), c.read_len);
    try testing.expectEqual(@as(usize, 0), c.read_buf.len);
    try testing.expectEqual(@as(usize, 0), retainedOccurrences(&pool, marker));
}

test "detach wipes unconsumed input and sensitive replies" {
    var pool = testPool();
    defer pool.deinit();
    const marker = "reply-marker-91ad";

    {
        const fds = try socketPair();
        defer posix.close(fds[1]);
        var c = Connection{};
        c.attachUnix(fds[0], 0, 0);

        var frame: [protocol.HEADER_LEN + marker.len]u8 = undefined;
        protocol.encodeHeader(frame[0..protocol.HEADER_LEN], 1, .ok, marker.len);
        @memcpy(frame[protocol.HEADER_LEN..], marker);
        const written = try posix.write(fds[1], &frame);
        try testing.expectEqual(frame.len, written);
        try testing.expectEqual(ReadResult.progress, try c.fill(&pool));
        try testing.expect(std.mem.indexOf(u8, c.input(), marker) != null);

        posix.close(c.fd);
        const generation = c.generation;
        c.detach(&pool);
        try testing.expect(!c.open);
        try testing.expectEqual(generation, c.generation);
        try testing.expectEqual(@as(usize, 0), retainedOccurrences(&pool, marker));
    }

    {
        var c = Connection{};
        c.attachUnix(-1, 0, 0);
        try c.queueFrame(&pool, 1, .ok, marker);
        c.sensitive = true;

        const generation = c.generation;
        const write_ptr = c.write_buf.ptr;
        const high_water = c.write_high_water;
        c.detach(&pool);
        try testing.expect(!c.open);
        try testing.expectEqual(generation, c.generation);
        try testing.expectEqual(@as(usize, 0), retainedOccurrences(&pool, marker));
        const retained = retainedBuffer(&pool, 0, write_ptr).?;
        try testing.expect(allZero(retained[0..high_water]));
    }
}

test "growth returns OutOfMemory without changing the held buffer" {
    var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 1 });
    var pool = buffer_pool.BufferPool.init(failing.allocator());
    defer pool.deinit();
    var c = Connection{};
    c.attachUnix(-1, 0, 0);
    defer c.detach(&pool);

    c.read_buf = try pool.acquire(0);
    c.read_len = c.read_buf.len;
    c.read_high_water = @intCast(c.read_len);
    std.mem.writeInt(u32, c.read_buf[0..4], protocol.MAX_FRAME_LEN, .little);
    const before_ptr = c.read_buf.ptr;
    const before_len = c.read_buf.len;

    try testing.expectError(error.OutOfMemory, c.fill(&pool));
    try testing.expect(before_ptr == c.read_buf.ptr);
    try testing.expectEqual(before_len, c.read_buf.len);
    try testing.expectEqual(before_len, c.read_len);
    try testing.expectEqual(@as(usize, 1), pool.outstanding_buffers);
}

test "buffers released by growth are zero in the pool" {
    var pool = testPool();
    defer pool.deinit();
    const fds = try socketPair();
    defer posix.close(fds[1]);
    var c = Connection{};
    c.attachUnix(fds[0], 0, 0);
    defer {
        posix.close(c.fd);
        c.detach(&pool);
    }

    const payload_len = 6000;
    const wire_len = protocol.HEADER_LEN + payload_len;
    const wire = try testing.allocator.alloc(u8, wire_len);
    defer testing.allocator.free(wire);
    protocol.encodeHeader(wire[0..protocol.HEADER_LEN], 5, .set_password, payload_len);
    @memset(wire[protocol.HEADER_LEN..], 'p');

    try testing.expectEqual(@as(usize, 4096), try posix.write(fds[1], wire[0..4096]));
    try testing.expectEqual(ReadResult.progress, try c.fill(&pool));
    const old_read = c.read_buf.ptr;
    try testing.expectEqual(@as(usize, 4096), c.read_buf.len);
    try testing.expectEqual(wire_len - 4096, try posix.write(fds[1], wire[4096..]));
    try testing.expectEqual(ReadResult.progress, try c.fill(&pool));

    const retained_read = retainedBuffer(&pool, 0, old_read).?;
    try testing.expect(allZero(retained_read));

    try c.queueFrame(&pool, 1, .ok, "secret-marker");
    c.sensitive = true;
    const old_write = c.write_buf.ptr;
    const large_payload = try testing.allocator.alloc(u8, payload_len);
    defer testing.allocator.free(large_payload);
    @memset(large_payload, 'x');
    try c.queueFrame(&pool, 2, .ok, large_payload);
    try testing.expect(c.sensitive);

    const retained_write = retainedBuffer(&pool, 0, old_write).?;
    try testing.expect(allZero(retained_write));
}

test "a closed peer makes flush fail instead of raising SIGPIPE" {
    var pool = testPool();
    defer pool.deinit();
    const fds = try socketPair();
    posix.close(fds[1]);

    var c = Connection{};
    c.attachUnix(fds[0], 0, 0);
    defer {
        posix.close(c.fd);
        c.detach(&pool);
    }
    try c.queueFrame(&pool, 1, .ok, "x");
    try testing.expectError(error.BrokenPipe, c.flush(&pool));
}
