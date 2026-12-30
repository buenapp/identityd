//! # Wire Protocol
//!
//! Binary request-response protocol for identityd. Every message is one
//! frame; the client picks a `request_id` and the server echoes it in the
//! response, so a connection may have several requests in flight.
//!
//! ## Frame layout
//!
//! ```
//! +----------+-----------------+-----+---------+
//! | len (4B) | request_id (4B) | tag | payload |
//! +----------+-----------------+-----+---------+
//! ```
//!
//! `len` (u32 LE) counts request_id + tag + payload, not itself: at least
//! `MIN_FRAME_LEN` (5) and at most `MAX_FRAME_LEN`. `request_id` is u32 LE;
//! 0 is a valid id. A frame outside those bounds is a framing error and the
//! server closes the connection.
//!
//! Responses for one connection can arrive out of request order once some
//! of them are completed asynchronously; clients match them by `request_id`.
//!
//! ## Field encoding
//!
//! Fields use a simple length-prefixed format:
//! - Strings/bytes: 2B LE length + data
//! - u64: 8 bytes LE
//! - u8: 1 byte
//! - bool: 1 byte (0x00 = false, 0x01 = true)
//! - Optional string: 1B present flag + (if present: 2B LE length + data)
//!
//! ## Request tags (client to server)
//!
//! Identity operations:   0x01 to 0x08
//! Group operations:      0x10 to 0x15
//! Edge operations:       0x20 to 0x25
//! Graph queries:         0x30 to 0x31
//! Credential operations: 0x40 to 0x45
//! Backup: 0x50
//! Audit query: 0x51
//!
//! ## Response tags (server to client)
//!
//! 0x80: OK (empty or payload follows)
//! 0x81: Error (1B error code + string message)
//! 0x82: Bool result
//! 0x83: Single identity document
//! 0x84: Single group document
//! 0x85: List of IDs
//! 0x86: Edge data
//! 0x87: SCRAM credential
//! 0x88: Audit page result

const std = @import("std");

// ============================================================================
// Tags
// ============================================================================

pub const Tag = enum(u8) {
    // Identity
    create_identity = 0x01,
    get_identity = 0x02,
    update_identity = 0x03,
    delete_identity = 0x04,
    list_identities = 0x05,
    lookup_by_email = 0x06,
    lookup_by_handle = 0x07,
    set_handle = 0x08,

    // Group
    create_group = 0x10,
    get_group = 0x11,
    update_group = 0x12,
    delete_group = 0x13,
    list_groups = 0x14,
    lookup_by_name = 0x15,

    // Edge
    add_edge = 0x20,
    remove_edge = 0x21,
    has_edge = 0x22,
    get_edge = 0x23,
    list_edges_from = 0x24,
    list_edges_to = 0x25,

    // Graph queries
    has_path = 0x30,
    reachable = 0x31,

    // Credentials
    set_password = 0x40,
    verify_password = 0x41,
    set_totp = 0x42,
    verify_totp = 0x43,
    remove_credential = 0x44,
    get_scram_credential = 0x45,

    // Backup and audit
    backup = 0x50,
    audit_query = 0x51,
    audit_expunge = 0x52,

    // Responses
    ok = 0x80,
    err = 0x81,
    bool_result = 0x82,
    identity_result = 0x83,
    group_result = 0x84,
    id_list_result = 0x85,
    edge_data_result = 0x86,
    scram_credential_result = 0x87,
    audit_page_result = 0x88,

    _,
};

pub const MAX_PASSWORD_LEN = 1024;
pub const SCRAM_CREDENTIAL_LEN = 100;
pub const TOTP_SECRET_LEN = 20;
pub const TOTP_CODE_LEN = 6;

pub const CredentialKind = enum(u8) {
    all = 0,
    password = 1,
    totp = 2,
    webauthn = 3,
};

pub const ErrorCode = enum(u8) {
    unknown = 0,
    not_found = 1,
    already_exists = 2,
    invalid_request = 3,
    internal = 4,
    key_too_long = 5,
    /// A bounded server queue (writer or crypto) is full; retry later.
    busy = 6,
    /// The entity has more edges than `[database] delete_edges_max`;
    /// remove its edges first.
    has_edges = 7,
    /// A backup was cancelled before publication; nothing was published.
    canceled = 8,
};

// ============================================================================
// Framing
// ============================================================================

/// Size of the `len` prefix.
pub const LEN_PREFIX = 4;
/// `len` prefix + request_id + tag.
pub const HEADER_LEN = LEN_PREFIX + 5;
/// Smallest valid `len`: request_id + tag.
pub const MIN_FRAME_LEN = 5;
/// Largest valid `len`.
pub const MAX_FRAME_LEN = 64 * 1024;
/// Largest payload a frame can carry.
pub const MAX_PAYLOAD_LEN = MAX_FRAME_LEN - MIN_FRAME_LEN;
/// Largest frame on the wire, including the `len` prefix.
pub const MAX_WIRE_LEN = LEN_PREFIX + MAX_FRAME_LEN;

pub const FrameError = error{ FrameTooShort, FrameTooLarge };

comptime {
    std.debug.assert(HEADER_LEN == LEN_PREFIX + MIN_FRAME_LEN);
    std.debug.assert(MAX_WIRE_LEN == LEN_PREFIX + MAX_FRAME_LEN);
    std.debug.assert(MAX_PAYLOAD_LEN + MIN_FRAME_LEN == MAX_FRAME_LEN);
}

/// One frame parsed from a byte buffer. `payload` borrows from that buffer.
pub const ParsedFrame = struct {
    request_id: u32,
    tag: Tag,
    payload: []const u8,
    /// Bytes of the buffer this frame occupies, `len` prefix included.
    consumed: usize,
};

/// Total wire length of the frame starting at `buf` once its length prefix
/// is present, or null before then. The length is validated immediately.
pub fn frameWireLen(buf: []const u8) FrameError!?usize {
    if (buf.len < LEN_PREFIX) return null;
    const len = std.mem.readInt(u32, buf[0..LEN_PREFIX], .little);
    if (len < MIN_FRAME_LEN) return error.FrameTooShort;
    if (len > MAX_FRAME_LEN) return error.FrameTooLarge;
    return LEN_PREFIX + @as(usize, len);
}

/// Parse the frame at the start of `buf`. Returns null when `buf` does not
/// hold a complete frame yet. A `len` outside MIN_FRAME_LEN..MAX_FRAME_LEN is
/// reported as soon as the prefix is available.
pub fn parseFrame(buf: []const u8) FrameError!?ParsedFrame {
    const total = (try frameWireLen(buf)) orelse return null;
    if (buf.len < total) return null;
    return .{
        .request_id = std.mem.readInt(u32, buf[LEN_PREFIX..][0..4], .little),
        .tag = @enumFromInt(buf[LEN_PREFIX + 4]),
        .payload = buf[HEADER_LEN..total],
        .consumed = total,
    };
}

/// Encode the header of a frame carrying `payload_len` payload bytes.
/// Asserts `payload_len <= MAX_PAYLOAD_LEN`.
pub fn encodeHeader(out: *[HEADER_LEN]u8, request_id: u32, tag: Tag, payload_len: usize) void {
    std.debug.assert(payload_len <= MAX_PAYLOAD_LEN);
    const len: u32 = @intCast(MIN_FRAME_LEN + payload_len);
    std.mem.writeInt(u32, out[0..LEN_PREFIX], len, .little);
    std.mem.writeInt(u32, out[LEN_PREFIX..][0..4], request_id, .little);
    out[LEN_PREFIX + 4] = @intFromEnum(tag);
}

/// A frame read with `readFrameFd` or `readFrame`; owns its buffer.
pub const Frame = struct {
    request_id: u32,
    tag: Tag,
    payload: []const u8,
    raw: []u8, // request_id + tag + payload

    pub fn deinit(self: *Frame, allocator: std.mem.Allocator) void {
        allocator.free(self.raw);
    }
};

/// Read one complete frame from a blocking socket. Returns null on
/// end-of-stream before or inside a frame. Caller owns the frame.
pub fn readFrameFd(allocator: std.mem.Allocator, fd: std.posix.fd_t) !?Frame {
    var prefix: [LEN_PREFIX]u8 = undefined;
    if (!try readExact(fd, &prefix)) return null;
    const raw = try allocBody(allocator, &prefix);
    errdefer allocator.free(raw);
    if (!try readExact(fd, raw)) {
        allocator.free(raw);
        return null;
    }
    return frameFromBody(raw);
}

/// Write one frame to a blocking socket. SIGPIPE is suppressed; a closed
/// peer is reported as `error.BrokenPipe`.
pub fn writeFrameFd(fd: std.posix.fd_t, request_id: u32, tag: Tag, payload: []const u8) !void {
    if (payload.len > MAX_PAYLOAD_LEN) return error.FrameTooLarge;
    var header: [HEADER_LEN]u8 = undefined;
    encodeHeader(&header, request_id, tag, payload.len);
    try sendAll(fd, &header);
    try sendAll(fd, payload);
}

fn allocBody(allocator: std.mem.Allocator, prefix: *const [LEN_PREFIX]u8) ![]u8 {
    const len = std.mem.readInt(u32, prefix, .little);
    if (len < MIN_FRAME_LEN) return error.FrameTooShort;
    if (len > MAX_FRAME_LEN) return error.FrameTooLarge;
    return allocator.alloc(u8, len);
}

fn frameFromBody(raw: []u8) Frame {
    return .{
        .request_id = std.mem.readInt(u32, raw[0..4], .little),
        .tag = @enumFromInt(raw[4]),
        .payload = raw[5..],
        .raw = raw,
    };
}

/// Fill `buf` completely. Returns false on end-of-stream.
fn readExact(fd: std.posix.fd_t, buf: []u8) !bool {
    var total: usize = 0;
    while (total < buf.len) {
        const n = try std.posix.read(fd, buf[total..]);
        if (n == 0) return false;
        total += n;
    }
    return true;
}

fn sendAll(fd: std.posix.fd_t, data: []const u8) !void {
    var total: usize = 0;
    while (total < data.len) {
        total += try std.posix.send(fd, data[total..], std.posix.MSG.NOSIGNAL);
    }
}

// ============================================================================
// Field encoder
// ============================================================================

pub const FieldEncoder = struct {
    pub const WriteError = std.mem.Allocator.Error || error{StringTooLong};

    buf: std.ArrayList(u8),
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) FieldEncoder {
        return .{ .buf = .empty, .allocator = allocator };
    }

    pub fn deinit(self: *FieldEncoder) void {
        self.buf.deinit(self.allocator);
    }

    pub fn toOwnedSlice(self: *FieldEncoder) ![]u8 {
        return self.buf.toOwnedSlice(self.allocator);
    }

    pub fn writeStr(self: *FieldEncoder, s: []const u8) WriteError!void {
        const len = std.math.cast(u16, s.len) orelse return error.StringTooLong;
        var len_buf: [2]u8 = undefined;
        std.mem.writeInt(u16, &len_buf, len, .little);
        try self.buf.appendSlice(self.allocator, &len_buf);
        try self.buf.appendSlice(self.allocator, s);
    }

    pub fn writeOptionalStr(self: *FieldEncoder, s: ?[]const u8) WriteError!void {
        if (s) |str| {
            try self.buf.append(self.allocator, 1);
            try self.writeStr(str);
        } else {
            try self.buf.append(self.allocator, 0);
        }
    }

    pub fn writeU64(self: *FieldEncoder, val: u64) WriteError!void {
        var buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &buf, val, .little);
        try self.buf.appendSlice(self.allocator, &buf);
    }

    pub fn writeU8(self: *FieldEncoder, val: u8) WriteError!void {
        try self.buf.append(self.allocator, val);
    }

    pub fn writeU16(self: *FieldEncoder, val: u16) WriteError!void {
        var buf: [2]u8 = undefined;
        std.mem.writeInt(u16, &buf, val, .little);
        try self.buf.appendSlice(self.allocator, &buf);
    }

    pub fn writeBool(self: *FieldEncoder, val: bool) WriteError!void {
        try self.buf.append(self.allocator, if (val) @as(u8, 1) else @as(u8, 0));
    }
};

/// Encodes fields into a caller's buffer, for example the free end of a
/// connection's write buffer; allocates nothing.
pub const FixedEncoder = struct {
    buf: []u8,
    len: usize = 0,

    pub const Error = error{
        /// The fields do not fit `buf`.
        NoSpace,
        /// A string longer than its u16 length prefix.
        StringTooLong,
    };

    pub fn init(buf: []u8) FixedEncoder {
        return .{ .buf = buf };
    }

    pub fn written(self: *const FixedEncoder) []const u8 {
        return self.buf[0..self.len];
    }

    fn reserve(self: *FixedEncoder, n: usize) Error![]u8 {
        std.debug.assert(self.len <= self.buf.len);
        if (n > self.buf.len - self.len) return error.NoSpace;
        const out = self.buf[self.len..][0..n];
        self.len += n;
        return out;
    }

    pub fn writeStr(self: *FixedEncoder, s: []const u8) Error!void {
        const len = std.math.cast(u16, s.len) orelse return error.StringTooLong;
        const out = try self.reserve(2 + s.len);
        std.mem.writeInt(u16, out[0..2], len, .little);
        @memcpy(out[2..], s);
    }

    pub fn writeOptionalStr(self: *FixedEncoder, s: ?[]const u8) Error!void {
        if (s) |str| {
            try self.writeU8(1);
            try self.writeStr(str);
        } else {
            try self.writeU8(0);
        }
    }

    pub fn writeU8(self: *FixedEncoder, val: u8) Error!void {
        (try self.reserve(1))[0] = val;
    }

    pub fn writeU16(self: *FixedEncoder, val: u16) Error!void {
        std.mem.writeInt(u16, (try self.reserve(2))[0..2], val, .little);
    }

    pub fn writeU32(self: *FixedEncoder, val: u32) Error!void {
        std.mem.writeInt(u32, (try self.reserve(4))[0..4], val, .little);
    }

    pub fn writeRaw(self: *FixedEncoder, bytes: []const u8) Error!void {
        @memcpy(try self.reserve(bytes.len), bytes);
    }

    pub fn writeU64(self: *FixedEncoder, val: u64) Error!void {
        std.mem.writeInt(u64, (try self.reserve(8))[0..8], val, .little);
    }

    pub fn writeBool(self: *FixedEncoder, val: bool) Error!void {
        try self.writeU8(@intFromBool(val));
    }

    /// An id list result: a u16 count and one string per id.
    pub fn writeIdList(self: *FixedEncoder, ids: []const []const u8) Error!void {
        try self.writeU16(std.math.cast(u16, ids.len) orelse return error.NoSpace);
        for (ids) |id| try self.writeStr(id);
    }
};

// ============================================================================
// Field decoder
// ============================================================================

pub const FieldDecoder = struct {
    data: []const u8,
    pos: usize,

    pub fn init(data: []const u8) FieldDecoder {
        return .{ .data = data, .pos = 0 };
    }

    pub fn readStr(self: *FieldDecoder) ![]const u8 {
        if (self.pos + 2 > self.data.len) return error.UnexpectedEof;
        const len = std.mem.readInt(u16, self.data[self.pos..][0..2], .little);
        self.pos += 2;
        if (self.pos + len > self.data.len) return error.UnexpectedEof;
        const s = self.data[self.pos..][0..len];
        self.pos += len;
        return s;
    }

    pub fn readOptionalStr(self: *FieldDecoder) !?[]const u8 {
        if (self.pos >= self.data.len) return error.UnexpectedEof;
        const present = self.data[self.pos];
        self.pos += 1;
        switch (present) {
            0 => return null,
            1 => return try self.readStr(),
            else => return error.InvalidOptionalFlag,
        }
    }

    pub fn readU64(self: *FieldDecoder) !u64 {
        if (self.pos + 8 > self.data.len) return error.UnexpectedEof;
        const val = std.mem.readInt(u64, self.data[self.pos..][0..8], .little);
        self.pos += 8;
        return val;
    }

    pub fn readU16(self: *FieldDecoder) error{UnexpectedEof}!u16 {
        if (self.pos + 2 > self.data.len) return error.UnexpectedEof;
        const val = std.mem.readInt(u16, self.data[self.pos..][0..2], .little);
        self.pos += 2;
        return val;
    }

    pub fn readU32(self: *FieldDecoder) error{UnexpectedEof}!u32 {
        if (self.pos + 4 > self.data.len) return error.UnexpectedEof;
        const val = std.mem.readInt(u32, self.data[self.pos..][0..4], .little);
        self.pos += 4;
        return val;
    }

    pub fn readU8(self: *FieldDecoder) !u8 {
        if (self.pos >= self.data.len) return error.UnexpectedEof;
        const val = self.data[self.pos];
        self.pos += 1;
        return val;
    }

    pub fn readBool(self: *FieldDecoder) !bool {
        return (try self.readU8()) != 0;
    }

    pub fn remaining(self: *const FieldDecoder) []const u8 {
        return self.data[self.pos..];
    }
};

// ============================================================================
// Response builders
// ============================================================================

/// Build an error response.
pub fn buildError(allocator: std.mem.Allocator, code: ErrorCode, msg: []const u8) ![]u8 {
    var enc = FieldEncoder.init(allocator);
    defer enc.deinit();
    try enc.writeU8(@intFromEnum(code));
    try enc.writeStr(msg);
    return try enc.toOwnedSlice();
}

/// Build a bool result.
pub fn buildBoolResult(allocator: std.mem.Allocator, val: bool) ![]u8 {
    var enc = FieldEncoder.init(allocator);
    defer enc.deinit();
    try enc.writeBool(val);
    return try enc.toOwnedSlice();
}

/// Build an ID list result from an iterator.
pub fn buildIdList(
    allocator: std.mem.Allocator,
    ids: []const []const u8,
) (FieldEncoder.WriteError || error{TooManyIds})![]u8 {
    var enc = FieldEncoder.init(allocator);
    defer enc.deinit();
    const count = std.math.cast(u16, ids.len) orelse return error.TooManyIds;
    var count_buf: [2]u8 = undefined;
    std.mem.writeInt(u16, &count_buf, count, .little);
    try enc.buf.appendSlice(allocator, &count_buf);
    for (ids) |id| {
        try enc.writeStr(id);
    }
    return try enc.toOwnedSlice();
}

// ============================================================================
// Audit query and page result
// ============================================================================

/// Named per-request design limits, enforced by the server.
pub const AUDIT_PAGE_RECORDS_MAX: usize = 16;
pub const AUDIT_PAGE_BYTES_MAX: usize = 32 * 1024;
pub const AUDIT_SCAN_DECODED_MAX: usize = 16;
pub const AUDIT_FILTER_PROBES_MAX: usize = 16;
pub const AUDIT_BLOCK_STATES_MAX: usize = 256;
/// Closed blocks skipped without filter/state (removed by cleanup) per page.
pub const AUDIT_BLOCK_SKIPS_MAX: usize = 256;
pub const AUDIT_RECORD_VALUE_MAX: usize = 4096;
pub const AUDIT_STATUS_RANGES_MAX: usize = 64;
pub const AUDIT_LOG_ID_BYTES: usize = 16;

/// Fixed header before page items or status fields: u16 item count, cursor
/// (u64, u64, u16, u8), u8 more, and four u64 counters.
pub const AUDIT_PAGE_HEADER_BYTES: usize = 54;

comptime {
    std.debug.assert(AUDIT_PAGE_RECORDS_MAX == AUDIT_SCAN_DECODED_MAX);
    std.debug.assert(AUDIT_PAGE_RECORDS_MAX > 0);
    std.debug.assert(AUDIT_PAGE_RECORDS_MAX <= AUDIT_FILTER_PROBES_MAX);
    std.debug.assert(AUDIT_FILTER_PROBES_MAX <= AUDIT_BLOCK_STATES_MAX);
    std.debug.assert(AUDIT_BLOCK_SKIPS_MAX >= AUDIT_FILTER_PROBES_MAX);
    std.debug.assert(AUDIT_PAGE_BYTES_MAX == 32 * 1024);
    std.debug.assert(AUDIT_PAGE_HEADER_BYTES < AUDIT_PAGE_BYTES_MAX);
    std.debug.assert(8 + 2 + 2 + AUDIT_RECORD_VALUE_MAX <=
        AUDIT_PAGE_BYTES_MAX - AUDIT_PAGE_HEADER_BYTES);
}

pub const AuditQueryKind = enum(u8) {
    status = 1,
    all = 2,
    by_id = 3,
    by_client = 4,
    time_range = 5,
};

/// Cursor position for the next operation to perform. Record phases name the
/// next `(seq, part)` key to visit and carry its block in `after_block`;
/// `block_meta` names the next closed block index in `after_block` with zero
/// sequence/part. `start` and `end` carry all-zero position fields.
pub const AuditCursorPhase = enum(u8) {
    start = 0,
    block_meta = 1,
    block_records = 2,
    open_records = 3,
    scan = 4,
    end = 5,
};

pub const AuditCursor = struct {
    after_block: u64 = 0,
    after_seq: u64 = 0,
    after_part: u16 = 0,
    phase: AuditCursorPhase = .start,
};

pub const AuditQuery = struct {
    kind: AuditQueryKind = .status,
    value: []const u8 = "",
    start_sec: u64 = 0,
    end_sec: u64 = 0,
    cursor: AuditCursor = .{},
    limit: u16 = AUDIT_PAGE_RECORDS_MAX,
};

pub const AuditRemovedRange = struct {
    first_seq: u64 = 0,
    last_seq: u64 = 0,
};

/// Retention value encoding: tag 0 = not available, tag 1 = days (u64), tag 2 = forever.
pub const AuditRetention = union(enum) {
    not_available,
    days: u64,
    forever,
};

/// Warning state encoding: 0 = not available, 1 = normal, 2 = below threshold.
pub const AuditWarningState = enum(u8) {
    not_available = 0,
    ok = 1,
    warning = 2,
};

pub const AuditStatus = struct {
    has_records: bool = false,
    oldest_seq: u64 = 0,
    oldest_wall_sec: u64 = 0,
    oldest_wall_nsec: u32 = 0,
    newest_seq: u64 = 0,
    newest_wall_sec: u64 = 0,
    newest_wall_nsec: u32 = 0,
    record_count: u64 = 0,
    audit_bytes: u64 = 0,
    prune_floor: u64 = 0,
    ranges_evicted: u64 = 0,
    log_id: [AUDIT_LOG_ID_BYTES]u8 = [_]u8{0} ** AUDIT_LOG_ID_BYTES,
    next_seq: u64 = 1,
    prune_guard_sec: u64 = 0,
    prune_guard_nsec: u32 = 0,
    prune_cursor_seq: u64 = 0,
    prune_cursor_part: u16 = 0,
    removed_records: u64 = 0,
    removed_bytes: u64 = 0,
    ranges: [AUDIT_STATUS_RANGES_MAX]AuditRemovedRange =
        [_]AuditRemovedRange{.{}} ** AUDIT_STATUS_RANGES_MAX,
    ranges_len: u16 = 0,
    retention: AuditRetention = .not_available,
    file_size_bytes: ?u64 = null,
    fs_total_bytes: ?u64 = null,
    fs_free_bytes: ?u64 = null,
    fs_available_bytes: ?u64 = null,
    fs_free_percent: ?u64 = null,
    fs_available_percent: ?u64 = null,
    warning_threshold_bytes: ?u64 = null,
    warning_state: AuditWarningState = .not_available,
    expunge_running: bool = false,
    expunge_blocked: bool = false,
    expunge_blocked_seq: u64 = 0,
    expunge_cursor_seq: u64 = 0,
    expunge_filters_probed: u64 = 0,
    expunge_examined: u64 = 0,
    expunge_records_changed: u64 = 0,
    expunge_fields_redacted: u64 = 0,
    expunge_steps: u64 = 0,
    expunge_write_txns: u64 = 0,
    expunge_failures: u64 = 0,
    expunge_last_error: u8 = 0,
    expunge_last_receipt_id: ?[16]u8 = null,
    expunge_last_records_changed: u64 = 0,
    expunge_last_fields_redacted: u64 = 0,
    expunge_last_wall_sec: u64 = 0,
    expunge_last_wall_nsec: u32 = 0,
    expunge_blocks_skipped: u64 = 0,
    expunge_last_filters_probed: u64 = 0,
    expunge_last_steps: u64 = 0,
    expunge_last_blocks_skipped: u64 = 0,
};

pub const AuditPageItem = struct {
    sequence: u64,
    part: u16,
    /// Stored CBOR record value bytes; borrows from the decoded payload.
    value: []const u8,
};

pub const AuditPageResult = struct {
    item_count: u16 = 0,
    next_cursor: AuditCursor = .{},
    more: bool = false,
    scanned: u64 = 0,
    matched: u64 = 0,
    filters_probed: u64 = 0,
    block_states_read: u64 = 0,
    items: [AUDIT_PAGE_RECORDS_MAX]AuditPageItem = undefined,
    status: AuditStatus = .{},
};

pub const AuditFieldError = error{
    UnexpectedEof,
    InvalidAuditKind,
    InvalidAuditCursorPhase,
    TrailingBytes,
};

pub fn encodeAuditQueryFixed(
    out: []u8,
    req: *const AuditQuery,
) FixedEncoder.Error![]const u8 {
    var enc = FixedEncoder.init(out);
    try enc.writeU8(@intFromEnum(req.kind));
    try enc.writeStr(req.value);
    try enc.writeU64(req.start_sec);
    try enc.writeU64(req.end_sec);
    try enc.writeU64(req.cursor.after_block);
    try enc.writeU64(req.cursor.after_seq);
    try enc.writeU16(req.cursor.after_part);
    try enc.writeU8(@intFromEnum(req.cursor.phase));
    try enc.writeU16(req.limit);
    return enc.written();
}

pub fn encodeAuditQueryAlloc(
    allocator: std.mem.Allocator,
    req: *const AuditQuery,
) ![]u8 {
    var enc = FieldEncoder.init(allocator);
    defer enc.deinit();
    try enc.writeU8(@intFromEnum(req.kind));
    try enc.writeStr(req.value);
    try enc.writeU64(req.start_sec);
    try enc.writeU64(req.end_sec);
    try enc.writeU64(req.cursor.after_block);
    try enc.writeU64(req.cursor.after_seq);
    try enc.writeU16(req.cursor.after_part);
    try enc.writeU8(@intFromEnum(req.cursor.phase));
    try enc.writeU16(req.limit);
    return enc.toOwnedSlice();
}

pub fn decodeAuditQueryFields(data: []const u8) AuditFieldError!AuditQuery {
    var dec = FieldDecoder.init(data);
    const kind_raw = dec.readU8() catch return error.UnexpectedEof;
    const kind = std.meta.intToEnum(AuditQueryKind, kind_raw) catch
        return error.InvalidAuditKind;
    const value = dec.readStr() catch return error.UnexpectedEof;
    const start_sec = dec.readU64() catch return error.UnexpectedEof;
    const end_sec = dec.readU64() catch return error.UnexpectedEof;
    const after_block = dec.readU64() catch return error.UnexpectedEof;
    const after_seq = dec.readU64() catch return error.UnexpectedEof;
    const after_part = dec.readU16() catch return error.UnexpectedEof;
    const phase_raw = dec.readU8() catch return error.UnexpectedEof;
    const phase = std.meta.intToEnum(AuditCursorPhase, phase_raw) catch
        return error.InvalidAuditCursorPhase;
    const limit = dec.readU16() catch return error.UnexpectedEof;
    if (dec.remaining().len != 0) return error.TrailingBytes;
    return .{
        .kind = kind,
        .value = value,
        .start_sec = start_sec,
        .end_sec = end_sec,
        .cursor = .{
            .after_block = after_block,
            .after_seq = after_seq,
            .after_part = after_part,
            .phase = phase,
        },
        .limit = limit,
    };
}

/// `0x52 audit_expunge` request payload is one `str` target id. The answer is
/// `.ok` carrying a `str` 32-character lowercase hex receipt id.
pub fn encodeAuditExpungeFixed(
    out: []u8,
    target: []const u8,
) FixedEncoder.Error![]const u8 {
    var enc = FixedEncoder.init(out);
    try enc.writeStr(target);
    return enc.written();
}

pub fn decodeAuditExpungeRequest(data: []const u8) AuditFieldError![]const u8 {
    var dec = FieldDecoder.init(data);
    const target = dec.readStr() catch return error.UnexpectedEof;
    if (dec.remaining().len != 0) return error.TrailingBytes;
    return target;
}

/// Write the 54-byte header into `out` (separate from page/status tail).
pub fn encodeAuditPageHeaderFixed(
    out: *[AUDIT_PAGE_HEADER_BYTES]u8,
    res: *const AuditPageResult,
) FixedEncoder.Error!void {
    var enc = FixedEncoder.init(out);
    try enc.writeU16(res.item_count);
    try enc.writeU64(res.next_cursor.after_block);
    try enc.writeU64(res.next_cursor.after_seq);
    try enc.writeU16(res.next_cursor.after_part);
    try enc.writeU8(@intFromEnum(res.next_cursor.phase));
    try enc.writeU8(@intFromBool(res.more));
    try enc.writeU64(res.scanned);
    try enc.writeU64(res.matched);
    try enc.writeU64(res.filters_probed);
    try enc.writeU64(res.block_states_read);
    std.debug.assert(enc.len == AUDIT_PAGE_HEADER_BYTES);
}

fn writeOptionalU64Fixed(enc: *FixedEncoder, value: ?u64) FixedEncoder.Error!void {
    if (value) |v| {
        try enc.writeU8(1);
        try enc.writeU64(v);
    } else {
        try enc.writeU8(0);
    }
}

/// Encode status fields after the fixed header and return bytes written.
pub fn encodeAuditStatusFieldsFixed(
    out: []u8,
    status: *const AuditStatus,
) FixedEncoder.Error!usize {
    std.debug.assert(status.ranges_len <= AUDIT_STATUS_RANGES_MAX);
    var enc = FixedEncoder.init(out);
    try enc.writeU8(@intFromBool(status.has_records));
    try enc.writeU64(status.oldest_seq);
    try enc.writeU64(status.oldest_wall_sec);
    try enc.writeU32(status.oldest_wall_nsec);
    try enc.writeU64(status.newest_seq);
    try enc.writeU64(status.newest_wall_sec);
    try enc.writeU32(status.newest_wall_nsec);
    try enc.writeU64(status.record_count);
    try enc.writeU64(status.audit_bytes);
    try enc.writeU64(status.prune_floor);
    try enc.writeU64(status.ranges_evicted);
    try enc.writeStr(&status.log_id);
    try enc.writeU64(status.next_seq);
    try enc.writeU64(status.prune_guard_sec);
    try enc.writeU32(status.prune_guard_nsec);
    try enc.writeU64(status.prune_cursor_seq);
    try enc.writeU16(status.prune_cursor_part);
    try enc.writeU64(status.removed_records);
    try enc.writeU64(status.removed_bytes);
    try enc.writeU16(status.ranges_len);
    for (status.ranges[0..status.ranges_len]) |range| {
        try enc.writeU64(range.first_seq);
        try enc.writeU64(range.last_seq);
    }
    switch (status.retention) {
        .not_available => try enc.writeU8(0),
        .days => |days| {
            try enc.writeU8(1);
            try enc.writeU64(days);
        },
        .forever => try enc.writeU8(2),
    }
    try writeOptionalU64Fixed(&enc, status.file_size_bytes);
    try writeOptionalU64Fixed(&enc, status.fs_total_bytes);
    try writeOptionalU64Fixed(&enc, status.fs_free_bytes);
    try writeOptionalU64Fixed(&enc, status.fs_available_bytes);
    try writeOptionalU64Fixed(&enc, status.fs_free_percent);
    try writeOptionalU64Fixed(&enc, status.fs_available_percent);
    try writeOptionalU64Fixed(&enc, status.warning_threshold_bytes);
    try enc.writeU8(@intFromEnum(status.warning_state));
    try enc.writeBool(status.expunge_running);
    try enc.writeBool(status.expunge_blocked);
    try enc.writeU64(status.expunge_blocked_seq);
    try enc.writeU64(status.expunge_cursor_seq);
    try enc.writeU64(status.expunge_filters_probed);
    try enc.writeU64(status.expunge_examined);
    try enc.writeU64(status.expunge_records_changed);
    try enc.writeU64(status.expunge_fields_redacted);
    try enc.writeU64(status.expunge_steps);
    try enc.writeU64(status.expunge_write_txns);
    try enc.writeU64(status.expunge_failures);
    try enc.writeU8(status.expunge_last_error);
    if (status.expunge_last_receipt_id) |receipt| {
        try enc.writeU8(1);
        try enc.writeStr(&receipt);
    } else {
        try enc.writeU8(0);
    }
    try enc.writeU64(status.expunge_last_records_changed);
    try enc.writeU64(status.expunge_last_fields_redacted);
    try enc.writeU64(status.expunge_last_wall_sec);
    try enc.writeU32(status.expunge_last_wall_nsec);
    try enc.writeU64(status.expunge_blocks_skipped);
    try enc.writeU64(status.expunge_last_filters_probed);
    try enc.writeU64(status.expunge_last_steps);
    try enc.writeU64(status.expunge_last_blocks_skipped);
    return enc.len;
}

/// Encode a complete `audit_page_result` payload into `out`.
pub fn encodeAuditPageResultFixed(
    out: []u8,
    kind: AuditQueryKind,
    res: *const AuditPageResult,
) FixedEncoder.Error![]const u8 {
    std.debug.assert(res.item_count <= AUDIT_PAGE_RECORDS_MAX);
    const header_len = AUDIT_PAGE_HEADER_BYTES;
    if (out.len < header_len) return error.NoSpace;
    var tail = FixedEncoder.init(out[header_len..]);
    if (kind == .status) {
        const used = try encodeAuditStatusFieldsFixed(out[header_len..], &res.status);
        tail.len = used;
    } else {
        for (res.items[0..res.item_count]) |item| {
            try tail.writeU64(item.sequence);
            try tail.writeU16(item.part);
            try tail.writeStr(item.value);
        }
    }
    try encodeAuditPageHeaderFixed(out[0..header_len], res);
    return out[0 .. header_len + tail.len];
}

pub const AuditPageDecodeError = error{
    UnexpectedEof,
    InvalidBool,
    InvalidOptionalFlag,
    InvalidCursorPhase,
    InvalidItemCount,
    InvalidValueLength,
    InvalidRanges,
    InvalidLogId,
    InvalidRetention,
    InvalidWarningState,
    InvalidExpungeReceipt,
    TrailingBytes,
};

fn readStrictU8Bool(dec: *FieldDecoder) AuditPageDecodeError!bool {
    return switch (dec.readU8() catch return error.UnexpectedEof) {
        0 => false,
        1 => true,
        else => error.InvalidBool,
    };
}

fn readOptionalU64Strict(dec: *FieldDecoder) AuditPageDecodeError!?u64 {
    const present = dec.readU8() catch return error.UnexpectedEof;
    return switch (present) {
        0 => null,
        1 => dec.readU64() catch return error.UnexpectedEof,
        else => error.InvalidOptionalFlag,
    };
}

/// Decode a page or status payload. Item slices borrow from `data` and stay
/// valid only while `data` stays valid. Caller supplies `out` storage.
pub fn decodeAuditPageResult(
    data: []const u8,
    kind: AuditQueryKind,
    out: *AuditPageResult,
) AuditPageDecodeError!void {
    if (data.len > AUDIT_PAGE_BYTES_MAX) return error.InvalidValueLength;
    var dec = FieldDecoder.init(data);
    const item_count = dec.readU16() catch return error.UnexpectedEof;
    if (item_count > AUDIT_PAGE_RECORDS_MAX) return error.InvalidItemCount;
    if (kind == .status and item_count != 0) return error.InvalidItemCount;
    const after_block = dec.readU64() catch return error.UnexpectedEof;
    const after_seq = dec.readU64() catch return error.UnexpectedEof;
    const after_part = dec.readU16() catch return error.UnexpectedEof;
    const phase_raw = dec.readU8() catch return error.UnexpectedEof;
    const phase = std.meta.intToEnum(AuditCursorPhase, phase_raw) catch
        return error.InvalidCursorPhase;
    const more = try readStrictU8Bool(&dec);
    const scanned = dec.readU64() catch return error.UnexpectedEof;
    const matched = dec.readU64() catch return error.UnexpectedEof;
    const filters_probed = dec.readU64() catch return error.UnexpectedEof;
    const block_states_read = dec.readU64() catch return error.UnexpectedEof;

    out.* = .{
        .item_count = item_count,
        .next_cursor = .{
            .after_block = after_block,
            .after_seq = after_seq,
            .after_part = after_part,
            .phase = phase,
        },
        .more = more,
        .scanned = scanned,
        .matched = matched,
        .filters_probed = filters_probed,
        .block_states_read = block_states_read,
    };

    if (kind == .status) {
        var s = AuditStatus{
            .has_records = try readStrictU8Bool(&dec),
            .oldest_seq = dec.readU64() catch return error.UnexpectedEof,
            .oldest_wall_sec = dec.readU64() catch return error.UnexpectedEof,
            .oldest_wall_nsec = dec.readU32() catch return error.UnexpectedEof,
            .newest_seq = dec.readU64() catch return error.UnexpectedEof,
            .newest_wall_sec = dec.readU64() catch return error.UnexpectedEof,
            .newest_wall_nsec = dec.readU32() catch return error.UnexpectedEof,
            .record_count = dec.readU64() catch return error.UnexpectedEof,
            .audit_bytes = dec.readU64() catch return error.UnexpectedEof,
            .prune_floor = dec.readU64() catch return error.UnexpectedEof,
            .ranges_evicted = dec.readU64() catch return error.UnexpectedEof,
        };
        const log_raw = dec.readStr() catch return error.UnexpectedEof;
        if (log_raw.len != AUDIT_LOG_ID_BYTES) return error.InvalidLogId;
        @memcpy(&s.log_id, log_raw);
        s.next_seq = dec.readU64() catch return error.UnexpectedEof;
        s.prune_guard_sec = dec.readU64() catch return error.UnexpectedEof;
        s.prune_guard_nsec = dec.readU32() catch return error.UnexpectedEof;
        s.prune_cursor_seq = dec.readU64() catch return error.UnexpectedEof;
        s.prune_cursor_part = dec.readU16() catch return error.UnexpectedEof;
        s.removed_records = dec.readU64() catch return error.UnexpectedEof;
        s.removed_bytes = dec.readU64() catch return error.UnexpectedEof;
        const ranges_len = dec.readU16() catch return error.UnexpectedEof;
        if (ranges_len > AUDIT_STATUS_RANGES_MAX) return error.InvalidRanges;
        s.ranges_len = ranges_len;
        var i: usize = 0;
        while (i < ranges_len) : (i += 1) {
            const first = dec.readU64() catch return error.UnexpectedEof;
            const last = dec.readU64() catch return error.UnexpectedEof;
            if (first < 1 or last < first) return error.InvalidRanges;
            if (i > 0 and first <= s.ranges[i - 1].last_seq) return error.InvalidRanges;
            s.ranges[i] = .{ .first_seq = first, .last_seq = last };
        }
        const ret_tag = dec.readU8() catch return error.UnexpectedEof;
        s.retention = switch (ret_tag) {
            0 => .not_available,
            1 => .{ .days = dec.readU64() catch return error.UnexpectedEof },
            2 => .forever,
            else => return error.InvalidRetention,
        };
        s.file_size_bytes = try readOptionalU64Strict(&dec);
        s.fs_total_bytes = try readOptionalU64Strict(&dec);
        s.fs_free_bytes = try readOptionalU64Strict(&dec);
        s.fs_available_bytes = try readOptionalU64Strict(&dec);
        s.fs_free_percent = try readOptionalU64Strict(&dec);
        s.fs_available_percent = try readOptionalU64Strict(&dec);
        s.warning_threshold_bytes = try readOptionalU64Strict(&dec);
        const warn_raw = dec.readU8() catch return error.UnexpectedEof;
        s.warning_state = std.meta.intToEnum(AuditWarningState, warn_raw) catch
            return error.InvalidWarningState;
        s.expunge_running = try readStrictU8Bool(&dec);
        s.expunge_blocked = try readStrictU8Bool(&dec);
        s.expunge_blocked_seq = dec.readU64() catch return error.UnexpectedEof;
        s.expunge_cursor_seq = dec.readU64() catch return error.UnexpectedEof;
        s.expunge_filters_probed = dec.readU64() catch return error.UnexpectedEof;
        s.expunge_examined = dec.readU64() catch return error.UnexpectedEof;
        s.expunge_records_changed = dec.readU64() catch return error.UnexpectedEof;
        s.expunge_fields_redacted = dec.readU64() catch return error.UnexpectedEof;
        s.expunge_steps = dec.readU64() catch return error.UnexpectedEof;
        s.expunge_write_txns = dec.readU64() catch return error.UnexpectedEof;
        s.expunge_failures = dec.readU64() catch return error.UnexpectedEof;
        s.expunge_last_error = dec.readU8() catch return error.UnexpectedEof;
        const receipt_flag = dec.readU8() catch return error.UnexpectedEof;
        switch (receipt_flag) {
            0 => s.expunge_last_receipt_id = null,
            1 => {
                const raw = dec.readStr() catch return error.UnexpectedEof;
                if (raw.len != 16) return error.InvalidExpungeReceipt;
                var receipt: [16]u8 = undefined;
                @memcpy(&receipt, raw);
                s.expunge_last_receipt_id = receipt;
            },
            else => return error.InvalidOptionalFlag,
        }
        s.expunge_last_records_changed = dec.readU64() catch return error.UnexpectedEof;
        s.expunge_last_fields_redacted = dec.readU64() catch return error.UnexpectedEof;
        s.expunge_last_wall_sec = dec.readU64() catch return error.UnexpectedEof;
        s.expunge_last_wall_nsec = dec.readU32() catch return error.UnexpectedEof;
        s.expunge_blocks_skipped = dec.readU64() catch return error.UnexpectedEof;
        s.expunge_last_filters_probed = dec.readU64() catch return error.UnexpectedEof;
        s.expunge_last_steps = dec.readU64() catch return error.UnexpectedEof;
        s.expunge_last_blocks_skipped = dec.readU64() catch return error.UnexpectedEof;
        if (dec.remaining().len != 0) return error.TrailingBytes;
        out.status = s;
        return;
    }

    var i: usize = 0;
    while (i < item_count) : (i += 1) {
        const seq = dec.readU64() catch return error.UnexpectedEof;
        const part = dec.readU16() catch return error.UnexpectedEof;
        const value = dec.readStr() catch return error.UnexpectedEof;
        if (value.len > AUDIT_RECORD_VALUE_MAX) return error.InvalidValueLength;
        out.items[i] = .{ .sequence = seq, .part = part, .value = value };
    }
    if (dec.remaining().len != 0) return error.TrailingBytes;
}

// ============================================================================
// Tests
// ============================================================================

test "FieldEncoder/FieldDecoder roundtrip: strings" {
    const allocator = std.testing.allocator;

    var enc = FieldEncoder.init(allocator);
    defer enc.deinit();
    try enc.writeStr("hello");
    try enc.writeStr("world");
    const data = try enc.toOwnedSlice();
    defer allocator.free(data);

    var dec = FieldDecoder.init(data);
    const s1 = try dec.readStr();
    try std.testing.expectEqualStrings("hello", s1);
    const s2 = try dec.readStr();
    try std.testing.expectEqualStrings("world", s2);
}

test "FieldEncoder/FieldDecoder roundtrip: u64" {
    const allocator = std.testing.allocator;

    var enc = FieldEncoder.init(allocator);
    defer enc.deinit();
    try enc.writeU64(1717000000);
    try enc.writeU64(0);
    try enc.writeU64(std.math.maxInt(u64));
    const data = try enc.toOwnedSlice();
    defer allocator.free(data);

    var dec = FieldDecoder.init(data);
    try std.testing.expectEqual(@as(u64, 1717000000), try dec.readU64());
    try std.testing.expectEqual(@as(u64, 0), try dec.readU64());
    try std.testing.expectEqual(std.math.maxInt(u64), try dec.readU64());
}

test "FieldEncoder/FieldDecoder roundtrip: optional strings" {
    const allocator = std.testing.allocator;

    var enc = FieldEncoder.init(allocator);
    defer enc.deinit();
    try enc.writeOptionalStr("present");
    try enc.writeOptionalStr(null);
    const data = try enc.toOwnedSlice();
    defer allocator.free(data);

    var dec = FieldDecoder.init(data);
    const s1 = try dec.readOptionalStr();
    try std.testing.expectEqualStrings("present", s1.?);
    const s2 = try dec.readOptionalStr();
    try std.testing.expect(s2 == null);
}

test "FieldEncoder/FieldDecoder roundtrip: bool and u8" {
    const allocator = std.testing.allocator;

    var enc = FieldEncoder.init(allocator);
    defer enc.deinit();
    try enc.writeBool(true);
    try enc.writeBool(false);
    try enc.writeU8(42);
    const data = try enc.toOwnedSlice();
    defer allocator.free(data);

    var dec = FieldDecoder.init(data);
    try std.testing.expect(try dec.readBool() == true);
    try std.testing.expect(try dec.readBool() == false);
    try std.testing.expectEqual(@as(u8, 42), try dec.readU8());
}

test "FieldDecoder rejects truncated scalar fields" {
    var short_string = [_]u8{ 5, 0, 'a' };
    var dec = FieldDecoder.init(&short_string);
    try std.testing.expectError(error.UnexpectedEof, dec.readStr());

    var short_u64 = [_]u8{0} ** 7;
    dec = FieldDecoder.init(&short_u64);
    try std.testing.expectError(error.UnexpectedEof, dec.readU64());

    dec = FieldDecoder.init("");
    try std.testing.expectError(error.UnexpectedEof, dec.readU8());
}

test "FieldDecoder rejects an invalid optional string flag" {
    var bytes = [_]u8{2};
    var dec = FieldDecoder.init(&bytes);
    try std.testing.expectError(error.InvalidOptionalFlag, dec.readOptionalStr());
}

test "FieldEncoder writeStr rejects a string over 65535 bytes" {
    const allocator = std.testing.allocator;
    const big = try allocator.alloc(u8, 65536);
    defer allocator.free(big);
    var enc = FieldEncoder.init(allocator);
    defer enc.deinit();
    try std.testing.expectError(error.StringTooLong, enc.writeStr(big));
}

// FixedEncoder writes the same bytes as FieldEncoder and buildIdList, and
// refuses what does not fit instead of growing.
test "FixedEncoder matches FieldEncoder and stops at its buffer" {
    const allocator = std.testing.allocator;
    var enc = FieldEncoder.init(allocator);
    defer enc.deinit();
    try enc.writeStr("alice");
    try enc.writeOptionalStr(null);
    try enc.writeOptionalStr("a@b");
    try enc.writeU8(3);
    try enc.writeU64(1 << 50);
    try enc.writeBool(true);

    var buf: [64]u8 = undefined;
    var fixed = FixedEncoder.init(&buf);
    try fixed.writeStr("alice");
    try fixed.writeOptionalStr(null);
    try fixed.writeOptionalStr("a@b");
    try fixed.writeU8(3);
    try fixed.writeU64(1 << 50);
    try fixed.writeBool(true);
    try std.testing.expectEqualSlices(u8, enc.buf.items, fixed.written());

    const ids = [_][]const u8{ "x", "yz" };
    const list = try buildIdList(allocator, &ids);
    defer allocator.free(list);
    var list_enc = FixedEncoder.init(&buf);
    try list_enc.writeIdList(&ids);
    try std.testing.expectEqualSlices(u8, list, list_enc.written());

    var tiny: [4]u8 = undefined;
    var small = FixedEncoder.init(&tiny);
    try std.testing.expectError(error.NoSpace, small.writeStr("abc"));
    try small.writeStr("ab");
    try std.testing.expectError(error.NoSpace, small.writeU8(0));
    var big_buf: [4]u8 = undefined;
    var big = FixedEncoder.init(&big_buf);
    const huge = [_]u8{0} ** (std.math.maxInt(u16) + 1);
    try std.testing.expectError(error.StringTooLong, big.writeStr(&huge));
}

fn encodeTestFrame(out: []u8, request_id: u32, tag: Tag, payload: []const u8) []u8 {
    encodeHeader(out[0..HEADER_LEN], request_id, tag, payload.len);
    @memcpy(out[HEADER_LEN..][0..payload.len], payload);
    return out[0 .. HEADER_LEN + payload.len];
}

test "frame round trip carries request_id; len excludes the length prefix" {
    var buf: [64]u8 = undefined;
    const wire = encodeTestFrame(&buf, 0xdeadbeef, .create_identity, "test_payload");

    try std.testing.expectEqual(@as(usize, HEADER_LEN + 12), wire.len);
    try std.testing.expectEqual(@as(u32, 5 + 12), std.mem.readInt(u32, wire[0..4], .little));
    try std.testing.expectEqual(@as(u32, 0xdeadbeef), std.mem.readInt(u32, wire[4..8], .little));

    const f = (try parseFrame(wire)).?;
    try std.testing.expectEqual(@as(u32, 0xdeadbeef), f.request_id);
    try std.testing.expectEqual(Tag.create_identity, f.tag);
    try std.testing.expectEqualStrings("test_payload", f.payload);
    try std.testing.expectEqual(wire.len, f.consumed);

    // request_id 0 and an empty payload are valid.
    const empty = encodeTestFrame(&buf, 0, .ok, "");
    const g = (try parseFrame(empty)).?;
    try std.testing.expectEqual(@as(u32, 0), g.request_id);
    try std.testing.expectEqual(@as(usize, 0), g.payload.len);
    try std.testing.expectEqual(@as(usize, HEADER_LEN), g.consumed);
}

test "frameWireLen validates the prefix and reports the total length" {
    var buf: [HEADER_LEN]u8 = @splat(0);
    try std.testing.expect((try frameWireLen(buf[0 .. LEN_PREFIX - 1])) == null);
    std.mem.writeInt(u32, buf[0..4], MIN_FRAME_LEN, .little);
    try std.testing.expectEqual(LEN_PREFIX + MIN_FRAME_LEN, (try frameWireLen(&buf)).?);
    std.mem.writeInt(u32, buf[0..4], MAX_FRAME_LEN + 1, .little);
    try std.testing.expectError(error.FrameTooLarge, frameWireLen(&buf));
}

test "len below MIN_FRAME_LEN or above MAX_FRAME_LEN is a framing error" {
    var buf: [HEADER_LEN]u8 = @splat(0);
    for ([_]u32{ 0, 1, 4 }) |len| {
        std.mem.writeInt(u32, buf[0..4], len, .little);
        try std.testing.expectError(error.FrameTooShort, parseFrame(&buf));
    }
    std.mem.writeInt(u32, buf[0..4], MAX_FRAME_LEN + 1, .little);
    try std.testing.expectError(error.FrameTooLarge, parseFrame(&buf));

    // The error is reported from the prefix alone, before the body arrives.
    try std.testing.expectError(error.FrameTooLarge, parseFrame(buf[0..LEN_PREFIX]));

    // MAX_FRAME_LEN itself is accepted (incomplete here, so null).
    std.mem.writeInt(u32, buf[0..4], MAX_FRAME_LEN, .little);
    try std.testing.expect((try parseFrame(&buf)) == null);
}

test "parser: frame delivered one byte at a time" {
    var buf: [64]u8 = undefined;
    const wire = encodeTestFrame(&buf, 7, .has_edge, "abc");
    for (0..wire.len) |n| {
        try std.testing.expect((try parseFrame(wire[0..n])) == null);
    }
    const f = (try parseFrame(wire)).?;
    try std.testing.expectEqual(@as(u32, 7), f.request_id);
    try std.testing.expectEqualStrings("abc", f.payload);
}

test "parser accepts a frame of exactly MAX_FRAME_LEN" {
    const allocator = std.testing.allocator;
    const wire = try allocator.alloc(u8, MAX_WIRE_LEN);
    defer allocator.free(wire);
    encodeHeader(wire[0..HEADER_LEN], 33, .ok, MAX_PAYLOAD_LEN);
    @memset(wire[HEADER_LEN..], 0x5a);

    const frame = (try parseFrame(wire)).?;
    try std.testing.expectEqual(@as(u32, 33), frame.request_id);
    try std.testing.expectEqual(Tag.ok, frame.tag);
    try std.testing.expectEqual(@as(usize, MAX_PAYLOAD_LEN), frame.payload.len);
    try std.testing.expectEqual(@as(usize, MAX_WIRE_LEN), frame.consumed);
}

test "parser waits at every frame prefix boundary" {
    var buf: [64]u8 = undefined;
    const wire = encodeTestFrame(&buf, 8, .get_identity, "boundary");
    for (0..wire.len) |n| {
        try std.testing.expect((try parseFrame(wire[0..n])) == null);
    }
    try std.testing.expect((try parseFrame(wire)) != null);
}

test "parser: two frames in one buffer" {
    var buf: [128]u8 = undefined;
    const a = encodeTestFrame(buf[0..64], 1, .get_identity, "alice");
    const b_len = encodeTestFrame(buf[a.len..], 2, .get_identity, "bob").len;
    const both = buf[0 .. a.len + b_len];

    const first = (try parseFrame(both)).?;
    try std.testing.expectEqual(@as(u32, 1), first.request_id);
    try std.testing.expectEqualStrings("alice", first.payload);

    const second = (try parseFrame(both[first.consumed..])).?;
    try std.testing.expectEqual(@as(u32, 2), second.request_id);
    try std.testing.expectEqualStrings("bob", second.payload);
    try std.testing.expectEqual(both.len, first.consumed + second.consumed);
}

test "parser: frame split across two reads" {
    var wire_buf: [64]u8 = undefined;
    const wire = encodeTestFrame(&wire_buf, 9, .add_edge, "split-payload");

    // Simulate a read buffer that receives the frame in two chunks.
    var rbuf: [64]u8 = undefined;
    const cut = 6; // inside request_id
    @memcpy(rbuf[0..cut], wire[0..cut]);
    try std.testing.expect((try parseFrame(rbuf[0..cut])) == null);
    @memcpy(rbuf[cut..wire.len], wire[cut..]);
    const f = (try parseFrame(rbuf[0..wire.len])).?;
    try std.testing.expectEqual(@as(u32, 9), f.request_id);
    try std.testing.expectEqualStrings("split-payload", f.payload);
}

test "buildError" {
    const allocator = std.testing.allocator;

    const payload = try buildError(allocator, .not_found, "identity not found");
    defer allocator.free(payload);

    var dec = FieldDecoder.init(payload);
    const code = try dec.readU8();
    try std.testing.expectEqual(@as(u8, 1), code);
    const msg = try dec.readStr();
    try std.testing.expectEqualStrings("identity not found", msg);
}

test "buildBoolResult" {
    const allocator = std.testing.allocator;

    const payload = try buildBoolResult(allocator, true);
    defer allocator.free(payload);

    var dec = FieldDecoder.init(payload);
    try std.testing.expect(try dec.readBool() == true);
}

test "buildIdList" {
    const allocator = std.testing.allocator;

    const ids = [_][]const u8{ "alice", "bob", "charlie" };
    const payload = try buildIdList(allocator, &ids);
    defer allocator.free(payload);

    var dec = FieldDecoder.init(payload);
    const count = std.mem.readInt(u16, payload[0..2], .little);
    try std.testing.expectEqual(@as(u16, 3), count);
    dec.pos = 2;
    try std.testing.expectEqualStrings("alice", try dec.readStr());
    try std.testing.expectEqualStrings("bob", try dec.readStr());
    try std.testing.expectEqualStrings("charlie", try dec.readStr());
}

test "u16 u32 fields and audit query payload round trip" {
    var raw: [6]u8 = undefined;
    var fixed = FixedEncoder.init(&raw);
    try fixed.writeU16(0x1234);
    try fixed.writeU32(0x56789abc);
    var dec = FieldDecoder.init(fixed.written());
    try std.testing.expectEqual(@as(u16, 0x1234), try dec.readU16());
    try std.testing.expectEqual(@as(u32, 0x56789abc), try dec.readU32());
    try std.testing.expectEqual(@as(usize, 0), dec.remaining().len);
    try std.testing.expectError(error.UnexpectedEof, dec.readU16());

    const req: AuditQuery = .{
        .kind = .by_id,
        .value = "svc:alice",
        .start_sec = 10,
        .end_sec = 20,
        .cursor = .{
            .after_block = 3,
            .after_seq = 12345,
            .after_part = 2,
            .phase = .block_records,
        },
        .limit = 17,
    };
    var buf: [256]u8 = undefined;
    const encoded = try encodeAuditQueryFixed(&buf, &req);
    const decoded = try decodeAuditQueryFields(encoded);
    try std.testing.expectEqual(req.kind, decoded.kind);
    try std.testing.expectEqualStrings(req.value, decoded.value);
    try std.testing.expectEqual(req.start_sec, decoded.start_sec);
    try std.testing.expectEqual(req.end_sec, decoded.end_sec);
    try std.testing.expectEqual(req.cursor, decoded.cursor);
    try std.testing.expectEqual(req.limit, decoded.limit);

    const alloc_encoded = try encodeAuditQueryAlloc(std.testing.allocator, &req);
    defer std.testing.allocator.free(alloc_encoded);
    try std.testing.expectEqualSlices(u8, encoded, alloc_encoded);
}

test "audit page and status result wire round trip and validation" {
    var page_buf: [AUDIT_PAGE_BYTES_MAX]u8 = undefined;
    var page = AuditPageResult{
        .item_count = 2,
        .next_cursor = .{
            .after_block = 1,
            .after_seq = 4100,
            .after_part = 2,
            .phase = .open_records,
        },
        .more = true,
        .scanned = 12,
        .matched = 2,
        .filters_probed = 16,
        .block_states_read = 0,
    };
    page.items[0] = .{ .sequence = 4099, .part = 1, .value = "first-cbor" };
    page.items[1] = .{ .sequence = 4100, .part = 0, .value = "second" };
    const page_bytes = try encodeAuditPageResultFixed(&page_buf, .by_id, &page);
    try std.testing.expect(page_bytes.len <= AUDIT_PAGE_BYTES_MAX);
    var got: AuditPageResult = undefined;
    try decodeAuditPageResult(page_bytes, .by_id, &got);
    try std.testing.expectEqual(page.item_count, got.item_count);
    try std.testing.expectEqual(page.next_cursor, got.next_cursor);
    try std.testing.expectEqual(page.more, got.more);
    try std.testing.expectEqual(page.scanned, got.scanned);
    try std.testing.expectEqualStrings("first-cbor", got.items[0].value);
    try std.testing.expectEqualStrings("second", got.items[1].value);

    var status = AuditStatus{
        .has_records = true,
        .oldest_seq = 1,
        .oldest_wall_sec = 100,
        .oldest_wall_nsec = 5,
        .newest_seq = 42,
        .newest_wall_sec = 200,
        .newest_wall_nsec = 6,
        .record_count = 42,
        .audit_bytes = 5000,
        .prune_floor = 0,
        .ranges_evicted = 0,
        .log_id = [_]u8{0xab} ** 16,
        .next_seq = 43,
        .prune_guard_sec = 201,
        .prune_guard_nsec = 7,
        .prune_cursor_seq = 1,
        .removed_records = 0,
        .removed_bytes = 0,
    };
    status.ranges[0] = .{ .first_seq = 2, .last_seq = 2 };
    status.ranges[1] = .{ .first_seq = 5, .last_seq = 6 };
    status.ranges_len = 2;
    var status_buf: [AUDIT_PAGE_BYTES_MAX]u8 = undefined;
    var status_res = AuditPageResult{ .status = status };
    const step2_bytes = try encodeAuditPageResultFixed(&status_buf, .status, &status_res);
    try decodeAuditPageResult(step2_bytes, .status, &got);
    try std.testing.expect(got.status.has_records);
    try std.testing.expectEqual(@as(u64, 42), got.status.record_count);
    try std.testing.expectEqual(@as(u16, 2), got.status.ranges_len);
    try std.testing.expectEqual(status.ranges[1], got.status.ranges[1]);
    try std.testing.expectEqual(AuditRetention.not_available, got.status.retention);
    try std.testing.expect(got.status.file_size_bytes == null);
    try std.testing.expect(got.status.fs_free_bytes == null);
    try std.testing.expectEqual(AuditWarningState.not_available, got.status.warning_state);

    status.retention = .{ .days = 365 };
    status.file_size_bytes = 123456;
    status.fs_total_bytes = 999;
    status.fs_free_bytes = 500;
    status.fs_available_bytes = 450;
    status.fs_free_percent = 50;
    status.fs_available_percent = 45;
    status.warning_threshold_bytes = 100;
    status.warning_state = .ok;
    status_res = .{ .status = status };
    const full_bytes = try encodeAuditPageResultFixed(&status_buf, .status, &status_res);
    try decodeAuditPageResult(full_bytes, .status, &got);
    try std.testing.expectEqual(@as(u64, 365), got.status.retention.days);
    try std.testing.expectEqual(@as(?u64, 123456), got.status.file_size_bytes);
    try std.testing.expectEqual(AuditWarningState.ok, got.status.warning_state);

    for (0..step2_bytes.len) |cut| {
        try std.testing.expectError(
            error.UnexpectedEof,
            decodeAuditPageResult(step2_bytes[0..cut], .status, &got),
        );
    }
    status_buf[21] = 2;
    try std.testing.expectError(
        error.InvalidBool,
        decodeAuditPageResult(status_buf[0..step2_bytes.len], .status, &got),
    );
    try std.testing.expectError(
        error.InvalidAuditKind,
        decodeAuditQueryFields(&[_]u8{ 0xff, 0, 0 }),
    );
}

test "buildIdList rejects more than 65535 ids" {
    const allocator = std.testing.allocator;
    const ids = try allocator.alloc([]const u8, 65536);
    defer allocator.free(ids);
    for (ids) |*id| id.* = "x";
    try std.testing.expectError(error.TooManyIds, buildIdList(allocator, ids));
}

test "audit_expunge request and status fields roundtrip" {
    try std.testing.expectEqual(@as(u8, 0x52), @intFromEnum(Tag.audit_expunge));
    var rbuf: [64]u8 = undefined;
    const target = "user:person-expunge";
    const payload = try encodeAuditExpungeFixed(&rbuf, target);
    try std.testing.expectEqualStrings(target, try decodeAuditExpungeRequest(payload));
    try std.testing.expectError(error.UnexpectedEof, decodeAuditExpungeRequest(payload[0 .. payload.len - 1]));
    var badbuf: [64]u8 = undefined;
    @memcpy(badbuf[0..payload.len], payload);
    badbuf[payload.len] = 0;
    try std.testing.expectError(error.TrailingBytes, decodeAuditExpungeRequest(badbuf[0 .. payload.len + 1]));

    var s = AuditStatus{
        .expunge_running = true,
        .expunge_blocked = true,
        .expunge_blocked_seq = 77,
        .expunge_cursor_seq = 70,
        .expunge_filters_probed = 123,
        .expunge_examined = 4567,
        .expunge_records_changed = 89,
        .expunge_fields_redacted = 101,
        .expunge_steps = 12,
        .expunge_write_txns = 9,
        .expunge_failures = 2,
        .expunge_last_error = 1,
        .expunge_last_receipt_id = [_]u8{0xab} ** 16,
        .expunge_last_records_changed = 500,
        .expunge_last_fields_redacted = 640,
        .expunge_last_wall_sec = 1_700_000_999,
        .expunge_last_wall_nsec = 4242,
        .expunge_blocks_skipped = 17,
        .expunge_last_filters_probed = 88,
        .expunge_last_steps = 44,
        .expunge_last_blocks_skipped = 70,
    };
    var out: [AUDIT_PAGE_BYTES_MAX]u8 = undefined;
    var res = AuditPageResult{ .status = s };
    const enc = try encodeAuditPageResultFixed(&out, .status, &res);
    var dec: AuditPageResult = undefined;
    try decodeAuditPageResult(enc, .status, &dec);
    try std.testing.expect(dec.status.expunge_running and dec.status.expunge_blocked);
    try std.testing.expectEqual(@as(u64, 77), dec.status.expunge_blocked_seq);
    try std.testing.expectEqual(@as(u64, 123), dec.status.expunge_filters_probed);
    try std.testing.expectEqual(@as(u64, 640), dec.status.expunge_last_fields_redacted);
    try std.testing.expectEqual(@as(u64, 17), dec.status.expunge_blocks_skipped);
    try std.testing.expectEqual(@as(u64, 88), dec.status.expunge_last_filters_probed);
    try std.testing.expectEqual(@as(u64, 44), dec.status.expunge_last_steps);
    try std.testing.expectEqual(@as(u64, 70), dec.status.expunge_last_blocks_skipped);
    try std.testing.expectEqual(s.expunge_last_receipt_id.?, dec.status.expunge_last_receipt_id.?);

    s.expunge_last_receipt_id = null;
    s.expunge_running = false;
    s.expunge_blocked = false;
    res.status = s;
    const enc2 = try encodeAuditPageResultFixed(&out, .status, &res);
    try decodeAuditPageResult(enc2, .status, &dec);
    try std.testing.expect(!dec.status.expunge_running);
    try std.testing.expect(dec.status.expunge_last_receipt_id == null);
}
