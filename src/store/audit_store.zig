//! Audit record codec, Bloom filters, control records and startup checks.
//!
//! The audit log stores append-only CBOR records in `audit` under
//! `0x01 || be64(seq) || be16(part)` and metadata in `audit_meta`:
//!
//! - `0x00state`: schema version, log id, consumed restore id, next sequence
//! - `0x00prune`: guard clock, cleanup cursor and bounded removed ranges
//! - `0x00expunge`: running expunge job state (removed when the job finishes)
//! - `0x00explast`: receipt id and totals of the last finished expunge job
//! - `0x10 || be64(block)`: 16384-byte Bloom filter of a closed block
//! - `0x11 || be64(block)`: closed block time range and cleanup state
//!
//! The record codec allocates nothing. Encoders write into caller buffers;
//! decoders return slices into the encoded record.

const std = @import("std");
const backend_mod = @import("backend");
const cbor = @import("cbor");
const validate = @import("validate");

pub const NS_AUDIT = "audit";
pub const NS_AUDIT_META = "audit_meta";
pub const NAMESPACES = [_][]const u8{ NS_AUDIT, NS_AUDIT_META };

pub const KEY_STATE = "\x00state";
pub const KEY_PRUNE = "\x00prune";
pub const KEY_EXPUNGE = "\x00expunge";
pub const KEY_EXPUNGE_LAST = "\x00explast";
pub const EXPUNGE_PROOFS_MAX: usize = 32;
pub const EXPUNGE_MARKER_ID_BYTES: usize = 16;
pub const EXPUNGE_DIGEST_BYTES: usize = 32;
pub const MAX_EXPUNGE_JOB_BYTES: usize = 1024;
pub const MAX_EXPUNGE_LAST_BYTES: usize = 256;
pub const KEY_STATE_LEN = KEY_STATE.len;
pub const KEY_PRUNE_LEN = KEY_PRUNE.len;
pub const KEY_EXPUNGE_LEN = KEY_EXPUNGE.len;

pub const SCHEMA_MARKER_KEY = "\x00identityd-schema-v1";
pub const SCHEMA_MARKER_VALUE = "1";
pub const SCHEMA_VERSION: u64 = 1;

pub const RECORD_PREFIX: u8 = 0x01;
pub const FILTER_PREFIX: u8 = 0x10;
pub const BLOCK_STATE_PREFIX: u8 = 0x11;
pub const RECORD_KEY_LEN = 11;
pub const BLOCK_KEY_LEN = 9;
pub const RECORD_MAX_BYTES: usize = 4096;
pub const DELETE_EDGES_PER_PART: usize = 7;
pub const MAX_DELETE_EDGES: usize = 16384;
pub const MAX_DELETE_PARTS: usize =
    std.math.divCeil(usize, MAX_DELETE_EDGES, DELETE_EDGES_PER_PART) catch unreachable;
pub const PART_HEADER_BYTES: usize = @sizeOf(u32);
pub const PENDING_BYTES_MAX: usize = 16 * 1024 * 1024;
pub const DEFAULT_CLIENT_NAME_MAX: usize = 64;
pub const TLS_PEER_BYTES_IPV4: usize = 7;
pub const TLS_PEER_BYTES_IPV6: usize = 19;
pub const TLS_PEER_BYTES_MAX: usize = TLS_PEER_BYTES_IPV6;
pub const MAX_ID_LEN: usize = validate.MAX_ID_LEN;
pub const MAX_EDGE_TYPE_LEN: usize = validate.MAX_EDGE_TYPE_LEN;
pub const MAX_EDGE_COPY_BYTES: usize =
    DELETE_EDGES_PER_PART * (MAX_ID_LEN + MAX_EDGE_TYPE_LEN + MAX_ID_LEN);

pub const BLOOM_BLOCK_RECORDS: usize = 4096;
pub const BLOOM_BYTES: usize = 16384;
pub const BLOOM_BITS: usize = BLOOM_BYTES * 8;
pub const BLOOM_HASHES: usize = 8;
pub const BLOOM_POSITION_BYTES: usize = @sizeOf(u32);
pub const MAX_REMOVED_RANGES: usize = 64;

/// Filter ids a normal record can name: one target id or edge endpoints.
pub const MAX_NORMAL_FILTER_IDS: usize = 2;
/// Filter ids a delete part can name: target id plus seven edge pairs.
pub const MAX_DELETE_FILTER_IDS: usize = 1 + 2 * DELETE_EDGES_PER_PART;
pub const MAX_NORMAL_BLOOM_POSITIONS: usize = MAX_NORMAL_FILTER_IDS * BLOOM_HASHES;
pub const MAX_DELETE_BLOOM_POSITIONS: usize = MAX_DELETE_FILTER_IDS * BLOOM_HASHES;
/// Pending part header: key placeholder, value length, part number, bloom count.
pub const PART_FIXED_BYTES: usize = RECORD_KEY_LEN + PART_HEADER_BYTES +
    @sizeOf(u16) + @sizeOf(u8);
pub const MAX_NORMAL_RECORD_RESERVE: usize = PART_FIXED_BYTES +
    MAX_NORMAL_BLOOM_POSITIONS * BLOOM_POSITION_BYTES + RECORD_MAX_BYTES;
pub const MAX_DELETE_PART_BYTES: usize = PART_FIXED_BYTES +
    MAX_DELETE_BLOOM_POSITIONS * BLOOM_POSITION_BYTES + RECORD_MAX_BYTES;
pub const MAX_DELETE_BYTES_BOUND: usize = MAX_DELETE_PARTS * MAX_DELETE_PART_BYTES;

pub const MAX_STATE_BYTES: usize = 256;
pub const MAX_PRUNE_BYTES: usize = 4096;
pub const MAX_BLOCK_STATE_BYTES: usize = 256;

comptime {
    std.debug.assert(MAX_DELETE_PARTS == 2341);
    std.debug.assert(MAX_DELETE_BYTES_BOUND <= PENDING_BYTES_MAX);
    std.debug.assert(MAX_NORMAL_RECORD_RESERVE <= PENDING_BYTES_MAX);
    std.debug.assert(MAX_DELETE_PART_BYTES <= PENDING_BYTES_MAX);
    std.debug.assert(RECORD_MAX_BYTES <= PENDING_BYTES_MAX);
    std.debug.assert(DELETE_EDGES_PER_PART * 3 <= RECORD_MAX_BYTES);
    std.debug.assert(TLS_PEER_BYTES_IPV4 < TLS_PEER_BYTES_IPV6);
    std.debug.assert(BLOOM_BITS % 8 == 0);
    std.debug.assert(BLOOM_HASHES >= 2);
    std.debug.assert(MAX_NORMAL_FILTER_IDS <= 1 + 2 * DELETE_EDGES_PER_PART);
    std.debug.assert(MAX_BLOCK_STATE_BYTES <= MAX_PRUNE_BYTES);
}

pub const RecordField = struct {
    pub const version: u8 = 0;
    pub const wall_sec: u8 = 1;
    pub const wall_nsec: u8 = 2;
    pub const operation: u8 = 3;
    pub const client: u8 = 4;
    pub const transport: u8 = 5;
    pub const peer_uid: u8 = 6;
    pub const peer_bytes: u8 = 7;
    pub const id: u8 = 8;
    pub const edge_from: u8 = 9;
    pub const edge_type: u8 = 10;
    pub const edge_to: u8 = 11;
    pub const credential_kind: u8 = 12;
    pub const credential_types: u8 = 13;
    pub const edges: u8 = 14;
    pub const part: u8 = 15;
    pub const more: u8 = 16;
    pub const redaction_count: u8 = 17;
    pub const log_id: u8 = 18;
    pub const kind_type: u8 = 19;
    pub const guard_sec: u8 = 20;
    pub const guard_nsec: u8 = 21;
    pub const expunge_marker_id: u8 = 22;
    pub const expunge_records_changed: u8 = 23;
    pub const expunge_fields_redacted: u8 = 24;
    pub const expunge_proofs: u8 = 25;
    pub const restore: u8 = 26;
    pub const chain_anchor: u8 = 27;
    pub const prev_mac: u8 = 28;
    pub const mac: u8 = 29;
    pub const max: u8 = mac;
};

pub const OpCode = enum(u8) {
    set_password = 1,
    set_totp = 2,
    remove_credential = 3,
    add_edge = 4,
    remove_edge = 5,
    delete_identity = 6,
    delete_group = 7,
    create_identity = 8,
    create_group = 9,
    expunge_marker = 10,
    restore = 11,
};

pub const Transport = enum(u8) {
    unix = 1,
    tls = 2,
};

pub const EdgeTriple = struct {
    from: []const u8,
    edge_type: []const u8,
    to: []const u8,
};

pub const ExpungeProof = struct {
    seq: u64,
    part: u16,
    digest: [EXPUNGE_DIGEST_BYTES]u8,
};

pub const RestoreInfo = struct {
    manifest_digest: [32]u8,
    restore_id: [16]u8,
};

pub const RecordFields = struct {
    op: OpCode,
    wall_sec: u64 = 0,
    wall_nsec: u32 = 0,
    guard_sec: u64 = 0,
    guard_nsec: u32 = 0,
    log_id: [16]u8 = [_]u8{0} ** 16,
    client: []const u8 = "",
    transport: u8 = 0,
    peer_uid: ?u64 = null,
    peer_bytes: []const u8 = "",
    id: ?[]const u8 = null,
    from: ?[]const u8 = null,
    edge_type: ?[]const u8 = null,
    to: ?[]const u8 = null,
    credential_kind: ?u8 = null,
    credential_types: ?u8 = null,
    edges: []const EdgeTriple = &.{},
    part: ?u16 = null,
    more: ?bool = null,
    redaction_count: ?u64 = null,
    kind_type: ?u8 = null,
    marker_id: ?[16]u8 = null,
    expunge_records_changed: ?u64 = null,
    expunge_fields_redacted: ?u64 = null,
    expunge_proofs: []const ExpungeProof = &.{},
    restore: ?RestoreInfo = null,
};

pub const EncodeError = error{ NoSpace, BadRecord };

const CborWriter = struct {
    out: []u8,
    pos: usize = 0,

    fn head(self: *CborWriter, major: u3, val: u64) EncodeError!void {
        const mt: u8 = @as(u8, major) << 5;
        if (val < 24) {
            try self.byte(mt | @as(u8, @intCast(val)));
        } else if (val <= 0xff) {
            try self.byte(mt | 24);
            try self.byte(@intCast(val));
        } else if (val <= 0xffff) {
            try self.byte(mt | 25);
            var b: [2]u8 = undefined;
            std.mem.writeInt(u16, &b, @intCast(val), .big);
            try self.bytes(&b);
        } else if (val <= 0xffffffff) {
            try self.byte(mt | 26);
            var b: [4]u8 = undefined;
            std.mem.writeInt(u32, &b, @intCast(val), .big);
            try self.bytes(&b);
        } else {
            try self.byte(mt | 27);
            var b: [8]u8 = undefined;
            std.mem.writeInt(u64, &b, val, .big);
            try self.bytes(&b);
        }
    }

    fn byte(self: *CborWriter, b: u8) EncodeError!void {
        if (self.pos >= self.out.len) return error.NoSpace;
        self.out[self.pos] = b;
        self.pos += 1;
    }

    fn bytes(self: *CborWriter, data: []const u8) EncodeError!void {
        if (data.len > self.out.len - self.pos) return error.NoSpace;
        @memcpy(self.out[self.pos..][0..data.len], data);
        self.pos += data.len;
    }

    fn uint(self: *CborWriter, val: u64) EncodeError!void {
        try self.head(0, val);
    }

    fn text(self: *CborWriter, s: []const u8) EncodeError!void {
        try self.head(3, s.len);
        try self.bytes(s);
    }

    fn byteString(self: *CborWriter, s: []const u8) EncodeError!void {
        try self.head(2, s.len);
        try self.bytes(s);
    }

    fn arrayHead(self: *CborWriter, len: usize) EncodeError!void {
        try self.head(4, len);
    }

    fn mapHead(self: *CborWriter, len: usize) EncodeError!void {
        try self.head(5, len);
    }

    fn boolValue(self: *CborWriter, val: bool) EncodeError!void {
        try self.byte(if (val) 0xf5 else 0xf4);
    }
};

fn idOk(s: []const u8) bool {
    validate.id(s) catch return false;
    return true;
}

fn edgeTypeOk(s: []const u8) bool {
    validate.edgeType(s) catch return false;
    return true;
}

fn clientNameOk(s: []const u8) bool {
    if (s.len == 0 or s.len > DEFAULT_CLIENT_NAME_MAX) return false;
    if (!std.unicode.utf8ValidateSlice(s)) return false;
    return std.mem.indexOfScalar(u8, s, 0) == null;
}

fn fieldCount(fields: *const RecordFields) EncodeError!usize {
    if (fields.wall_nsec >= std.time.ns_per_s) return error.BadRecord;
    if (fields.guard_nsec >= std.time.ns_per_s) return error.BadRecord;
    var count: usize = 4; // version, wall seconds, wall nanoseconds, operation
    if (fields.client.len > 0) count += 1;
    if (fields.transport != 0) count += 1;
    if (fields.peer_uid != null) count += 1;
    if (fields.peer_bytes.len > 0) count += 1;
    if (fields.id != null) count += 1;
    if (fields.from != null) count += 1;
    if (fields.edge_type != null) count += 1;
    if (fields.to != null) count += 1;
    if (fields.credential_kind != null) count += 1;
    if (fields.credential_types != null) count += 1;
    const has_delete = fields.part != null or fields.more != null;
    if (has_delete) {
        if (fields.part == null or fields.more == null) return error.BadRecord;
        if (fields.edges.len > DELETE_EDGES_PER_PART) return error.BadRecord;
        count += 3; // edges, part, more
    } else if (fields.edges.len > 0) {
        return error.BadRecord;
    }
    if (fields.redaction_count != null) count += 1;
    count += 1; // log id
    if (fields.kind_type != null) count += 1;
    count += 2; // guard seconds, guard nanoseconds
    if (fields.marker_id != null) count += 1;
    if (fields.expunge_records_changed != null) count += 1;
    if (fields.expunge_fields_redacted != null) count += 1;
    if (fields.expunge_proofs.len > 0) {
        if (fields.expunge_proofs.len > EXPUNGE_PROOFS_MAX) return error.BadRecord;
        count += 1;
    }
    if (fields.restore != null) count += 1;
    if (count > RecordField.max + 1) return error.BadRecord;
    return count;
}

pub fn encodeRecord(out: []u8, fields: *const RecordFields) EncodeError![]const u8 {
    if (fields.wall_nsec >= std.time.ns_per_s) return error.BadRecord;
    if (fields.guard_nsec >= std.time.ns_per_s) return error.BadRecord;
    if (fields.client.len > DEFAULT_CLIENT_NAME_MAX) return error.BadRecord;
    if (fields.peer_bytes.len > TLS_PEER_BYTES_MAX) return error.BadRecord;
    if (fields.op == .restore or fields.restore != null) {
        if (fields.op != .restore or fields.restore == null) return error.BadRecord;
        if (fields.client.len != 0 or fields.transport != 0 or fields.peer_uid != null or
            fields.peer_bytes.len != 0 or fields.id != null or fields.from != null or
            fields.edge_type != null or fields.to != null or fields.credential_kind != null or
            fields.credential_types != null or fields.edges.len != 0 or fields.part != null or
            fields.more != null or fields.redaction_count != null or fields.kind_type != null or
            fields.marker_id != null or fields.expunge_records_changed != null or
            fields.expunge_fields_redacted != null or fields.expunge_proofs.len != 0)
        {
            return error.BadRecord;
        }
    }
    var w = CborWriter{ .out = out };
    try w.mapHead(try fieldCount(fields));
    try w.uint(RecordField.version);
    try w.uint(SCHEMA_VERSION);
    try w.uint(RecordField.wall_sec);
    try w.uint(fields.wall_sec);
    try w.uint(RecordField.wall_nsec);
    try w.uint(fields.wall_nsec);
    try w.uint(RecordField.operation);
    try w.uint(@intFromEnum(fields.op));
    if (fields.client.len > 0) {
        try w.uint(RecordField.client);
        try w.text(fields.client);
    }
    if (fields.transport != 0) {
        try w.uint(RecordField.transport);
        try w.uint(fields.transport);
    }
    if (fields.peer_uid) |uid| {
        try w.uint(RecordField.peer_uid);
        try w.uint(uid);
    }
    if (fields.peer_bytes.len > 0) {
        try w.uint(RecordField.peer_bytes);
        try w.byteString(fields.peer_bytes);
    }
    if (fields.id) |id| {
        try w.uint(RecordField.id);
        try w.text(id);
    }
    if (fields.from) |from| {
        try w.uint(RecordField.edge_from);
        try w.text(from);
    }
    if (fields.edge_type) |edge_type| {
        try w.uint(RecordField.edge_type);
        try w.text(edge_type);
    }
    if (fields.to) |to| {
        try w.uint(RecordField.edge_to);
        try w.text(to);
    }
    if (fields.credential_kind) |kind| {
        try w.uint(RecordField.credential_kind);
        try w.uint(kind);
    }
    if (fields.credential_types) |types| {
        try w.uint(RecordField.credential_types);
        try w.uint(types);
    }
    if (fields.part) |part| {
        try w.uint(RecordField.edges);
        try w.arrayHead(fields.edges.len);
        for (fields.edges) |edge| {
            try w.arrayHead(3);
            try w.text(edge.from);
            try w.text(edge.edge_type);
            try w.text(edge.to);
        }
        try w.uint(RecordField.part);
        try w.uint(part);
        try w.uint(RecordField.more);
        try w.boolValue(fields.more.?);
    }
    if (fields.redaction_count) |count| {
        try w.uint(RecordField.redaction_count);
        try w.uint(count);
    }
    try w.uint(RecordField.log_id);
    try w.byteString(&fields.log_id);
    if (fields.kind_type) |kind_type| {
        try w.uint(RecordField.kind_type);
        try w.uint(kind_type);
    }
    try w.uint(RecordField.guard_sec);
    try w.uint(fields.guard_sec);
    try w.uint(RecordField.guard_nsec);
    try w.uint(fields.guard_nsec);
    if (fields.marker_id) |mid| {
        try w.uint(RecordField.expunge_marker_id);
        try w.byteString(&mid);
    }
    if (fields.expunge_records_changed) |n| {
        try w.uint(RecordField.expunge_records_changed);
        try w.uint(n);
    }
    if (fields.expunge_fields_redacted) |n| {
        try w.uint(RecordField.expunge_fields_redacted);
        try w.uint(n);
    }
    if (fields.expunge_proofs.len > 0) {
        if (fields.expunge_proofs.len > EXPUNGE_PROOFS_MAX) return error.BadRecord;
        try w.uint(RecordField.expunge_proofs);
        try w.arrayHead(fields.expunge_proofs.len);
        for (fields.expunge_proofs) |p| {
            try w.arrayHead(3);
            try w.uint(p.seq);
            try w.uint(p.part);
            try w.byteString(&p.digest);
        }
    }
    if (fields.restore) |ri| {
        try w.uint(RecordField.restore);
        try w.arrayHead(2);
        try w.byteString(&ri.manifest_digest);
        try w.byteString(&ri.restore_id);
    }
    if (w.pos > RECORD_MAX_BYTES) return error.NoSpace;
    return w.out[0..w.pos];
}

pub const DecodeError = cbor.ReadError || error{
    BadRecord,
    UnknownField,
    BadKeyOrder,
    MissingField,
    BadField,
    TooManyEdges,
    TrailingBytes,
    BadLogId,
};

pub const DecodedRecord = struct {
    version: u64 = 0,
    wall_sec: u64 = 0,
    wall_nsec: u32 = 0,
    op: OpCode = .set_password,
    client: []const u8 = "",
    transport: u8 = 0,
    peer_uint: ?u64 = null,
    peer_bytes: []const u8 = "",
    id: ?[]const u8 = null,
    from: ?[]const u8 = null,
    edge_type: ?[]const u8 = null,
    to: ?[]const u8 = null,
    credential_kind: ?u8 = null,
    credential_types: ?u8 = null,
    edges: [DELETE_EDGES_PER_PART]EdgeTriple = undefined,
    edge_count: u8 = 0,
    part: ?u16 = null,
    more: ?bool = null,
    redaction_count: ?u64 = null,
    log_id: [16]u8 = [_]u8{0} ** 16,
    kind_type: ?u8 = null,
    guard_sec: u64 = 0,
    guard_nsec: u32 = 0,
    marker_id: ?[16]u8 = null,
    expunge_records_changed: ?u64 = null,
    expunge_fields_redacted: ?u64 = null,
    proofs: [EXPUNGE_PROOFS_MAX]ExpungeProof = undefined,
    proof_count: u8 = 0,
    has_proofs_field: bool = false,
    restore: ?RestoreInfo = null,
};

fn readBool(r: *cbor.Reader) DecodeError!bool {
    const h = try r.readHead();
    if (h.major != 7) return error.BadField;
    if (h.arg == 20) return false;
    if (h.arg == 21) return true;
    return error.BadField;
}

fn readArrayLen(r: *cbor.Reader) DecodeError!u64 {
    const h = try r.readHead();
    if (h.major != 4) return error.BadField;
    return h.arg;
}

fn decodeU8(r: *cbor.Reader) DecodeError!u8 {
    return std.math.cast(u8, try r.readUint()) orelse error.BadField;
}

fn decodeU16(r: *cbor.Reader) DecodeError!u16 {
    return std.math.cast(u16, try r.readUint()) orelse error.BadField;
}

fn decodeU32(r: *cbor.Reader) DecodeError!u32 {
    return std.math.cast(u32, try r.readUint()) orelse error.BadField;
}

pub fn decodeRecord(data: []const u8) DecodeError!DecodedRecord {
    if (data.len > RECORD_MAX_BYTES) return error.BadRecord;
    var r = cbor.Reader.init(data);
    const n = try r.readMapLen();
    if (n > RecordField.max + 1) return error.BadRecord;
    var d: DecodedRecord = .{};
    var version_seen = false;
    var wall_sec_seen = false;
    var wall_nsec_seen = false;
    var op_seen = false;
    var log_id_seen = false;
    var guard_sec_seen = false;
    var guard_nsec_seen = false;
    var last_key: i32 = -1;
    var i: u64 = 0;
    while (i < n) : (i += 1) {
        const key_raw = try r.readUint();
        const key = std.math.cast(u8, key_raw) orelse return error.UnknownField;
        if (key > RecordField.max) return error.UnknownField;
        if (@as(i32, key) <= last_key) return error.BadKeyOrder;
        last_key = key;
        switch (key) {
            RecordField.version => {
                if (version_seen) return error.BadRecord;
                version_seen = true;
                d.version = try r.readUint();
                if (d.version != SCHEMA_VERSION) return error.BadRecord;
            },
            RecordField.wall_sec => {
                if (wall_sec_seen) return error.BadRecord;
                wall_sec_seen = true;
                d.wall_sec = try r.readUint();
            },
            RecordField.wall_nsec => {
                if (wall_nsec_seen) return error.BadRecord;
                wall_nsec_seen = true;
                const raw = try r.readUint();
                if (raw >= std.time.ns_per_s) return error.BadField;
                d.wall_nsec = @intCast(raw);
            },
            RecordField.operation => {
                if (op_seen) return error.BadRecord;
                op_seen = true;
                const raw = try decodeU8(&r);
                d.op = std.meta.intToEnum(OpCode, raw) catch return error.BadField;
            },
            RecordField.client => {
                const s = try r.readText();
                if (!clientNameOk(s)) return error.BadField;
                d.client = s;
            },
            RecordField.transport => {
                const raw = try decodeU8(&r);
                if (raw != @intFromEnum(Transport.unix) and raw != @intFromEnum(Transport.tls)) {
                    return error.BadField;
                }
                d.transport = raw;
            },
            RecordField.peer_uid => d.peer_uint = try r.readUint(),
            RecordField.peer_bytes => {
                const b = try r.readBytes();
                if (b.len != TLS_PEER_BYTES_IPV4 and b.len != TLS_PEER_BYTES_IPV6) {
                    return error.BadField;
                }
                d.peer_bytes = b;
            },
            RecordField.id => {
                const s = try r.readText();
                if (s.len != 0 and !idOk(s)) return error.BadField;
                d.id = s;
            },
            RecordField.edge_from => {
                const s = try r.readText();
                if (s.len != 0 and !idOk(s)) return error.BadField;
                d.from = s;
            },
            RecordField.edge_type => {
                const s = try r.readText();
                if (!edgeTypeOk(s)) return error.BadField;
                d.edge_type = s;
            },
            RecordField.edge_to => {
                const s = try r.readText();
                if (s.len != 0 and !idOk(s)) return error.BadField;
                d.to = s;
            },
            RecordField.credential_kind => {
                const raw = try decodeU8(&r);
                if (raw > 3) return error.BadField;
                d.credential_kind = raw;
            },
            RecordField.credential_types => {
                const raw = try decodeU8(&r);
                if (raw > 0x0f) return error.BadField;
                d.credential_types = raw;
            },
            RecordField.edges => {
                const count = try readArrayLen(&r);
                if (count > DELETE_EDGES_PER_PART) return error.TooManyEdges;
                var j: usize = 0;
                while (j < count) : (j += 1) {
                    if (try readArrayLen(&r) != 3) return error.BadField;
                    const from = try r.readText();
                    const edge_type = try r.readText();
                    const to = try r.readText();
                    if ((from.len != 0 and !idOk(from)) or !edgeTypeOk(edge_type) or
                        (to.len != 0 and !idOk(to)))
                    {
                        return error.BadField;
                    }
                    d.edges[j] = .{ .from = from, .edge_type = edge_type, .to = to };
                }
                d.edge_count = @intCast(count);
            },
            RecordField.part => d.part = try decodeU16(&r),
            RecordField.more => d.more = try readBool(&r),
            RecordField.redaction_count => d.redaction_count = try r.readUint(),
            RecordField.log_id => {
                if (log_id_seen) return error.BadRecord;
                log_id_seen = true;
                const b = try r.readBytes();
                if (b.len != 16) return error.BadLogId;
                @memcpy(&d.log_id, b);
            },
            RecordField.kind_type => {
                const raw = try decodeU8(&r);
                if (raw > 2) return error.BadField;
                d.kind_type = raw;
            },
            RecordField.guard_sec => {
                if (guard_sec_seen) return error.BadRecord;
                guard_sec_seen = true;
                d.guard_sec = try r.readUint();
            },
            RecordField.guard_nsec => {
                if (guard_nsec_seen) return error.BadRecord;
                guard_nsec_seen = true;
                const raw = try r.readUint();
                if (raw >= std.time.ns_per_s) return error.BadField;
                d.guard_nsec = @intCast(raw);
            },
            RecordField.expunge_marker_id => {
                const b = try r.readBytes();
                if (b.len != EXPUNGE_MARKER_ID_BYTES) return error.BadField;
                var a: [EXPUNGE_MARKER_ID_BYTES]u8 = undefined;
                @memcpy(&a, b);
                d.marker_id = a;
            },
            RecordField.expunge_records_changed => d.expunge_records_changed = try r.readUint(),
            RecordField.expunge_fields_redacted => d.expunge_fields_redacted = try r.readUint(),
            RecordField.expunge_proofs => {
                const count = try readArrayLen(&r);
                if (count == 0 or count > EXPUNGE_PROOFS_MAX) return error.BadField;
                d.has_proofs_field = true;
                var j: usize = 0;
                while (j < count) : (j += 1) {
                    if (try readArrayLen(&r) != 3) return error.BadField;
                    const seq = try r.readUint();
                    const part = try decodeU16(&r);
                    const dg = try r.readBytes();
                    if (dg.len != EXPUNGE_DIGEST_BYTES) return error.BadField;
                    d.proofs[j].seq = seq;
                    d.proofs[j].part = part;
                    @memcpy(&d.proofs[j].digest, dg);
                }
                d.proof_count = @intCast(count);
            },
            RecordField.restore => {
                if (d.restore != null) return error.BadRecord;
                if (try readArrayLen(&r) != 2) return error.BadField;
                const dg = try r.readBytes();
                if (dg.len != 32) return error.BadField;
                const rid = try r.readBytes();
                if (rid.len != 16) return error.BadField;
                var info: RestoreInfo = undefined;
                @memcpy(&info.manifest_digest, dg);
                @memcpy(&info.restore_id, rid);
                d.restore = info;
            },
            RecordField.chain_anchor,
            RecordField.prev_mac,
            RecordField.mac,
            => try r.skip(),
            else => return error.UnknownField,
        }
    }
    if (!r.atEnd()) return error.TrailingBytes;
    if (!version_seen or !wall_sec_seen or !wall_nsec_seen or !op_seen or
        !log_id_seen or !guard_sec_seen or !guard_nsec_seen)
    {
        return error.MissingField;
    }
    try validateDecoded(&d);
    return d;
}

fn validateDecoded(d: *const DecodedRecord) DecodeError!void {
    if (d.op != .restore and d.restore != null) return error.BadField;
    if (d.op != .expunge_marker and (d.marker_id != null or
        d.expunge_records_changed != null or d.expunge_fields_redacted != null or
        d.has_proofs_field or d.proof_count != 0))
    {
        return error.BadField;
    }
    switch (d.op) {
        .set_password, .set_totp => {
            if (d.id == null) return error.MissingField;
        },
        .remove_credential => {
            if (d.id == null or d.credential_kind == null or d.credential_types == null) {
                return error.MissingField;
            }
        },
        .add_edge, .remove_edge => {
            if (d.from == null or d.edge_type == null or d.to == null) return error.MissingField;
        },
        .delete_identity, .delete_group => {
            if (d.id == null or d.part == null or d.more == null or d.credential_types == null) {
                return error.MissingField;
            }
        },
        .create_identity, .create_group => {
            if (d.id == null or d.kind_type == null) return error.MissingField;
        },
        .expunge_marker => {
            if (d.marker_id == null or d.expunge_records_changed == null or
                d.expunge_fields_redacted == null)
            {
                return error.MissingField;
            }
            if (d.id != null or d.from != null or d.to != null or d.edge_type != null or
                d.credential_kind != null or d.credential_types != null or
                d.edge_count != 0 or d.part != null or d.more != null or
                d.redaction_count != null or d.kind_type != null)
            {
                return error.BadField;
            }
            if (d.expunge_fields_redacted.? < d.expunge_records_changed.?) return error.BadField;
            if (d.has_proofs_field) {
                if (d.proof_count == 0 or d.expunge_records_changed.? != d.proof_count) {
                    return error.BadField;
                }
            } else if (d.proof_count != 0) return error.BadField;
        },
        .restore => {
            if (d.restore == null) return error.MissingField;
            if (d.client.len != 0 or d.transport != 0 or d.peer_uint != null or
                d.peer_bytes.len != 0 or d.id != null or d.from != null or
                d.to != null or d.edge_type != null or d.credential_kind != null or
                d.credential_types != null or d.edge_count != 0 or d.part != null or
                d.more != null or d.redaction_count != null or d.kind_type != null)
            {
                return error.BadField;
            }
        },
    }
    if (d.op != .expunge_marker) {
        var empty_ids: u64 = 0;
        if (d.id) |s| {
            if (s.len == 0) empty_ids += 1;
        }
        if (d.from) |s| {
            if (s.len == 0) empty_ids += 1;
        }
        if (d.to) |s| {
            if (s.len == 0) empty_ids += 1;
        }
        for (d.edges[0..d.edge_count]) |edge| {
            if (edge.from.len == 0) empty_ids += 1;
            if (edge.to.len == 0) empty_ids += 1;
        }
        if (d.redaction_count) |rc| {
            if (empty_ids == 0 or rc != empty_ids) return error.BadField;
        } else if (empty_ids != 0) return error.BadField;
    }
    if (d.op != .restore) {
        if (d.client.len == 0) return error.MissingField;
        if (d.transport == @intFromEnum(Transport.unix)) {
            if (d.peer_uint == null) return error.MissingField;
        } else if (d.transport == @intFromEnum(Transport.tls)) {
            if (d.peer_bytes.len != TLS_PEER_BYTES_IPV4 and
                d.peer_bytes.len != TLS_PEER_BYTES_IPV6)
            {
                return error.MissingField;
            }
        } else {
            return error.MissingField;
        }
    }
}

pub fn validateRecord(data: []const u8) DecodeError!void {
    _ = try decodeRecord(data);
}

/// True when `d` names `target` as subject or either edge endpoint (including
/// multi-part delete edge endpoints). Empty strings never match a target id.
pub fn recordHasId(d: *const DecodedRecord, target: []const u8) bool {
    if (target.len == 0) return false;
    if (d.id) |s| if (std.mem.eql(u8, s, target)) return true;
    if (d.from) |s| if (std.mem.eql(u8, s, target)) return true;
    if (d.to) |s| if (std.mem.eql(u8, s, target)) return true;
    for (d.edges[0..d.edge_count]) |edge| {
        if (std.mem.eql(u8, edge.from, target) or std.mem.eql(u8, edge.to, target)) return true;
    }
    return false;
}

pub fn addDecodedIdsToFilter(d: *const DecodedRecord, filter: *[BLOOM_BYTES]u8) void {
    if (d.id) |id| if (id.len > 0) bloomAdd(filter, id);
    if (d.from) |from| if (from.len > 0) bloomAdd(filter, from);
    if (d.to) |to| if (to.len > 0) bloomAdd(filter, to);
    var i: usize = 0;
    while (i < d.edge_count) : (i += 1) {
        if (d.edges[i].from.len > 0) bloomAdd(filter, d.edges[i].from);
        if (d.edges[i].to.len > 0) bloomAdd(filter, d.edges[i].to);
    }
}

pub fn addRecordIdsToFilter(data: []const u8, filter: *[BLOOM_BYTES]u8) DecodeError!void {
    const d = try decodeRecord(data);
    addDecodedIdsToFilter(&d, filter);
}

pub fn fnv1a64(data: []const u8) u64 {
    var h: u64 = 0xcbf29ce484222325;
    for (data) |b| {
        h ^= b;
        h *%= 0x100000001b3;
    }
    return h;
}

fn splitmix64(x: u64) u64 {
    var z = x +% 0x9e3779b97f4a7c15;
    z = (z ^ (z >> 30)) *% 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) *% 0x94d049bb133111eb;
    return z ^ (z >> 31);
}

pub fn bloomClear(filter: *[BLOOM_BYTES]u8) void {
    @memset(filter, 0);
}

fn bloomPosition(h1: u64, h2: u64, index: usize) u32 {
    return @intCast((@as(u128, h1) + @as(u128, index) * @as(u128, h2)) % BLOOM_BITS);
}

pub fn bloomSetPosition(filter: *[BLOOM_BYTES]u8, bit: u32) void {
    std.debug.assert(bit < BLOOM_BITS);
    filter[bit / 8] |= @as(u8, 1) << @intCast(bit % 8);
}

pub fn bloomAdd(filter: *[BLOOM_BYTES]u8, id: []const u8) void {
    const h1 = fnv1a64(id);
    const h2 = splitmix64(h1) | 1;
    var i: usize = 0;
    while (i < BLOOM_HASHES) : (i += 1) {
        bloomSetPosition(filter, bloomPosition(h1, h2, i));
    }
}

pub fn bloomHas(filter: *const [BLOOM_BYTES]u8, id: []const u8) bool {
    const h1 = fnv1a64(id);
    const h2 = splitmix64(h1) | 1;
    var i: usize = 0;
    while (i < BLOOM_HASHES) : (i += 1) {
        const bit = bloomPosition(h1, h2, i);
        if (filter[bit / 8] & (@as(u8, 1) << @intCast(bit % 8)) == 0) return false;
    }
    return true;
}

fn appendBloomPositions(id: []const u8, out: []u32, count: *usize) void {
    if (id.len == 0) return;
    const h1 = fnv1a64(id);
    const h2 = splitmix64(h1) | 1;
    var i: usize = 0;
    while (i < BLOOM_HASHES) : (i += 1) {
        std.debug.assert(count.* < out.len);
        out[count.*] = bloomPosition(h1, h2, i);
        count.* += 1;
    }
}

pub fn decodedBloomPositions(d: *const DecodedRecord, out: []u32) usize {
    var count: usize = 0;
    if (d.id) |id| appendBloomPositions(id, out, &count);
    if (d.from) |from| appendBloomPositions(from, out, &count);
    if (d.to) |to| appendBloomPositions(to, out, &count);
    var i: usize = 0;
    while (i < d.edge_count) : (i += 1) {
        appendBloomPositions(d.edges[i].from, out, &count);
        appendBloomPositions(d.edges[i].to, out, &count);
    }
    return count;
}

pub fn recordKey(out: *[RECORD_KEY_LEN]u8, seq: u64, part: u16) []const u8 {
    out[0] = RECORD_PREFIX;
    std.mem.writeInt(u64, out[1..9], seq, .big);
    std.mem.writeInt(u16, out[9..11], part, .big);
    return out[0..RECORD_KEY_LEN];
}

pub fn blockKey(out: *[BLOCK_KEY_LEN]u8, prefix: u8, block: u64) []const u8 {
    out[0] = prefix;
    std.mem.writeInt(u64, out[1..9], block, .big);
    return out[0..BLOCK_KEY_LEN];
}

pub fn keySeq(key: []const u8) ?u64 {
    if (key.len != RECORD_KEY_LEN or key[0] != RECORD_PREFIX) return null;
    return std.mem.readInt(u64, key[1..9], .big);
}

pub fn keyPart(key: []const u8) ?u16 {
    if (key.len != RECORD_KEY_LEN or key[0] != RECORD_PREFIX) return null;
    return std.mem.readInt(u16, key[9..11], .big);
}

pub fn deletePartsMax(edges_max: u32) usize {
    if (edges_max == 0) return 1;
    return (@as(usize, edges_max) + DELETE_EDGES_PER_PART - 1) / DELETE_EDGES_PER_PART;
}

pub fn blockNumberOfSeq(seq: u64) u64 {
    std.debug.assert(seq >= 1);
    return (seq - 1) / BLOOM_BLOCK_RECORDS;
}

pub fn blockFirstSeq(block: u64) u64 {
    return block * BLOOM_BLOCK_RECORDS + 1;
}

pub fn blockLastSeq(block: u64) u64 {
    return block * BLOOM_BLOCK_RECORDS + BLOOM_BLOCK_RECORDS;
}

pub const State = struct {
    schema_version: u64 = SCHEMA_VERSION,
    log_id: [16]u8 = [_]u8{0} ** 16,
    consumed_restore_id: ?[16]u8 = null,
    next_seq: u64 = 1,
};

pub const StateError = error{
    NoSpace,
    BadRecord,
    UnknownField,
    BadKeyOrder,
    MissingField,
    BadField,
};

pub fn encodeState(out: []u8, state: *const State) StateError![]const u8 {
    if (state.schema_version != SCHEMA_VERSION or state.next_seq == 0) return error.BadField;
    var w = CborWriter{ .out = out };
    const count: usize = if (state.consumed_restore_id != null) 4 else 3;
    try w.mapHead(count);
    try w.uint(0);
    try w.uint(state.schema_version);
    try w.uint(1);
    try w.byteString(&state.log_id);
    if (state.consumed_restore_id) |rid| {
        try w.uint(2);
        try w.byteString(&rid);
    }
    try w.uint(3);
    try w.uint(state.next_seq);
    if (w.pos > MAX_STATE_BYTES) return error.NoSpace;
    return w.out[0..w.pos];
}

pub fn decodeState(data: []const u8) DecodeError!State {
    if (data.len > MAX_STATE_BYTES) return error.BadRecord;
    var r = cbor.Reader.init(data);
    const n = try r.readMapLen();
    if (n > 4) return error.BadRecord;
    var state: State = .{};
    var seen_version = false;
    var seen_log = false;
    var seen_next = false;
    var last_key: i32 = -1;
    var i: u64 = 0;
    while (i < n) : (i += 1) {
        const k = try r.readUint();
        if (k > 3 or @as(i32, @intCast(k)) <= last_key) return error.BadKeyOrder;
        last_key = @intCast(k);
        switch (k) {
            0 => {
                if (seen_version) return error.BadRecord;
                seen_version = true;
                state.schema_version = try r.readUint();
                if (state.schema_version != SCHEMA_VERSION) return error.BadField;
            },
            1 => {
                if (seen_log) return error.BadRecord;
                seen_log = true;
                const b = try r.readBytes();
                if (b.len != 16) return error.BadLogId;
                @memcpy(&state.log_id, b);
            },
            2 => {
                const b = try r.readBytes();
                if (b.len != 16) return error.BadLogId;
                var rid: [16]u8 = undefined;
                @memcpy(&rid, b);
                state.consumed_restore_id = rid;
            },
            3 => {
                if (seen_next) return error.BadRecord;
                seen_next = true;
                state.next_seq = try r.readUint();
                if (state.next_seq == 0) return error.BadField;
            },
            else => return error.UnknownField,
        }
    }
    if (!r.atEnd()) return error.BadRecord;
    if (!seen_version or !seen_log or !seen_next) return error.MissingField;
    return state;
}

pub const RemovedRange = struct {
    first_seq: u64 = 0,
    last_seq: u64 = 0,
};

pub const PruneState = struct {
    version: u64 = 1,
    guard_sec: u64 = 0,
    guard_nsec: u32 = 0,
    cursor_seq: u64 = 0,
    cursor_part: u16 = 0,
    removed_records: u64 = 0,
    removed_bytes: u64 = 0,
    ranges: [MAX_REMOVED_RANGES]RemovedRange =
        [_]RemovedRange{.{}} ** MAX_REMOVED_RANGES,
    ranges_len: u8 = 0,
    ranges_evicted: u64 = 0,
    chain_anchor: [32]u8 = [_]u8{0} ** 32,
};

pub fn encodePrune(out: []u8, prune: *const PruneState) StateError![]const u8 {
    if (prune.version != 1 or prune.guard_nsec >= std.time.ns_per_s) return error.BadField;
    if (prune.ranges_len > MAX_REMOVED_RANGES) return error.BadField;
    var w = CborWriter{ .out = out };
    try w.mapHead(10);
    try w.uint(0);
    try w.uint(prune.version);
    try w.uint(1);
    try w.uint(prune.guard_sec);
    try w.uint(2);
    try w.uint(prune.guard_nsec);
    try w.uint(3);
    try w.uint(prune.cursor_seq);
    try w.uint(4);
    try w.uint(prune.cursor_part);
    try w.uint(5);
    try w.uint(prune.removed_records);
    try w.uint(6);
    try w.uint(prune.removed_bytes);
    try w.uint(7);
    try w.arrayHead(prune.ranges_len);
    for (prune.ranges[0..prune.ranges_len]) |range| {
        try w.arrayHead(2);
        try w.uint(range.first_seq);
        try w.uint(range.last_seq);
    }
    try w.uint(8);
    try w.uint(prune.ranges_evicted);
    try w.uint(9);
    try w.byteString(&prune.chain_anchor);
    if (w.pos > MAX_PRUNE_BYTES) return error.NoSpace;
    return w.out[0..w.pos];
}

pub fn decodePrune(data: []const u8) (DecodeError || error{TooManyRanges})!PruneState {
    if (data.len > MAX_PRUNE_BYTES) return error.BadRecord;
    var r = cbor.Reader.init(data);
    const n = try r.readMapLen();
    if (n > 10) return error.BadRecord;
    var p: PruneState = .{};
    var seen_version = false;
    var seen_guard_sec = false;
    var seen_guard_nsec = false;
    var seen_cursor = false;
    var seen_ranges = false;
    var seen_evicted = false;
    var seen_anchor = false;
    var last_key: i32 = -1;
    var i: u64 = 0;
    while (i < n) : (i += 1) {
        const k = try r.readUint();
        if (k > 9 or @as(i32, @intCast(k)) <= last_key) return error.BadKeyOrder;
        last_key = @intCast(k);
        switch (k) {
            0 => {
                seen_version = true;
                p.version = try r.readUint();
                if (p.version != 1) return error.BadField;
            },
            1 => {
                p.guard_sec = try r.readUint();
                seen_guard_sec = true;
            },
            2 => {
                const raw = try r.readUint();
                if (raw >= std.time.ns_per_s) return error.BadField;
                p.guard_nsec = @intCast(raw);
                seen_guard_nsec = true;
            },
            3 => {
                p.cursor_seq = try r.readUint();
                seen_cursor = true;
            },
            4 => p.cursor_part = try decodeU16(&r),
            5 => p.removed_records = try r.readUint(),
            6 => p.removed_bytes = try r.readUint(),
            7 => {
                const count = try readArrayLen(&r);
                if (count > MAX_REMOVED_RANGES) return error.TooManyRanges;
                var j: usize = 0;
                while (j < count) : (j += 1) {
                    if (try readArrayLen(&r) != 2) return error.BadField;
                    const first = try r.readUint();
                    const last = try r.readUint();
                    if (last < first) return error.BadField;
                    p.ranges[j] = .{ .first_seq = first, .last_seq = last };
                }
                p.ranges_len = @intCast(count);
                seen_ranges = true;
            },
            8 => {
                p.ranges_evicted = try r.readUint();
                seen_evicted = true;
            },
            9 => {
                const b = try r.readBytes();
                if (b.len != 32) return error.BadField;
                @memcpy(&p.chain_anchor, b);
                seen_anchor = true;
            },
            else => return error.UnknownField,
        }
    }
    if (!r.atEnd()) return error.BadRecord;
    if (!seen_version or !seen_guard_sec or !seen_guard_nsec or !seen_cursor or
        !seen_ranges or !seen_evicted or !seen_anchor)
    {
        return error.MissingField;
    }
    var range_index: usize = 1;
    while (range_index < p.ranges_len) : (range_index += 1) {
        if (p.ranges[range_index].first_seq <= p.ranges[range_index - 1].last_seq) {
            return error.BadField;
        }
    }
    return p;
}

pub const BlockState = struct {
    version: u64 = 1,
    min_wall_sec: u64 = 0,
    min_wall_nsec: u32 = 0,
    max_wall_sec: u64 = 0,
    max_wall_nsec: u32 = 0,
    last_rebuild_sec: u64 = 0,
    last_rebuild_nsec: u32 = 0,
    dirty: bool = false,
};

pub fn encodeBlockState(out: []u8, state: *const BlockState) StateError![]const u8 {
    if (state.version != 1 or state.min_wall_nsec >= std.time.ns_per_s or
        state.max_wall_nsec >= std.time.ns_per_s or
        state.last_rebuild_nsec >= std.time.ns_per_s)
    {
        return error.BadField;
    }
    var w = CborWriter{ .out = out };
    try w.mapHead(8);
    try w.uint(0);
    try w.uint(state.version);
    try w.uint(1);
    try w.uint(state.min_wall_sec);
    try w.uint(2);
    try w.uint(state.min_wall_nsec);
    try w.uint(3);
    try w.uint(state.max_wall_sec);
    try w.uint(4);
    try w.uint(state.max_wall_nsec);
    try w.uint(5);
    try w.uint(state.last_rebuild_sec);
    try w.uint(6);
    try w.uint(state.last_rebuild_nsec);
    try w.uint(7);
    try w.boolValue(state.dirty);
    if (w.pos > MAX_BLOCK_STATE_BYTES) return error.NoSpace;
    return w.out[0..w.pos];
}

pub fn decodeBlockState(data: []const u8) (DecodeError || error{BadRange})!BlockState {
    if (data.len > MAX_BLOCK_STATE_BYTES) return error.BadRecord;
    var r = cbor.Reader.init(data);
    const n = try r.readMapLen();
    if (n > 8) return error.BadRecord;
    var s: BlockState = .{};
    var seen_version = false;
    var seen_min_sec = false;
    var seen_min_nsec = false;
    var seen_max_sec = false;
    var seen_max_nsec = false;
    var seen_rebuild_sec = false;
    var seen_rebuild_nsec = false;
    var seen_dirty = false;
    var last_key: i32 = -1;
    var i: u64 = 0;
    while (i < n) : (i += 1) {
        const k = try r.readUint();
        if (k > 7 or @as(i32, @intCast(k)) <= last_key) return error.BadKeyOrder;
        last_key = @intCast(k);
        switch (k) {
            0 => {
                seen_version = true;
                s.version = try r.readUint();
                if (s.version != 1) return error.BadField;
            },
            1 => {
                s.min_wall_sec = try r.readUint();
                seen_min_sec = true;
            },
            2 => {
                const raw = try r.readUint();
                if (raw >= std.time.ns_per_s) return error.BadField;
                s.min_wall_nsec = @intCast(raw);
                seen_min_nsec = true;
            },
            3 => {
                s.max_wall_sec = try r.readUint();
                seen_max_sec = true;
            },
            4 => {
                const raw = try r.readUint();
                if (raw >= std.time.ns_per_s) return error.BadField;
                s.max_wall_nsec = @intCast(raw);
                seen_max_nsec = true;
            },
            5 => {
                s.last_rebuild_sec = try r.readUint();
                seen_rebuild_sec = true;
            },
            6 => {
                const raw = try r.readUint();
                if (raw >= std.time.ns_per_s) return error.BadField;
                s.last_rebuild_nsec = @intCast(raw);
                seen_rebuild_nsec = true;
            },
            7 => {
                s.dirty = try readBool(&r);
                seen_dirty = true;
            },
            else => return error.UnknownField,
        }
    }
    if (!r.atEnd()) return error.BadRecord;
    if (!seen_version or !seen_min_sec or !seen_min_nsec or !seen_max_sec or
        !seen_max_nsec or !seen_rebuild_sec or !seen_rebuild_nsec or !seen_dirty)
    {
        return error.MissingField;
    }
    if (timeLess(s.max_wall_sec, s.max_wall_nsec, s.min_wall_sec, s.min_wall_nsec)) {
        return error.BadRange;
    }
    return s;
}

fn timeLess(a_sec: u64, a_nsec: u32, b_sec: u64, b_nsec: u32) bool {
    if (a_sec != b_sec) return a_sec < b_sec;
    return a_nsec < b_nsec;
}

pub fn timeMin(
    sec: u64,
    nsec: u32,
    other_sec: u64,
    other_nsec: u32,
) struct { sec: u64, nsec: u32 } {
    if (timeLess(other_sec, other_nsec, sec, nsec)) {
        return .{ .sec = other_sec, .nsec = other_nsec };
    }
    return .{ .sec = sec, .nsec = nsec };
}

pub fn timeMax(
    sec: u64,
    nsec: u32,
    other_sec: u64,
    other_nsec: u32,
) struct { sec: u64, nsec: u32 } {
    if (timeLess(sec, nsec, other_sec, other_nsec)) {
        return .{ .sec = other_sec, .nsec = other_nsec };
    }
    return .{ .sec = sec, .nsec = nsec };
}

pub const ExpungeLastError = enum(u8) {
    none = 0,
    decode = 1,
    write = 2,
    meta = 3,
};

/// Durable running expunge job stored under `0x00expunge` in `audit_meta`.
/// Owns its strings so the writer can keep it in memory across transactions.
pub const ExpungeJob = struct {
    target_buf: [MAX_ID_LEN]u8 = [_]u8{0} ** MAX_ID_LEN,
    target_len: u8 = 0,
    client_buf: [DEFAULT_CLIENT_NAME_MAX]u8 = [_]u8{0} ** DEFAULT_CLIENT_NAME_MAX,
    client_len: u8 = 0,
    peer_uid: u64 = 0,
    receipt_id: [16]u8 = [_]u8{0} ** 16,
    pos_seq: u64 = 1,
    pos_part: u16 = 0,
    block_started: bool = false,
    block_changed: bool = false,
    filters_probed: u64 = 0,
    examined: u64 = 0,
    records_changed: u64 = 0,
    fields_redacted: u64 = 0,
    markers_written: u64 = 0,
    steps: u64 = 0,
    write_txns: u64 = 0,
    failures: u64 = 0,
    blocked: bool = false,
    blocked_seq: u64 = 0,
    last_error: ExpungeLastError = .none,
    blocks_skipped: u64 = 0,

    pub fn target(self: *const ExpungeJob) []const u8 {
        return self.target_buf[0..self.target_len];
    }

    pub fn client(self: *const ExpungeJob) []const u8 {
        return self.client_buf[0..self.client_len];
    }

    pub fn setTarget(self: *ExpungeJob, value: []const u8) bool {
        if (!idOk(value) or value.len > self.target_buf.len) return false;
        @memcpy(self.target_buf[0..value.len], value);
        self.target_len = @intCast(value.len);
        return true;
    }

    pub fn setClient(self: *ExpungeJob, value: []const u8) bool {
        if (!clientNameOk(value)) return false;
        @memcpy(self.client_buf[0..value.len], value);
        self.client_len = @intCast(value.len);
        return true;
    }
};

pub const EXPUNGE_JOB_FIELDS: u32 = 21;

pub fn encodeExpungeJob(out: []u8, job: *const ExpungeJob) StateError![]const u8 {
    const t = job.target();
    const c = job.client();
    if (!idOk(t) or !clientNameOk(c) or job.pos_seq == 0) return error.BadField;
    if (job.blocked != (job.blocked_seq != 0)) return error.BadField;
    var w = CborWriter{ .out = out };
    try w.mapHead(EXPUNGE_JOB_FIELDS);
    try w.uint(0);
    try w.uint(1);
    try w.uint(1);
    try w.text(t);
    try w.uint(2);
    try w.text(c);
    try w.uint(3);
    try w.uint(job.peer_uid);
    try w.uint(4);
    try w.byteString(&job.receipt_id);
    try w.uint(5);
    try w.uint(job.pos_seq);
    try w.uint(6);
    try w.uint(job.pos_part);
    try w.uint(7);
    try w.boolValue(job.block_started);
    try w.uint(8);
    try w.boolValue(job.block_changed);
    try w.uint(9);
    try w.uint(job.filters_probed);
    try w.uint(10);
    try w.uint(job.examined);
    try w.uint(11);
    try w.uint(job.records_changed);
    try w.uint(12);
    try w.uint(job.fields_redacted);
    try w.uint(13);
    try w.uint(job.markers_written);
    try w.uint(14);
    try w.uint(job.steps);
    try w.uint(15);
    try w.uint(job.write_txns);
    try w.uint(16);
    try w.uint(job.failures);
    try w.uint(17);
    try w.boolValue(job.blocked);
    try w.uint(18);
    try w.uint(job.blocked_seq);
    try w.uint(19);
    try w.uint(@intFromEnum(job.last_error));
    try w.uint(20);
    try w.uint(job.blocks_skipped);
    if (w.pos > MAX_EXPUNGE_JOB_BYTES) return error.NoSpace;
    return w.out[0..w.pos];
}

pub fn decodeExpungeJob(data: []const u8) DecodeError!ExpungeJob {
    if (data.len > MAX_EXPUNGE_JOB_BYTES) return error.BadRecord;
    var r = cbor.Reader.init(data);
    const n = try r.readMapLen();
    if (n != EXPUNGE_JOB_FIELDS) return error.BadRecord;
    var job: ExpungeJob = .{};
    var seen: u32 = 0;
    var last_key: i32 = -1;
    var i: u64 = 0;
    while (i < n) : (i += 1) {
        const k = try r.readUint();
        if (k >= EXPUNGE_JOB_FIELDS) return error.UnknownField;
        if (@as(i32, @intCast(k)) <= last_key) return error.BadKeyOrder;
        last_key = @intCast(k);
        seen |= @as(u32, 1) << @intCast(k);
        switch (k) {
            0 => if (try r.readUint() != 1) return error.BadField,
            1 => {
                const s = try r.readText();
                if (!job.setTarget(s)) return error.BadField;
            },
            2 => {
                const s = try r.readText();
                if (!job.setClient(s)) return error.BadField;
            },
            3 => job.peer_uid = try r.readUint(),
            4 => {
                const b = try r.readBytes();
                if (b.len != 16) return error.BadField;
                @memcpy(&job.receipt_id, b);
            },
            5 => job.pos_seq = try r.readUint(),
            6 => job.pos_part = try decodeU16(&r),
            7 => job.block_started = try readBool(&r),
            8 => job.block_changed = try readBool(&r),
            9 => job.filters_probed = try r.readUint(),
            10 => job.examined = try r.readUint(),
            11 => job.records_changed = try r.readUint(),
            12 => job.fields_redacted = try r.readUint(),
            13 => job.markers_written = try r.readUint(),
            14 => job.steps = try r.readUint(),
            15 => job.write_txns = try r.readUint(),
            16 => job.failures = try r.readUint(),
            17 => job.blocked = try readBool(&r),
            18 => job.blocked_seq = try r.readUint(),
            19 => {
                const raw = try r.readUint();
                job.last_error = std.meta.intToEnum(
                    ExpungeLastError,
                    std.math.cast(u8, raw) orelse return error.BadField,
                ) catch return error.BadField;
            },
            20 => job.blocks_skipped = try r.readUint(),
            else => unreachable,
        }
    }
    if (!r.atEnd()) return error.TrailingBytes;
    if (seen != (1 << EXPUNGE_JOB_FIELDS) - 1) return error.MissingField;
    if (job.pos_seq == 0 or job.blocked != (job.blocked_seq != 0)) return error.BadField;
    return job;
}

/// Receipt id and totals of the last finished expunge job (`0x00explast`).
pub const ExpungeLast = struct {
    receipt_id: [16]u8 = [_]u8{0} ** 16,
    records_changed: u64 = 0,
    fields_redacted: u64 = 0,
    markers_written: u64 = 0,
    wall_sec: u64 = 0,
    wall_nsec: u32 = 0,
    summary_seq: u64 = 1,
    filters_probed: u64 = 0,
    examined: u64 = 0,
    steps: u64 = 0,
    write_txns: u64 = 0,
    blocks_skipped: u64 = 0,
};

pub const EXPUNGE_LAST_FIELDS: u32 = 13;

pub fn encodeExpungeLast(out: []u8, last: *const ExpungeLast) StateError![]const u8 {
    if (last.wall_nsec >= std.time.ns_per_s or last.summary_seq == 0) return error.BadField;
    if (last.fields_redacted < last.records_changed) return error.BadField;
    var w = CborWriter{ .out = out };
    try w.mapHead(EXPUNGE_LAST_FIELDS);
    try w.uint(0);
    try w.uint(1);
    try w.uint(1);
    try w.byteString(&last.receipt_id);
    try w.uint(2);
    try w.uint(last.records_changed);
    try w.uint(3);
    try w.uint(last.fields_redacted);
    try w.uint(4);
    try w.uint(last.markers_written);
    try w.uint(5);
    try w.uint(last.wall_sec);
    try w.uint(6);
    try w.uint(last.wall_nsec);
    try w.uint(7);
    try w.uint(last.summary_seq);
    try w.uint(8);
    try w.uint(last.filters_probed);
    try w.uint(9);
    try w.uint(last.examined);
    try w.uint(10);
    try w.uint(last.steps);
    try w.uint(11);
    try w.uint(last.write_txns);
    try w.uint(12);
    try w.uint(last.blocks_skipped);
    if (w.pos > MAX_EXPUNGE_LAST_BYTES) return error.NoSpace;
    return w.out[0..w.pos];
}

pub fn decodeExpungeLast(data: []const u8) DecodeError!ExpungeLast {
    if (data.len > MAX_EXPUNGE_LAST_BYTES) return error.BadRecord;
    var r = cbor.Reader.init(data);
    const n = try r.readMapLen();
    if (n != EXPUNGE_LAST_FIELDS) return error.BadRecord;
    var last: ExpungeLast = .{};
    var seen: u32 = 0;
    var last_key: i32 = -1;
    var i: u64 = 0;
    while (i < n) : (i += 1) {
        const k = try r.readUint();
        if (k >= EXPUNGE_LAST_FIELDS) return error.UnknownField;
        if (@as(i32, @intCast(k)) <= last_key) return error.BadKeyOrder;
        last_key = @intCast(k);
        seen |= @as(u32, 1) << @intCast(k);
        switch (k) {
            0 => if (try r.readUint() != 1) return error.BadField,
            1 => {
                const b = try r.readBytes();
                if (b.len != 16) return error.BadField;
                @memcpy(&last.receipt_id, b);
            },
            2 => last.records_changed = try r.readUint(),
            3 => last.fields_redacted = try r.readUint(),
            4 => last.markers_written = try r.readUint(),
            5 => last.wall_sec = try r.readUint(),
            6 => {
                const raw = try r.readUint();
                if (raw >= std.time.ns_per_s) return error.BadField;
                last.wall_nsec = @intCast(raw);
            },
            7 => last.summary_seq = try r.readUint(),
            8 => last.filters_probed = try r.readUint(),
            9 => last.examined = try r.readUint(),
            10 => last.steps = try r.readUint(),
            11 => last.write_txns = try r.readUint(),
            12 => last.blocks_skipped = try r.readUint(),
            else => unreachable,
        }
    }
    if (!r.atEnd()) return error.TrailingBytes;
    if (seen != (1 << EXPUNGE_LAST_FIELDS) - 1) return error.MissingField;
    if (last.summary_seq == 0 or last.wall_nsec >= std.time.ns_per_s or
        last.fields_redacted < last.records_changed) return error.BadField;
    return last;
}

/// Live expunge progress published by the writer thread for worker status
/// reads. Counters advance on read-only steps too without extra write txns.
pub const PublishedExpunge = struct {
    running: std.atomic.Value(u64) = .init(0),
    blocked: std.atomic.Value(u64) = .init(0),
    blocked_seq: std.atomic.Value(u64) = .init(0),
    cursor_seq: std.atomic.Value(u64) = .init(0),
    filters_probed: std.atomic.Value(u64) = .init(0),
    examined: std.atomic.Value(u64) = .init(0),
    records_changed: std.atomic.Value(u64) = .init(0),
    fields_redacted: std.atomic.Value(u64) = .init(0),
    steps: std.atomic.Value(u64) = .init(0),
    write_txns: std.atomic.Value(u64) = .init(0),
    failures: std.atomic.Value(u64) = .init(0),
    last_error: std.atomic.Value(u64) = .init(0),
    blocks_skipped: std.atomic.Value(u64) = .init(0),

    pub fn storeJob(self: *PublishedExpunge, job: ?*const ExpungeJob) void {
        if (job) |j| {
            self.blocked.store(@intFromBool(j.blocked), .release);
            self.blocked_seq.store(j.blocked_seq, .release);
            self.cursor_seq.store(j.pos_seq, .release);
            self.filters_probed.store(j.filters_probed, .release);
            self.examined.store(j.examined, .release);
            self.records_changed.store(j.records_changed, .release);
            self.fields_redacted.store(j.fields_redacted, .release);
            self.steps.store(j.steps, .release);
            self.write_txns.store(j.write_txns, .release);
            self.failures.store(j.failures, .release);
            self.last_error.store(@intFromEnum(j.last_error), .release);
            self.blocks_skipped.store(j.blocks_skipped, .release);
            self.running.store(1, .release);
        } else {
            self.running.store(0, .release);
            self.blocked.store(0, .release);
            self.blocked_seq.store(0, .release);
        }
    }
};

pub fn AuditStore(comptime Backend: type) type {
    backend_mod.assertBackend(Backend);

    return struct {
        pub const Batch = Backend.WriteBatch;
        pub const ReadTxn = Backend.ReadTxn;
        pub const Error = Backend.Error || error{
            MissingAuditState,
            InvalidAuditState,
            InvalidPruneState,
            MissingSchemaMarker,
            InvalidSchemaMarker,
            StateNotAboveHighest,
        };

        pub const StartupResult = struct {
            state: State,
            created: bool,
        };

        /// Validate an existing database's audit state without writing.
        /// Startup creation calls it when the database already has state, and
        /// the writer calls it to load that state at startup.
        pub fn validateStartupIn(container: anytype) Error!State {
            const marker = try container.get("credentials", SCHEMA_MARKER_KEY);
            if (marker) |m| {
                if (!std.mem.eql(u8, m, SCHEMA_MARKER_VALUE)) return error.InvalidSchemaMarker;
            } else return error.MissingSchemaMarker;
            const raw = (try container.get(NS_AUDIT_META, KEY_STATE)) orelse
                return error.MissingAuditState;
            const state = decodeState(raw) catch return error.InvalidAuditState;
            const prune_raw = (try container.get(NS_AUDIT_META, KEY_PRUNE)) orelse
                return error.InvalidPruneState;
            _ = decodePrune(prune_raw) catch return error.InvalidPruneState;
            if (!try nextSeqAboveHighest(container, state.next_seq)) {
                return error.StateNotAboveHighest;
            }
            return state;
        }

        pub fn startupIn(batch: *Batch, now_sec: u64, now_nsec: u32) Error!StartupResult {
            if (now_nsec >= std.time.ns_per_s) return error.InvalidAuditState;
            const marker = try batch.get("credentials", SCHEMA_MARKER_KEY);
            const state_raw = try batch.get(NS_AUDIT_META, KEY_STATE);
            if (state_raw != null) {
                const state = try validateStartupIn(batch);
                return .{ .state = state, .created = false };
            }

            var audit_it = try batch.iterator(NS_AUDIT, &[_]u8{RECORD_PREFIX});
            defer audit_it.deinit();
            if (try audit_it.next() != null) return error.MissingAuditState;
            var meta_it = try batch.iterator(NS_AUDIT_META, "");
            defer meta_it.deinit();
            if (try meta_it.next() != null) return error.MissingAuditState;
            if (marker) |m| {
                if (!std.mem.eql(u8, m, SCHEMA_MARKER_VALUE)) return error.InvalidSchemaMarker;
            } else {
                try batch.put("credentials", SCHEMA_MARKER_KEY, SCHEMA_MARKER_VALUE);
            }
            var state: State = .{};
            std.crypto.random.bytes(&state.log_id);
            state.next_seq = 1;
            var state_buf: [MAX_STATE_BYTES]u8 = undefined;
            const encoded_state = encodeState(&state_buf, &state) catch
                return error.InvalidAuditState;
            try batch.put(NS_AUDIT_META, KEY_STATE, encoded_state);

            var prune: PruneState = .{
                .guard_sec = now_sec,
                .guard_nsec = now_nsec,
            };
            var prune_buf: [MAX_PRUNE_BYTES]u8 = undefined;
            const encoded_prune = encodePrune(&prune_buf, &prune) catch
                return error.InvalidPruneState;
            try batch.put(NS_AUDIT_META, KEY_PRUNE, encoded_prune);
            return .{ .state = state, .created = true };
        }

        fn nextSeqAboveHighest(container: anytype, next_seq: u64) Error!bool {
            if (next_seq == 0) return false;
            var key_buf: [RECORD_KEY_LEN]u8 = undefined;
            const start = recordKey(&key_buf, next_seq, 0);
            var it = try container.iteratorFrom(NS_AUDIT, &[_]u8{RECORD_PREFIX}, start);
            defer it.deinit();
            return (try it.next()) == null;
        }

        pub fn loadStateIn(container: anytype) !?State {
            const raw = (try container.get(NS_AUDIT_META, KEY_STATE)) orelse return null;
            return try decodeState(raw);
        }

        pub fn loadPruneIn(container: anytype) !?PruneState {
            const raw = (try container.get(NS_AUDIT_META, KEY_PRUNE)) orelse return null;
            return try decodePrune(raw);
        }

        pub fn putState(batch: *Batch, state: *const State) Backend.Error!void {
            var buf: [MAX_STATE_BYTES]u8 = undefined;
            const encoded = encodeState(&buf, state) catch unreachable;
            try batch.put(NS_AUDIT_META, KEY_STATE, encoded);
        }

        pub fn putPrune(batch: *Batch, prune: *const PruneState) Backend.Error!void {
            var buf: [MAX_PRUNE_BYTES]u8 = undefined;
            const encoded = encodePrune(&buf, prune) catch unreachable;
            try batch.put(NS_AUDIT_META, KEY_PRUNE, encoded);
        }

        pub fn putExpungeJob(batch: *Batch, job: *const ExpungeJob) Backend.Error!void {
            var buf: [MAX_EXPUNGE_JOB_BYTES]u8 = undefined;
            const encoded = encodeExpungeJob(&buf, job) catch unreachable;
            try batch.put(NS_AUDIT_META, KEY_EXPUNGE, encoded);
        }

        pub fn putExpungeLast(batch: *Batch, last: *const ExpungeLast) Backend.Error!void {
            var buf: [MAX_EXPUNGE_LAST_BYTES]u8 = undefined;
            const encoded = encodeExpungeLast(&buf, last) catch unreachable;
            try batch.put(NS_AUDIT_META, KEY_EXPUNGE_LAST, encoded);
        }
    };
}

test "audit record round trip keeps fields and rejects unknown keys" {
    const log_id = [_]u8{1} ** 16;
    var out: [RECORD_MAX_BYTES]u8 = undefined;
    const edge = [_]EdgeTriple{.{
        .from = "svc:a",
        .edge_type = "member_of",
        .to = "grp:g",
    }};
    const fields: RecordFields = .{
        .op = .delete_identity,
        .wall_sec = 1700000000,
        .wall_nsec = 123,
        .guard_sec = 1700000001,
        .guard_nsec = 456,
        .log_id = log_id,
        .client = "admin",
        .transport = @intFromEnum(Transport.unix),
        .peer_uid = 1001,
        .id = "svc:a",
        .credential_types = 9,
        .edges = &edge,
        .part = 0,
        .more = false,
    };
    const encoded = try encodeRecord(&out, &fields);
    try std.testing.expect(encoded.len <= RECORD_MAX_BYTES);
    const decoded = try decodeRecord(encoded);
    try std.testing.expectEqual(OpCode.delete_identity, decoded.op);
    try std.testing.expectEqualStrings("admin", decoded.client);
    try std.testing.expectEqualStrings("svc:a", decoded.id.?);
    try std.testing.expectEqual(@as(u8, 1), decoded.edge_count);
    try std.testing.expectEqualStrings("grp:g", decoded.edges[0].to);
    try std.testing.expectEqual(log_id, decoded.log_id);
    try std.testing.expectEqual(@as(u64, 1700000001), decoded.guard_sec);
    try std.testing.expectError(error.UnknownField, decodeRecord(&[_]u8{
        0xa2, 0x00, 0x01, 0x18, 0x1e, 0x00,
    }));
}

test "audit record no-op and invalid field validation" {
    var out: [RECORD_MAX_BYTES]u8 = undefined;
    const bad: RecordFields = .{
        .op = .add_edge,
        .wall_sec = 1,
        .wall_nsec = 0,
        .guard_sec = 1,
        .guard_nsec = 0,
        .log_id = [_]u8{2} ** 16,
        .client = "c",
        .transport = @intFromEnum(Transport.unix),
        .peer_uid = 1,
        .from = "a",
        .edge_type = "t",
        .to = "b",
    };
    const encoded = try encodeRecord(&out, &bad);
    try validateRecord(encoded);
    const missing_peer = RecordFields{
        .op = .set_password,
        .wall_sec = 1,
        .wall_nsec = 0,
        .guard_sec = 1,
        .guard_nsec = 0,
        .log_id = [_]u8{2} ** 16,
        .client = "c",
        .transport = @intFromEnum(Transport.unix),
        .id = "user:a",
    };
    var out2: [RECORD_MAX_BYTES]u8 = undefined;
    const encoded2 = try encodeRecord(&out2, &missing_peer);
    try std.testing.expectError(error.MissingField, decodeRecord(encoded2));
}

test "audit Bloom filter has no false negatives and saturates safely" {
    var filter: [BLOOM_BYTES]u8 = undefined;
    bloomClear(&filter);
    var i: u32 = 0;
    while (i < 500) : (i += 1) {
        var buf: [32]u8 = undefined;
        const id = try std.fmt.bufPrint(&buf, "svc:id-{d}", .{i});
        bloomAdd(&filter, id);
    }
    i = 0;
    while (i < 500) : (i += 1) {
        var buf: [32]u8 = undefined;
        const id = try std.fmt.bufPrint(&buf, "svc:id-{d}", .{i});
        try std.testing.expect(bloomHas(&filter, id));
    }
    try std.testing.expect(!bloomHas(&filter, "svc:not-present"));
}

test "audit state, prune and block state round trip" {
    var state: State = .{ .log_id = [_]u8{7} ** 16, .next_seq = 42 };
    state.consumed_restore_id = [_]u8{9} ** 16;
    var buf: [MAX_STATE_BYTES]u8 = undefined;
    const raw = try encodeState(&buf, &state);
    const got = try decodeState(raw);
    try std.testing.expectEqual(@as(u64, 42), got.next_seq);
    try std.testing.expectEqual(state.log_id, got.log_id);
    try std.testing.expectEqual(state.consumed_restore_id.?, got.consumed_restore_id.?);

    var prune: PruneState = .{
        .guard_sec = 100,
        .guard_nsec = 5,
        .cursor_seq = 9,
        .cursor_part = 1,
        .removed_records = 20,
        .removed_bytes = 400,
        .ranges_len = 1,
        .ranges_evicted = 3,
    };
    prune.ranges[0] = .{ .first_seq = 1, .last_seq = 4 };
    var pbuf: [MAX_PRUNE_BYTES]u8 = undefined;
    const praw = try encodePrune(&pbuf, &prune);
    const pgot = try decodePrune(praw);
    try std.testing.expectEqual(@as(u64, 100), pgot.guard_sec);
    try std.testing.expectEqual(@as(u8, 1), pgot.ranges_len);
    try std.testing.expectEqual(@as(u64, 4), pgot.ranges[0].last_seq);
    try std.testing.expectEqual(@as(u64, 3), pgot.ranges_evicted);

    const block: BlockState = .{
        .min_wall_sec = 100,
        .min_wall_nsec = 1,
        .max_wall_sec = 200,
        .max_wall_nsec = 2,
        .last_rebuild_sec = 200,
        .last_rebuild_nsec = 3,
        .dirty = true,
    };
    var bbuf: [MAX_BLOCK_STATE_BYTES]u8 = undefined;
    const braw = try encodeBlockState(&bbuf, &block);
    const bgot = try decodeBlockState(braw);
    try std.testing.expectEqual(@as(u64, 100), bgot.min_wall_sec);
    try std.testing.expectEqual(@as(u64, 200), bgot.max_wall_sec);
    try std.testing.expect(bgot.dirty);
}

test "audit keys and block boundaries" {
    var out: [RECORD_KEY_LEN]u8 = undefined;
    const key = recordKey(&out, 4097, 3);
    try std.testing.expectEqual(@as(?u64, 4097), keySeq(key));
    try std.testing.expectEqual(@as(?u16, 3), keyPart(key));
    try std.testing.expectEqual(@as(u64, 0), blockNumberOfSeq(4096));
    try std.testing.expectEqual(@as(u64, 1), blockNumberOfSeq(4097));
    try std.testing.expectEqual(@as(u64, 4097), blockFirstSeq(1));
    try std.testing.expectEqual(@as(u64, 8192), blockLastSeq(1));
    var bkey: [BLOCK_KEY_LEN]u8 = undefined;
    const fk = blockKey(&bkey, FILTER_PREFIX, 7);
    try std.testing.expectEqual(@as(u8, 0x10), fk[0]);
    try std.testing.expectEqual(@as(u8, 7), fk[8]);
}

test "largest delete part fits the record limit" {
    var id: [MAX_ID_LEN]u8 = undefined;
    @memset(&id, 'i');
    var edge_type: [MAX_EDGE_TYPE_LEN]u8 = undefined;
    @memset(&edge_type, 't');
    var to: [MAX_ID_LEN]u8 = undefined;
    @memset(&to, 'o');
    var client: [DEFAULT_CLIENT_NAME_MAX]u8 = undefined;
    @memset(&client, 'c');
    var edges: [DELETE_EDGES_PER_PART]EdgeTriple = undefined;
    for (&edges) |*edge| {
        edge.* = .{ .from = &id, .edge_type = &edge_type, .to = &to };
    }
    var peer: [TLS_PEER_BYTES_IPV6]u8 = undefined;
    @memset(&peer, 0);
    peer[0] = 6;
    const fields = RecordFields{
        .op = .delete_identity,
        .wall_sec = std.math.maxInt(u64),
        .wall_nsec = std.time.ns_per_s - 1,
        .guard_sec = std.math.maxInt(u64),
        .guard_nsec = std.time.ns_per_s - 1,
        .log_id = [_]u8{0xff} ** 16,
        .client = &client,
        .transport = @intFromEnum(Transport.tls),
        .peer_bytes = &peer,
        .id = &id,
        .credential_types = 0x0f,
        .edges = &edges,
        .part = MAX_DELETE_PARTS - 1,
        .more = false,
    };
    var out: [RECORD_MAX_BYTES]u8 = undefined;
    const encoded = try encodeRecord(&out, &fields);
    try std.testing.expect(encoded.len <= RECORD_MAX_BYTES);
    const decoded = try decodeRecord(encoded);
    try std.testing.expectEqual(@as(u8, DELETE_EDGES_PER_PART), decoded.edge_count);
    try std.testing.expectEqual(@as(?u16, MAX_DELETE_PARTS - 1), decoded.part);
    try std.testing.expectEqual(false, decoded.more.?);
    try std.testing.expectEqual(@as(?u8, 0x0f), decoded.credential_types);
    const max_edge_bytes = 2 * (2 + MAX_ID_LEN) + (2 + MAX_EDGE_TYPE_LEN);
    try std.testing.expect(DELETE_EDGES_PER_PART * max_edge_bytes <= RECORD_MAX_BYTES);
}

test "maximum delete part count matches the bound" {
    try std.testing.expectEqual(
        @as(usize, 2341),
        std.math.divCeil(usize, MAX_DELETE_EDGES, DELETE_EDGES_PER_PART) catch unreachable,
    );
}

test "expunge marker and redacted record codecs roundtrip and validate shapes" {
    var proofs: [EXPUNGE_PROOFS_MAX]ExpungeProof = undefined;
    for (&proofs, 0..) |*p, i| {
        p.* = .{ .seq = 100 + i, .part = @intCast(i % 3), .digest = [_]u8{@intCast(i + 1)} ** 32 };
    }
    const mid = [_]u8{0x5a} ** 16;
    const log_id = [_]u8{0x11} ** 16;
    var buf: [RECORD_MAX_BYTES]u8 = undefined;

    const mfields = RecordFields{
        .op = .expunge_marker,
        .wall_sec = 1_700_000_100,
        .guard_sec = 1_700_000_090,
        .log_id = log_id,
        .client = "ops",
        .transport = @intFromEnum(Transport.unix),
        .peer_uid = 1001,
        .marker_id = mid,
        .expunge_records_changed = 32,
        .expunge_fields_redacted = 41,
        .expunge_proofs = &proofs,
    };
    const mraw = try encodeRecord(&buf, &mfields);
    const md = try decodeRecord(mraw);
    try std.testing.expectEqual(OpCode.expunge_marker, md.op);
    try std.testing.expectEqual(@as(u8, 32), md.proof_count);
    try std.testing.expect(md.has_proofs_field);
    try std.testing.expect(md.part == null and md.id == null);
    try std.testing.expectEqual(mid, md.marker_id.?);
    try std.testing.expectEqual(@as(u64, 41), md.expunge_fields_redacted.?);
    try std.testing.expectEqual(proofs[31].digest, md.proofs[31].digest);
    try std.testing.expectEqual(proofs[31].part, md.proofs[31].part);

    const sfields = RecordFields{
        .op = .expunge_marker,
        .wall_sec = 1_700_000_200,
        .guard_sec = 1_700_000_190,
        .log_id = log_id,
        .client = "ops",
        .transport = @intFromEnum(Transport.unix),
        .peer_uid = 1001,
        .marker_id = mid,
        .expunge_records_changed = 1234,
        .expunge_fields_redacted = 1300,
    };
    const sraw = try encodeRecord(&buf, &sfields);
    const sd = try decodeRecord(sraw);
    try std.testing.expectEqual(@as(u8, 0), sd.proof_count);
    try std.testing.expect(!sd.has_proofs_field);
    try std.testing.expectEqual(@as(u64, 1234), sd.expunge_records_changed.?);

    // Redacted record: subject empty, other party and edge type remain.
    var rbuf: [RECORD_MAX_BYTES]u8 = undefined;
    const rraw = try encodeRecord(&rbuf, &.{
        .op = .add_edge,
        .wall_sec = 100,
        .guard_sec = 100,
        .log_id = log_id,
        .client = "ops",
        .transport = @intFromEnum(Transport.unix),
        .peer_uid = 1001,
        .from = "",
        .edge_type = "member_of",
        .to = "u:other",
        .redaction_count = 1,
    });
    const rd = try decodeRecord(rraw);
    try std.testing.expectEqualStrings("", rd.from.?);
    try std.testing.expectEqualStrings("u:other", rd.to.?);
    try std.testing.expectEqualStrings("member_of", rd.edge_type.?);
    try std.testing.expect(!recordHasId(&rd, "u:gone"));
    try std.testing.expect(recordHasId(&rd, "u:other"));

    // Multi-part redacted edge triples allow empty endpoints with count.
    const edges2 = [_]EdgeTriple{
        .{ .from = "", .edge_type = "member_of", .to = "u:other" },
        .{ .from = "", .edge_type = "member_of", .to = "" },
    };
    const praw = try encodeRecord(&rbuf, &.{
        .op = .delete_identity,
        .wall_sec = 100,
        .guard_sec = 100,
        .log_id = log_id,
        .client = "ops",
        .transport = @intFromEnum(Transport.unix),
        .peer_uid = 1001,
        .id = "",
        .credential_types = 1,
        .edges = &edges2,
        .part = 0,
        .more = true,
        .redaction_count = 4,
    });
    const pd = try decodeRecord(praw);
    try std.testing.expectEqual(@as(u8, 2), pd.edge_count);
    try std.testing.expectEqual(@as(u64, 4), pd.redaction_count.?);

    // Invalid redaction combinations fail decode.
    const bad1 = try encodeRecord(&rbuf, &.{
        .op = .set_password,
        .log_id = log_id,
        .client = "ops",
        .transport = @intFromEnum(Transport.unix),
        .peer_uid = 1001,
        .id = "",
    });
    try std.testing.expectError(error.BadField, decodeRecord(bad1));
    const bad2 = try encodeRecord(&rbuf, &.{
        .op = .set_password,
        .log_id = log_id,
        .client = "ops",
        .transport = @intFromEnum(Transport.unix),
        .peer_uid = 1001,
        .id = "",
        .redaction_count = 2,
    });
    try std.testing.expectError(error.BadField, decodeRecord(bad2));
    var bad3f = mfields;
    bad3f.expunge_records_changed = 31;
    const bad3 = try encodeRecord(&buf, &bad3f);
    try std.testing.expectError(error.BadField, decodeRecord(bad3));
    var bad4f = mfields;
    bad4f.id = "u:x";
    const bad4 = try encodeRecord(&buf, &bad4f);
    try std.testing.expectError(error.BadField, decodeRecord(bad4));
}

test "expunge job and last codecs roundtrip and reject bad state" {
    var job = ExpungeJob{};
    try std.testing.expect(job.setTarget("user:alice-expunge"));
    try std.testing.expect(job.setClient("ops-client"));
    job.peer_uid = 4321;
    job.receipt_id = [_]u8{7} ** 16;
    job.pos_seq = 4321;
    job.pos_part = 2;
    job.block_started = true;
    job.block_changed = true;
    job.filters_probed = 55;
    job.examined = 6000;
    job.records_changed = 300;
    job.fields_redacted = 410;
    job.markers_written = 10;
    job.steps = 22;
    job.write_txns = 12;
    job.failures = 3;
    job.blocked = true;
    job.blocked_seq = 9999;
    job.last_error = .decode;

    var buf: [MAX_EXPUNGE_JOB_BYTES]u8 = undefined;
    const raw = try encodeExpungeJob(&buf, &job);
    const dj = try decodeExpungeJob(raw);
    try std.testing.expectEqualStrings(job.target(), dj.target());
    try std.testing.expectEqualStrings(job.client(), dj.client());
    try std.testing.expectEqual(job.receipt_id, dj.receipt_id);
    try std.testing.expectEqual(job.pos_seq, dj.pos_seq);
    try std.testing.expectEqual(job.pos_part, dj.pos_part);
    try std.testing.expect(dj.block_started and dj.block_changed and dj.blocked);
    try std.testing.expectEqual(job.blocked_seq, dj.blocked_seq);
    try std.testing.expectEqual(job.failures, dj.failures);
    try std.testing.expectEqual(ExpungeLastError.decode, dj.last_error);

    var last = ExpungeLast{
        .receipt_id = job.receipt_id,
        .records_changed = 300,
        .fields_redacted = 410,
        .markers_written = 10,
        .wall_sec = 1_700_000_500,
        .wall_nsec = 12345,
        .summary_seq = 777,
        .filters_probed = 55,
        .examined = 6000,
        .steps = 22,
        .write_txns = 12,
    };
    var lbuf: [MAX_EXPUNGE_LAST_BYTES]u8 = undefined;
    const lraw = try encodeExpungeLast(&lbuf, &last);
    const dl = try decodeExpungeLast(lraw);
    try std.testing.expectEqual(last.receipt_id, dl.receipt_id);
    try std.testing.expectEqual(last.summary_seq, dl.summary_seq);
    try std.testing.expectEqual(last.records_changed, dl.records_changed);

    var pub_e: PublishedExpunge = .{};
    pub_e.storeJob(&dj);
    try std.testing.expectEqual(@as(u64, 1), pub_e.running.load(.acquire));
    try std.testing.expectEqual(@as(u64, 9999), pub_e.blocked_seq.load(.acquire));
    pub_e.storeJob(null);
    try std.testing.expectEqual(@as(u64, 0), pub_e.running.load(.acquire));
    try std.testing.expectEqual(@as(u64, 0), pub_e.blocked_seq.load(.acquire));

    job.pos_seq = 0;
    try std.testing.expectError(error.BadField, encodeExpungeJob(&buf, &job));
    last.fields_redacted = 1;
    last.records_changed = 5;
    try std.testing.expectError(error.BadField, encodeExpungeLast(&lbuf, &last));
}

test "restore record op 11 field 26 round trip and strict validation" {
    const testing = std.testing;
    var buf: [RECORD_MAX_BYTES]u8 = undefined;
    const info: RestoreInfo = .{
        .manifest_digest = [_]u8{0xab} ** 32,
        .restore_id = [_]u8{0xcd} ** 16,
    };
    const fields = RecordFields{
        .op = .restore,
        .wall_sec = 1_700_000_100,
        .wall_nsec = 1234,
        .guard_sec = 1_700_000_090,
        .guard_nsec = 5678,
        .log_id = [_]u8{0x33} ** 16,
        .restore = info,
    };
    const raw = try encodeRecord(&buf, &fields);
    try validateRecord(raw);
    const d = try decodeRecord(raw);
    try testing.expectEqual(OpCode.restore, d.op);
    try testing.expect(d.restore != null);
    try testing.expectEqual(info.manifest_digest, d.restore.?.manifest_digest);
    try testing.expectEqual(info.restore_id, d.restore.?.restore_id);
    try testing.expectEqual(fields.log_id, d.log_id);
    try testing.expectEqualStrings("", d.client);
    try testing.expect(d.id == null);
    try testing.expect(!recordHasId(&d, "u:any"));
    var filter: [BLOOM_BYTES]u8 = undefined;
    bloomClear(&filter);
    try addRecordIdsToFilter(raw, &filter);
    for (filter) |b| try testing.expectEqual(@as(u8, 0), b);
    var pos: [MAX_DELETE_BLOOM_POSITIONS]u32 = undefined;
    try testing.expectEqual(@as(usize, 0), decodedBloomPositions(&d, &pos));

    // Encode-side field set refusals.
    var bad1 = fields;
    bad1.restore = null;
    try testing.expectError(error.BadRecord, encodeRecord(&buf, &bad1));
    var bad2 = fields;
    bad2.id = "u:x";
    try testing.expectError(error.BadRecord, encodeRecord(&buf, &bad2));
    var bad3 = fields;
    bad3.client = "c";
    try testing.expectError(error.BadRecord, encodeRecord(&buf, &bad3));
    var bad4 = fields;
    bad4.op = .set_password;
    bad4.id = "u:x";
    bad4.client = "c";
    bad4.transport = 1;
    bad4.peer_uid = 1;
    try testing.expectError(error.BadRecord, encodeRecord(&buf, &bad4));

    // Decode-side: op 11 without field 26 is MissingField.
    {
        var w = CborWriter{ .out = &buf };
        try w.mapHead(7);
        try w.uint(RecordField.version);
        try w.uint(SCHEMA_VERSION);
        try w.uint(RecordField.wall_sec);
        try w.uint(100);
        try w.uint(RecordField.wall_nsec);
        try w.uint(0);
        try w.uint(RecordField.operation);
        try w.uint(@intFromEnum(OpCode.restore));
        try w.uint(RecordField.log_id);
        try w.byteString(&([_]u8{7} ** 16));
        try w.uint(RecordField.guard_sec);
        try w.uint(99);
        try w.uint(RecordField.guard_nsec);
        try w.uint(0);
        try testing.expectError(error.MissingField, decodeRecord(w.out[0..w.pos]));
    }

    // Decode-side: field 26 on non-restore op is BadField.
    {
        var w = CborWriter{ .out = &buf };
        try w.mapHead(12);
        try w.uint(RecordField.version);
        try w.uint(SCHEMA_VERSION);
        try w.uint(RecordField.wall_sec);
        try w.uint(100);
        try w.uint(RecordField.wall_nsec);
        try w.uint(0);
        try w.uint(RecordField.operation);
        try w.uint(@intFromEnum(OpCode.set_password));
        try w.uint(RecordField.client);
        try w.text("c");
        try w.uint(RecordField.transport);
        try w.uint(1);
        try w.uint(RecordField.peer_uid);
        try w.uint(1);
        try w.uint(RecordField.id);
        try w.text("u:x");
        try w.uint(RecordField.log_id);
        try w.byteString(&([_]u8{7} ** 16));
        try w.uint(RecordField.guard_sec);
        try w.uint(99);
        try w.uint(RecordField.guard_nsec);
        try w.uint(0);
        try w.uint(RecordField.restore);
        try w.arrayHead(2);
        try w.byteString(&info.manifest_digest);
        try w.byteString(&info.restore_id);
        try testing.expectError(error.BadField, decodeRecord(w.out[0..w.pos]));
    }

    // Decode-side: malformed field 26 shapes rejected.
    const shapes = [_]u8{ 1, 3 }; // wrong array lengths (or non-array below)
    for (shapes) |alen| {
        var w = CborWriter{ .out = &buf };
        try w.mapHead(8);
        try w.uint(RecordField.version);
        try w.uint(SCHEMA_VERSION);
        try w.uint(RecordField.wall_sec);
        try w.uint(100);
        try w.uint(RecordField.wall_nsec);
        try w.uint(0);
        try w.uint(RecordField.operation);
        try w.uint(@intFromEnum(OpCode.restore));
        try w.uint(RecordField.log_id);
        try w.byteString(&([_]u8{7} ** 16));
        try w.uint(RecordField.guard_sec);
        try w.uint(99);
        try w.uint(RecordField.guard_nsec);
        try w.uint(0);
        try w.uint(RecordField.restore);
        try w.arrayHead(alen);
        try w.byteString(&info.manifest_digest);
        if (alen >= 2) try w.byteString(&info.restore_id);
        if (alen == 3) try w.uint(1);
        try testing.expectError(error.BadField, decodeRecord(w.out[0..w.pos]));
    }

    // Wrong restore id byte length (15 bytes).
    {
        var w = CborWriter{ .out = &buf };
        try w.mapHead(8);
        try w.uint(RecordField.version);
        try w.uint(SCHEMA_VERSION);
        try w.uint(RecordField.wall_sec);
        try w.uint(100);
        try w.uint(RecordField.wall_nsec);
        try w.uint(0);
        try w.uint(RecordField.operation);
        try w.uint(@intFromEnum(OpCode.restore));
        try w.uint(RecordField.log_id);
        try w.byteString(&([_]u8{7} ** 16));
        try w.uint(RecordField.guard_sec);
        try w.uint(99);
        try w.uint(RecordField.guard_nsec);
        try w.uint(0);
        try w.uint(RecordField.restore);
        try w.arrayHead(2);
        try w.byteString(&info.manifest_digest);
        try w.byteString(&([_]u8{1} ** 15));
        try testing.expectError(error.BadField, decodeRecord(w.out[0..w.pos]));
    }
}
