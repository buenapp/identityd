//! # Group Store
//!
//! Document store for groups (groups, roles, organizational units).
//! Generic over a StorageBackend.
//!
//! ## Namespaces
//!
//! - `groups`: primary documents, key = group ID
//! - `group_idx`: secondary indexes
//!
//! ## Index layout
//!
//! Unique indexes (value = primary key):
//!   `name\x00{name}` → group_id
//!
//! Non-unique indexes (value = empty):
//!   `type\x00{type_byte}\x00{group_id}` → ""
//!
//! ## CBOR document format (map with integer keys)
//!
//!   0: name (text)
//!   1: description (text or null)
//!   2: type (uint: 0=group, 1=role, 2=ou)
//!   3: created_at (uint, unix seconds)
//!   4: updated_at (uint, unix seconds)
//!   5: attributes (map of text → bytes), extensible
//!
//! ## Batch operations
//!
//! `createIn` and `removeIn` run inside a caller's write batch with their
//! existence checks in the same batch; `create` and `remove` are
//! single-operation wrappers that commit their own batch.

const std = @import("std");
const builtin = @import("builtin");
const backend_mod = @import("backend");
const cbor = @import("cbor");
const edge_store_mod = @import("edge_store");
const keys = @import("store_keys");
const validate = @import("validate");

/// Default `[database] delete_edges_max` for the `remove` wrapper.
pub const DELETE_EDGES_MAX_DEFAULT: u32 = 1024;

/// Keys `createIn` writes: the document and two index entries.
pub const CREATE_KEYS_MAX: u32 = 3;

/// Keys `removeIn` writes at most for a group with up to `edges_max` edge
/// entries: the document, two index entries and both keys per edge.
pub fn removeKeysMax(edges_max: u32) u32 {
    return 3 + 2 * edges_max;
}

pub const NS_GROUPS = "groups";
const NS_INDEX = "group_idx";
/// Every namespace this store reads and writes (`OpenOptions.namespaces`).
pub const NAMESPACES = [_][]const u8{ NS_GROUPS, NS_INDEX };
/// Primary namespace of identity_store (`writer.zig` asserts the two
/// match). Identities and groups share one id space because edges are keyed
/// by id.
pub const NS_IDENTITIES = "identities";

pub const GroupType = enum(u8) {
    group = 0,
    role = 1,
    ou = 2,
};

pub const Attribute = keys.Attribute;

pub const Group = struct {
    id: []const u8,
    name: []const u8,
    description: ?[]const u8,
    group_type: GroupType,
    created_at: u64,
    updated_at: u64,
    attributes: []const Attribute,
};

pub fn GroupStore(comptime Backend: type) type {
    backend_mod.assertBackend(Backend);

    return struct {
        const Self = @This();
        db: *Backend,

        pub fn init(db: *Backend) Self {
            return .{ .db = db };
        }

        const EdgeStore = edge_store_mod.EdgeStore(Backend);
        const Batch = Backend.WriteBatch;

        pub const namespaces = NAMESPACES;

        /// Create a new group inside `batch`. Fails if the ID or the name
        /// already exists in the batch's view, or an identity uses the ID
        /// (`error.IdInUse`).
        pub fn createIn(batch: *Batch, scratch: std.mem.Allocator, group: *const Group) !void {
            if (try batch.get(NS_GROUPS, group.id) != null) return error.GroupAlreadyExists;
            if (try batch.get(NS_IDENTITIES, group.id) != null) return error.IdInUse;
            var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = keys.uniqueIndexKey(&key_buf, "name", group.name) orelse
                return error.KeyTooLong;
            if (try batch.get(NS_INDEX, key) != null) return error.NameAlreadyExists;

            assertGroupShape(group);
            const encoded = try encodeGroup(scratch, group);
            defer scratch.free(encoded);
            const writes_before = batch.writes;
            try batch.put(NS_GROUPS, group.id, encoded);
            try writeIndexes(batch, group);
            std.debug.assert(batch.writes - writes_before <= CREATE_KEYS_MAX);
        }

        /// Delete a group, its indexes and every edge from or to it inside
        /// `batch`. Refuses with `error.TooManyEdges`, changing nothing,
        /// when it has more than `edges_max` edge entries.
        pub fn removeIn(
            batch: *Batch,
            scratch: std.mem.Allocator,
            id: []const u8,
            edges_max: u32,
        ) !void {
            return removeInInternal(batch, scratch, id, edges_max, null);
        }

        /// Same as removeIn, reporting removed edges to `sink`.
        pub fn removeInWithSink(
            batch: *Batch,
            scratch: std.mem.Allocator,
            id: []const u8,
            edges_max: u32,
            sink: *const EdgeStore.RecordSink,
        ) !void {
            return removeInInternal(batch, scratch, id, edges_max, sink);
        }

        fn removeInInternal(
            batch: *Batch,
            scratch: std.mem.Allocator,
            id: []const u8,
            edges_max: u32,
            sink: ?*const EdgeStore.RecordSink,
        ) !void {
            // Decode copies out of the batch before the first write.
            const data = try batch.get(NS_GROUPS, id) orelse return error.GroupNotFound;
            const group = try decodeGroup(scratch, id, data);
            defer freeGroup(scratch, group);

            const writes_before = batch.writes;
            if (sink) |s| {
                _ = try EdgeStore.removeAllEdgesSinkIn(batch, id, edges_max, s);
            } else {
                _ = try EdgeStore.removeAllEdgesIn(batch, id, edges_max);
            }
            try batch.delete(NS_GROUPS, id);
            try deleteIndexes(batch, &group);
            std.debug.assert(batch.writes - writes_before <= removeKeysMax(edges_max));
        }

        /// Create a new group in its own batch.
        pub fn create(self: *Self, allocator: std.mem.Allocator, group: Group) !void {
            var batch = try self.db.writeBatch();
            createIn(&batch, allocator, &group) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
        }

        /// Get a group by ID. Caller owns returned memory.
        pub fn lookup(self: *Self, allocator: std.mem.Allocator, id: []const u8) !?Group {
            const data = try self.db.get(allocator, NS_GROUPS, id);
            if (data) |d| {
                defer allocator.free(d);
                return try decodeGroup(allocator, id, d);
            }
            return null;
        }

        /// Look up a group ID by name (unique index).
        pub fn lookupByName(self: *Self, allocator: std.mem.Allocator, name: []const u8) !?[]u8 {
            var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = keys.uniqueIndexKey(&key_buf, "name", name) orelse return error.KeyTooLong;
            return try self.db.get(allocator, NS_INDEX, key);
        }

        pub const ReadError = Backend.Error || cbor.ReadError || error{KeyTooLong};

        /// Group `id` inside `txn`, decoded without allocating. The view's
        /// strings point into `txn` memory: valid until it resets.
        pub fn lookupIn(txn: *Backend.ReadTxn, id: []const u8) ReadError!?GroupView {
            const data = try txn.get(NS_GROUPS, id) orelse return null;
            return try decodeGroupView(data);
        }

        /// Group id holding `name` inside `txn`, a slice of `txn` memory.
        pub fn lookupByNameIn(txn: *Backend.ReadTxn, name: []const u8) ReadError!?[]const u8 {
            var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = keys.uniqueIndexKey(&key_buf, "name", name) orelse return error.KeyTooLong;
            return try txn.get(NS_INDEX, key);
        }

        /// List group IDs matching a given type.
        pub fn listByType(self: *Self, group_type: GroupType) !Backend.Iterator {
            var prefix_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const prefix = keys.nonUniquePrefix(
                &prefix_buf,
                "type",
                &[_]u8{@intFromEnum(group_type)},
            );
            return try self.db.iterator(NS_INDEX, prefix);
        }

        /// Update an existing group in its own batch; see `updateIn`.
        pub fn update(self: *Self, allocator: std.mem.Allocator, group: Group) !void {
            var batch = try self.db.writeBatch();
            updateIn(&batch, allocator, &group) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
        }

        /// Update an existing group inside `batch`. Existence and name
        /// uniqueness read the batch's own view, so check and write commit
        /// together.
        pub fn updateIn(batch: *Batch, scratch: std.mem.Allocator, group: *const Group) !void {
            const data = try batch.get(NS_GROUPS, group.id) orelse return error.GroupNotFound;
            const old = try decodeGroup(scratch, group.id, data);
            defer freeGroup(scratch, old);

            if (!std.mem.eql(u8, old.name, group.name)) {
                var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
                const key = keys.uniqueIndexKey(&key_buf, "name", group.name) orelse
                    return error.KeyTooLong;
                if (try batch.get(NS_INDEX, key)) |owner| {
                    if (!std.mem.eql(u8, owner, group.id)) return error.NameAlreadyExists;
                }
            }

            assertGroupShape(group);
            const encoded = try encodeGroup(scratch, group);
            defer scratch.free(encoded);
            try updateWrites(batch, &old, group, encoded);
        }

        fn updateWrites(
            batch: *Batch,
            old: *const Group,
            group: *const Group,
            encoded: []const u8,
        ) !void {
            try deleteIndexes(batch, old);
            try batch.put(NS_GROUPS, group.id, encoded);
            try writeIndexes(batch, group);
        }

        /// Delete a group, its indexes and its edges (at most
        /// DELETE_EDGES_MAX_DEFAULT) in its own batch.
        pub fn remove(self: *Self, allocator: std.mem.Allocator, id: []const u8) !void {
            var batch = try self.db.writeBatch();
            removeIn(&batch, allocator, id, DELETE_EDGES_MAX_DEFAULT) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
        }

        /// List all group IDs.
        pub fn listAll(self: *Self) !Backend.Iterator {
            return try self.db.iterator(NS_GROUPS, "");
        }

        // -- Index helpers --

        fn writeIndexes(batch: *Backend.WriteBatch, group: *const Group) !void {
            var rows = GroupIndexRows.fromGroup(group);
            while (try rows.next()) |row| try batch.put(NS_INDEX, row.key, row.value);
        }

        fn deleteIndexes(batch: *Backend.WriteBatch, group: *const Group) !void {
            var rows = GroupIndexRows.fromGroup(group);
            while (try rows.next()) |row| try batch.delete(NS_INDEX, row.key);
        }
    };
}

// ============================================================================
// CBOR encode/decode for Group documents
// ============================================================================

fn encodeGroup(allocator: std.mem.Allocator, group: *const Group) ![]u8 {
    var enc = cbor.Encoder.init(allocator);
    defer enc.deinit();

    const attr_count = group.attributes.len;
    const map_len: usize = 5 + (if (attr_count > 0) @as(usize, 1) else 0);
    try enc.writeMapHeader(map_len);

    // 0: name
    try enc.writeUint(0);
    try enc.writeText(group.name);

    // 1: description
    try enc.writeUint(1);
    try enc.writeOptionalText(group.description);

    // 2: type
    try enc.writeUint(2);
    try enc.writeUint(@intFromEnum(group.group_type));

    // 3: created_at
    try enc.writeUint(3);
    try enc.writeUint(group.created_at);

    // 4: updated_at
    try enc.writeUint(4);
    try enc.writeUint(group.updated_at);

    // 5: attributes
    if (attr_count > 0) {
        try enc.writeUint(5);
        const attrs_start = enc.buf.items.len;
        try enc.writeMapHeader(attr_count);
        for (group.attributes) |attr| {
            try enc.writeText(attr.key);
            try enc.writeBytes(attr.value);
        }
        std.debug.assert(enc.buf.items.len - attrs_start <= validate.MAX_ATTRIBUTES_LEN);
    }

    const encoded = try enc.toOwnedSlice();
    if (builtin.mode == .Debug) try assertGroupRoundTrip(allocator, group, encoded);
    return encoded;
}

/// Write-side half of the decoder's checks, asserted where a document is
/// encoded for storage (create, update): the invariants the wire
/// validator establishes for every field. The group name shares the id
/// grammar (`validate.id`). Tests encoding corrupt documents call
/// `encodeGroup` directly, bypassing the checks.
fn assertGroupShape(group: *const Group) void {
    keys.assertIdShape(group.id);
    std.debug.assert(group.name.len >= 1);
    std.debug.assert(group.name.len <= validate.MAX_ID_LEN);
    std.debug.assert(std.mem.indexOfScalar(u8, group.name, 0) == null);
    if (group.description) |description| {
        std.debug.assert(description.len <= validate.MAX_DISPLAY_NAME_LEN);
    }
    std.debug.assert(@intFromEnum(group.group_type) <= @intFromEnum(GroupType.ou));
}

/// Debug-only round trip: the encoded document must decode with the
/// store's own decoder into the same record.
fn assertGroupRoundTrip(
    allocator: std.mem.Allocator,
    group: *const Group,
    encoded: []const u8,
) error{OutOfMemory}!void {
    const decoded = decodeGroup(allocator, group.id, encoded) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        // The encoder's own output always decodes.
        error.UnexpectedEof, error.UnsupportedType, error.InvalidCbor => unreachable,
    };
    defer freeGroup(allocator, decoded);
    std.debug.assert(std.mem.eql(u8, decoded.id, group.id));
    std.debug.assert(std.mem.eql(u8, decoded.name, group.name));
    std.debug.assert(keys.optEql(decoded.description, group.description));
    std.debug.assert(decoded.group_type == group.group_type);
    std.debug.assert(decoded.created_at == group.created_at);
    std.debug.assert(decoded.updated_at == group.updated_at);
    std.debug.assert(decoded.attributes.len == group.attributes.len);
    for (decoded.attributes, group.attributes) |d, o| {
        std.debug.assert(std.mem.eql(u8, d.key, o.key));
        std.debug.assert(std.mem.eql(u8, d.value, o.value));
    }
}

fn decodeGroup(
    allocator: std.mem.Allocator,
    id: []const u8,
    data: []const u8,
) (cbor.ReadError || error{OutOfMemory})!Group {
    var r = cbor.Reader.init(data);
    const entries = try r.readMapLen();
    if (entries > DOC_MAP_LEN_MAX) return error.InvalidCbor;

    var id_copy: ?[]u8 = null;
    errdefer if (id_copy) |v| allocator.free(v);
    var name: ?[]u8 = null;
    errdefer if (name) |v| allocator.free(v);
    var description: ?[]u8 = null;
    errdefer if (description) |v| allocator.free(v);
    var attrs: []Attribute = &.{};
    errdefer keys.freeAttributes(allocator, attrs);

    var group_type: GroupType = undefined;
    var created_at: u64 = undefined;
    var updated_at: u64 = undefined;
    var seen: u8 = 0;
    id_copy = try allocator.dupe(u8, id);
    for (0..@intCast(entries)) |_| {
        const key = try r.readUint();
        if (key < 6) {
            const bit = @as(u8, 1) << @intCast(key);
            if (seen & bit != 0) return error.InvalidCbor;
            seen |= bit;
        }
        switch (key) {
            0 => name = try allocator.dupe(u8, try r.readText()),
            1 => description = if (try r.readOptionalText()) |v|
                try allocator.dupe(u8, v)
            else
                null,
            2 => group_type = try keys.readEnum(GroupType, &r),
            3 => created_at = try r.readUint(),
            4 => updated_at = try r.readUint(),
            5 => attrs = try keys.decodeAttributes(allocator, &r),
            else => try r.skip(),
        }
    }
    if (seen & 0b1_1111 != 0b1_1111) return error.InvalidCbor;
    if (!r.atEnd()) return error.InvalidCbor;
    return .{
        .id = id_copy.?,
        .name = name.?,
        .description = description,
        .group_type = group_type,
        .created_at = created_at,
        .updated_at = updated_at,
        .attributes = attrs,
    };
}

/// Free all allocator-owned memory in a Group.
pub fn freeGroup(allocator: std.mem.Allocator, group: Group) void {
    allocator.free(group.id);
    allocator.free(group.name);
    if (group.description) |d| allocator.free(d);
    for (group.attributes) |attr| {
        allocator.free(attr.key);
        allocator.free(attr.value);
    }
    if (group.attributes.len > 0) allocator.free(group.attributes);
}

/// The fields of a stored group document the protocol returns, as slices
/// of the encoded document. Attributes are skipped.
pub const GroupView = struct {
    name: []const u8,
    description: ?[]const u8,
    group_type: GroupType,
    created_at: u64,
    updated_at: u64,
};

/// One expected group index row generated from a group record.
pub const GroupIndexRow = struct {
    key: []const u8,
    value: []const u8,
};

/// Iterator over the index rows a group record demands: its name and type.
/// Shared by the write path and backup validation.
pub const GroupIndexRows = struct {
    id: []const u8,
    name: []const u8,
    group_type: GroupType,
    step: u8 = 0,
    key_buf: [keys.KEY_LEN_MAX]u8 = undefined,

    pub fn fromGroup(group: *const Group) GroupIndexRows {
        return .{ .id = group.id, .name = group.name, .group_type = group.group_type };
    }

    pub fn fromView(id: []const u8, view: GroupView) GroupIndexRows {
        return .{ .id = id, .name = view.name, .group_type = view.group_type };
    }

    pub fn next(self: *GroupIndexRows) error{KeyTooLong}!?GroupIndexRow {
        if (self.step >= 2) return null;
        const step = self.step;
        self.step += 1;
        if (step == 0) {
            const key = keys.uniqueIndexKey(&self.key_buf, "name", self.name) orelse
                return error.KeyTooLong;
            return .{ .key = key, .value = self.id };
        }
        const key = keys.nonUniqueKey(
            &self.key_buf,
            "type",
            &[_]u8{@intFromEnum(self.group_type)},
            self.id,
        ) orelse return error.KeyTooLong;
        return .{ .key = key, .value = "" };
    }
};

/// Number of index rows a group record demands, from the shared iterator.
pub fn indexRowCount(id: []const u8, view: GroupView) error{KeyTooLong}!u64 {
    var rows = GroupIndexRows.fromView(id, view);
    var count: u64 = 0;
    while (try rows.next()) |_| count += 1;
    return count;
}

pub const ParsedGroupIndexKey = union(enum) {
    name: []const u8,
    group_type: struct { owner: []const u8, value: GroupType },
};

/// Parse one stored group index key.
pub fn parseIndexKey(key: []const u8) error{InvalidIndex}!ParsedGroupIndexKey {
    if (key.len > keys.KEY_LEN_MAX) return error.InvalidIndex;
    const sep = std.mem.indexOfScalar(u8, key, 0) orelse return error.InvalidIndex;
    const field = key[0..sep];
    const rest = key[sep + 1 ..];
    if (std.mem.eql(u8, field, "name")) {
        validate.id(rest) catch return error.InvalidIndex;
        return .{ .name = rest };
    }
    if (std.mem.eql(u8, field, "type")) {
        if (rest.len < 3 or rest[1] != 0) return error.InvalidIndex;
        const value = std.meta.intToEnum(GroupType, rest[0]) catch return error.InvalidIndex;
        validate.id(rest[2..]) catch return error.InvalidIndex;
        return .{ .group_type = .{ .owner = rest[2..], .value = value } };
    }
    return error.InvalidIndex;
}

/// Largest entry count of a stored document map (fields 0 to 5 plus
/// unknown future keys).
const DOC_MAP_LEN_MAX = 32;

/// Validate one stored group record and return its decoded view.
pub fn validateRecordView(key: []const u8, data: []const u8) error{ InvalidKey, InvalidDocument }!GroupView {
    validate.id(key) catch return error.InvalidKey;
    const view = decodeGroupView(data) catch return error.InvalidDocument;
    validate.id(view.name) catch return error.InvalidDocument;
    if (view.description) |description| {
        validate.displayName(description) catch return error.InvalidDocument;
    }
    return view;
}

/// Validate one stored group record: key id shape and document fields.
pub fn validateRecord(key: []const u8, data: []const u8) error{ InvalidKey, InvalidDocument }!void {
    _ = try validateRecordView(key, data);
}

/// Validate one stored group index record: field name, value grammar and
/// owner id. Unique name rows carry the owner id; type rows are empty.
pub fn validateIndexRecord(key: []const u8, value: []const u8) error{InvalidIndex}!void {
    const parsed = try parseIndexKey(key);
    switch (parsed) {
        .name => validate.id(value) catch return error.InvalidIndex,
        .group_type => if (value.len != 0) return error.InvalidIndex,
    }
}

/// Decode a stored group document without allocating. Unknown keys are
/// skipped; a missing or repeated field, a stored type outside `GroupType`,
/// or trailing bytes are `error.InvalidCbor`.
pub fn decodeGroupView(data: []const u8) cbor.ReadError!GroupView {
    var r = cbor.Reader.init(data);
    const entries = try r.readMapLen();
    if (entries > DOC_MAP_LEN_MAX) return error.InvalidCbor;
    var view: GroupView = undefined;
    var seen: u8 = 0;
    for (0..@intCast(entries)) |_| {
        const key = try r.readUint();
        if (key < 5) {
            const bit = @as(u8, 1) << @intCast(key);
            if (seen & bit != 0) return error.InvalidCbor;
            seen |= bit;
        }
        switch (key) {
            0 => view.name = try r.readText(),
            1 => view.description = try r.readOptionalText(),
            2 => view.group_type = try keys.readEnum(GroupType, &r),
            3 => view.created_at = try r.readUint(),
            4 => view.updated_at = try r.readUint(),
            else => try r.skip(),
        }
    }
    if (seen != 0b1_1111) return error.InvalidCbor;
    if (!r.atEnd()) return error.InvalidCbor;
    return view;
}

// ============================================================================
// Tests
// ============================================================================

const MemoryBackend = backend_mod.MemoryBackend;

test "GroupStore: create and lookup" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = GroupStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const admins = Group{
        .id = "admins",
        .name = "Administrators",
        .description = "Full system access",
        .group_type = .role,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &.{},
    };

    try store.create(allocator, admins);

    const found = try store.lookup(allocator, "admins");
    try std.testing.expect(found != null);
    defer freeGroup(allocator, found.?);

    try std.testing.expectEqualStrings("Administrators", found.?.name);
    try std.testing.expectEqualStrings("Full system access", found.?.description.?);
    try std.testing.expectEqual(GroupType.role, found.?.group_type);
}

// The allocation-free view agrees with what was stored (attributes are in
// the document and skipped), and the name index resolves in the same
// transaction; a corrupt type byte is InvalidCbor.
test "GroupStore: lookupIn decodes a view inside a read transaction" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = GroupStore(MemoryBackend);
    var store = Store.init(&db);
    const allocator = std.testing.allocator;

    const attrs = [_]Attribute{.{ .key = "cost_center", .value = "42" }};
    try store.create(allocator, .{
        .id = "ops",
        .name = "Operations",
        .description = null,
        .group_type = .ou,
        .created_at = 3,
        .updated_at = 4,
        .attributes = &attrs,
    });

    var txn = try db.readTxn();
    defer txn.abort();
    const view = (try Store.lookupIn(&txn, "ops")).?;
    try std.testing.expectEqualStrings("Operations", view.name);
    try std.testing.expect(view.description == null);
    try std.testing.expectEqual(GroupType.ou, view.group_type);
    try std.testing.expectEqual(@as(u64, 3), view.created_at);
    try std.testing.expectEqual(@as(u64, 4), view.updated_at);
    try std.testing.expectEqualStrings("ops", (try Store.lookupByNameIn(&txn, "Operations")).?);
    try std.testing.expect((try Store.lookupIn(&txn, "nobody")) == null);

    const doc = (try txn.get(NS_GROUPS, "ops")).?;
    var bad = try allocator.dupe(u8, doc);
    defer allocator.free(bad);
    const type_at = std.mem.indexOf(u8, bad, &.{ 0x02, 0x02 }).?;
    bad[type_at + 1] = 0x07;
    try std.testing.expectError(error.InvalidCbor, decodeGroupView(bad));
}

test "GroupStore: duplicate ID rejected" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = GroupStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const grp = Group{
        .id = "devs",
        .name = "Developers",
        .description = null,
        .group_type = .group,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &.{},
    };

    try store.create(allocator, grp);
    const result = store.create(allocator, grp);
    try std.testing.expectError(error.GroupAlreadyExists, result);
}

test "GroupStore: duplicate name rejected" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = GroupStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const grp1 = Group{
        .id = "eng-1",
        .name = "Engineering",
        .description = null,
        .group_type = .group,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &.{},
    };

    const grp2 = Group{
        .id = "eng-2",
        .name = "Engineering",
        .description = null,
        .group_type = .group,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &.{},
    };

    try store.create(allocator, grp1);
    const result = store.create(allocator, grp2);
    try std.testing.expectError(error.NameAlreadyExists, result);
}

// Edges are keyed by id alone, so a group may not take an id an identity
// already uses: deleting either would remove the other's edges.
test "GroupStore: an id used by an identity is rejected" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = GroupStore(MemoryBackend).init(&db);
    try db.put(NS_IDENTITIES, "alice", "identity document");

    const grp = Group{
        .id = "alice",
        .name = "Alice's group",
        .description = null,
        .group_type = .group,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &.{},
    };
    try std.testing.expectError(error.IdInUse, store.create(std.testing.allocator, grp));
    try std.testing.expect(try store.lookup(std.testing.allocator, "alice") == null);
}

test "GroupStore: lookup by name" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = GroupStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const grp = Group{
        .id = "ops-team",
        .name = "Operations",
        .description = null,
        .group_type = .group,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &.{},
    };

    try store.create(allocator, grp);

    const id = try store.lookupByName(allocator, "Operations");
    try std.testing.expect(id != null);
    defer allocator.free(id.?);
    try std.testing.expectEqualStrings("ops-team", id.?);
}

test "GroupStore: update changes document and indexes" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = GroupStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const grp = Group{
        .id = "devs",
        .name = "Developers",
        .description = null,
        .group_type = .group,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &.{},
    };

    try store.create(allocator, grp);

    const updated = Group{
        .id = "devs",
        .name = "Software Engineers",
        .description = "All engineering staff",
        .group_type = .group,
        .created_at = 1717000000,
        .updated_at = 1717100000,
        .attributes = &.{},
    };

    try store.update(allocator, updated);

    // Old name should not resolve
    const old_lookup = try store.lookupByName(allocator, "Developers");
    try std.testing.expect(old_lookup == null);

    // New name resolves
    const new_lookup = try store.lookupByName(allocator, "Software Engineers");
    try std.testing.expect(new_lookup != null);
    defer allocator.free(new_lookup.?);
    try std.testing.expectEqualStrings("devs", new_lookup.?);

    // Document updated
    const found = try store.lookup(allocator, "devs");
    defer freeGroup(allocator, found.?);
    try std.testing.expectEqualStrings("All engineering staff", found.?.description.?);
}

fn testGroup(id: []const u8, name: []const u8) Group {
    return .{
        .id = id,
        .name = name,
        .description = null,
        .group_type = .group,
        .created_at = 1,
        .updated_at = 1,
        .attributes = &.{},
    };
}

// A fully populated valid record passes the write-side assertions and
// round-trips through the store.
test "GroupStore: a valid record passes the write-side assertions" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = GroupStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const attrs = [_]Attribute{
        .{ .key = "owner", .value = "alice" },
    };
    const group = Group{
        .id = "group:eng",
        .name = "Engineering",
        .description = "Engineering group",
        .group_type = .group,
        .created_at = 1,
        .updated_at = 1,
        .attributes = &attrs,
    };
    try store.create(allocator, group);
    const found = (try store.lookup(allocator, "group:eng")).?;
    defer freeGroup(allocator, found);
    try std.testing.expectEqualStrings("Engineering", found.name);
    try std.testing.expectEqual(@as(usize, 1), found.attributes.len);
}

test "GroupStore: remove tolerates a stored name containing NUL" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = GroupStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const group = testGroup("group:nul-name", "bad\x00name");
    const doc = try encodeGroup(allocator, &group);
    defer allocator.free(doc);
    try db.put(NS_GROUPS, group.id, doc);

    try store.remove(allocator, group.id);
    try std.testing.expect((try store.lookup(allocator, group.id)) == null);
}

// A rename to a taken name is refused inside the update batch and leaves
// both the document and the indexes unchanged.

test "GroupStore: updateIn sees an uncommitted unique index row" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = GroupStore(MemoryBackend);
    var store = Store.init(&db);
    const allocator = std.testing.allocator;

    try store.create(allocator, testGroup("a", "Alpha"));
    var batch = try db.writeBatch();
    defer batch.abort();
    try Store.createIn(&batch, allocator, &testGroup("b", "Taken"));
    try std.testing.expectError(
        error.NameAlreadyExists,
        Store.updateIn(&batch, allocator, &testGroup("a", "Taken")),
    );
}

test "GroupStore: updateIn reads a group created in the same batch" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = GroupStore(MemoryBackend);
    var store = Store.init(&db);
    const allocator = std.testing.allocator;

    var batch = try db.writeBatch();
    try Store.createIn(&batch, allocator, &testGroup("group:batch", "Before"));
    try Store.updateIn(&batch, allocator, &testGroup("group:batch", "After"));
    try batch.commit();

    const renamed = (try store.lookupByName(allocator, "After")).?;
    defer allocator.free(renamed);
    try std.testing.expectEqualStrings("group:batch", renamed);
    try std.testing.expect((try store.lookupByName(allocator, "Before")) == null);
}

test "GroupStore: update refuses a taken name without changing anything" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = GroupStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.create(allocator, testGroup("devs", "Developers"));
    try store.create(allocator, testGroup("ops", "Operations"));
    try std.testing.expectError(
        error.NameAlreadyExists,
        store.update(allocator, testGroup("devs", "Operations")),
    );

    const found = (try store.lookup(allocator, "devs")).?;
    defer freeGroup(allocator, found);
    try std.testing.expectEqualStrings("Developers", found.name);
    const devs = (try store.lookupByName(allocator, "Developers")).?;
    defer allocator.free(devs);
    try std.testing.expectEqualStrings("devs", devs);
    const ops = (try store.lookupByName(allocator, "Operations")).?;
    defer allocator.free(ops);
    try std.testing.expectEqualStrings("ops", ops);
}

test "GroupStore: update of a missing group fails" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = GroupStore(MemoryBackend).init(&db);
    try std.testing.expectError(
        error.GroupNotFound,
        store.update(std.testing.allocator, testGroup("missing", "Missing")),
    );
}

test "GroupStore: remove deletes document and indexes" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = GroupStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const grp = Group{
        .id = "old-team",
        .name = "Legacy Team",
        .description = null,
        .group_type = .group,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &.{},
    };

    try store.create(allocator, grp);
    try store.remove(allocator, "old-team");

    const found = try store.lookup(allocator, "old-team");
    try std.testing.expect(found == null);

    const name_lookup = try store.lookupByName(allocator, "Legacy Team");
    try std.testing.expect(name_lookup == null);
}

test "GroupStore: null description" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = GroupStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const ou = Group{
        .id = "hq",
        .name = "Headquarters",
        .description = null,
        .group_type = .ou,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &.{},
    };

    try store.create(allocator, ou);

    const found = try store.lookup(allocator, "hq");
    try std.testing.expect(found != null);
    defer freeGroup(allocator, found.?);
    try std.testing.expect(found.?.description == null);
    try std.testing.expectEqual(GroupType.ou, found.?.group_type);
}

test "GroupStore: create with attributes" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = GroupStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const attrs = [_]Attribute{
        .{ .key = "max_members", .value = "50" },
    };

    const grp = Group{
        .id = "limited",
        .name = "Limited Group",
        .description = null,
        .group_type = .group,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &attrs,
    };

    try store.create(allocator, grp);

    const found = try store.lookup(allocator, "limited");
    try std.testing.expect(found != null);
    defer freeGroup(allocator, found.?);

    try std.testing.expectEqual(@as(usize, 1), found.?.attributes.len);
    try std.testing.expectEqualStrings("max_members", found.?.attributes[0].key);
    try std.testing.expectEqualStrings("50", found.?.attributes[0].value);
}

test "GroupStore: remove nonexistent returns error" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = GroupStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const result = store.remove(allocator, "ghost");
    try std.testing.expectError(error.GroupNotFound, result);
}

// Members' edges into the group go with it up to the limit; above the
// limit nothing changes.
test "GroupStore: removeIn deletes member edges up to edges_max and refuses above" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = GroupStore(MemoryBackend);
    const allocator = std.testing.allocator;
    var store = Store.init(&db);
    var edges = edge_store_mod.EdgeStore(MemoryBackend).init(&db);

    try store.create(allocator, .{
        .id = "devs",
        .name = "Developers",
        .description = null,
        .group_type = .group,
        .created_at = 1,
        .updated_at = 1,
        .attributes = &.{},
    });
    try edges.addEdge("alice", "member_of", "devs", "");
    try edges.addEdge("bob", "member_of", "devs", "");

    var refused = try db.writeBatch();
    try std.testing.expectError(error.TooManyEdges, Store.removeIn(&refused, allocator, "devs", 1));
    refused.abort();
    try std.testing.expect(try edges.hasEdge(allocator, "bob", "member_of", "devs"));

    var batch = try db.writeBatch();
    try Store.removeIn(&batch, allocator, "devs", 2);
    try std.testing.expect(batch.writes <= removeKeysMax(2));
    try batch.commit();
    try std.testing.expect((try store.lookup(allocator, "devs")) == null);
    try std.testing.expect((try store.lookupByName(allocator, "Developers")) == null);
    try std.testing.expect(!try edges.hasEdge(allocator, "alice", "member_of", "devs"));
    try std.testing.expect(!try edges.hasEdge(allocator, "bob", "member_of", "devs"));
}

const GroupDocVariant = enum {
    type_200,
    type_text,
    attr_text,
    attr_cut_short,
    trailing,
    valid,
};

fn encodeGroupDocVariant(allocator: std.mem.Allocator, variant: GroupDocVariant) ![]u8 {
    var enc = cbor.Encoder.init(allocator);
    defer enc.deinit();
    try enc.writeMapHeader(6);
    try enc.writeUint(0);
    try enc.writeText("Group");
    try enc.writeUint(1);
    try enc.writeNull();
    try enc.writeUint(2);
    switch (variant) {
        .type_200 => try enc.writeUint(200),
        .type_text => try enc.writeText("group"),
        else => try enc.writeUint(0),
    }
    try enc.writeUint(3);
    try enc.writeUint(1);
    try enc.writeUint(4);
    try enc.writeUint(1);
    try enc.writeUint(5);
    if (variant == .attr_cut_short) {
        try enc.writeMapHeader(1);
        try enc.writeText("a");
    } else {
        try enc.writeMapHeader(2);
        try enc.writeText("a");
        if (variant == .attr_text) try enc.writeText("x") else try enc.writeBytes("x");
        try enc.writeText("b");
        try enc.writeBytes("y");
    }
    if (variant == .trailing) try enc.writeUint(0);
    return enc.toOwnedSlice();
}

test "decodeGroup rejects corrupt documents without leaking" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = GroupStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    for ([_]GroupDocVariant{
        .type_200,
        .type_text,
        .attr_text,
        .attr_cut_short,
        .trailing,
    }) |variant| {
        const doc = try encodeGroupDocVariant(allocator, variant);
        try db.put(NS_GROUPS, "group:corrupt", doc);
        allocator.free(doc);
        try std.testing.expectError(error.InvalidCbor, store.lookup(allocator, "group:corrupt"));
    }
}

fn decodeGroupAllocationCase(allocator: std.mem.Allocator, doc: []const u8) !void {
    const group = try decodeGroup(allocator, "group:x", doc);
    freeGroup(allocator, group);
}

test "decodeGroup frees partial results on allocation failure" {
    const allocator = std.testing.allocator;
    const doc = try encodeGroupDocVariant(allocator, .valid);
    defer allocator.free(doc);
    try std.testing.checkAllAllocationFailures(allocator, decodeGroupAllocationCase, .{doc});
}
