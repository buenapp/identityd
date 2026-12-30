//! # Identity Store
//!
//! Document store for identity records (users, service accounts, bots).
//! Generic over a StorageBackend: works with LMDB, MemoryBackend, etc.
//!
//! ## Namespaces
//!
//! - `identities`: primary documents, key = identity ID
//! - `identity_idx`: secondary indexes
//!
//! ## Index layout
//!
//! Unique indexes (value = primary key):
//!   `email\x00{email}` → identity_id
//!   `handle\x00{normalized handle}` → identity_id
//!
//! Non-unique indexes (value = empty, key encodes the FK):
//!   `type\x00{type_byte}\x00{identity_id}` → ""
//!   `status\x00{status_byte}\x00{identity_id}` → ""
//!
//! ## CBOR document format (map with integer keys)
//!
//!   0: display_name (text)
//!   1: email (text or null)
//!   2: type (uint: 0=user, 1=service_account, 2=bot)
//!   3: status (uint: 0=active, 1=suspended, 2=locked, 3=deleted)
//!   4: created_at (uint, unix seconds)
//!   5: updated_at (uint, unix seconds)
//!   6: attributes (map of text → bytes), extensible
//!   7: handle (text or null; normalized login handle of users and bots)
//!
//! ## Batch operations
//!
//! `createIn` and `removeIn` run inside a caller's write batch (the writer
//! thread's nested transaction) with their existence checks in the same
//! batch, so check and write are atomic. `create` and `remove` are
//! single-operation wrappers that commit their own batch.

const std = @import("std");
const builtin = @import("builtin");
const backend_mod = @import("backend");
const cbor = @import("cbor");
const edge_store_mod = @import("edge_store");
const credential_store_mod = @import("credential_store");
const keys = @import("store_keys");
const validate = @import("validate");

/// Default `[database] delete_edges_max`: the most edges a delete removes
/// together with the entity.
pub const DELETE_EDGES_MAX_DEFAULT: u32 = 1024;

/// Keys `createIn` writes: the document and four index entries.
pub const CREATE_KEYS_MAX: u32 = 5;

/// Keys `setHandleIn` writes: the document, one index delete and one
/// index insert.
pub const SET_HANDLE_KEYS_MAX: u32 = 3;

/// Keys `removeIn` writes at most for an entity with up to `edges_max`
/// edge entries: the document, four index entries, every credential type
/// key and both keys per edge.
pub fn removeKeysMax(edges_max: u32) u32 {
    return 5 + credential_store_mod.KEYS_MAX + 2 * edges_max;
}

pub const NS_IDENTITIES = "identities";
const NS_INDEX = "identity_idx";
/// Every namespace this store reads and writes (`OpenOptions.namespaces`).
pub const NAMESPACES = [_][]const u8{ NS_IDENTITIES, NS_INDEX };
/// Primary namespace of group_store (`writer.zig` asserts the two match).
/// Identities and groups share one id space because edges are keyed by id.
pub const NS_GROUPS = "groups";

pub const IdentityType = enum(u8) {
    user = 0,
    service_account = 1,
    bot = 2,
};

pub const IdentityStatus = enum(u8) {
    active = 0,
    suspended = 1,
    locked = 2,
    deleted = 3,
};

pub const Attribute = keys.Attribute;

pub const Identity = struct {
    id: []const u8,
    display_name: []const u8,
    email: ?[]const u8,
    /// Normalized login handle; only users and bots may carry one.
    /// Ignored by `update`/`updateIn`: a handle moves only through
    /// `set_handle`.
    handle: ?[]const u8 = null,
    identity_type: IdentityType,
    status: IdentityStatus,
    created_at: u64,
    updated_at: u64,
    attributes: []const Attribute,
};

pub fn IdentityStore(comptime Backend: type) type {
    backend_mod.assertBackend(Backend);

    return struct {
        const Self = @This();
        db: *Backend,

        pub fn init(db: *Backend) Self {
            return .{ .db = db };
        }

        const EdgeStore = edge_store_mod.EdgeStore(Backend);
        const CredentialStore = credential_store_mod.CredentialStore(Backend);
        const Batch = Backend.WriteBatch;

        pub const namespaces = NAMESPACES;

        /// Create a new identity inside `batch`. Fails if the ID or the
        /// email already exists in the batch's view, or a group uses the ID
        /// (`error.IdInUse`). A handle is only allowed on users and bots
        /// (`error.HandleNotAllowed`) and must not be taken
        /// (`error.HandleTaken`). A record that is already deleted holds no
        /// resolvable identifier: an email or a handle on it fails
        /// (`error.EmailNotAllowed`, `error.HandleNotAllowed`). An email or
        /// handle index row whose record is deleted or missing counts as
        /// free and is overwritten, matching lookup by that identifier.
        /// `scratch`
        /// holds the encoded document until the batch writes it.
        pub fn createIn(
            batch: *Batch,
            scratch: std.mem.Allocator,
            identity: *const Identity,
        ) !void {
            const id = identity.id;
            if (try batch.get(NS_IDENTITIES, id) != null) return error.IdentityAlreadyExists;
            if (try batch.get(NS_GROUPS, id) != null) return error.IdInUse;
            if (identity.email) |email| {
                // A record that is already deleted holds no email.
                if (identity.status == .deleted) return error.EmailNotAllowed;
                var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
                const key = keys.uniqueIndexKey(&key_buf, "email", email) orelse
                    return error.KeyTooLong;
                // A stale row (its record is deleted or gone) is free:
                // the create overwrites it, as lookup_by_email expects.
                if (try batch.get(NS_INDEX, key)) |owner| {
                    if (try indexOwnerLive(batch, owner)) return error.EmailAlreadyExists;
                }
            }
            if (identity.handle) |handle| {
                switch (identity.identity_type) {
                    .user, .bot => {},
                    else => return error.HandleNotAllowed,
                }
                // A record that is already deleted holds no handle.
                if (identity.status == .deleted) return error.HandleNotAllowed;
                var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
                const key = keys.uniqueIndexKey(&key_buf, "handle", handle) orelse
                    return error.KeyTooLong;
                if (try batch.get(NS_INDEX, key)) |owner| {
                    if (try indexOwnerLive(batch, owner)) return error.HandleTaken;
                }
            }

            assertIdentityShape(identity);
            const encoded = try encodeIdentity(scratch, identity);
            defer scratch.free(encoded);
            const writes_before = batch.writes;
            try batch.put(NS_IDENTITIES, identity.id, encoded);
            try writeIndexes(batch, identity);
            std.debug.assert(batch.writes - writes_before <= CREATE_KEYS_MAX);
        }

        /// Delete an identity, its indexes, its credentials and every edge
        /// from or to it inside `batch`. Refuses with `error.TooManyEdges`,
        /// changing nothing, when it has more than `edges_max` edge entries.
        pub fn removeIn(
            batch: *Batch,
            scratch: std.mem.Allocator,
            id: []const u8,
            edges_max: u32,
        ) !void {
            return removeInInternal(batch, scratch, id, edges_max, null);
        }

        /// Same as removeIn, reporting removed edges to `sink` while they
        /// are deleted in the child transaction.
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
            const data = try batch.get(NS_IDENTITIES, id) orelse return error.IdentityNotFound;
            const identity = try decodeIdentity(scratch, id, data);
            defer freeIdentity(scratch, identity);

            const writes_before = batch.writes;
            if (sink) |s| {
                _ = try EdgeStore.removeAllEdgesSinkIn(batch, id, edges_max, s);
            } else {
                _ = try EdgeStore.removeAllEdgesIn(batch, id, edges_max);
            }
            try CredentialStore.removeAllIn(batch, id);
            try batch.delete(NS_IDENTITIES, id);
            try deleteIndexes(batch, &identity);
            std.debug.assert(batch.writes - writes_before <= removeKeysMax(edges_max));
        }

        /// Create a new identity in its own batch.
        pub fn create(self: *Self, allocator: std.mem.Allocator, identity: Identity) !void {
            var batch = try self.db.writeBatch();
            createIn(&batch, allocator, &identity) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
        }

        /// Get an identity by ID. Caller owns returned memory.
        pub fn lookup(self: *Self, allocator: std.mem.Allocator, id: []const u8) !?Identity {
            const data = try self.db.get(allocator, NS_IDENTITIES, id);
            if (data) |d| {
                defer allocator.free(d);
                return try decodeIdentity(allocator, id, d);
            }
            return null;
        }

        /// Look up an identity ID by email (unique index).
        pub fn lookupByEmail(self: *Self, allocator: std.mem.Allocator, email: []const u8) !?[]u8 {
            var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = keys.uniqueIndexKey(
                &key_buf,
                "email",
                email,
            ) orelse return error.KeyTooLong;
            return try self.db.get(allocator, NS_INDEX, key);
        }

        pub const ReadError = Backend.Error || cbor.ReadError || error{KeyTooLong};

        /// Status of identity `id` as `batch` sees it, or null when absent.
        pub fn statusIn(batch: *Batch, id: []const u8) ReadError!?IdentityStatus {
            const data = try batch.get(NS_IDENTITIES, id) orelse return null;
            const view = try decodeIdentityView(data);
            return view.status;
        }

        /// Identity `id` inside `txn`, decoded without allocating. The
        /// view's strings point into `txn` memory: valid until it resets.
        pub fn lookupIn(txn: *Backend.ReadTxn, id: []const u8) ReadError!?IdentityView {
            const data = try txn.get(NS_IDENTITIES, id) orelse return null;
            return try decodeIdentityView(data);
        }

        /// Identity id holding `email` inside `txn`, a slice of `txn` memory.
        pub fn lookupByEmailIn(txn: *Backend.ReadTxn, email: []const u8) ReadError!?[]const u8 {
            var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = keys.uniqueIndexKey(&key_buf, "email", email) orelse
                return error.KeyTooLong;
            return try txn.get(NS_INDEX, key);
        }

        /// Identity id holding `handle` inside `txn`, a slice of `txn`
        /// memory. Callers normalize the input first (validate.normalizeHandle).
        pub fn lookupByHandleIn(txn: *Backend.ReadTxn, handle: []const u8) ReadError!?[]const u8 {
            var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = keys.uniqueIndexKey(&key_buf, "handle", handle) orelse
                return error.KeyTooLong;
            return try txn.get(NS_INDEX, key);
        }

        /// Look up an identity ID by normalized handle (unique index).
        /// Callers normalize the input first (validate.normalizeHandle).
        pub fn lookupByHandle(
            self: *Self,
            allocator: std.mem.Allocator,
            handle: []const u8,
        ) !?[]u8 {
            var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = keys.uniqueIndexKey(
                &key_buf,
                "handle",
                handle,
            ) orelse return error.KeyTooLong;
            return try self.db.get(allocator, NS_INDEX, key);
        }

        /// Change an identity's handle inside `batch`. The identity must be
        /// a user or bot (`error.HandleNotAllowed`), the id must exist
        /// (`error.IdentityNotFound`), it must not be deleted
        /// (`error.IdentityDeleted`) and a non-null `new_handle` must be
        /// free (`error.HandleTaken`). `new_handle` must already be
        /// normalized; null removes the handle. Setting the current handle
        /// is a no-op. `updated_at` becomes the document's new timestamp.
        pub fn setHandleIn(
            batch: *Batch,
            scratch: std.mem.Allocator,
            id: []const u8,
            new_handle: ?[]const u8,
            updated_at: u64,
        ) !void {
            const data = try batch.get(NS_IDENTITIES, id) orelse return error.IdentityNotFound;
            var identity = try decodeIdentity(scratch, id, data);
            defer freeIdentity(scratch, identity);
            // A tombstone is treated as nonexistent by every check.
            if (identity.status == .deleted) return error.IdentityDeleted;
            switch (identity.identity_type) {
                .user, .bot => {},
                else => return error.HandleNotAllowed,
            }
            const old_handle = identity.handle;
            if (keys.optEql(old_handle, new_handle)) return;

            var new_key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            var new_key: ?[]const u8 = null;
            if (new_handle) |h| {
                const key = keys.uniqueIndexKey(&new_key_buf, "handle", h) orelse
                    return error.KeyTooLong;
                if (try batch.get(NS_INDEX, key)) |owner| {
                    if (!std.mem.eql(u8, owner, id) and
                        try indexOwnerLive(batch, owner)) return error.HandleTaken;
                }
                new_key = key;
            }

            // encodeIdentity copies the bytes, so the caller's slice only
            // needs to outlive the encode; restore the decoded handle so
            // freeIdentity releases the right allocation.
            identity.handle = new_handle;
            identity.updated_at = updated_at;
            assertIdentityShape(&identity);
            const encoded = try encodeIdentity(scratch, &identity);
            defer scratch.free(encoded);
            identity.handle = old_handle;

            const writes_before = batch.writes;
            if (old_handle) |h| {
                var old_key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
                const key = keys.uniqueIndexKey(&old_key_buf, "handle", h) orelse
                    return error.KeyTooLong;
                try deleteUniqueIndexRow(batch, key, id);
            }
            if (new_key) |key| try batch.put(NS_INDEX, key, id);
            try batch.put(NS_IDENTITIES, id, encoded);
            std.debug.assert(batch.writes - writes_before <= SET_HANDLE_KEYS_MAX);
        }

        /// Set or clear an identity's handle in its own batch.
        pub fn setHandle(
            self: *Self,
            allocator: std.mem.Allocator,
            id: []const u8,
            new_handle: ?[]const u8,
            updated_at: u64,
        ) !void {
            var batch = try self.db.writeBatch();
            setHandleIn(&batch, allocator, id, new_handle, updated_at) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
        }

        /// List identity IDs matching a given type.
        pub fn listByType(self: *Self, identity_type: IdentityType) !Backend.Iterator {
            var prefix_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const prefix = keys.nonUniquePrefix(
                &prefix_buf,
                "type",
                &[_]u8{@intFromEnum(identity_type)},
            );
            return try self.db.iterator(NS_INDEX, prefix);
        }

        /// List identity IDs matching a given status.
        pub fn listByStatus(self: *Self, status: IdentityStatus) !Backend.Iterator {
            var prefix_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const prefix = keys.nonUniquePrefix(
                &prefix_buf,
                "status",
                &[_]u8{@intFromEnum(status)},
            );
            return try self.db.iterator(NS_INDEX, prefix);
        }

        /// Update an existing identity in its own batch; see `updateIn`.
        pub fn update(self: *Self, allocator: std.mem.Allocator, identity: Identity) !void {
            var batch = try self.db.writeBatch();
            updateIn(&batch, allocator, &identity) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
        }

        /// Update an existing identity inside `batch`. Existence and email
        /// uniqueness read the batch's own view, so check and write commit
        /// together. `new.handle` is ignored: the stored handle carries
        /// over (`set_handle` is the only path that changes a handle),
        /// except that a status change to `deleted` releases it. A status
        /// change to `deleted` also releases the email and its index entry
        /// and removes every credential. Tombstones are final: a `deleted`
        /// record refuses every update (`error.IdentityDeleted`), so a
        /// deleted id can never come back to `active` or re-acquire an
        /// email or handle.
        pub fn updateIn(batch: *Batch, scratch: std.mem.Allocator, new: *const Identity) !void {
            const data = try batch.get(NS_IDENTITIES, new.id) orelse return error.IdentityNotFound;
            const old = try decodeIdentity(scratch, new.id, data);
            defer freeIdentity(scratch, old);
            if (old.status == .deleted) return error.IdentityDeleted;

            var merged = new.*;
            merged.handle = if (new.status == .deleted) null else old.handle;
            if (new.status == .deleted) merged.email = null;
            if (merged.handle != null) {
                switch (merged.identity_type) {
                    .user, .bot => {},
                    else => return error.HandleNotAllowed,
                }
            }

            // A changed email must be free in the batch's view.
            if (merged.email) |email| {
                if (!keys.optEql(old.email, merged.email)) {
                    var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
                    const key = keys.uniqueIndexKey(&key_buf, "email", email) orelse
                        return error.KeyTooLong;
                    if (try batch.get(NS_INDEX, key)) |owner| {
                        if (!std.mem.eql(u8, owner, new.id) and
                            try indexOwnerLive(batch, owner)) return error.EmailAlreadyExists;
                    }
                }
            }

            assertIdentityShape(&merged);
            const encoded = try encodeIdentity(scratch, &merged);
            defer scratch.free(encoded);
            if (merged.status == .deleted) try CredentialStore.removeAllIn(batch, new.id);
            try updateWrites(batch, &old, &merged, encoded);
        }

        fn updateWrites(
            batch: *Batch,
            old: *const Identity,
            new: *const Identity,
            encoded: []const u8,
        ) !void {
            try deleteIndexes(batch, old);
            try batch.put(NS_IDENTITIES, new.id, encoded);
            try writeIndexes(batch, new);
        }

        /// Write `identity` and its index entries in `batch` without any
        /// validity checks. For tests building records no request path
        /// produces, like a tombstone that still carries an email.
        pub fn writeUnchecked(batch: *Batch, scratch: std.mem.Allocator, identity: Identity) !void {
            comptime if (!builtin.is_test) @compileError("writeUnchecked is a test seam");
            const encoded = try encodeIdentity(scratch, &identity);
            defer scratch.free(encoded);
            try batch.put(NS_IDENTITIES, identity.id, encoded);
            try writeIndexes(batch, &identity);
        }

        /// Delete an identity, its indexes, credentials and edges (at most
        /// DELETE_EDGES_MAX_DEFAULT) in its own batch.
        pub fn remove(self: *Self, allocator: std.mem.Allocator, id: []const u8) !void {
            var batch = try self.db.writeBatch();
            removeIn(&batch, allocator, id, DELETE_EDGES_MAX_DEFAULT) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
        }

        /// List all identity IDs (prefix scan on empty prefix).
        pub fn listAll(self: *Self) !Backend.Iterator {
            return try self.db.iterator(NS_IDENTITIES, "");
        }

        // -- Index helpers --

        /// An index row resolves only while the record it names is live:
        /// a row pointing at a deleted or missing record (possible in
        /// corruption) counts as free. An undecodable record counts as
        /// taken: fail closed.
        fn indexOwnerLive(batch: *Batch, owner: []const u8) !bool {
            const data = try batch.get(NS_IDENTITIES, owner) orelse return false;
            const view = decodeIdentityView(data) catch return true;
            return view.status != .deleted;
        }

        fn writeIndexes(batch: *Backend.WriteBatch, identity: *const Identity) !void {
            var rows = IdentityIndexRows.fromIdentity(identity);
            while (try rows.next()) |row| try batch.put(NS_INDEX, row.key, row.value);
        }

        /// A unique row comes out only while it names this record: a row
        /// whose record died may have been re-taken by a live owner, and
        /// deleting this record must not strip it.
        fn deleteUniqueIndexRow(batch: *Backend.WriteBatch, key: []const u8, id: []const u8) !void {
            const owner = try batch.get(NS_INDEX, key) orelse return;
            if (std.mem.eql(u8, owner, id)) try batch.delete(NS_INDEX, key);
        }

        fn deleteIndexes(batch: *Backend.WriteBatch, identity: *const Identity) !void {
            var rows = IdentityIndexRows.fromIdentity(identity);
            while (try rows.next()) |row| {
                if (row.unique) {
                    try deleteUniqueIndexRow(batch, row.key, identity.id);
                } else {
                    try batch.delete(NS_INDEX, row.key);
                }
            }
        }
    };
}

// ============================================================================
// CBOR encode/decode for Identity documents
// ============================================================================

fn encodeIdentity(allocator: std.mem.Allocator, identity: *const Identity) ![]u8 {
    var enc = cbor.Encoder.init(allocator);
    defer enc.deinit();

    // Count map entries: always 7 base fields + attributes if non-empty
    const attr_count = identity.attributes.len;
    const map_len: usize = 7 + (if (attr_count > 0) @as(usize, 1) else 0);
    try enc.writeMapHeader(map_len);

    // 0: display_name
    try enc.writeUint(0);
    try enc.writeText(identity.display_name);

    // 1: email
    try enc.writeUint(1);
    try enc.writeOptionalText(identity.email);

    // 2: type
    try enc.writeUint(2);
    try enc.writeUint(@intFromEnum(identity.identity_type));

    // 3: status
    try enc.writeUint(3);
    try enc.writeUint(@intFromEnum(identity.status));

    // 4: created_at
    try enc.writeUint(4);
    try enc.writeUint(identity.created_at);

    // 5: updated_at
    try enc.writeUint(5);
    try enc.writeUint(identity.updated_at);

    // 6: attributes (only if present)
    if (attr_count > 0) {
        try enc.writeUint(6);
        const attrs_start = enc.buf.items.len;
        try enc.writeMapHeader(attr_count);
        for (identity.attributes) |attr| {
            try enc.writeText(attr.key);
            try enc.writeBytes(attr.value);
        }
        std.debug.assert(enc.buf.items.len - attrs_start <= validate.MAX_ATTRIBUTES_LEN);
    }

    // 7: handle
    try enc.writeUint(7);
    try enc.writeOptionalText(identity.handle);

    const encoded = try enc.toOwnedSlice();
    if (builtin.mode == .Debug) try assertIdentityRoundTrip(allocator, identity, encoded);
    return encoded;
}

/// Write-side half of the decoder's checks, asserted where a document is
/// encoded for storage (create, update, set-handle): the invariants the
/// wire validator establishes for every field. Tests encoding corrupt
/// documents call `encodeIdentity` directly, bypassing the checks.
fn assertIdentityShape(identity: *const Identity) void {
    keys.assertIdShape(identity.id);
    std.debug.assert(identity.display_name.len <= validate.MAX_DISPLAY_NAME_LEN);
    if (identity.email) |email| {
        std.debug.assert(email.len >= 3);
        std.debug.assert(email.len <= validate.MAX_EMAIL_LEN);
    }
    if (identity.handle) |handle| {
        std.debug.assert(handle.len >= 1);
        std.debug.assert(handle.len <= validate.MAX_HANDLE_LEN);
    }
    std.debug.assert(@intFromEnum(identity.identity_type) <= @intFromEnum(IdentityType.bot));
    std.debug.assert(@intFromEnum(identity.status) <= @intFromEnum(IdentityStatus.deleted));
}

/// Debug-only round trip: the encoded document must decode with the
/// store's own decoder into the same record.
fn assertIdentityRoundTrip(
    allocator: std.mem.Allocator,
    identity: *const Identity,
    encoded: []const u8,
) error{OutOfMemory}!void {
    const decoded = decodeIdentity(allocator, identity.id, encoded) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        // The encoder's own output always decodes.
        error.UnexpectedEof, error.UnsupportedType, error.InvalidCbor => unreachable,
    };
    defer freeIdentity(allocator, decoded);
    std.debug.assert(std.mem.eql(u8, decoded.id, identity.id));
    std.debug.assert(std.mem.eql(u8, decoded.display_name, identity.display_name));
    std.debug.assert(keys.optEql(decoded.email, identity.email));
    std.debug.assert(keys.optEql(decoded.handle, identity.handle));
    std.debug.assert(decoded.identity_type == identity.identity_type);
    std.debug.assert(decoded.status == identity.status);
    std.debug.assert(decoded.created_at == identity.created_at);
    std.debug.assert(decoded.updated_at == identity.updated_at);
    std.debug.assert(decoded.attributes.len == identity.attributes.len);
    for (decoded.attributes, identity.attributes) |d, o| {
        std.debug.assert(std.mem.eql(u8, d.key, o.key));
        std.debug.assert(std.mem.eql(u8, d.value, o.value));
    }
}

fn decodeIdentity(
    allocator: std.mem.Allocator,
    id: []const u8,
    data: []const u8,
) (cbor.ReadError || error{OutOfMemory})!Identity {
    var r = cbor.Reader.init(data);
    const entries = try r.readMapLen();
    if (entries > DOC_MAP_LEN_MAX) return error.InvalidCbor;

    var id_copy: ?[]u8 = null;
    errdefer if (id_copy) |v| allocator.free(v);
    var display_name: ?[]u8 = null;
    errdefer if (display_name) |v| allocator.free(v);
    var email: ?[]u8 = null;
    errdefer if (email) |v| allocator.free(v);
    var handle: ?[]u8 = null;
    errdefer if (handle) |v| allocator.free(v);
    var attrs: []Attribute = &.{};
    errdefer keys.freeAttributes(allocator, attrs);

    var identity_type: IdentityType = undefined;
    var status: IdentityStatus = undefined;
    var created_at: u64 = undefined;
    var updated_at: u64 = undefined;
    var seen: u8 = 0;
    id_copy = try allocator.dupe(u8, id);
    for (0..@intCast(entries)) |_| {
        const key = try r.readUint();
        if (key < 8) {
            const bit = @as(u8, 1) << @intCast(key);
            if (seen & bit != 0) return error.InvalidCbor;
            seen |= bit;
        }
        switch (key) {
            0 => display_name = try allocator.dupe(u8, try r.readText()),
            1 => email = if (try r.readOptionalText()) |v| try allocator.dupe(u8, v) else null,
            2 => identity_type = try keys.readEnum(IdentityType, &r),
            3 => status = try keys.readEnum(IdentityStatus, &r),
            4 => created_at = try r.readUint(),
            5 => updated_at = try r.readUint(),
            6 => attrs = try keys.decodeAttributes(allocator, &r),
            7 => handle = if (try r.readOptionalText()) |v| try allocator.dupe(u8, v) else null,
            else => try r.skip(),
        }
    }
    if (seen & 0b11_1111 != 0b11_1111) return error.InvalidCbor;
    if (!r.atEnd()) return error.InvalidCbor;
    return .{
        .id = id_copy.?,
        .display_name = display_name.?,
        .email = email,
        .handle = handle,
        .identity_type = identity_type,
        .status = status,
        .created_at = created_at,
        .updated_at = updated_at,
        .attributes = attrs,
    };
}

/// Free all allocator-owned memory in an Identity.
pub fn freeIdentity(allocator: std.mem.Allocator, identity: Identity) void {
    allocator.free(identity.id);
    allocator.free(identity.display_name);
    if (identity.email) |e| allocator.free(e);
    if (identity.handle) |h| allocator.free(h);
    for (identity.attributes) |attr| {
        allocator.free(attr.key);
        allocator.free(attr.value);
    }
    if (identity.attributes.len > 0) allocator.free(identity.attributes);
}

/// The fields of a stored identity document the protocol returns, as
/// slices of the encoded document. Attributes are skipped.
pub const IdentityView = struct {
    display_name: []const u8,
    email: ?[]const u8,
    identity_type: IdentityType,
    status: IdentityStatus,
    created_at: u64,
    updated_at: u64,
    handle: ?[]const u8,
};

/// One expected identity index row generated from an identity record.
/// `unique` marks email and handle rows, whose delete removes the row only
/// while it still names this record.
pub const IdentityIndexRow = struct {
    key: []const u8,
    value: []const u8,
    unique: bool,
};

/// Iterator over the index rows an identity record demands: email and handle
/// when present, then type and status. Shared by the write path and backup
/// validation so the row rule exists once.
pub const IdentityIndexRows = struct {
    id: []const u8,
    email: ?[]const u8,
    handle: ?[]const u8,
    identity_type: IdentityType,
    status: IdentityStatus,
    step: u8 = 0,
    key_buf: [keys.KEY_LEN_MAX]u8 = undefined,

    pub fn fromIdentity(identity: *const Identity) IdentityIndexRows {
        return .{
            .id = identity.id,
            .email = identity.email,
            .handle = identity.handle,
            .identity_type = identity.identity_type,
            .status = identity.status,
        };
    }

    pub fn fromView(id: []const u8, view: IdentityView) IdentityIndexRows {
        return .{
            .id = id,
            .email = view.email,
            .handle = view.handle,
            .identity_type = view.identity_type,
            .status = view.status,
        };
    }

    pub fn next(self: *IdentityIndexRows) error{KeyTooLong}!?IdentityIndexRow {
        while (self.step < 4) {
            const step = self.step;
            self.step += 1;
            switch (step) {
                0 => {
                    if (self.email) |email| {
                        const key = keys.uniqueIndexKey(&self.key_buf, "email", email) orelse
                            return error.KeyTooLong;
                        return .{ .key = key, .value = self.id, .unique = true };
                    }
                },
                1 => {
                    if (self.handle) |handle| {
                        const key = keys.uniqueIndexKey(&self.key_buf, "handle", handle) orelse
                            return error.KeyTooLong;
                        return .{ .key = key, .value = self.id, .unique = true };
                    }
                },
                2 => {
                    const key = keys.nonUniqueKey(
                        &self.key_buf,
                        "type",
                        &[_]u8{@intFromEnum(self.identity_type)},
                        self.id,
                    ) orelse return error.KeyTooLong;
                    return .{ .key = key, .value = "", .unique = false };
                },
                else => {
                    const key = keys.nonUniqueKey(
                        &self.key_buf,
                        "status",
                        &[_]u8{@intFromEnum(self.status)},
                        self.id,
                    ) orelse return error.KeyTooLong;
                    return .{ .key = key, .value = "", .unique = false };
                },
            }
        }
        return null;
    }
};

/// Number of index rows an identity record demands, from the shared iterator.
pub fn indexRowCount(id: []const u8, view: IdentityView) error{KeyTooLong}!u64 {
    var rows = IdentityIndexRows.fromView(id, view);
    var count: u64 = 0;
    while (try rows.next()) |_| count += 1;
    return count;
}

pub const ParsedIndexKey = union(enum) {
    email: []const u8,
    handle: []const u8,
    identity_type: struct { owner: []const u8, value: IdentityType },
    status: struct { owner: []const u8, value: IdentityStatus },
};

/// Parse one stored identity index key.
pub fn parseIndexKey(key: []const u8) error{InvalidIndex}!ParsedIndexKey {
    if (key.len > keys.KEY_LEN_MAX) return error.InvalidIndex;
    const sep = std.mem.indexOfScalar(u8, key, 0) orelse return error.InvalidIndex;
    const field = key[0..sep];
    const rest = key[sep + 1 ..];
    if (std.mem.eql(u8, field, "email")) {
        if (rest.len == 0) return error.InvalidIndex;
        validate.email(rest) catch return error.InvalidIndex;
        return .{ .email = rest };
    }
    if (std.mem.eql(u8, field, "handle")) {
        if (rest.len == 0) return error.InvalidIndex;
        var handle_buf: [validate.MAX_HANDLE_LEN]u8 = undefined;
        const normalized = validate.normalizeHandle(&handle_buf, rest) catch
            return error.InvalidIndex;
        if (!std.mem.eql(u8, normalized, rest)) return error.InvalidIndex;
        return .{ .handle = rest };
    }
    if (std.mem.eql(u8, field, "type")) {
        if (rest.len < 3 or rest[1] != 0) return error.InvalidIndex;
        const value = std.meta.intToEnum(IdentityType, rest[0]) catch return error.InvalidIndex;
        validate.id(rest[2..]) catch return error.InvalidIndex;
        return .{ .identity_type = .{ .owner = rest[2..], .value = value } };
    }
    if (std.mem.eql(u8, field, "status")) {
        if (rest.len < 3 or rest[1] != 0) return error.InvalidIndex;
        const value = std.meta.intToEnum(IdentityStatus, rest[0]) catch return error.InvalidIndex;
        validate.id(rest[2..]) catch return error.InvalidIndex;
        return .{ .status = .{ .owner = rest[2..], .value = value } };
    }
    return error.InvalidIndex;
}

/// Largest entry count of a stored document map (fields 0 to 7 plus
/// unknown future keys).
const DOC_MAP_LEN_MAX = 32;

/// Validate one stored identity record and return its decoded view.
pub fn validateRecordView(key: []const u8, data: []const u8) error{ InvalidKey, InvalidDocument }!IdentityView {
    validate.id(key) catch return error.InvalidKey;
    const view = decodeIdentityView(data) catch return error.InvalidDocument;
    validate.displayName(view.display_name) catch return error.InvalidDocument;
    if (view.email) |email| validate.email(email) catch return error.InvalidDocument;
    if (view.handle) |handle| {
        if (view.identity_type != .user and view.identity_type != .bot) {
            return error.InvalidDocument;
        }
        var handle_buf: [validate.MAX_HANDLE_LEN]u8 = undefined;
        const normalized = validate.normalizeHandle(&handle_buf, handle) catch
            return error.InvalidDocument;
        if (!std.mem.eql(u8, normalized, handle)) return error.InvalidDocument;
    }
    return view;
}

/// Validate one stored identity record: key id shape and document fields.
pub fn validateRecord(key: []const u8, data: []const u8) error{ InvalidKey, InvalidDocument }!void {
    _ = try validateRecordView(key, data);
}

/// Validate one stored identity index record: field name, value grammar and
/// owner id. Unique fields carry the owner id; non-unique rows are empty.
pub fn validateIndexRecord(key: []const u8, value: []const u8) error{InvalidIndex}!void {
    const parsed = try parseIndexKey(key);
    switch (parsed) {
        .email, .handle => validate.id(value) catch return error.InvalidIndex,
        .identity_type, .status => if (value.len != 0) return error.InvalidIndex,
    }
}

/// Decode a stored identity document without allocating. Unknown keys are
/// skipped; a missing or repeated field, a stored enum value outside its
/// type, or trailing bytes are `error.InvalidCbor`.
pub fn decodeIdentityView(data: []const u8) cbor.ReadError!IdentityView {
    var r = cbor.Reader.init(data);
    const entries = try r.readMapLen();
    if (entries > DOC_MAP_LEN_MAX) return error.InvalidCbor;
    var view: IdentityView = undefined;
    view.handle = null;
    var seen: u8 = 0;
    for (0..@intCast(entries)) |_| {
        const key = try r.readUint();
        if (key < 8) {
            const bit = @as(u8, 1) << @intCast(key);
            if (seen & bit != 0) return error.InvalidCbor;
            seen |= bit;
        }
        switch (key) {
            0 => view.display_name = try r.readText(),
            1 => view.email = try r.readOptionalText(),
            2 => view.identity_type = try keys.readEnum(IdentityType, &r),
            3 => view.status = try keys.readEnum(IdentityStatus, &r),
            4 => view.created_at = try r.readUint(),
            5 => view.updated_at = try r.readUint(),
            7 => view.handle = try r.readOptionalText(),
            else => try r.skip(),
        }
    }
    if (seen & 0b11_1111 != 0b11_1111) return error.InvalidCbor;
    if (!r.atEnd()) return error.InvalidCbor;
    return view;
}

// ============================================================================
// Tests
// ============================================================================

const MemoryBackend = backend_mod.MemoryBackend;

test "IdentityStore: create and lookup" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const alice = Identity{
        .id = "alice",
        .display_name = "Alice Smith",
        .email = "alice@example.com",
        .identity_type = .user,
        .status = .active,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &.{},
    };

    try store.create(allocator, alice);

    const found = try store.lookup(allocator, "alice");
    try std.testing.expect(found != null);
    defer freeIdentity(allocator, found.?);

    try std.testing.expectEqualStrings("Alice Smith", found.?.display_name);
    try std.testing.expectEqualStrings("alice@example.com", found.?.email.?);
    try std.testing.expectEqual(IdentityType.user, found.?.identity_type);
    try std.testing.expectEqual(IdentityStatus.active, found.?.status);
    try std.testing.expectEqual(@as(u64, 1717000000), found.?.created_at);
}

// The allocation-free view of a stored document (attributes included in
// the document, skipped by the view) agrees with the allocating decoder,
// and the email index resolves inside the same read transaction.
test "IdentityStore: lookupIn decodes a view inside a read transaction" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = IdentityStore(MemoryBackend);
    var store = Store.init(&db);
    const allocator = std.testing.allocator;

    const attrs = [_]Attribute{.{ .key = "dept", .value = "eng" }};
    try store.create(allocator, .{
        .id = "vera",
        .display_name = "Vera",
        .email = "vera@example.com",
        .identity_type = .bot,
        .status = .locked,
        .created_at = 7,
        .updated_at = 1 << 40,
        .attributes = &attrs,
    });

    var txn = try db.readTxn();
    defer txn.abort();
    const view = (try Store.lookupIn(&txn, "vera")).?;
    try std.testing.expectEqualStrings("Vera", view.display_name);
    try std.testing.expectEqualStrings("vera@example.com", view.email.?);
    try std.testing.expectEqual(IdentityType.bot, view.identity_type);
    try std.testing.expectEqual(IdentityStatus.locked, view.status);
    try std.testing.expectEqual(@as(u64, 7), view.created_at);
    try std.testing.expectEqual(@as(u64, 1 << 40), view.updated_at);
    const by_email = (try Store.lookupByEmailIn(&txn, "vera@example.com")).?;
    try std.testing.expectEqualStrings("vera", by_email);
    try std.testing.expect((try Store.lookupIn(&txn, "nobody")) == null);
    try std.testing.expect((try Store.lookupByEmailIn(&txn, "no@example.com")) == null);
}

// A stored enum value outside its type, a repeated or missing field and
// trailing bytes are InvalidCbor, never a panic.
test "decodeIdentityView rejects corrupt documents" {
    const allocator = std.testing.allocator;
    const base = Identity{
        .id = "x",
        .display_name = "X",
        .email = null,
        .identity_type = .user,
        .status = .active,
        .created_at = 1,
        .updated_at = 1,
        .attributes = &.{},
    };
    const good = try encodeIdentity(allocator, &base);
    defer allocator.free(good);
    _ = try decodeIdentityView(good);

    var bad_type = try allocator.dupe(u8, good);
    defer allocator.free(bad_type);
    // Field 2 (type) is encoded as key 0x02 followed by value 0x00.
    const type_at = std.mem.indexOf(u8, bad_type, &.{ 0x02, 0x00 }).?;
    bad_type[type_at + 1] = 0x09;
    try std.testing.expectError(error.InvalidCbor, decodeIdentityView(bad_type));

    var trailing = try allocator.alloc(u8, good.len + 1);
    defer allocator.free(trailing);
    @memcpy(trailing[0..good.len], good);
    trailing[good.len] = 0x00;
    try std.testing.expectError(error.InvalidCbor, decodeIdentityView(trailing));

    // A map of the six keys with key 0 twice and key 5 missing.
    var enc = cbor.Encoder.init(allocator);
    defer enc.deinit();
    try enc.writeMapHeader(6);
    for ([_]u64{ 0, 0 }) |k| {
        try enc.writeUint(k);
        try enc.writeText("X");
    }
    for ([_]u64{ 2, 3, 4, 1 }) |k| {
        try enc.writeUint(k);
        if (k == 1) try enc.writeNull() else try enc.writeUint(0);
    }
    try std.testing.expectError(error.InvalidCbor, decodeIdentityView(enc.buf.items));

    try std.testing.expectError(error.UnexpectedEof, decodeIdentityView(good[0 .. good.len - 1]));
}

test "IdentityStore: duplicate ID rejected" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const alice = Identity{
        .id = "alice",
        .display_name = "Alice",
        .email = null,
        .identity_type = .user,
        .status = .active,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &.{},
    };

    try store.create(allocator, alice);
    const result = store.create(allocator, alice);
    try std.testing.expectError(error.IdentityAlreadyExists, result);
}

// Edges are keyed by id alone, so an identity may not take an id a group
// already uses: deleting either would remove the other's edges.
test "IdentityStore: an id used by a group is rejected" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    try db.put(NS_GROUPS, "ops", "group document");

    const ops = Identity{
        .id = "ops",
        .display_name = "Ops",
        .email = null,
        .identity_type = .user,
        .status = .active,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &.{},
    };
    try std.testing.expectError(error.IdInUse, store.create(std.testing.allocator, ops));
    try std.testing.expect(try store.lookup(std.testing.allocator, "ops") == null);
}

test "IdentityStore: duplicate email rejected" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const alice = Identity{
        .id = "alice",
        .display_name = "Alice",
        .email = "shared@example.com",
        .identity_type = .user,
        .status = .active,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &.{},
    };

    const bob = Identity{
        .id = "bob",
        .display_name = "Bob",
        .email = "shared@example.com",
        .identity_type = .user,
        .status = .active,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &.{},
    };

    try store.create(allocator, alice);
    const result = store.create(allocator, bob);
    try std.testing.expectError(error.EmailAlreadyExists, result);
}

test "IdentityStore: lookup by email" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const alice = Identity{
        .id = "alice",
        .display_name = "Alice",
        .email = "alice@example.com",
        .identity_type = .user,
        .status = .active,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &.{},
    };

    try store.create(allocator, alice);

    const id = try store.lookupByEmail(allocator, "alice@example.com");
    try std.testing.expect(id != null);
    defer allocator.free(id.?);
    try std.testing.expectEqualStrings("alice", id.?);

    const missing = try store.lookupByEmail(allocator, "nobody@example.com");
    try std.testing.expect(missing == null);
}

test "IdentityStore: update changes document and indexes" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const alice = Identity{
        .id = "alice",
        .display_name = "Alice",
        .email = "alice@example.com",
        .identity_type = .user,
        .status = .active,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &.{},
    };

    try store.create(allocator, alice);

    // Update email and status
    const updated = Identity{
        .id = "alice",
        .display_name = "Alice Smith",
        .email = "newalice@example.com",
        .identity_type = .user,
        .status = .suspended,
        .created_at = 1717000000,
        .updated_at = 1717100000,
        .attributes = &.{},
    };

    try store.update(allocator, updated);

    // Old email should not resolve
    const old_lookup = try store.lookupByEmail(allocator, "alice@example.com");
    try std.testing.expect(old_lookup == null);

    // New email resolves
    const new_lookup = try store.lookupByEmail(allocator, "newalice@example.com");
    try std.testing.expect(new_lookup != null);
    defer allocator.free(new_lookup.?);
    try std.testing.expectEqualStrings("alice", new_lookup.?);

    // Document updated
    const found = try store.lookup(allocator, "alice");
    defer freeIdentity(allocator, found.?);
    try std.testing.expectEqualStrings("Alice Smith", found.?.display_name);
    try std.testing.expectEqual(IdentityStatus.suspended, found.?.status);
}

// `update` never moves a handle: the stored handle carries over even
// when the caller's document does not name one.
test "IdentityStore: update preserves the stored handle" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.create(allocator, handleIdentity("user:abc", "alice", .user));

    var updated = testIdentity("user:abc", null);
    updated.display_name = "Alice Smith";
    try store.update(allocator, updated);

    const by_handle = (try store.lookupByHandle(allocator, "alice")).?;
    defer allocator.free(by_handle);
    try std.testing.expectEqualStrings("user:abc", by_handle);
    const found = (try store.lookup(allocator, "user:abc")).?;
    defer freeIdentity(allocator, found);
    try std.testing.expectEqualStrings("alice", found.handle.?);
}

// Tombstoning frees the handle with the status change: the index entry is
// gone, the document drops it and another identity may take it.
test "IdentityStore: update to status deleted releases the handle" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.create(allocator, handleIdentity("user:abc", "alice", .user));

    var updated = testIdentity("user:abc", null);
    updated.status = .deleted;
    try store.update(allocator, updated);

    try std.testing.expect((try store.lookupByHandle(allocator, "alice")) == null);
    const found = (try store.lookup(allocator, "user:abc")).?;
    defer freeIdentity(allocator, found);
    try std.testing.expect(found.handle == null);

    try store.create(allocator, handleIdentity("user:def", "alice", .user));
}

// Tombstoning frees the email with the status change: the index entry is
// gone, the document drops it and another identity may take it.
test "IdentityStore: update to status deleted releases the email" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.create(allocator, testIdentity("user:abc", "alice@example.com"));

    // Even a document carrying an email drops it when it becomes deleted.
    var updated = testIdentity("user:abc", "alice@example.com");
    updated.status = .deleted;
    try store.update(allocator, updated);

    try std.testing.expect((try store.lookupByEmail(allocator, "alice@example.com")) == null);
    const found = (try store.lookup(allocator, "user:abc")).?;
    defer freeIdentity(allocator, found);
    try std.testing.expect(found.email == null);

    try store.create(allocator, testIdentity("user:def", "alice@example.com"));
}

// A tombstone is final: updateIn refuses every update of a deleted
// record, so it can never come back to active or re-acquire an email.
test "IdentityStore: update refuses a deleted record" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    var tomb = testIdentity("user:t", null);
    tomb.status = .deleted;
    try store.create(allocator, tomb);

    // A resurrection with a fresh email is refused, and so is an update
    // that only rewrites the tombstone itself.
    var back = testIdentity("user:t", "t@example.com");
    back.status = .active;
    try std.testing.expectError(error.IdentityDeleted, store.update(allocator, back));
    try std.testing.expectError(error.IdentityDeleted, store.update(allocator, tomb));

    const found = (try store.lookup(allocator, "user:t")).?;
    defer freeIdentity(allocator, found);
    try std.testing.expectEqual(IdentityStatus.deleted, found.status);
    try std.testing.expect(found.email == null);
    try std.testing.expect((try store.lookupByEmail(allocator, "t@example.com")) == null);
}

// An email index row that outlives its record (a tombstone written
// before tombstones were final, or a dangling row) is free: createIn
// overwrites it, matching lookup_by_email. A live owner's row still
// conflicts.
test "IdentityStore: create reuses an email whose index row is stale" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = IdentityStore(MemoryBackend);
    const allocator = std.testing.allocator;
    var store = Store.init(&db);

    // A tombstone carrying an email and its index entry.
    {
        var batch = try db.writeBatch();
        var tomb = testIdentity("user:t", "tomb@example.com");
        tomb.status = .deleted;
        try Store.writeUnchecked(&batch, allocator, tomb);
        try batch.commit();
    }

    try store.create(allocator, testIdentity("user:live", "tomb@example.com"));
    const owner = (try store.lookupByEmail(allocator, "tomb@example.com")).?;
    defer allocator.free(owner);
    try std.testing.expectEqualStrings("user:live", owner);

    // A dangling row (the record is gone) is free the same way.
    try db.put(NS_INDEX, "email\x00gone@example.com", "user:vanished");
    try store.create(allocator, testIdentity("user:live2", "gone@example.com"));
    const owner2 = (try store.lookupByEmail(allocator, "gone@example.com")).?;
    defer allocator.free(owner2);
    try std.testing.expectEqualStrings("user:live2", owner2);

    // A live owner's row still conflicts.
    try std.testing.expectError(
        error.EmailAlreadyExists,
        store.create(allocator, testIdentity("user:other", "tomb@example.com")),
    );
}

// Suspended and locked owners still own their email: create and update
// refuse it. Only a stale row (a tombstone, or a missing record) is
// free for create or update to take.
test "IdentityStore: a suspended or locked owner keeps its email" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = IdentityStore(MemoryBackend);
    const allocator = std.testing.allocator;
    var store = Store.init(&db);

    var s = testIdentity("user:s", "s@example.com");
    s.status = .suspended;
    try store.create(allocator, s);
    var l = testIdentity("user:l", "l@example.com");
    l.status = .locked;
    try store.create(allocator, l);
    try std.testing.expectError(
        error.EmailAlreadyExists,
        store.create(allocator, testIdentity("user:x", "s@example.com")),
    );
    try std.testing.expectError(
        error.EmailAlreadyExists,
        store.create(allocator, testIdentity("user:y", "l@example.com")),
    );

    // updateIn takes a stale tombstone's row, but refuses a suspended
    // owner's row.
    {
        var batch = try db.writeBatch();
        var tomb = testIdentity("user:t2", "t2@example.com");
        tomb.status = .deleted;
        try Store.writeUnchecked(&batch, allocator, tomb);
        try batch.commit();
    }
    try store.create(allocator, testIdentity("user:u", "u@example.com"));
    try store.update(allocator, testIdentity("user:u", "t2@example.com"));
    const o = (try store.lookupByEmail(allocator, "t2@example.com")).?;
    defer allocator.free(o);
    try std.testing.expectEqualStrings("user:u", o);
    try std.testing.expectError(
        error.EmailAlreadyExists,
        store.update(allocator, testIdentity("user:u", "s@example.com")),
    );
}

// An index row whose record does not decode counts as taken, not free:
// create must not overwrite it (fail closed).
test "IdentityStore: an undecodable index owner keeps its email" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    const allocator = std.testing.allocator;
    var store = IdentityStore(MemoryBackend).init(&db);

    try db.put(NS_IDENTITIES, "user:bad", "\xff\xff\xff");
    try db.put(NS_INDEX, "email\x00bad@example.com", "user:bad");
    try std.testing.expectError(
        error.EmailAlreadyExists,
        store.create(allocator, testIdentity("user:z", "bad@example.com")),
    );
}

// A record created already deleted may not carry an email either: the
// create fails and leaves no index entry behind.
test "IdentityStore: create refuses email on a deleted record" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    var tomb = testIdentity("user:t", "tomb@example.com");
    tomb.status = .deleted;
    try std.testing.expectError(error.EmailNotAllowed, store.create(allocator, tomb));

    try std.testing.expect((try store.lookupByEmail(allocator, "tomb@example.com")) == null);
    try std.testing.expect((try store.lookup(allocator, "user:t")) == null);
}

// A type change that would leave a handle on a type that may not carry
// one is refused.
test "IdentityStore: update refuses a handle-carrying type change" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.create(allocator, handleIdentity("user:abc", "alice", .user));

    var updated = testIdentity("user:abc", null);
    updated.identity_type = .service_account;
    try std.testing.expectError(error.HandleNotAllowed, store.update(allocator, updated));
}

// updateIn's uniqueness checks see the batch's own view: an email taken
// by an uncommitted create in the same batch still conflicts.
test "IdentityStore: updateIn checks email uniqueness inside the batch" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = IdentityStore(MemoryBackend);
    const allocator = std.testing.allocator;
    var store = Store.init(&db);

    try store.create(allocator, testIdentity("alice", null));

    var batch = try db.writeBatch();
    const bob = testIdentity("bob", "shared@example.com");
    try Store.createIn(&batch, allocator, &bob);
    var updated = testIdentity("alice", "shared@example.com");
    try std.testing.expectError(
        error.EmailAlreadyExists,
        Store.updateIn(&batch, allocator, &updated),
    );
    batch.abort();

    // Committed state works the same way.
    try store.create(allocator, testIdentity("bob", "shared@example.com"));
    updated = testIdentity("alice", "shared@example.com");
    try std.testing.expectError(error.EmailAlreadyExists, store.update(allocator, updated));
}

test "IdentityStore: remove deletes document and indexes" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const alice = Identity{
        .id = "alice",
        .display_name = "Alice",
        .email = "alice@example.com",
        .identity_type = .user,
        .status = .active,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &.{},
    };

    try store.create(allocator, alice);
    try store.remove(allocator, "alice");

    const found = try store.lookup(allocator, "alice");
    try std.testing.expect(found == null);

    const email_lookup = try store.lookupByEmail(allocator, "alice@example.com");
    try std.testing.expect(email_lookup == null);
}

test "IdentityStore: create with attributes" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const attrs = [_]Attribute{
        .{ .key = "department", .value = "engineering" },
        .{ .key = "title", .value = "SRE" },
    };

    const alice = Identity{
        .id = "alice",
        .display_name = "Alice",
        .email = "alice@example.com",
        .identity_type = .user,
        .status = .active,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &attrs,
    };

    try store.create(allocator, alice);

    const found = try store.lookup(allocator, "alice");
    try std.testing.expect(found != null);
    defer freeIdentity(allocator, found.?);

    try std.testing.expectEqual(@as(usize, 2), found.?.attributes.len);
    try std.testing.expectEqualStrings("department", found.?.attributes[0].key);
    try std.testing.expectEqualStrings("engineering", found.?.attributes[0].value);
    try std.testing.expectEqualStrings("title", found.?.attributes[1].key);
    try std.testing.expectEqualStrings("SRE", found.?.attributes[1].value);
}

test "IdentityStore: null email identity" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const svc = Identity{
        .id = "svc-deploy",
        .display_name = "Deploy Bot",
        .email = null,
        .identity_type = .service_account,
        .status = .active,
        .created_at = 1717000000,
        .updated_at = 1717000000,
        .attributes = &.{},
    };

    try store.create(allocator, svc);

    const found = try store.lookup(allocator, "svc-deploy");
    try std.testing.expect(found != null);
    defer freeIdentity(allocator, found.?);

    try std.testing.expect(found.?.email == null);
    try std.testing.expectEqual(IdentityType.service_account, found.?.identity_type);
}

test "IdentityStore: remove nonexistent returns error" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const result = store.remove(allocator, "nobody");
    try std.testing.expectError(error.IdentityNotFound, result);
}

fn testIdentity(id: []const u8, email: ?[]const u8) Identity {
    return .{
        .id = id,
        .display_name = "Test",
        .email = email,
        .identity_type = .user,
        .status = .active,
        .created_at = 1,
        .updated_at = 1,
        .attributes = &.{},
    };
}

// A fully populated valid record passes the write-side assertions and
// round-trips through the store.
test "IdentityStore: a valid record passes the write-side assertions" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const attrs = [_]Attribute{
        .{ .key = "department", .value = "engineering" },
        .{ .key = "level", .value = "senior" },
    };
    const identity = Identity{
        .id = "user:alice",
        .display_name = "Alice Example",
        .email = "alice@example.com",
        .handle = "alice",
        .identity_type = .user,
        .status = .active,
        .created_at = 1,
        .updated_at = 1,
        .attributes = &attrs,
    };
    try store.create(allocator, identity);
    const found = (try store.lookup(allocator, "user:alice")).?;
    defer freeIdentity(allocator, found);
    try std.testing.expectEqualStrings("Alice Example", found.display_name);
    try std.testing.expectEqual(@as(usize, 2), found.attributes.len);
}

// Existence checks see earlier writes of the same batch, so two creates of
// one id (or one email) in a batch conflict before anything commits.
test "IdentityStore: createIn checks existence inside the batch" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = IdentityStore(MemoryBackend);
    const allocator = std.testing.allocator;

    var batch = try db.writeBatch();
    var alice = testIdentity("alice", "a@example.com");
    alice.handle = "alice";
    try Store.createIn(&batch, allocator, &alice);
    try std.testing.expectEqual(CREATE_KEYS_MAX, batch.writes);
    const alice_again = testIdentity("alice", null);
    const same_id = Store.createIn(&batch, allocator, &alice_again);
    try std.testing.expectError(error.IdentityAlreadyExists, same_id);
    const bob = testIdentity("bob", "a@example.com");
    const same_email = Store.createIn(&batch, allocator, &bob);
    try std.testing.expectError(error.EmailAlreadyExists, same_email);
    try batch.commit();

    var store = Store.init(&db);
    const found = (try store.lookup(allocator, "alice")).?;
    freeIdentity(allocator, found);
}

// Up to the limit the delete removes the record, its indexes and every
// edge (both keys) in one batch; one more edge refuses and changes nothing.
test "IdentityStore: removeIn deletes edges up to edges_max and refuses above" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = IdentityStore(MemoryBackend);
    const Edges = edge_store_mod.EdgeStore(MemoryBackend);
    const allocator = std.testing.allocator;
    var store = Store.init(&db);
    var edges = Edges.init(&db);

    try store.create(allocator, testIdentity("alice", "a@example.com"));
    try edges.addEdge("alice", "member_of", "g1", "");
    try edges.addEdge("alice", "member_of", "g2", "");
    try edges.addEdge("boss", "manages", "alice", "");

    var refused = try db.writeBatch();
    const removed = Store.removeIn(&refused, allocator, "alice", 2);
    try std.testing.expectError(error.TooManyEdges, removed);
    try std.testing.expectEqual(@as(u32, 0), refused.writes);
    refused.abort();
    try std.testing.expect(try edges.hasEdge(allocator, "boss", "manages", "alice"));

    var batch = try db.writeBatch();
    try Store.removeIn(&batch, allocator, "alice", 3);
    const remove_writes = 4 + credential_store_mod.KEYS_MAX + 2 * 3;
    try std.testing.expectEqual(@as(u32, remove_writes), batch.writes);
    try batch.commit();

    try std.testing.expect((try store.lookup(allocator, "alice")) == null);
    try std.testing.expect((try store.lookupByEmail(allocator, "a@example.com")) == null);
    for ([_][]const u8{ edge_store_mod.NS_EDGES, edge_store_mod.NS_EDGES_REV }) |ns| {
        var it = try db.iterator(ns, "");
        defer it.deinit();
        try std.testing.expect((try it.next()) == null);
    }
}

fn expectNoCredentialRows(db: *MemoryBackend, id: []const u8) !void {
    var prefix_buf: [keys.KEY_LEN_MAX]u8 = undefined;
    if (id.len + 1 > prefix_buf.len) return error.KeyTooLong;
    @memcpy(prefix_buf[0..id.len], id);
    prefix_buf[id.len] = 0;
    var it = try db.iterator(credential_store_mod.NS_CREDENTIALS, prefix_buf[0 .. id.len + 1]);
    defer it.deinit();
    try std.testing.expect((try it.next()) == null);
}

fn putCredentialRow(
    db: *MemoryBackend,
    id: []const u8,
    t: credential_store_mod.CredentialType,
) !void {
    var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
    if (id.len + 2 > key_buf.len) return error.KeyTooLong;
    @memcpy(key_buf[0..id.len], id);
    key_buf[id.len] = 0;
    key_buf[id.len + 1] = @intFromEnum(t);
    try db.put(credential_store_mod.NS_CREDENTIALS, key_buf[0 .. id.len + 2], "x");
}

// Deleting an identity removes every credential row under its id prefix in
// the same batch.
test "IdentityStore: removeIn deletes credentials with the identity" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = IdentityStore(MemoryBackend);
    const allocator = std.testing.allocator;
    var store = Store.init(&db);

    try store.create(allocator, testIdentity("alice", "a@example.com"));
    inline for (comptime std.enums.values(credential_store_mod.CredentialType)) |t| {
        try putCredentialRow(&db, "alice", t);
    }

    var batch = try db.writeBatch();
    try Store.removeIn(&batch, allocator, "alice", 0);
    const writes = batch.writes;
    try batch.commit();
    try expectNoCredentialRows(&db, "alice");
    const remove_writes = 4 + credential_store_mod.KEYS_MAX;
    try std.testing.expectEqual(@as(u32, remove_writes), writes);
}

// A transition to the deleted tombstone status removes every credential row
// in the same batch as the document update.
test "IdentityStore: updateIn to deleted deletes credentials" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = IdentityStore(MemoryBackend);
    const allocator = std.testing.allocator;
    var store = Store.init(&db);

    try store.create(allocator, testIdentity("alice", "a@example.com"));
    inline for (comptime std.enums.values(credential_store_mod.CredentialType)) |t| {
        try putCredentialRow(&db, "alice", t);
    }
    var tombstone = testIdentity("alice", null);
    tombstone.status = .deleted;
    tombstone.updated_at = 2;

    var batch = try db.writeBatch();
    try Store.updateIn(&batch, allocator, &tombstone);
    try batch.commit();
    try expectNoCredentialRows(&db, "alice");
    const stored = (try store.lookup(allocator, "alice")).?;
    defer freeIdentity(allocator, stored);
    try std.testing.expectEqual(IdentityStatus.deleted, stored.status);
}

test "IdentityStore: statusIn reads the batch view" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = IdentityStore(MemoryBackend);
    const allocator = std.testing.allocator;
    var store = Store.init(&db);

    try store.create(allocator, testIdentity("alice", null));
    var batch = try db.writeBatch();
    defer batch.abort();
    try std.testing.expectEqual(
        IdentityStatus.active,
        (try Store.statusIn(&batch, "alice")).?,
    );
    try std.testing.expect((try Store.statusIn(&batch, "missing")) == null);

    var suspended = testIdentity("alice", null);
    suspended.status = .suspended;
    suspended.updated_at = 2;
    try Store.updateIn(&batch, allocator, &suspended);
    try std.testing.expectEqual(
        IdentityStatus.suspended,
        (try Store.statusIn(&batch, "alice")).?,
    );
}

fn handleIdentity(id: []const u8, handle: ?[]const u8, identity_type: IdentityType) Identity {
    return .{
        .id = id,
        .display_name = "Test",
        .email = null,
        .handle = handle,
        .identity_type = identity_type,
        .status = .active,
        .created_at = 1,
        .updated_at = 1,
        .attributes = &.{},
    };
}

test "IdentityStore: handle is stored, indexed and looked up" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.create(allocator, handleIdentity("user:abc", "alice", .user));

    const by_handle = (try store.lookupByHandle(allocator, "alice")).?;
    defer allocator.free(by_handle);
    try std.testing.expectEqualStrings("user:abc", by_handle);

    const found = (try store.lookup(allocator, "user:abc")).?;
    defer freeIdentity(allocator, found);
    try std.testing.expectEqualStrings("alice", found.handle.?);

    try store.remove(allocator, "user:abc");
    try std.testing.expect((try store.lookupByHandle(allocator, "alice")) == null);
}

test "IdentityStore: a taken handle is refused at create" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.create(allocator, handleIdentity("user:abc", "alice", .user));
    try std.testing.expectError(
        error.HandleTaken,
        store.create(allocator, handleIdentity("user:def", "alice", .bot)),
    );
}

test "IdentityStore: only users and bots carry a handle" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try std.testing.expectError(
        error.HandleNotAllowed,
        store.create(allocator, handleIdentity("svc:mail", "mail", .service_account)),
    );
    try store.create(allocator, handleIdentity("bot:xyz", "monitor", .bot));
}

test "IdentityStore: setHandle renames and frees the old handle" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.create(allocator, handleIdentity("user:abc", "alice", .user));
    try store.setHandle(allocator, "user:abc", "bob", 2);

    try std.testing.expect((try store.lookupByHandle(allocator, "alice")) == null);
    const by_new = (try store.lookupByHandle(allocator, "bob")).?;
    defer allocator.free(by_new);
    try std.testing.expectEqualStrings("user:abc", by_new);

    const found = (try store.lookup(allocator, "user:abc")).?;
    defer freeIdentity(allocator, found);
    try std.testing.expectEqualStrings("bob", found.handle.?);
    try std.testing.expectEqual(@as(u64, 2), found.updated_at);
}

test "IdentityStore: setHandle refuses a taken handle" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.create(allocator, handleIdentity("user:abc", "alice", .user));
    try store.create(allocator, handleIdentity("user:def", "carol", .user));
    try std.testing.expectError(
        error.HandleTaken,
        store.setHandle(allocator, "user:def", "alice", 2),
    );

    const found = (try store.lookup(allocator, "user:def")).?;
    defer freeIdentity(allocator, found);
    try std.testing.expectEqualStrings("carol", found.handle.?);
}

// A record that is already deleted holds no handle: create refuses one.
test "IdentityStore: create refuses a handle on a deleted record" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    var tomb = handleIdentity("user:abc", "alice", .user);
    tomb.status = .deleted;
    try std.testing.expectError(error.HandleNotAllowed, store.create(allocator, tomb));
    try std.testing.expect((try store.lookup(allocator, "user:abc")) == null);
}

// A tombstone is treated as nonexistent by every check: set_handle on it
// fails and its freed handle may be taken at once.
test "IdentityStore: setHandle on a deleted identity fails" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    var tomb = handleIdentity("user:abc", null, .user);
    tomb.status = .deleted;
    try store.create(allocator, tomb);
    try std.testing.expectError(
        error.IdentityDeleted,
        store.setHandle(allocator, "user:abc", "alice", 2),
    );

    try store.create(allocator, handleIdentity("user:def", "xavier", .user));
    try store.update(allocator, blk: {
        var u = testIdentity("user:def", null);
        u.status = .deleted;
        break :blk u;
    });
    try std.testing.expectError(
        error.IdentityDeleted,
        store.setHandle(allocator, "user:def", "carol", 3),
    );
}

test "IdentityStore: setHandle fails on a missing id or a wrong type" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try std.testing.expectError(
        error.IdentityNotFound,
        store.setHandle(allocator, "user:none", "alice", 2),
    );
    try store.create(allocator, handleIdentity("svc:mail", null, .service_account));
    try std.testing.expectError(
        error.HandleNotAllowed,
        store.setHandle(allocator, "svc:mail", "mail", 2),
    );
}

test "IdentityStore: setHandle to the same handle is a no-op" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.create(allocator, handleIdentity("user:abc", "alice", .user));
    try store.setHandle(allocator, "user:abc", "alice", 99);

    const found = (try store.lookup(allocator, "user:abc")).?;
    defer freeIdentity(allocator, found);
    try std.testing.expectEqual(@as(u64, 1), found.updated_at);
}

test "IdentityStore: setHandle null removes the handle" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.create(allocator, handleIdentity("user:abc", "alice", .user));
    try store.setHandle(allocator, "user:abc", null, 2);

    try std.testing.expect((try store.lookupByHandle(allocator, "alice")) == null);
    const found = (try store.lookup(allocator, "user:abc")).?;
    defer freeIdentity(allocator, found);
    try std.testing.expect(found.handle == null);
}

// A tombstone can carry its email, and a create may re-take
// the index row. Deleting the tombstone afterwards must leave the row
// alone: it names the live owner now.
test "IdentityStore: deleting a tombstone keeps the live owner's email row" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = IdentityStore(MemoryBackend);
    const allocator = std.testing.allocator;
    var store = Store.init(&db);

    {
        var batch = try db.writeBatch();
        var tomb = testIdentity("user:t", "x@example.com");
        tomb.status = .deleted;
        try Store.writeUnchecked(&batch, allocator, tomb);
        try batch.commit();
    }
    try store.create(allocator, testIdentity("user:live", "x@example.com"));

    try store.remove(allocator, "user:t");

    const owner = (try store.lookupByEmail(allocator, "x@example.com")).?;
    defer allocator.free(owner);
    try std.testing.expectEqualStrings("user:live", owner);
    try std.testing.expectError(
        error.EmailAlreadyExists,
        store.create(allocator, testIdentity("user:dup", "x@example.com")),
    );
}

fn writeTombstoneIn(batch: *MemoryBackend.WriteBatch, id: []const u8, email: ?[]const u8) !void {
    var tomb = testIdentity(id, email);
    tomb.status = .deleted;
    try IdentityStore(MemoryBackend).writeUnchecked(batch, std.testing.allocator, tomb);
}

fn expectEmailFree(store: anytype, email: []const u8) !void {
    const owner = try store.lookupByEmail(std.testing.allocator, email);
    defer if (owner) |o| std.testing.allocator.free(o);
    try std.testing.expect(owner == null);
}

/// Every unique index row names an existing record that carries the value.
fn expectNoOrphanIndexRows(db: *MemoryBackend) !void {
    const allocator = std.testing.allocator;
    var store = IdentityStore(MemoryBackend).init(db);
    inline for (.{ "email", "handle" }) |field| {
        var it = try db.iterator(NS_INDEX, field ++ "\x00");
        defer it.deinit();
        while (try it.next()) |e| {
            const rec = (try store.lookup(allocator, e.value)) orelse return error.OrphanIndexRow;
            defer freeIdentity(allocator, rec);
            const v = @field(rec, field) orelse return error.IndexRowValueMismatch;
            try std.testing.expectEqualStrings(e.key[field.len + 1 ..], v);
        }
    }
}

// A create may re-take a dead record's index row, and that taker may
// itself leave before the dead record goes: the row is already gone
// when the tombstone is deleted. A missing row is released, not an error.
test "IdentityStore: the taker leaves with no orphan, tombstone delete after" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = IdentityStore(MemoryBackend);
    const allocator = std.testing.allocator;
    var store = Store.init(&db);
    {
        var batch = try db.writeBatch();
        try writeTombstoneIn(&batch, "user:t1", "a@example.com");
        try writeTombstoneIn(&batch, "user:t2", "b@example.com");
        try batch.commit();
    }
    try store.create(allocator, testIdentity("user:l1", "a@example.com"));
    try store.create(allocator, testIdentity("user:l2", "b@example.com"));

    // l1 is hard-deleted, l2 becomes a tombstone: both release their rows.
    try store.remove(allocator, "user:l1");
    var dead = testIdentity("user:l2", "b@example.com");
    dead.status = .deleted;
    try store.update(allocator, dead);
    try expectEmailFree(&store, "a@example.com");
    try expectEmailFree(&store, "b@example.com");
    try expectNoOrphanIndexRows(&db);

    // A third owner takes a, then the original tombstones go.
    try store.create(allocator, testIdentity("user:m", "a@example.com"));
    try store.remove(allocator, "user:t1");
    try store.remove(allocator, "user:t2");
    const m = (try store.lookupByEmail(allocator, "a@example.com")) orelse return error.RowStripped;
    defer allocator.free(m);
    try std.testing.expectEqualStrings("user:m", m);
    try expectEmailFree(&store, "b@example.com");
    try expectNoOrphanIndexRows(&db);
}

// No request path produces a handle row naming another record, but
// corrupt data can: setHandle must drop the old row only while
// it names the record, never a foreign one.
test "IdentityStore: setHandle leaves an old handle row that names another record" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = IdentityStore(MemoryBackend);
    const allocator = std.testing.allocator;
    var store = Store.init(&db);
    {
        var batch = try db.writeBatch();
        const a = handleIdentity("user:a", "ha", .user);
        const b = handleIdentity("user:b", "ha", .user);
        try Store.writeUnchecked(&batch, allocator, a);
        try Store.writeUnchecked(&batch, allocator, b);
        try batch.commit();
    }

    try store.setHandle(allocator, "user:a", "hb", 2);

    const b_owner = (try store.lookupByHandle(allocator, "ha")) orelse return error.RowStripped;
    defer allocator.free(b_owner);
    try std.testing.expectEqualStrings("user:b", b_owner);
    const a_owner = (try store.lookupByHandle(allocator, "hb")) orelse return error.RowStripped;
    defer allocator.free(a_owner);
    try std.testing.expectEqualStrings("user:a", a_owner);
    const found = (try store.lookup(allocator, "user:a")).?;
    defer freeIdentity(allocator, found);
    try std.testing.expectEqualStrings("hb", found.handle.?);
    try expectNoOrphanIndexRows(&db);
}

const IdentityDocVariant = enum {
    type_200,
    status_9,
    type_text,
    attr_text,
    attr_cut_short,
    trailing,
    valid,
};

fn encodeIdentityDocVariant(allocator: std.mem.Allocator, variant: IdentityDocVariant) ![]u8 {
    var enc = cbor.Encoder.init(allocator);
    defer enc.deinit();
    try enc.writeMapHeader(8);
    try enc.writeUint(0);
    try enc.writeText("X");
    try enc.writeUint(1);
    try enc.writeNull();
    try enc.writeUint(2);
    switch (variant) {
        .type_200 => try enc.writeUint(200),
        .type_text => try enc.writeText("user"),
        else => try enc.writeUint(0),
    }
    try enc.writeUint(3);
    try enc.writeUint(if (variant == .status_9) 9 else 0);
    try enc.writeUint(4);
    try enc.writeUint(1);
    try enc.writeUint(5);
    try enc.writeUint(1);
    try enc.writeUint(6);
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
    try enc.writeUint(7);
    try enc.writeNull();
    if (variant == .trailing) try enc.writeUint(0);
    return enc.toOwnedSlice();
}

test "decodeIdentity rejects corrupt documents without leaking" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    for ([_]IdentityDocVariant{
        .type_200,
        .status_9,
        .type_text,
        .attr_text,
        .attr_cut_short,
        .trailing,
    }) |variant| {
        const doc = try encodeIdentityDocVariant(allocator, variant);
        try db.put(NS_IDENTITIES, "user:corrupt", doc);
        allocator.free(doc);
        try std.testing.expectError(error.InvalidCbor, store.lookup(allocator, "user:corrupt"));
    }
}

test "IdentityStore: remove tolerates a stored email containing NUL" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = IdentityStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    const identity = Identity{
        .id = "user:nul-email",
        .display_name = "Nul Email",
        .email = "bad\x00email",
        .handle = null,
        .identity_type = .user,
        .status = .active,
        .created_at = 1,
        .updated_at = 1,
        .attributes = &.{},
    };
    const doc = try encodeIdentity(allocator, &identity);
    defer allocator.free(doc);
    try db.put(NS_IDENTITIES, identity.id, doc);

    try store.remove(allocator, identity.id);
    try std.testing.expect((try store.lookup(allocator, identity.id)) == null);
}

fn decodeIdentityAllocationCase(allocator: std.mem.Allocator, doc: []const u8) !void {
    const identity = try decodeIdentity(allocator, "user:x", doc);
    freeIdentity(allocator, identity);
}

test "decodeIdentity frees partial results on allocation failure" {
    const allocator = std.testing.allocator;
    const doc = try encodeIdentityDocVariant(allocator, .valid);
    defer allocator.free(doc);
    try std.testing.checkAllAllocationFailures(allocator, decodeIdentityAllocationCase, .{doc});
}

// A handle row whose owner is deleted or missing is free and create
// replaces it; a live owner's row still conflicts.
test "IdentityStore: create reuses a handle whose index row is stale" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = IdentityStore(MemoryBackend);
    const allocator = std.testing.allocator;
    var store = Store.init(&db);

    {
        var batch = try db.writeBatch();
        var tomb = handleIdentity("user:t", "stale", .user);
        tomb.status = .deleted;
        try Store.writeUnchecked(&batch, allocator, tomb);
        try batch.commit();
    }

    try store.create(allocator, handleIdentity("user:live", "stale", .user));
    const owner = (try store.lookupByHandle(allocator, "stale")).?;
    defer allocator.free(owner);
    try std.testing.expectEqualStrings("user:live", owner);

    try db.put(NS_INDEX, "handle\x00dangling", "user:vanished");
    try store.create(allocator, handleIdentity("user:live2", "dangling", .user));
    const owner2 = (try store.lookupByHandle(allocator, "dangling")).?;
    defer allocator.free(owner2);
    try std.testing.expectEqualStrings("user:live2", owner2);

    try std.testing.expectError(
        error.HandleTaken,
        store.create(allocator, handleIdentity("user:other", "stale", .user)),
    );
}

// setHandle takes a stale row and leaves a row already owned by the same
// record alone.
test "IdentityStore: setHandle reuses a stale handle row" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = IdentityStore(MemoryBackend);
    const allocator = std.testing.allocator;
    var store = Store.init(&db);

    {
        var batch = try db.writeBatch();
        var tomb = handleIdentity("user:t", "stale", .user);
        tomb.status = .deleted;
        try Store.writeUnchecked(&batch, allocator, tomb);
        try batch.commit();
    }
    try store.create(allocator, handleIdentity("user:live", null, .user));

    try store.setHandle(allocator, "user:live", "stale", 2);
    const owner = (try store.lookupByHandle(allocator, "stale")).?;
    defer allocator.free(owner);
    try std.testing.expectEqualStrings("user:live", owner);

    try db.put(NS_INDEX, "handle\x00dangling", "user:vanished");
    try store.setHandle(allocator, "user:live", "dangling", 3);
    const owner2 = (try store.lookupByHandle(allocator, "dangling")).?;
    defer allocator.free(owner2);
    try std.testing.expectEqualStrings("user:live", owner2);
}
