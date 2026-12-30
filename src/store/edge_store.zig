//! # Edge Store (Graph Engine)
//!
//! Directed labeled graph engine for identity relationships. Generic over a
//! StorageBackend: works with LMDB, MemoryBackend, etc.
//!
//! ## Namespaces
//!
//! - `edges`: forward edges, key = `{from}\x00{edge_type}\x00{to}`
//! - `edges_rev`: reverse edges, key = `{to}\x00{edge_type}\x00{from}`
//!
//! Both namespaces are maintained atomically via WriteBatch on every
//! mutation. The reverse index enables efficient "who points to X?" queries
//! without a full scan.
//!
//! ## Edge data
//!
//! Each edge carries an optional byte-string payload (metadata like
//! granted_at, granted_by, role weight, etc.). Empty slice for edges
//! that need no metadata.
//!
//! ## Traversal
//!
//! Bounded BFS for transitive queries (e.g., "is alice transitively in
//! admins via member_of?"). Max depth prevents infinite loops in cyclic
//! graphs. Fixed-size visited set avoids heap allocation during traversal.
//! A traversal runs inside one read transaction supplied by the caller, so
//! the visited ids (slices of the store's memory) stay valid while it runs;
//! `reachable` copies its results into the caller's `ReachableResult`.
//! More than `MAX_VISITED` nodes fail with `error.TraversalLimit`; a stored
//! key that does not parse fails with `error.MalformedEdgeKey`.
//!
//! ## Batch operations
//!
//! `addEdgeIn`, `removeEdgeIn` and `removeAllEdgesIn` write into a caller's
//! write batch (the writer thread's nested transaction); the methods without
//! `In` are single-operation wrappers that commit their own batch.
//!
//! ## Composite key layout
//!
//! ```
//! Forward: from \x00 edge_type \x00 to   →  data
//! Reverse: to   \x00 edge_type \x00 from →  data
//! ```
//!
//! Prefix scans:
//! - `{from}\x00{edge_type}\x00` → all targets of `from` via `edge_type`
//! - `{from}\x00` → all edges from `from` (any type)

const std = @import("std");
const backend_mod = @import("backend");
const keys = @import("store_keys");
const validate = @import("validate");

pub const NS_EDGES = "edges";
pub const NS_EDGES_REV = "edges_rev";

/// Maximum nodes tracked during BFS traversal.
pub const MAX_VISITED = 256;

/// Maximum BFS depth.
const MAX_DEPTH = 16;

/// Longest node id a traversal result holds (the protocol's id limit).
pub const MAX_NODE_ID_LEN = keys.ID_LEN_MAX;

/// An edge with parsed components.
pub const Edge = struct {
    from: []const u8,
    edge_type: []const u8,
    to: []const u8,
    data: []const u8,
};

pub fn EdgeStore(comptime Backend: type) type {
    backend_mod.assertBackend(Backend);

    return struct {
        const Self = @This();
        db: *Backend,

        pub fn init(db: *Backend) Self {
            return .{ .db = db };
        }

        pub const Batch = Backend.WriteBatch;
        pub const ReadTxn = Backend.ReadTxn;
        pub const TraversalError = error{ TraversalLimit, MalformedEdgeKey, KeyTooLong } ||
            Backend.Error;
        /// Record-build errors a removal sink can return to abort the batch.
        pub const RecordSinkError = error{
            RecordTooLarge,
            NoSpace,
            BadRecord,
            UnexpectedEof,
            UnsupportedType,
            InvalidCbor,
            UnknownField,
            BadKeyOrder,
            MissingField,
            BadField,
            TooManyEdges,
            TrailingBytes,
            BadLogId,
        };
        pub const RemoveAllError = error{
            MalformedEdgeKey,
            KeyTooLong,
        } || RecordSinkError || Backend.Error;

        /// Callback receiving each removed edge once, in forward edge order.
        pub const RecordSink = struct {
            ctx: *anyopaque,
            add: *const fn (
                ctx: *anyopaque,
                from: []const u8,
                edge_type: []const u8,
                to: []const u8,
            ) RecordSinkError!void,
        };

        /// Keys a removal of `edges` counted edge entries writes at most:
        /// each entry is one edge, deleted from both namespaces.
        pub fn removeAllKeysMax(edges: u32) u32 {
            return 2 * edges;
        }

        pub fn hasEdgeInBatch(
            batch: *Batch,
            from: []const u8,
            edge_type: []const u8,
            to: []const u8,
        ) (error{KeyTooLong} || Backend.Error)!bool {
            var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = buildEdgeKey(&key_buf, from, edge_type, to) orelse
                return error.KeyTooLong;
            return (try batch.get(NS_EDGES, key)) != null;
        }

        /// Add a directed edge (forward and reverse key) inside `batch`.
        /// Overwrites if the edge already exists.
        pub fn addEdgeIn(
            batch: *Batch,
            from: []const u8,
            edge_type: []const u8,
            to: []const u8,
            data: []const u8,
        ) (error{KeyTooLong} || Backend.Error)!void {
            var fwd_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            var rev_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const fwd_key = buildEdgeKey(
                &fwd_buf,
                from,
                edge_type,
                to,
            ) orelse return error.KeyTooLong;
            const rev_key = buildEdgeKey(
                &rev_buf,
                to,
                edge_type,
                from,
            ) orelse return error.KeyTooLong;
            try batch.put(NS_EDGES, fwd_key, data);
            try batch.put(NS_EDGES_REV, rev_key, data);
        }

        /// Remove a directed edge (forward and reverse key) inside `batch`.
        /// No error if the edge doesn't exist.
        pub fn removeEdgeIn(
            batch: *Batch,
            from: []const u8,
            edge_type: []const u8,
            to: []const u8,
        ) (error{KeyTooLong} || Backend.Error)!void {
            var fwd_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            var rev_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const fwd_key = buildEdgeKey(
                &fwd_buf,
                from,
                edge_type,
                to,
            ) orelse return error.KeyTooLong;
            const rev_key = buildEdgeKey(
                &rev_buf,
                to,
                edge_type,
                from,
            ) orelse return error.KeyTooLong;
            try batch.delete(NS_EDGES, fwd_key);
            try batch.delete(NS_EDGES_REV, rev_key);
        }

        /// Add a directed edge in its own batch.
        pub fn addEdge(
            self: *Self,
            from: []const u8,
            edge_type: []const u8,
            to: []const u8,
            data: []const u8,
        ) !void {
            var batch = try self.db.writeBatch();
            addEdgeIn(&batch, from, edge_type, to, data) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
        }

        /// Remove a directed edge in its own batch.
        pub fn removeEdge(
            self: *Self,
            from: []const u8,
            edge_type: []const u8,
            to: []const u8,
        ) !void {
            var batch = try self.db.writeBatch();
            removeEdgeIn(&batch, from, edge_type, to) catch |err| {
                batch.abort();
                return err;
            };
            try batch.commit();
        }

        /// Edge entries of `id` inside `batch`: edges from it (forward
        /// namespace) plus edges to it (reverse namespace), counting at most
        /// `limit`. A self-loop counts twice.
        pub fn countEdgesIn(batch: *Batch, id: []const u8, limit: u32) RemoveAllError!u32 {
            var prefix_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const prefix = buildIdPrefix(&prefix_buf, id) orelse return error.KeyTooLong;
            var count: u32 = 0;
            for ([_][]const u8{ NS_EDGES, NS_EDGES_REV }) |ns| {
                var iter = try batch.iterator(ns, prefix);
                defer iter.deinit();
                while (count < limit) {
                    _ = try iter.next() orelse break;
                    count += 1;
                }
            }
            std.debug.assert(count <= limit);
            return count;
        }

        /// Delete every edge from or to `id` inside `batch`, both keys of
        /// each. Refuses with `error.TooManyEdges`, writing nothing, when
        /// `id` has more than `edges_max` edge entries; the scan counts at
        /// most `edges_max + 1`. Returns the number of edges deleted.
        pub fn removeAllEdgesIn(batch: *Batch, id: []const u8, edges_max: u32) RemoveAllError!u32 {
            return removeAllEdgesInternal(batch, id, edges_max, null);
        }

        /// Same as removeAllEdgesIn, reporting each removed edge to `sink`
        /// while deleting it. A sink failure aborts the caller's child
        /// transaction through the returned error.
        pub fn removeAllEdgesSinkIn(
            batch: *Batch,
            id: []const u8,
            edges_max: u32,
            sink: *const RecordSink,
        ) RemoveAllError!u32 {
            return removeAllEdgesInternal(batch, id, edges_max, sink);
        }

        fn removeAllEdgesInternal(
            batch: *Batch,
            id: []const u8,
            edges_max: u32,
            sink: ?*const RecordSink,
        ) RemoveAllError!u32 {
            const counted = try countEdgesIn(batch, id, edges_max + 1);
            if (counted > edges_max) return error.TooManyEdges;
            var prefix_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const prefix = buildIdPrefix(&prefix_buf, id) orelse return error.KeyTooLong;

            var removed: u32 = 0;
            // Forward keys id\0type\0to pair with reverse keys to\0type\0id
            // and the other way round; each pass deletes the first match.
            for ([_][]const u8{ NS_EDGES, NS_EDGES_REV }) |ns| {
                const forward = std.mem.eql(u8, ns, NS_EDGES);
                const partner_ns = if (forward) NS_EDGES_REV else NS_EDGES;
                var key_buf: [keys.KEY_LEN_MAX]u8 = undefined;
                while (try firstKeyIn(batch, ns, prefix, &key_buf)) |key| {
                    if (removed >= counted) return error.MalformedEdgeKey;
                    const parsed = parseEdgeKey(key) orelse return error.MalformedEdgeKey;
                    var partner_buf: [keys.KEY_LEN_MAX]u8 = undefined;
                    const partner = buildEdgeKey(&partner_buf, parsed.c, parsed.b, parsed.a) orelse
                        return error.MalformedEdgeKey;
                    try batch.delete(ns, key);
                    try batch.delete(partner_ns, partner);
                    if (sink) |s| {
                        const from = if (forward) parsed.a else parsed.c;
                        const to = if (forward) parsed.c else parsed.a;
                        try s.add(s.ctx, from, parsed.b, to);
                    }
                    removed += 1;
                }
            }
            if (removed > counted) return error.MalformedEdgeKey;
            return removed;
        }

        /// Copy of the first key under `prefix` into `out`, or null.
        fn firstKeyIn(
            batch: *Batch,
            ns: []const u8,
            prefix: []const u8,
            out: *[keys.KEY_LEN_MAX]u8,
        ) (error{MalformedEdgeKey} || Backend.Error)!?[]const u8 {
            var iter = try batch.iterator(ns, prefix);
            defer iter.deinit();
            const entry = try iter.next() orelse return null;
            if (entry.key.len > out.len) return error.MalformedEdgeKey;
            @memcpy(out[0..entry.key.len], entry.key);
            return out[0..entry.key.len];
        }

        /// Check if a specific edge exists.
        pub fn hasEdge(
            self: *Self,
            allocator: std.mem.Allocator,
            from: []const u8,
            edge_type: []const u8,
            to: []const u8,
        ) !bool {
            var buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = buildEdgeKey(&buf, from, edge_type, to) orelse return error.KeyTooLong;
            const val = try self.db.get(allocator, NS_EDGES, key);
            if (val) |v| {
                allocator.free(v);
                return true;
            }
            return false;
        }

        /// Get the data payload of a specific edge. Caller owns returned memory.
        pub fn getEdge(
            self: *Self,
            allocator: std.mem.Allocator,
            from: []const u8,
            edge_type: []const u8,
            to: []const u8,
        ) !?[]u8 {
            var buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = buildEdgeKey(&buf, from, edge_type, to) orelse return error.KeyTooLong;
            return try self.db.get(allocator, NS_EDGES, key);
        }

        pub const LookupError = error{KeyTooLong} || Backend.Error;

        /// Whether the edge exists, inside `txn`.
        pub fn hasEdgeIn(
            txn: *ReadTxn,
            from: []const u8,
            edge_type: []const u8,
            to: []const u8,
        ) LookupError!bool {
            return try getEdgeIn(txn, from, edge_type, to) != null;
        }

        /// Data payload of the edge inside `txn`, a slice of `txn` memory.
        pub fn getEdgeIn(
            txn: *ReadTxn,
            from: []const u8,
            edge_type: []const u8,
            to: []const u8,
        ) LookupError!?[]const u8 {
            var buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const key = buildEdgeKey(&buf, from, edge_type, to) orelse return error.KeyTooLong;
            return try txn.get(NS_EDGES, key);
        }

        /// Iterate all targets reachable from `from` via `edge_type`.
        /// Iterator yields Entry where key = full composite key, value = edge data.
        /// Use `parseEdgeKey()` to extract components.
        pub fn iterEdgesFrom(
            self: *Self,
            from: []const u8,
            edge_type: []const u8,
        ) !Backend.Iterator {
            var prefix_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const prefix = buildEdgePrefix(
                &prefix_buf,
                from,
                edge_type,
            ) orelse return error.KeyTooLong;
            return try self.db.iterator(NS_EDGES, prefix);
        }

        /// Iterate all sources pointing to `to` via `edge_type` (reverse lookup).
        /// Use `parseEdgeKey()` on the returned key; note the components are
        /// (to, edge_type, from) since this is the reverse namespace.
        pub fn iterEdgesTo(self: *Self, to: []const u8, edge_type: []const u8) !Backend.Iterator {
            var prefix_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const prefix = buildEdgePrefix(
                &prefix_buf,
                to,
                edge_type,
            ) orelse return error.KeyTooLong;
            return try self.db.iterator(NS_EDGES_REV, prefix);
        }

        /// Iterate ALL edges from `from` (any edge type).
        pub fn iterAllEdgesFrom(self: *Self, from: []const u8) !Backend.Iterator {
            var prefix_buf: [keys.KEY_LEN_MAX]u8 = undefined;
            const len = from.len + 1;
            if (len > prefix_buf.len) return error.KeyTooLong;
            @memcpy(prefix_buf[0..from.len], from);
            prefix_buf[from.len] = 0;
            return try self.db.iterator(NS_EDGES, prefix_buf[0..len]);
        }

        // ================================================================
        // Bounded BFS Traversal
        // ================================================================

        /// Check if `target` is reachable from `start` via edges of
        /// `edge_type` within `max_depth` hops, following forward edges.
        /// Runs entirely inside `txn`.
        pub fn hasPath(
            txn: *ReadTxn,
            start: []const u8,
            target: []const u8,
            edge_type: []const u8,
            max_depth: u8,
        ) TraversalError!bool {
            if (std.mem.eql(u8, start, target)) return true;
            var visited = VisitedSet{};
            return traverse(txn, start, edge_type, max_depth, target, &visited);
        }

        /// Collect every node reachable from `start` via `edge_type` within
        /// `max_depth` hops (start excluded) into `out`. Runs inside `txn`;
        /// the ids are copied, so `out` stays valid after the transaction.
        pub fn reachable(
            txn: *ReadTxn,
            start: []const u8,
            edge_type: []const u8,
            max_depth: u8,
            out: *ReachableResult,
        ) TraversalError!void {
            var visited = VisitedSet{};
            const found = try traverse(txn, start, edge_type, max_depth, null, &visited);
            std.debug.assert(!found);
            out.clear();
            for (visited.items()[1..]) |id| try out.add(id);
            std.debug.assert(out.count + 1 == visited.count);
        }

        /// Breadth-first search from `start`. Returns true as soon as
        /// `target` is seen; with no target it visits every node in range.
        /// `visited` holds slices of `txn` memory, start first.
        fn traverse(
            txn: *ReadTxn,
            start: []const u8,
            edge_type: []const u8,
            max_depth: u8,
            target: ?[]const u8,
            visited: *VisitedSet,
        ) TraversalError!bool {
            std.debug.assert(visited.count == 0);
            try visited.add(start);
            const depth = @min(max_depth, MAX_DEPTH);
            // Visited indices [layer_start, layer_end) form the current layer.
            var layer_start: usize = 0;
            var layer_end: usize = 1;
            var d: u8 = 0;
            while (d < depth and layer_start < layer_end) : (d += 1) {
                for (layer_start..layer_end) |i| {
                    var prefix_buf: [keys.KEY_LEN_MAX]u8 = undefined;
                    const node = visited.entries[i];
                    const prefix = buildEdgePrefix(&prefix_buf, node, edge_type) orelse
                        return error.KeyTooLong;
                    var iter = try txn.iterator(NS_EDGES, prefix);
                    defer iter.deinit();
                    while (try iter.next()) |entry| {
                        const parsed = parseEdgeKey(entry.key) orelse return error.MalformedEdgeKey;
                        const neighbor = parsed.c;
                        if (target) |t| {
                            if (std.mem.eql(u8, neighbor, t)) return true;
                        }
                        if (!visited.contains(neighbor)) try visited.add(neighbor);
                    }
                }
                layer_start = layer_end;
                layer_end = visited.count;
            }
            return false;
        }
    };
}

fn assertNoNul(component: []const u8) void {
    std.debug.assert(std.mem.indexOfScalar(u8, component, 0) == null);
}

/// `{id}\x00`: the prefix of every edge key whose first component is `id`.
fn buildIdPrefix(buf: []u8, id: []const u8) ?[]const u8 {
    assertNoNul(id);
    if (id.len + 1 > buf.len) return null;
    @memcpy(buf[0..id.len], id);
    buf[id.len] = 0;
    return buf[0 .. id.len + 1];
}

// ============================================================================
// Composite key builders
// ============================================================================

/// Build a composite edge key: `{a}\x00{b}\x00{c}`
fn buildEdgeKey(buf: []u8, a: []const u8, b: []const u8, c: []const u8) ?[]const u8 {
    assertNoNul(a);
    assertNoNul(b);
    assertNoNul(c);
    const needed = a.len + 1 + b.len + 1 + c.len;
    if (needed > buf.len) return null;
    var pos: usize = 0;
    @memcpy(buf[pos..][0..a.len], a);
    pos += a.len;
    buf[pos] = 0;
    pos += 1;
    @memcpy(buf[pos..][0..b.len], b);
    pos += b.len;
    buf[pos] = 0;
    pos += 1;
    @memcpy(buf[pos..][0..c.len], c);
    pos += c.len;
    return buf[0..pos];
}

/// Build a prefix for scanning: `{a}\x00{b}\x00`
fn buildEdgePrefix(buf: []u8, a: []const u8, b: []const u8) ?[]const u8 {
    assertNoNul(a);
    assertNoNul(b);
    const needed = a.len + 1 + b.len + 1;
    if (needed > buf.len) return null;
    var pos: usize = 0;
    @memcpy(buf[pos..][0..a.len], a);
    pos += a.len;
    buf[pos] = 0;
    pos += 1;
    @memcpy(buf[pos..][0..b.len], b);
    pos += b.len;
    buf[pos] = 0;
    pos += 1;
    return buf[0..pos];
}

const EdgeComponents = struct {
    a: []const u8,
    b: []const u8,
    c: []const u8,
};

/// Validate one stored forward or reverse edge key.
pub fn validateRecord(key: []const u8) error{MalformedEdge}!void {
    const parsed = parseEdgeKey(key) orelse return error.MalformedEdge;
    validate.id(parsed.a) catch return error.MalformedEdge;
    validate.edgeType(parsed.b) catch return error.MalformedEdge;
    validate.id(parsed.c) catch return error.MalformedEdge;
}

/// Build the reverse-namespace key `{c}\x00{b}\x00{a}` for a stored edge key.
pub fn reverseEdgeKey(key: []const u8, out: *[keys.KEY_LEN_MAX]u8) ?[]const u8 {
    const parsed = parseEdgeKey(key) orelse return null;
    return buildEdgeKey(out[0..], parsed.c, parsed.b, parsed.a);
}

/// Parse a composite key `{a}\x00{b}\x00{c}` into its three components.
pub fn parseEdgeKey(key: []const u8) ?EdgeComponents {
    // Find first separator
    const sep1 = std.mem.indexOfScalar(u8, key, 0) orelse return null;
    const rest = key[sep1 + 1 ..];
    // Find second separator
    const sep2 = std.mem.indexOfScalar(u8, rest, 0) orelse return null;
    const c = rest[sep2 + 1 ..];
    if (std.mem.indexOfScalar(u8, c, 0) != null) return null;

    return .{
        .a = key[0..sep1],
        .b = rest[0..sep2],
        .c = c,
    };
}

// ============================================================================
// BFS data structures (fixed-size, no heap allocation)
// ============================================================================

/// Visited node ids in discovery order (BFS order), as slices of the
/// traversal's read transaction. Linear scan: fine for MAX_VISITED = 256.
const VisitedSet = struct {
    entries: [MAX_VISITED][]const u8 = undefined,
    count: usize = 0,

    fn add(self: *VisitedSet, id: []const u8) error{TraversalLimit}!void {
        if (self.count == MAX_VISITED) return error.TraversalLimit;
        self.entries[self.count] = id;
        self.count += 1;
    }

    fn contains(self: *const VisitedSet, id: []const u8) bool {
        for (self.entries[0..self.count]) |e| {
            if (std.mem.eql(u8, e, id)) return true;
        }
        return false;
    }

    fn items(self: *const VisitedSet) []const []const u8 {
        return self.entries[0..self.count];
    }
};

/// Result of a reachable() query: copies of the node ids in a fixed
/// buffer, valid independently of any transaction. About 69 KiB; keep one
/// per owner instead of on the stack. Self-referential once filled: it
/// must not move between `reachable()` and the last use of `items()`.
pub const ReachableResult = struct {
    nodes: [MAX_VISITED][]const u8 = undefined,
    count: usize = 0,
    bytes: [MAX_VISITED * MAX_NODE_ID_LEN]u8 = undefined,
    bytes_len: usize = 0,

    fn clear(self: *ReachableResult) void {
        self.count = 0;
        self.bytes_len = 0;
    }

    fn add(self: *ReachableResult, id: []const u8) error{ TraversalLimit, MalformedEdgeKey }!void {
        if (self.count == MAX_VISITED) return error.TraversalLimit;
        if (id.len > MAX_NODE_ID_LEN) return error.MalformedEdgeKey;
        // MAX_VISITED ids of at most MAX_NODE_ID_LEN bytes fill `bytes` exactly.
        std.debug.assert(self.bytes_len + id.len <= self.bytes.len);
        const copy = self.bytes[self.bytes_len..][0..id.len];
        @memcpy(copy, id);
        self.bytes_len += id.len;
        self.nodes[self.count] = copy;
        self.count += 1;
    }

    pub fn items(self: *const ReachableResult) []const []const u8 {
        return self.nodes[0..self.count];
    }

    pub fn contains(self: *const ReachableResult, id: []const u8) bool {
        for (self.nodes[0..self.count]) |n| {
            if (std.mem.eql(u8, n, id)) return true;
        }
        return false;
    }
};

// ============================================================================
// Tests
// ============================================================================

const MemoryBackend = backend_mod.MemoryBackend;

test "EdgeStore: add and check edge" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = EdgeStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.addEdge("alice", "member_of", "admins", "");

    try std.testing.expect(try store.hasEdge(allocator, "alice", "member_of", "admins"));
    try std.testing.expect(!try store.hasEdge(allocator, "alice", "member_of", "users"));
    try std.testing.expect(!try store.hasEdge(allocator, "bob", "member_of", "admins"));
}

test "EdgeStore: add edge with data" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = EdgeStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.addEdge("alice", "has_role", "editor", "granted_by=admin");

    const data = try store.getEdge(allocator, "alice", "has_role", "editor");
    try std.testing.expect(data != null);
    defer allocator.free(data.?);
    try std.testing.expectEqualStrings("granted_by=admin", data.?);
}

test "EdgeStore: hasEdgeIn and getEdgeIn read inside a transaction" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = EdgeStore(MemoryBackend);
    var store = Store.init(&db);
    try store.addEdge("alice", "has_role", "editor", "w=2");

    var txn = try db.readTxn();
    defer txn.abort();
    try std.testing.expect(try Store.hasEdgeIn(&txn, "alice", "has_role", "editor"));
    try std.testing.expect(!try Store.hasEdgeIn(&txn, "alice", "has_role", "owner"));
    const data = (try Store.getEdgeIn(&txn, "alice", "has_role", "editor")).?;
    try std.testing.expectEqualStrings("w=2", data);
    const long = "x" ** keys.KEY_LEN_MAX;
    try std.testing.expectError(error.KeyTooLong, Store.hasEdgeIn(&txn, long, "t", "y"));
}

test "EdgeStore: remove edge" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = EdgeStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.addEdge("alice", "member_of", "admins", "");
    try store.removeEdge("alice", "member_of", "admins");

    try std.testing.expect(!try store.hasEdge(allocator, "alice", "member_of", "admins"));
}

test "EdgeStore: remove nonexistent edge is silent" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = EdgeStore(MemoryBackend).init(&db);

    // Should not error
    try store.removeEdge("nobody", "member_of", "nothing");
}

test "EdgeStore: iterate edges from" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = EdgeStore(MemoryBackend).init(&db);

    try store.addEdge("alice", "member_of", "admins", "");
    try store.addEdge("alice", "member_of", "devs", "");
    try store.addEdge("bob", "member_of", "devs", "");

    var iter = try store.iterEdgesFrom("alice", "member_of");
    defer iter.deinit();

    var count: usize = 0;
    while (try iter.next()) |entry| {
        const parsed = parseEdgeKey(entry.key).?;
        try std.testing.expectEqualStrings("alice", parsed.a);
        try std.testing.expectEqualStrings("member_of", parsed.b);
        count += 1;
    }
    try std.testing.expectEqual(@as(usize, 2), count);
}

test "EdgeStore: iterate edges to (reverse)" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = EdgeStore(MemoryBackend).init(&db);

    try store.addEdge("alice", "member_of", "devs", "");
    try store.addEdge("bob", "member_of", "devs", "");
    try store.addEdge("charlie", "member_of", "ops", "");

    // Who is in devs?
    var iter = try store.iterEdgesTo("devs", "member_of");
    defer iter.deinit();

    var count: usize = 0;
    while (try iter.next()) |entry| {
        const parsed = parseEdgeKey(entry.key).?;
        // Reverse key: to=devs, type=member_of, from=alice|bob
        try std.testing.expectEqualStrings("devs", parsed.a);
        try std.testing.expectEqualStrings("member_of", parsed.b);
        count += 1;
    }
    try std.testing.expectEqual(@as(usize, 2), count);
}

test "EdgeStore: overwrite edge data" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = EdgeStore(MemoryBackend).init(&db);
    const allocator = std.testing.allocator;

    try store.addEdge("alice", "has_role", "editor", "v1");
    try store.addEdge("alice", "has_role", "editor", "v2");

    const data = try store.getEdge(allocator, "alice", "has_role", "editor");
    try std.testing.expect(data != null);
    defer allocator.free(data.?);
    try std.testing.expectEqualStrings("v2", data.?);
}

const TestStore = EdgeStore(MemoryBackend);

fn testHasPath(
    db: *MemoryBackend,
    start: []const u8,
    target: []const u8,
    t: []const u8,
    depth: u8,
) !bool {
    var txn = try db.readTxn();
    defer txn.abort();
    return TestStore.hasPath(&txn, start, target, t, depth);
}

fn testReachable(
    db: *MemoryBackend,
    start: []const u8,
    t: []const u8,
    depth: u8,
    out: *ReachableResult,
) !void {
    var txn = try db.readTxn();
    defer txn.abort();
    try TestStore.reachable(&txn, start, t, depth, out);
}

// Edges from and to alice go, with both keys of each; bob's edge stays;
// the count covers both directions.
test "EdgeStore: removeAllEdgesIn removes edges in both directions" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = TestStore.init(&db);
    const allocator = std.testing.allocator;

    try store.addEdge("alice", "member_of", "admins", "");
    try store.addEdge("alice", "has_role", "editor", "");
    try store.addEdge("carol", "manages", "alice", "");
    try store.addEdge("bob", "member_of", "devs", "");

    var batch = try db.writeBatch();
    try std.testing.expectEqual(@as(u32, 3), try TestStore.countEdgesIn(&batch, "alice", 100));
    try std.testing.expectEqual(@as(u32, 2), try TestStore.countEdgesIn(&batch, "alice", 2));
    try std.testing.expectEqual(@as(u32, 3), try TestStore.removeAllEdgesIn(&batch, "alice", 3));
    try std.testing.expectEqual(@as(u32, 6), batch.writes);
    try batch.commit();

    try std.testing.expect(!try store.hasEdge(allocator, "alice", "member_of", "admins"));
    try std.testing.expect(!try store.hasEdge(allocator, "alice", "has_role", "editor"));
    try std.testing.expect(!try store.hasEdge(allocator, "carol", "manages", "alice"));
    try std.testing.expect(try store.hasEdge(allocator, "bob", "member_of", "devs"));
    var rev = try db.iterator(NS_EDGES_REV, "");
    defer rev.deinit();
    try std.testing.expectEqualStrings("devs\x00member_of\x00bob", (try rev.next()).?.key);
    try std.testing.expect((try rev.next()) == null);
}

test "EdgeStore: removeAllEdgesIn refuses above the limit and writes nothing" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = TestStore.init(&db);
    try store.addEdge("alice", "member_of", "a", "");
    try store.addEdge("alice", "member_of", "b", "");
    try store.addEdge("x", "member_of", "alice", "");

    var batch = try db.writeBatch();
    defer batch.abort();
    try std.testing.expectError(error.TooManyEdges, TestStore.removeAllEdgesIn(&batch, "alice", 2));
    try std.testing.expectEqual(@as(u32, 0), batch.writes);
    try std.testing.expectEqual(@as(u32, 0), try TestStore.removeAllEdgesIn(&batch, "nobody", 0));
}

// A self-loop is one edge seen from both sides: counted twice, deleted once.
test "EdgeStore: removeAllEdgesIn handles a self-loop" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = TestStore.init(&db);
    try store.addEdge("loop", "link", "loop", "");

    var batch = try db.writeBatch();
    try std.testing.expectEqual(@as(u32, 2), try TestStore.countEdgesIn(&batch, "loop", 10));
    try std.testing.expectEqual(@as(u32, 1), try TestStore.removeAllEdgesIn(&batch, "loop", 2));
    try batch.commit();
    try std.testing.expect(!try store.hasEdge(std.testing.allocator, "loop", "link", "loop"));
}

test "EdgeStore: a malformed stored key is an error, not skipped" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    try db.put(NS_EDGES, "a\x00link\x00b", "");
    // One separator only: not an edge key.
    try db.put(NS_EDGES, "a\x00garbage", "");

    var batch = try db.writeBatch();
    defer batch.abort();
    const removed = TestStore.removeAllEdgesIn(&batch, "a", 10);
    try std.testing.expectError(error.MalformedEdgeKey, removed);
}

test "EdgeStore: traversal beyond MAX_VISITED nodes fails with TraversalLimit" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = TestStore.init(&db);
    var i: usize = 0;
    while (i < MAX_VISITED) : (i += 1) {
        var buf: [16]u8 = undefined;
        try store.addEdge("hub", "link", try std.fmt.bufPrint(&buf, "n{d:0>4}", .{i}), "");
    }
    // Start plus MAX_VISITED neighbors is one node too many.
    try std.testing.expectError(error.TraversalLimit, testHasPath(&db, "hub", "absent", "link", 1));
    var result: ReachableResult = .{};
    const reached = testReachable(&db, "hub", "link", 1, &result);
    try std.testing.expectError(error.TraversalLimit, reached);
    // A target found before the limit still answers.
    try std.testing.expect(try testHasPath(&db, "hub", "n0000", "link", 1));
}

test "EdgeStore: hasPath direct" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = EdgeStore(MemoryBackend).init(&db);

    try store.addEdge("alice", "member_of", "admins", "");

    try std.testing.expect(try testHasPath(&db, "alice", "admins", "member_of", 3));
    try std.testing.expect(!try testHasPath(&db, "alice", "ops", "member_of", 3));
}

test "EdgeStore: hasPath transitive" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = EdgeStore(MemoryBackend).init(&db);

    // alice -> devs -> engineering -> all-staff
    try store.addEdge("alice", "member_of", "devs", "");
    try store.addEdge("devs", "member_of", "engineering", "");
    try store.addEdge("engineering", "member_of", "all-staff", "");

    // Depth 3 should find it
    try std.testing.expect(try testHasPath(&db, "alice", "all-staff", "member_of", 3));

    // Depth 2 should NOT (3 hops needed)
    try std.testing.expect(!try testHasPath(&db, "alice", "all-staff", "member_of", 2));

    // Depth 1 only finds direct
    try std.testing.expect(try testHasPath(&db, "alice", "devs", "member_of", 1));
    try std.testing.expect(!try testHasPath(&db, "alice", "engineering", "member_of", 1));
}

test "EdgeStore: hasPath self" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    // start == target should always be true
    try std.testing.expect(try testHasPath(&db, "alice", "alice", "member_of", 0));
}

test "EdgeStore: hasPath cycle detection" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = EdgeStore(MemoryBackend).init(&db);

    // Create a cycle: a -> b -> c -> a
    try store.addEdge("a", "link", "b", "");
    try store.addEdge("b", "link", "c", "");
    try store.addEdge("c", "link", "a", "");

    // Should find b and c from a, but NOT loop forever
    try std.testing.expect(try testHasPath(&db, "a", "c", "link", 10));
    try std.testing.expect(try testHasPath(&db, "a", "b", "link", 10));

    // d is unreachable
    try std.testing.expect(!try testHasPath(&db, "a", "d", "link", 10));
}

test "EdgeStore: reachable" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = EdgeStore(MemoryBackend).init(&db);

    // alice -> devs -> engineering
    // alice -> ops
    try store.addEdge("alice", "member_of", "devs", "");
    try store.addEdge("alice", "member_of", "ops", "");
    try store.addEdge("devs", "member_of", "engineering", "");

    var result: ReachableResult = .{};
    try testReachable(&db, "alice", "member_of", 5, &result);

    try std.testing.expect(result.contains("devs"));
    try std.testing.expect(result.contains("ops"));
    try std.testing.expect(result.contains("engineering"));
    try std.testing.expect(!result.contains("alice")); // start is excluded
    try std.testing.expectEqual(@as(usize, 3), result.count);
}

test "EdgeStore: reachable with depth limit" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = EdgeStore(MemoryBackend).init(&db);

    // chain: a -> b -> c -> d
    try store.addEdge("a", "link", "b", "");
    try store.addEdge("b", "link", "c", "");
    try store.addEdge("c", "link", "d", "");

    var r: ReachableResult = .{};
    try testReachable(&db, "a", "link", 1, &r);
    try std.testing.expectEqual(@as(usize, 1), r.count);
    try std.testing.expect(r.contains("b"));

    try testReachable(&db, "a", "link", 2, &r);
    try std.testing.expectEqual(@as(usize, 2), r.count);

    try testReachable(&db, "a", "link", 3, &r);
    try std.testing.expectEqual(@as(usize, 3), r.count);
}

test "EdgeStore: reachable cycle" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = EdgeStore(MemoryBackend).init(&db);

    // Cycle: a -> b -> c -> a
    try store.addEdge("a", "link", "b", "");
    try store.addEdge("b", "link", "c", "");
    try store.addEdge("c", "link", "a", "");

    var result: ReachableResult = .{};
    try testReachable(&db, "a", "link", 10, &result);
    try std.testing.expectEqual(@as(usize, 2), result.count);
    try std.testing.expect(result.contains("b"));
    try std.testing.expect(result.contains("c"));
}

test "parseEdgeKey" {
    const key = "alice\x00member_of\x00admins";
    const parsed = parseEdgeKey(key).?;
    try std.testing.expectEqualStrings("alice", parsed.a);
    try std.testing.expectEqualStrings("member_of", parsed.b);
    try std.testing.expectEqualStrings("admins", parsed.c);
}

test "parseEdgeKey invalid" {
    try std.testing.expect(parseEdgeKey("no_separators") == null);
    try std.testing.expect(parseEdgeKey("one\x00separator") == null);
}
