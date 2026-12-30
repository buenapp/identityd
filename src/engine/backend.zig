//! # Storage Backend Interface
//!
//! Comptime trait that all storage backends must implement. Domain stores
//! (IdentityStore, GroupStore, CredentialStore, etc.) are parameterized on a
//! concrete backend type: zero runtime dispatch, full inlining.
//!
//! ## Memory ownership
//!
//! - `get()` returns allocator-owned memory. Caller frees.
//! - `ReadTxn.get()` and `WriteBatch.get()` return backend memory: a read
//!   transaction's values stay valid until `reset()` or `abort()`; a write
//!   batch's values only until the next write in that batch or its end.
//! - `Iterator.next()` returns backend-managed memory valid until the next
//!   `next()` call or `deinit()`. Copy if you need to keep it. Storage errors
//!   are returned, never reported as the end of the scan.
//! - `WriteBatch` accumulates operations and commits atomically. `commit`
//!   consumes the batch even when it fails.
//!
//! ## Transactions
//!
//! - `readTxn()` starts a read transaction (one snapshot). `reset()` ends
//!   the snapshot and keeps the handle; `renew()` starts a fresh snapshot on
//!   it; `abort()` frees it. No iterator of the transaction may be open
//!   across `reset()` or `abort()`.
//! - `writeBatch()` starts a write transaction; `WriteBatch.child()` starts
//!   a nested one. While a child is open its parent must not be used. A
//!   child's commit merges into the parent; its abort discards only its own
//!   changes. `writes` counts the puts and deletes of a batch, including
//!   those of committed children.
//! - A commit that needs more map space fails with `error.MapFull`; one that
//!   exceeds the backend's dirty page limit fails with `error.TxnFull`.
//!   Neither is retried inside the backend: the caller grows the map with
//!   `growMap()` once no transaction is active in the process.
//!
//! ## Namespace mapping
//!
//! The `ns` parameter maps to backend-specific containers:
//! - LMDB: named database (DBI handle)
//! - Future: column family, table name, etc.
//!
//! Every namespace is named in `OpenOptions.namespaces` and opened by
//! `open`; the set is fixed afterwards. Using any other namespace is a
//! programmer error and panics (MemoryBackend checks only when a list was
//! given, so store unit tests need none).
//!
//! ## Iterator invariant
//!
//! Iterators are prefix-bounded and return keys in ascending byte order.
//! `next()` returns null when the cursor key no longer starts with the
//! whole prefix passed to `iterator()`; a prefix the backend cannot hold
//! fails with `error.KeyTooLong`. Callers never see keys outside the prefix.

const std = @import("std");
const builtin = @import("builtin");

/// Options for opening a storage backend.
pub const OpenOptions = struct {
    /// Maximum number of namespaces (LMDB: max_dbs, others: ignored).
    max_namespaces: u32 = 16,

    /// Initial map size in bytes (LMDB-specific, ignored by others). Grown
    /// by the caller through `growMap` on `error.MapFull`. A read-write LMDB
    /// open reserves a larger address-space map by default.
    map_size: usize = 64 * 1024 * 1024,

    /// Optional LMDB read-write address-space reservation in bytes. Null
    /// computes `reservedMapSize(map_size)`; zero disables the reservation
    /// and keeps the configured map size and growth path (used by tests
    /// that exercise MapFull at small map sizes and by explicit fallbacks).
    map_reserve_size: ?usize = null,

    /// Create the database/directory if it doesn't exist.
    create: bool = true,

    /// Open in read-only mode.
    read_only: bool = false,

    /// Do not use LMDB locks or open lock.mdb (read-only validation).
    no_lock: bool = false,

    /// Every namespace the caller will use, opened by `open`. Borrowed:
    /// must outlive the backend (MemoryBackend keeps the slice).
    namespaces: []const []const u8 = &.{},

    /// Threads that may hold a read transaction at the same time (LMDB:
    /// reader table slots; others: ignored).
    max_readers: u32 = 126,
};

/// Longest key every backend stores (LMDB's compiled-in limit).
pub const KEY_LEN_MAX: usize = 511;

/// A key-value entry returned by iterators.
pub const Entry = struct {
    key: []const u8,
    value: []const u8,
};

/// Namespace page statistics from a read transaction snapshot (LMDB mdb_stat).
pub const NamespacePageStats = struct {
    page_size: u64,
    branch_pages: u64,
    leaf_pages: u64,
    overflow_pages: u64,

    pub fn pageCount(self: NamespacePageStats) u64 {
        return self.branch_pages + self.leaf_pages + self.overflow_pages;
    }

    /// Allocated pages in the namespace, not a sum of key and value bytes.
    pub fn allocatedBytes(self: NamespacePageStats) u64 {
        return self.pageCount() * self.page_size;
    }
};

/// Comptime validation: asserts that type B satisfies the StorageBackend
/// interface. Call at the top of any generic store to get clear compile
/// errors if a backend is incomplete.
///
/// Required interface on B:
///
///   const Error: error set of every storage failure of the backend
///
///   // Lifecycle
///   fn open(path: []const u8, opts: OpenOptions) !B
///   fn close(self: *B) void
///   fn growMap(self: *B) Error!usize
///
///   // Key-value (each call is a self-contained transaction)
///   fn get(self: *B, allocator: Allocator, ns: []const u8, key: []const u8) !?[]u8
///   fn put(self: *B, ns: []const u8, key: []const u8, value: []const u8) !void
///   fn delete(self: *B, ns: []const u8, key: []const u8) !void
///
///   // Prefix-bounded iteration
///   fn iterator(self: *B, ns: []const u8, prefix: []const u8) !B.Iterator
///
///   // Transactions
///   fn readTxn(self: *B) Error!B.ReadTxn
///   fn writeBatch(self: *B) Error!B.WriteBatch
///
/// Required on B.Iterator:
///   fn next(self: *Iterator) Error!?Entry
///   fn deinit(self: *Iterator) void
///
/// Required on B.ReadTxn:
///   fn get(self: *ReadTxn, ns: []const u8, key: []const u8) Error!?[]const u8
///   fn namespacePageStats(self: *ReadTxn, ns: []const u8) Error!NamespacePageStats
///   fn iterator(self: *ReadTxn, ns: []const u8, prefix: []const u8) Error!Iterator
///   fn reset(self: *ReadTxn) void
///   fn renew(self: *ReadTxn) Error!void
///   fn abort(self: *ReadTxn) void
///
/// Required on B.WriteBatch:
///   writes: u32
///   fn get(self: *WriteBatch, ns: []const u8, key: []const u8) Error!?[]const u8
///   fn iterator(self: *WriteBatch, ns: []const u8, prefix: []const u8) Error!Iterator
///   fn put(self: *WriteBatch, ns: []const u8, key: []const u8, value: []const u8) Error!void
///   fn delete(self: *WriteBatch, ns: []const u8, key: []const u8) Error!void
///   fn child(self: *WriteBatch) Error!WriteBatch
///   fn commit(self: *WriteBatch) Error!void
///   fn abort(self: *WriteBatch) void
///
pub fn assertBackend(comptime B: type) void {
    comptime {
        const backend_decls = [_][]const u8{
            "Error",   "open",       "close",      "growMap",  "get",
            "put",     "delete",     "Iterator",   "iterator", "ReadTxn",
            "readTxn", "WriteBatch", "writeBatch",
        };
        for (backend_decls) |name| {
            if (!@hasDecl(B, name)) @compileError("StorageBackend missing: " ++ name);
        }
        for ([_][]const u8{ "next", "deinit" }) |name| {
            if (!@hasDecl(B.Iterator, name)) {
                @compileError("StorageBackend.Iterator missing: " ++ name);
            }
        }
        for ([_][]const u8{ "get", "namespacePageStats", "iterator", "reset", "renew", "abort" }) |name| {
            if (!@hasDecl(B.ReadTxn, name)) {
                @compileError("StorageBackend.ReadTxn missing: " ++ name);
            }
        }
        const batch_decls = [_][]const u8{
            "get",   "iterator", "iteratorFrom", "put", "putAppend", "delete",
            "child", "commit",   "abort",
        };
        for (batch_decls) |name| {
            if (!@hasDecl(B.WriteBatch, name)) {
                @compileError("StorageBackend.WriteBatch missing: " ++ name);
            }
        }
        if (!@hasField(B.WriteBatch, "writes")) {
            @compileError("StorageBackend.WriteBatch missing: writes");
        }
    }
}

// ============================================================================
// In-Memory Backend (test double + reference implementation)
// ============================================================================

/// In-memory backend for tests and the reference implementation of the
/// trait contract. Thread-safe: committed data sits behind a reader-writer
/// lock. A read transaction holds the shared lock from `readTxn`/`renew`
/// until `reset`/`abort`; a top-level commit takes the exclusive lock.
/// Real path of `name` inside a test temporary directory.
pub fn testTmpPath(
    tmp: *std.testing.TmpDir,
    buf: []u8,
    name: []const u8,
) ![]const u8 {
    comptime if (!builtin.is_test) @compileError("testTmpPath is test-only");
    const root = try tmp.dir.realpath(".", buf);
    const needed = root.len + 1 + name.len;
    if (needed > buf.len) return error.NameTooLong;
    buf[root.len] = std.fs.path.sep;
    @memcpy(buf[root.len + 1 ..][0..name.len], name);
    return buf[0..needed];
}

/// Test double backend. Committed keys and values live in an arena until
/// `close`, so slices handed to readers stay valid after later overwrites
/// and deletes.
pub const MemoryBackend = struct {
    const Self = @This();
    const Map = std.StringHashMapUnmanaged([]const u8);

    pub const Error = error{
        OutOfMemory,
        MapFull,
        TxnFull,
        CommitFailed,
        GrowFailed,
        ReadersActive,
        CopyActive,
    };

    /// Largest nesting of child batches.
    const NESTING_MAX = 8;

    namespaces: std.StringHashMapUnmanaged(Map),
    /// `OpenOptions.namespaces`; when non-empty every access is checked
    /// against it. Borrowed.
    known: []const []const u8,
    /// Committed keys and values; touched only under the exclusive lock.
    arena: std.heap.ArenaAllocator,
    /// Thread-safe; iterator snapshots and batch overlays come from it.
    backing: std.mem.Allocator,
    lock: std.Thread.RwLock = .{},

    /// Test hooks: each pending count makes one upcoming top-level commit
    /// fail with the named error instead of applying.
    fail_map_full: std.atomic.Value(u32) = .init(0),
    fail_commit: std.atomic.Value(u32) = .init(0),
    /// Child commits that fail with `error.TxnFull`: any child, or only a
    /// child whose parent already holds writes.
    fail_child_txn_full: std.atomic.Value(u32) = .init(0),
    fail_child_txn_full_dirty: std.atomic.Value(u32) = .init(0),
    /// Upcoming `growMap` calls that fail with `error.GrowFailed`.
    fail_grow: std.atomic.Value(u32) = .init(0),
    /// Number of `growMap` calls.
    map_grows: std.atomic.Value(u32) = .init(0),
    /// Number of entries yielded by iterators.
    iterator_entries: std.atomic.Value(u64) = .init(0),
    /// Countdown of `putAppend` calls that succeed before one fails with
    /// MapFull or TxnFull; zero disables the fault.
    fail_append_map_full: std.atomic.Value(u32) = .init(0),
    fail_append_txn_full: std.atomic.Value(u32) = .init(0),
    /// Number of successful `putAppend` calls.
    append_puts: std.atomic.Value(u64) = .init(0),

    pub fn open(path: []const u8, opts: OpenOptions) !Self {
        comptime if (!builtin.is_test) @compileError("MemoryBackend is a test double");
        _ = path;
        return .{
            .namespaces = .empty,
            .known = opts.namespaces,
            .arena = std.heap.ArenaAllocator.init(std.testing.allocator),
            .backing = std.testing.allocator,
        };
    }

    pub fn close(self: *Self) void {
        var ns_iter = self.namespaces.iterator();
        while (ns_iter.next()) |entry| {
            entry.value_ptr.deinit(self.backing);
        }
        self.namespaces.deinit(self.backing);
        self.arena.deinit();
    }

    /// Nothing to grow; counts the call for tests.
    pub fn growMap(self: *Self) Error!usize {
        // Monotonic: a statistic read by tests after joining threads.
        const grows = self.map_grows.fetchAdd(1, .monotonic) + 1;
        if (WriteBatch.takeHook(&self.fail_grow)) return error.GrowFailed;
        return grows;
    }

    /// Panic on a namespace outside `OpenOptions.namespaces`, as LMDB does.
    fn checkNamespace(self: *const Self, ns: []const u8) void {
        if (self.known.len == 0) return;
        for (self.known) |k| {
            if (std.mem.eql(u8, k, ns)) return;
        }
        std.debug.panic("unknown namespace: {s}", .{ns});
    }

    pub fn get(
        self: *Self,
        allocator: std.mem.Allocator,
        ns: []const u8,
        key: []const u8,
    ) Error!?[]u8 {
        self.checkNamespace(ns);
        self.lock.lockShared();
        defer self.lock.unlockShared();
        const value = self.lookupLocked(ns, key) orelse return null;
        return try allocator.dupe(u8, value);
    }

    pub fn put(self: *Self, ns: []const u8, key: []const u8, value: []const u8) Error!void {
        self.checkNamespace(ns);
        self.lock.lock();
        defer self.lock.unlock();
        try self.putLocked(ns, key, value);
    }

    pub fn delete(self: *Self, ns: []const u8, key: []const u8) Error!void {
        self.checkNamespace(ns);
        self.lock.lock();
        defer self.lock.unlock();
        self.deleteLocked(ns, key);
    }

    pub fn iterator(self: *Self, ns: []const u8, prefix: []const u8) Error!Iterator {
        self.checkNamespace(ns);
        self.lock.lockShared();
        defer self.lock.unlockShared();
        return self.snapshotLocked(ns, prefix, null, &.{});
    }

    pub fn iteratorFrom(
        self: *Self,
        ns: []const u8,
        prefix: []const u8,
        start_key: []const u8,
    ) Error!Iterator {
        self.checkNamespace(ns);
        self.lock.lockShared();
        defer self.lock.unlockShared();
        return self.snapshotLocked(ns, prefix, start_key, &.{});
    }

    pub fn readTxn(self: *Self) Error!ReadTxn {
        self.lock.lockShared();
        return .{ .backend = self, .active = true };
    }

    pub fn writeBatch(self: *Self) Error!WriteBatch {
        return WriteBatch.init(self, null);
    }

    fn lookupLocked(self: *Self, ns: []const u8, key: []const u8) ?[]const u8 {
        const map = self.namespaces.getPtr(ns) orelse return null;
        return map.get(key);
    }

    fn putLocked(self: *Self, ns: []const u8, key: []const u8, value: []const u8) Error!void {
        const alloc = self.arena.allocator();
        const gop = try self.namespaces.getOrPut(self.backing, ns);
        if (!gop.found_existing) {
            gop.key_ptr.* = try alloc.dupe(u8, ns);
            gop.value_ptr.* = .empty;
        }
        const entry = try gop.value_ptr.getOrPut(self.backing, key);
        if (!entry.found_existing) entry.key_ptr.* = try alloc.dupe(u8, key);
        entry.value_ptr.* = try alloc.dupe(u8, value);
    }

    fn deleteLocked(self: *Self, ns: []const u8, key: []const u8) void {
        const map = self.namespaces.getPtr(ns) orelse return;
        _ = map.remove(key);
    }

    /// Sorted snapshot of committed entries under `prefix`, with the
    /// overlays of `layers` applied in order (outermost batch first).
    fn snapshotLocked(
        self: *Self,
        ns: []const u8,
        prefix: []const u8,
        start_key: ?[]const u8,
        layers: []const *const WriteBatch,
    ) Error!Iterator {
        var merged: std.StringHashMapUnmanaged([]const u8) = .empty;
        defer merged.deinit(self.backing);
        if (self.namespaces.getPtr(ns)) |map| {
            var it = map.iterator();
            while (it.next()) |e| {
                if (!std.mem.startsWith(u8, e.key_ptr.*, prefix)) continue;
                if (start_key) |start| {
                    if (std.mem.lessThan(u8, e.key_ptr.*, start)) continue;
                }
                try merged.put(self.backing, e.key_ptr.*, e.value_ptr.*);
            }
        }
        for (layers) |layer| {
            var it = layer.overlay.iterator();
            while (it.next()) |e| {
                if (!std.mem.eql(u8, e.key_ptr.ns, ns)) continue;
                if (!std.mem.startsWith(u8, e.key_ptr.key, prefix)) continue;
                if (start_key) |start| {
                    if (std.mem.lessThan(u8, e.key_ptr.key, start)) continue;
                }
                if (e.value_ptr.*) |v| {
                    try merged.put(self.backing, e.key_ptr.key, v);
                } else {
                    _ = merged.remove(e.key_ptr.key);
                }
            }
        }
        const entries = try self.backing.alloc(Entry, merged.count());
        var i: usize = 0;
        var it = merged.iterator();
        while (it.next()) |e| : (i += 1) {
            entries[i] = .{ .key = e.key_ptr.*, .value = e.value_ptr.* };
        }
        std.mem.sort(Entry, entries, {}, entryLessThan);
        return .{
            .entries = entries,
            .pos = 0,
            .allocator = self.backing,
            .entries_yielded = &self.iterator_entries,
        };
    }

    fn entryLessThan(_: void, a: Entry, b: Entry) bool {
        return std.mem.lessThan(u8, a.key, b.key);
    }

    /// Owns a sorted snapshot; values point into committed or batch memory.
    pub const Iterator = struct {
        entries: []Entry,
        pos: usize,
        allocator: std.mem.Allocator,
        entries_yielded: *std.atomic.Value(u64),

        pub fn next(self: *Iterator) Error!?Entry {
            if (self.pos >= self.entries.len) return null;
            const e = self.entries[self.pos];
            self.pos += 1;
            _ = self.entries_yielded.fetchAdd(1, .monotonic);
            return e;
        }

        pub fn deinit(self: *Iterator) void {
            self.allocator.free(self.entries);
            self.* = undefined;
        }
    };

    pub const ReadTxn = struct {
        backend: *Self,
        /// The shared lock is held.
        active: bool,

        pub fn get(self: *ReadTxn, ns: []const u8, key: []const u8) Error!?[]const u8 {
            std.debug.assert(self.active);
            self.backend.checkNamespace(ns);
            return self.backend.lookupLocked(ns, key);
        }

        /// Deterministic page model for the test double under the read lock.
        pub fn namespacePageStats(
            self: *ReadTxn,
            ns: []const u8,
        ) Error!NamespacePageStats {
            std.debug.assert(self.active);
            self.backend.checkNamespace(ns);
            const page_size: u64 = 4096;
            const map = self.backend.namespaces.getPtr(ns);
            var bytes: u64 = 0;
            if (map) |m| {
                var it = m.iterator();
                while (it.next()) |entry| {
                    bytes += @intCast(entry.key_ptr.len + entry.value_ptr.len);
                }
            }
            const leaf_pages = if (map == null or map.?.count() == 0)
                @as(u64, 0)
            else
                @max(@as(u64, 1), (bytes + page_size - 1) / page_size);
            return .{
                .page_size = page_size,
                .branch_pages = 0,
                .leaf_pages = leaf_pages,
                .overflow_pages = 0,
            };
        }

        pub fn iterator(self: *ReadTxn, ns: []const u8, prefix: []const u8) Error!Iterator {
            std.debug.assert(self.active);
            self.backend.checkNamespace(ns);
            return self.backend.snapshotLocked(ns, prefix, null, &.{});
        }

        pub fn iteratorFrom(
            self: *ReadTxn,
            ns: []const u8,
            prefix: []const u8,
            start_key: []const u8,
        ) Error!Iterator {
            std.debug.assert(self.active);
            self.backend.checkNamespace(ns);
            return self.backend.snapshotLocked(ns, prefix, start_key, &.{});
        }

        pub fn reset(self: *ReadTxn) void {
            std.debug.assert(self.active);
            self.backend.lock.unlockShared();
            self.active = false;
        }

        pub fn renew(self: *ReadTxn) Error!void {
            std.debug.assert(!self.active);
            self.backend.lock.lockShared();
            self.active = true;
        }

        pub fn abort(self: *ReadTxn) void {
            if (self.active) self.backend.lock.unlockShared();
            self.active = false;
        }
    };

    const BatchKey = struct { ns: []const u8, key: []const u8 };

    const BatchKeyContext = struct {
        pub fn hash(_: BatchKeyContext, k: BatchKey) u64 {
            var h = std.hash.Wyhash.init(0);
            h.update(k.ns);
            h.update(&[_]u8{0});
            h.update(k.key);
            return h.final();
        }

        pub fn eql(_: BatchKeyContext, a: BatchKey, b: BatchKey) bool {
            return std.mem.eql(u8, a.ns, b.ns) and std.mem.eql(u8, a.key, b.key);
        }
    };

    /// Pending writes; a null value is a delete.
    const Overlay = std.HashMapUnmanaged(
        BatchKey,
        ?[]const u8,
        BatchKeyContext,
        std.hash_map.default_max_load_percentage,
    );

    pub const WriteBatch = struct {
        backend: *Self,
        parent: ?*WriteBatch,
        depth: u8,
        arena: std.heap.ArenaAllocator,
        overlay: Overlay = .empty,
        writes: u32 = 0,
        has_child: bool = false,

        fn init(backend: *Self, parent: ?*WriteBatch) Error!WriteBatch {
            const depth: u8 = if (parent) |p| p.depth + 1 else 0;
            if (depth >= NESTING_MAX) return error.TxnFull;
            return .{
                .backend = backend,
                .parent = parent,
                .depth = depth,
                .arena = std.heap.ArenaAllocator.init(backend.backing),
            };
        }

        pub fn put(
            self: *WriteBatch,
            ns: []const u8,
            key: []const u8,
            value: []const u8,
        ) Error!void {
            std.debug.assert(!self.has_child);
            self.backend.checkNamespace(ns);
            const alloc = self.arena.allocator();
            const k = BatchKey{ .ns = try alloc.dupe(u8, ns), .key = try alloc.dupe(u8, key) };
            try self.overlay.put(alloc, k, try alloc.dupe(u8, value));
            self.writes += 1;
        }

        pub fn delete(self: *WriteBatch, ns: []const u8, key: []const u8) Error!void {
            std.debug.assert(!self.has_child);
            self.backend.checkNamespace(ns);
            const alloc = self.arena.allocator();
            const k = BatchKey{ .ns = try alloc.dupe(u8, ns), .key = try alloc.dupe(u8, key) };
            try self.overlay.put(alloc, k, null);
            self.writes += 1;
        }

        /// Append-only put used for audit sequence keys. The memory backend
        /// accepts every key; LMDB enforces MDB_APPEND ordering.
        pub fn putAppend(
            self: *WriteBatch,
            ns: []const u8,
            key: []const u8,
            value: []const u8,
        ) Error!void {
            std.debug.assert(!self.has_child);
            if (takeCountdownHook(&self.backend.fail_append_map_full)) return error.MapFull;
            if (takeCountdownHook(&self.backend.fail_append_txn_full)) return error.TxnFull;
            _ = self.backend.append_puts.fetchAdd(1, .monotonic);
            return self.put(ns, key, value);
        }

        /// True when this batch holds a pending write in `ns` (tests).
        pub fn hasOverlayNamespace(self: *const WriteBatch, ns: []const u8) bool {
            var it = self.overlay.iterator();
            while (it.next()) |e| {
                if (std.mem.eql(u8, e.key_ptr.ns, ns)) return true;
            }
            return false;
        }

        /// Value as this batch sees it: its own and its parents' pending
        /// writes over the committed data.
        pub fn get(self: *WriteBatch, ns: []const u8, key: []const u8) Error!?[]const u8 {
            std.debug.assert(!self.has_child);
            self.backend.checkNamespace(ns);
            var layer: ?*const WriteBatch = self;
            while (layer) |l| : (layer = l.parent) {
                if (l.overlay.get(.{ .ns = ns, .key = key })) |pending| return pending;
            }
            self.backend.lock.lockShared();
            defer self.backend.lock.unlockShared();
            return self.backend.lookupLocked(ns, key);
        }

        pub fn iterator(self: *WriteBatch, ns: []const u8, prefix: []const u8) Error!Iterator {
            std.debug.assert(!self.has_child);
            self.backend.checkNamespace(ns);
            var chain: [NESTING_MAX]*const WriteBatch = undefined;
            const n: usize = self.depth + 1;
            var layer: ?*const WriteBatch = self;
            var i: usize = n;
            while (layer) |l| : (layer = l.parent) {
                i -= 1;
                chain[i] = l;
            }
            std.debug.assert(i == 0);
            self.backend.lock.lockShared();
            defer self.backend.lock.unlockShared();
            return self.backend.snapshotLocked(ns, prefix, null, chain[0..n]);
        }

        pub fn iteratorFrom(
            self: *WriteBatch,
            ns: []const u8,
            prefix: []const u8,
            start_key: []const u8,
        ) Error!Iterator {
            std.debug.assert(!self.has_child);
            self.backend.checkNamespace(ns);
            var chain: [NESTING_MAX]*const WriteBatch = undefined;
            const n: usize = self.depth + 1;
            var layer: ?*const WriteBatch = self;
            var i: usize = n;
            while (layer) |l| : (layer = l.parent) {
                i -= 1;
                chain[i] = l;
            }
            std.debug.assert(i == 0);
            self.backend.lock.lockShared();
            defer self.backend.lock.unlockShared();
            return self.backend.snapshotLocked(ns, prefix, start_key, chain[0..n]);
        }

        /// Start a nested batch. The parent must stay at its address and
        /// must not be used until the child commits or aborts.
        pub fn child(self: *WriteBatch) Error!WriteBatch {
            std.debug.assert(!self.has_child);
            const c = try init(self.backend, self);
            self.has_child = true;
            return c;
        }

        pub fn commit(self: *WriteBatch) Error!void {
            std.debug.assert(!self.has_child);
            defer self.release();
            if (self.parent) |p| {
                if (takeHook(&self.backend.fail_child_txn_full)) return error.TxnFull;
                if (p.writes > 0 and takeHook(&self.backend.fail_child_txn_full_dirty)) {
                    return error.TxnFull;
                }
                return self.mergeInto(p);
            }
            if (takeHook(&self.backend.fail_map_full)) return error.MapFull;
            if (takeHook(&self.backend.fail_commit)) return error.CommitFailed;
            self.backend.lock.lock();
            defer self.backend.lock.unlock();
            var it = self.overlay.iterator();
            while (it.next()) |e| {
                if (e.value_ptr.*) |v| {
                    try self.backend.putLocked(e.key_ptr.ns, e.key_ptr.key, v);
                } else {
                    self.backend.deleteLocked(e.key_ptr.ns, e.key_ptr.key);
                }
            }
        }

        pub fn abort(self: *WriteBatch) void {
            std.debug.assert(!self.has_child);
            self.release();
        }

        fn mergeInto(self: *WriteBatch, parent: *WriteBatch) Error!void {
            const alloc = parent.arena.allocator();
            var it = self.overlay.iterator();
            while (it.next()) |e| {
                const k = BatchKey{
                    .ns = try alloc.dupe(u8, e.key_ptr.ns),
                    .key = try alloc.dupe(u8, e.key_ptr.key),
                };
                const v: ?[]const u8 = if (e.value_ptr.*) |val| try alloc.dupe(u8, val) else null;
                try parent.overlay.put(alloc, k, v);
            }
            parent.writes += self.writes;
        }

        fn release(self: *WriteBatch) void {
            if (self.parent) |p| {
                std.debug.assert(p.has_child);
                p.has_child = false;
            }
            self.arena.deinit();
            self.* = undefined;
        }

        fn takeCountdownHook(hook: *std.atomic.Value(u32)) bool {
            while (true) {
                const n = hook.load(.monotonic);
                if (n == 0) return false;
                if (n == 1) {
                    if (hook.cmpxchgWeak(1, 0, .monotonic, .monotonic) == null) return true;
                } else {
                    if (hook.cmpxchgWeak(n, n - 1, .monotonic, .monotonic) != null) continue;
                    return false;
                }
            }
        }

        /// Consume one pending failure of a test hook.
        fn takeHook(hook: *std.atomic.Value(u32)) bool {
            // Monotonic: the counter carries no data besides itself.
            var n = hook.load(.monotonic);
            while (n > 0) {
                n = hook.cmpxchgWeak(n, n - 1, .monotonic, .monotonic) orelse return true;
            }
            return false;
        }
    };
};

// ============================================================================
// Tests
// ============================================================================

test "assertBackend accepts conforming type" {
    comptime assertBackend(MemoryBackend);
}

test "MemoryBackend: put and get" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    try db.put("identities", "alice", "data_alice");
    try db.put("identities", "bob", "data_bob");

    const val = try db.get(std.testing.allocator, "identities", "alice");
    defer if (val) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("data_alice", val.?);

    const missing = try db.get(std.testing.allocator, "identities", "charlie");
    try std.testing.expect(missing == null);
}

test "MemoryBackend: delete" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    try db.put("identities", "alice", "data");
    try db.delete("identities", "alice");

    const val = try db.get(std.testing.allocator, "identities", "alice");
    try std.testing.expect(val == null);
}

test "MemoryBackend: iterator prefix-bounded and sorted" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    try db.put("edges", "alice\x00member_of\x00users", "1");
    try db.put("edges", "alice\x00member_of\x00admins", "1");
    try db.put("edges", "bob\x00member_of\x00users", "1");

    var iter = try db.iterator("edges", "alice\x00");
    defer iter.deinit();

    const first = (try iter.next()).?;
    try std.testing.expectEqualStrings("alice\x00member_of\x00admins", first.key);
    const second = (try iter.next()).?;
    try std.testing.expectEqualStrings("alice\x00member_of\x00users", second.key);
    try std.testing.expect((try iter.next()) == null);
}

test "MemoryBackend: iterator on missing namespace" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var iter = try db.iterator("nonexistent", "prefix");
    defer iter.deinit();
    try std.testing.expect((try iter.next()) == null);
}

test "MemoryBackend: writeBatch atomic" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var batch = try db.writeBatch();
    try batch.put("identities", "alice", "a");
    try batch.put("identities", "bob", "b");
    try std.testing.expectEqual(@as(u32, 2), batch.writes);
    try batch.commit();

    const a = try db.get(std.testing.allocator, "identities", "alice");
    defer if (a) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("a", a.?);

    const b_ = try db.get(std.testing.allocator, "identities", "bob");
    defer if (b_) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("b", b_.?);
}

test "MemoryBackend: writeBatch abort" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var batch = try db.writeBatch();
    try batch.put("identities", "alice", "a");
    batch.abort();

    const val = try db.get(std.testing.allocator, "identities", "alice");
    try std.testing.expect(val == null);
}

test "MemoryBackend: separate namespaces" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    try db.put("identities", "alice", "identity_data");
    try db.put("groups", "alice", "group_data");

    const u = try db.get(std.testing.allocator, "identities", "alice");
    defer if (u) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("identity_data", u.?);

    const r = try db.get(std.testing.allocator, "groups", "alice");
    defer if (r) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("group_data", r.?);
}

// A batch reads its own pending writes; a child sees the parent's writes,
// its abort drops only its own, its commit merges into the parent, and
// nothing is visible outside before the top-level commit.
test "MemoryBackend: batch get and nested child commit and abort" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    try db.put("ns", "committed", "c");

    var batch = try db.writeBatch();
    try batch.put("ns", "parent", "p");
    try std.testing.expectEqualStrings("p", (try batch.get("ns", "parent")).?);
    try std.testing.expectEqualStrings("c", (try batch.get("ns", "committed")).?);

    var dropped = try batch.child();
    try dropped.put("ns", "dropped", "d");
    try dropped.delete("ns", "committed");
    try std.testing.expectEqualStrings("p", (try dropped.get("ns", "parent")).?);
    try std.testing.expect((try dropped.get("ns", "committed")) == null);
    dropped.abort();
    try std.testing.expect((try batch.get("ns", "dropped")) == null);
    try std.testing.expectEqualStrings("c", (try batch.get("ns", "committed")).?);

    var kept = try batch.child();
    try kept.put("ns", "kept", "k");
    try kept.commit();
    try std.testing.expectEqual(@as(u32, 2), batch.writes);
    try std.testing.expectEqualStrings("k", (try batch.get("ns", "kept")).?);

    const outside = try db.get(std.testing.allocator, "ns", "kept");
    try std.testing.expect(outside == null);
    try batch.commit();

    var iter = try db.iterator("ns", "");
    defer iter.deinit();
    var count: usize = 0;
    while (try iter.next()) |_| count += 1;
    try std.testing.expectEqual(@as(usize, 3), count);
}

test "MemoryBackend: batch iterator merges pending writes in key order" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    try db.put("ns", "p/b", "1");
    try db.put("ns", "p/d", "1");

    var batch = try db.writeBatch();
    defer batch.abort();
    try batch.put("ns", "p/a", "1");
    try batch.delete("ns", "p/d");
    var c = try batch.child();
    try c.put("ns", "p/c", "1");

    var iter = try c.iterator("ns", "p/");
    defer iter.deinit();
    for ([_][]const u8{ "p/a", "p/b", "p/c" }) |want| {
        try std.testing.expectEqualStrings(want, (try iter.next()).?.key);
    }
    try std.testing.expect((try iter.next()) == null);
    c.abort();
}

test "MemoryBackend: read transaction values survive later commits" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    try db.put("ns", "k", "old");

    var txn = try db.readTxn();
    defer txn.abort();
    const v = (try txn.get("ns", "k")).?;
    txn.reset();
    try db.put("ns", "k", "new");
    try std.testing.expectEqualStrings("old", v);
    try txn.renew();
    try std.testing.expectEqualStrings("new", (try txn.get("ns", "k")).?);
}

test "MemoryBackend: commit hooks fail one commit each" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    db.fail_map_full.store(1, .monotonic);

    var batch = try db.writeBatch();
    try batch.put("ns", "k", "v");
    try std.testing.expectError(error.MapFull, batch.commit());
    try std.testing.expect((try db.get(std.testing.allocator, "ns", "k")) == null);

    batch = try db.writeBatch();
    try batch.put("ns", "k", "v");
    try batch.commit();
    const v = (try db.get(std.testing.allocator, "ns", "k")).?;
    defer std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("v", v);
}

test "OpenOptions defaults" {
    const opts = OpenOptions{};
    try std.testing.expectEqual(@as(u32, 16), opts.max_namespaces);
    try std.testing.expectEqual(@as(usize, 64 * 1024 * 1024), opts.map_size);
    try std.testing.expect(opts.create);
    try std.testing.expect(!opts.read_only);
}

test "Entry struct" {
    const e = Entry{ .key = "foo", .value = "bar" };
    try std.testing.expectEqualStrings("foo", e.key);
    try std.testing.expectEqualStrings("bar", e.value);
}
