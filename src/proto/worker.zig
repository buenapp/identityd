//! # identityd worker
//!
//! One event loop of the thread-per-core server. Each worker owns a born
//! event port, a fixed slot table of connections, the map of its pending
//! password jobs, one LMDB read transaction and its counters; nothing of it
//! is shared with other workers. The daemon (`server.zig`) accepts
//! connections and hands each to the worker with the fewest; every reply of
//! a connection is produced on its worker.
//!
//! ## Threads and ownership
//!
//! - Worker thread: everything below, from `run` (or `step` in tests).
//! - Daemon thread: `handoff` (push under `handoff_mutex`, then `wake()`),
//!   `connections` (increment before the push), reads of `closes_total`
//!   and `finished`.
//! - Writer thread and crypto pool threads: push completions onto this
//!   worker's rings in `writer.zig` and `crypto_pool.zig` and `wake()` it.
//!
//! ## Event batch
//!
//! `step` waits for one batch of events and handles it in a fixed order.
//! While the resume ring is not empty the wait is a non-blocking poll,
//! because input work is already pending:
//!
//! 1. the drain and abort broadcast pipes (shutdown, section below);
//! 2. a wake: attach handed-off connections, deliver crypto completions,
//!    deliver writer completions;
//! 3. connection readiness: write if writable, then read and dispatch;
//! 4. connections already on the resume ring dispatch once more.
//!
//! Then the batch ends: every connection that queued replies is flushed
//! once (a connection paused by backpressure resumes there and may dispatch
//! more requests, reads included), the read transaction is reset, so no
//! batch ends with a snapshot held, connections marked for closing are
//! purged from the port and closed (a slot is never reused while events for
//! its previous descriptor can appear in the same batch), and the map-growth
//! barrier is acknowledged if the writer raised it.
//!
//! ## Reads
//!
//! Reads run inside one read transaction per batch: renewed by the first
//! read of the batch, reset at its end after the last dispatch (the flush).
//! Handlers decode from the mapped bytes and encode the reply straight into
//! the connection's write buffer; a read request allocates nothing
//! (`Stats.read_allocations`). The transaction is also reset before each
//! pop of writer completions, so a read resumed by a write completion sees
//! that write. A read in a later batch sees every write acknowledged before
//! that batch began, on any worker.
//!
//! ## Requests
//!
//! Reads are edge-triggered and drained to `EAGAIN`; complete frames are
//! dispatched in order, at most `DISPATCH_BUDGET` per connection and batch,
//! whichever path resumes parsing. A connection that uses its budget is
//! queued on the resume ring and runs once in each later batch, so one
//! pipeline cannot starve its worker's other connections.
//! One `audit_query` uses the rest of its connection's `DISPATCH_BUDGET` for
//! the batch: at most one audit query runs per connection and batch, then the
//! slot goes to the resume ring. A sparse audit query has a tiny reply that
//! write-buffer backpressure never pauses, so without this rule a pipeline
//! could decode 4096 records and probe 4096 filters before other connections
//! on the worker are served.
//! A request is dispatched only while its reply is guaranteed to fit the
//! connection's write buffer; otherwise parsing stops for that connection
//! (backpressure) and resumes when writes free space.
//! Writes go to the writer thread and password work to the crypto pool;
//! both are deferred: the handler reserves reply space and the reply is
//! queued when the completion arrives, if the slot still holds the same
//! connection (same generation). A full queue answers `busy`. Writes of one
//! connection are applied in submission order and a read waits while its
//! connection has writes in flight (read-your-writes).
//!
//! ## Shutdown
//!
//! The daemon broadcasts by closing the write end of a pipe every worker
//! monitors. Drain: stop reading requests; each connection closes once its
//! deferred replies are written and its buffer is flushed; the worker
//! finishes when it has no connection left. Abort: close every connection
//! now. A finishing worker releases its read transaction, detaches from the
//! writer's barrier, sets `finished` and wakes the daemon.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const born = @import("born");
const protocol = @import("protocol");
const validate = @import("validate");
const connection = @import("connection");
const buffer_pool = @import("buffer_pool");
const crypto = @import("crypto");
const credential_crypto = @import("credential_crypto");
const crypto_pool = @import("crypto_pool");
const tls = @import("tls");
const writer_mod = @import("writer");
const identity_store_mod = @import("identity_store");
const group_store_mod = @import("group_store");
const edge_store_mod = @import("edge_store");
const credential_store_mod = @import("credential_store");
const keys = @import("store_keys");
const backup_service = @import("backup_service");
const audit_query = @import("audit_query");
const audit_retention = @import("audit_retention");

const log = std.log.scoped(.worker);
const assert = std.debug.assert;

const Connection = connection.Connection;
const Failure = writer_mod.Failure;
const WriteFields = writer_mod.Fields;
const CryptoPool = crypto_pool.CryptoPool;
const Tag = protocol.Tag;
const ErrorCode = protocol.ErrorCode;
const FixedEncoder = protocol.FixedEncoder;

/// Frames one connection may dispatch per worker batch.
pub const DISPATCH_BUDGET: u32 = 256;

/// Events taken from the port per batch.
const BATCH_EVENTS = 64;

/// Writer completions popped per ring lock.
const POP_BATCH = 64;

/// Password jobs one connection may have in flight.
pub const CRYPTO_JOBS_PER_CONNECTION_MAX: u32 = 16;

comptime {
    assert(validate.MAX_ID_LEN <= keys.ID_LEN_MAX);
    assert(validate.MAX_EDGE_TYPE_LEN <= keys.EDGE_TYPE_LEN_MAX);
    assert(validate.MAX_EMAIL_LEN <= keys.INDEX_VALUE_LEN_MAX);
    assert(protocol.MAX_PASSWORD_LEN == crypto_pool.MAX_PASSWORD_LEN);
    assert(protocol.SCRAM_CREDENTIAL_LEN == crypto.CREDENTIAL_LEN);
    assert(protocol.TOTP_SECRET_LEN == crypto.TOTP_SECRET_LEN);
    assert(protocol.TOTP_CODE_LEN == crypto.TOTP_DIGITS);
    assert(@intFromEnum(protocol.CredentialKind.all) ==
        @intFromEnum(credential_store_mod.CredentialKind.all));
    assert(@intFromEnum(protocol.CredentialKind.password) ==
        @intFromEnum(credential_store_mod.CredentialKind.password));
    assert(@intFromEnum(protocol.CredentialKind.totp) ==
        @intFromEnum(credential_store_mod.CredentialKind.totp));
    assert(@intFromEnum(protocol.CredentialKind.webauthn) ==
        @intFromEnum(credential_store_mod.CredentialKind.webauthn));
    assert(
        @as(usize, CRYPTO_JOBS_PER_CONNECTION_MAX) * connection.DEFERRED_REPLY_MAX <=
            connection.WRITE_BUF_LEN - protocol.MAX_WIRE_LEN,
    );
}

/// Internal errors are logged as errors in production. The Zig test runner
/// fails any test that logs at error level, and internal replies have
/// tests, so test builds log them as warnings.
const internal_log = if (builtin.is_test) log.warn else log.err;

// Event udata values. Slot i is UD_SLOT_BASE + i.
const UD_DRAIN: usize = 1;
const UD_ABORT: usize = 2;
const UD_SLOT_BASE: usize = 16;

fn udata(value: usize) ?*anyopaque {
    return @ptrFromInt(value);
}

/// One handed-over connection: an accepted Unix socket with its authenticated
/// client index, or an authorized TLS connection whose SSL object and
/// descriptor already belong to this worker.
const HandoffEntry = union(enum) {
    unix: struct {
        fd: posix.fd_t,
        client: u32,
        peer_uid: u64,
    },
    tls: *tls.ServerConn,
};

/// Request tag that exercises deferred replies in tests only. It is not
/// part of the protocol; other builds answer it as an unknown tag.
pub const TEST_DEFERRED_TAG: u8 = 0x7f;

/// Counters of one worker, written only by its thread. Read after the
/// worker finished or in tests that drive it.
pub const Stats = struct {
    batches: u64 = 0,
    requests: u64 = 0,
    /// Read requests dispatched, and allocations made while handling
    /// them (target: zero).
    reads: u64 = 0,
    read_allocations: u64 = 0,
    /// Internal error replies sent (each one also logged).
    internal_replies: u64 = 0,
    /// Completions whose connection had closed or whose slot was reused.
    completions_dropped: u64 = 0,
    accepted: u64 = 0,
    /// TLS connections attached from a handover.
    tls_accepted: u64 = 0,
    /// TLS connections closed by an unclean EOF or read failure.
    tls_eof_errors: u64 = 0,
    /// TLS connections closed after a peer KeyUpdate.
    tls_key_update_failures: u64 = 0,
    /// TLS connections that reached the sent-record drain threshold.
    tls_drained: u64 = 0,
    /// TLS shutdown failures (SSL or syscall error).
    tls_shutdown_failures: u64 = 0,
    /// Upper-bound sent records counted on TLS connections that closed.
    tls_sent_records: u64 = 0,
};

/// Wraps the worker's allocator and counts allocations made on the worker
/// thread. `free` only forwards (it may run on another thread, which frees
/// leftover writer ops after the worker finished), so the parent must be
/// thread-safe.
const CountingAllocator = struct {
    parent: std.mem.Allocator,
    /// Allocations and growing resizes; written by the worker thread only.
    count: u64 = 0,

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = alloc,
        .resize = resize,
        .remap = remap,
        .free = free,
    };

    fn allocator(self: *CountingAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.count += 1;
        return self.parent.rawAlloc(len, alignment, ret_addr);
    }

    fn resize(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len) self.count += 1;
        return self.parent.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn remap(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len) self.count += 1;
        return self.parent.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.parent.rawFree(memory, alignment, ret_addr);
    }
};

/// Protocol error code for a failed write. Exhaustive: a new writer error
/// is a compile error here.
fn opErrorCode(err: writer_mod.OpError) ErrorCode {
    return switch (err) {
        error.IdentityAlreadyExists,
        error.EmailAlreadyExists,
        error.GroupAlreadyExists,
        error.NameAlreadyExists,
        error.IdInUse,
        error.HandleTaken,
        => .already_exists,
        error.IdentityNotFound, error.GroupNotFound, error.IdentityDeleted => .not_found,
        error.KeyTooLong => .key_too_long,
        error.HasEdges => .has_edges,
        error.Busy => .busy,
        error.AuditExpungeEntityPresent, error.AuditExpungeHasEdges, error.AuditExpungeInvalidTarget, error.HandleNotAllowed, error.EmailNotAllowed => .invalid_request,
        error.Storage => .internal,
    };
}

/// Request tag of a write kind, for log context.
fn writeTag(kind: writer_mod.OpKind) Tag {
    return switch (kind) {
        .create_identity => .create_identity,
        .delete_identity => .delete_identity,
        .create_group => .create_group,
        .delete_group => .delete_group,
        .add_edge => .add_edge,
        .remove_edge => .remove_edge,
        .set_handle => .set_handle,
        .set_password => .set_password,
        .upgrade_scram => .verify_password,
        .set_totp => .set_totp,
        .verify_totp => .verify_totp,
        .remove_credential => .remove_credential,
        .audit_expunge => .audit_expunge,
    };
}

/// Name of a tag for logs; unnamed wire values are "unknown".
fn tagName(tag: Tag) []const u8 {
    return std.enums.tagName(Tag, tag) orelse "unknown";
}

/// True for the request tags that mutate the database.
fn isWrite(tag: Tag) bool {
    return switch (tag) {
        .create_identity,
        .delete_identity,
        .create_group,
        .delete_group,
        .add_edge,
        .remove_edge,
        .set_handle,
        .set_totp,
        .verify_totp,
        .remove_credential,
        .audit_expunge,
        => true,
        else => false,
    };
}

/// True for the request tags answered from the read transaction.
fn isRead(tag: Tag) bool {
    return switch (tag) {
        .get_identity,
        .lookup_by_email,
        .lookup_by_handle,
        .get_group,
        .lookup_by_name,
        .has_edge,
        .get_edge,
        .has_path,
        .reachable,
        .get_scram_credential,
        .audit_query,
        => true,
        else => false,
    };
}

pub const Options = struct {
    /// Slot table size, at least 1.
    max_connections: u32,
    /// Argon2id cost for password jobs.
    argon2: crypto.Argon2Params = .{},
    /// PBKDF2 iterations in new SCRAM credentials; 0 disables them.
    scram_iterations: u32 = crypto.DEFAULT_ITERATIONS,
    /// Process key ring; borrowed, immutable after startup.
    ring: *const credential_crypto.KeyRing,
    /// Per-client backup permission indexed by config client index.
    backup_clients: []const bool = &.{},
    /// Client names indexed by config client index, copied into ops.
    client_names: []const []const u8 = &.{},
    /// Per-client atomic audit_read permission bits (0 or 1). Checked before
    /// opening a read transaction for every `audit_query`.
    audit_read_bits: []const std.atomic.Value(u8) = &.{},
    /// Per-client atomic audit_expunge permission bits (0 or 1), Unix only.
    audit_expunge_bits: []const std.atomic.Value(u8) = &.{},
    /// Writer-published disk statistics read by status; no worker fs calls.
    audit_disk_stats: ?*const audit_retention.PublishedDiskStats = null,
    /// Writer-published live expunge counters for audit status.
    expunge_stats: ?*const writer_mod.PublishedExpunge = null,
    /// Startup retention value reported in audit status.
    audit_retention_value: protocol.AuditRetention = .{ .days = 365 },
};

pub fn Worker(comptime Backend: type) type {
    const IdentityStore = identity_store_mod.IdentityStore(Backend);
    const GroupStore = group_store_mod.GroupStore(Backend);
    const EdgeStore = edge_store_mod.EdgeStore(Backend);
    const CredentialStore = credential_store_mod.CredentialStore(Backend);

    return struct {
        const Self = @This();
        pub const WriterCore = writer_mod.Writer(Backend);
        const AuditErrorSet = Backend.Error || audit_query.RequestError ||
            audit_query.RuntimeError;

        /// Every error a read handler can meet: the backend's, the stores'
        /// decode and limit errors, and allocation. `Resizing` is the
        /// LMDB resize back-off, unreachable on backends without one.
        const ReadError = Backend.Error || error{
            KeyTooLong,
            TraversalLimit,
            MalformedEdgeKey,
            InvalidCbor,
            UnexpectedEof,
            UnsupportedType,
            CredentialDamaged,
            OutOfMemory,
            Resizing,
        };

        /// What a worker uses that the daemon owns. Pointers outlive it.
        pub const Links = struct {
            writer: *WriterCore,
            pool: *CryptoPool,
            /// Woken when this worker finishes, and when it closes a
            /// connection while any listener is paused.
            daemon_ep: *born.EvPort,
            /// Close counter shared by workers, the daemon and the handshake
            /// pool; a paused listener resumes when it advances.
            all_closes: *std.atomic.Value(u64),
            /// Number of listeners (Unix and TLS) currently paused.
            paused_listeners: *const std.atomic.Value(u32),
            /// Daemon-wide assigned connection count (Unix and TLS).
            total_connections: *std.atomic.Value(u32),
            /// Unfinished handshakes plus established TLS connections.
            tls_connections: *std.atomic.Value(u32),
            /// Read ends of the drain and abort broadcast pipes.
            drain_fd: posix.fd_t,
            abort_fd: posix.fd_t,
            /// Process-lifetime backup service.
            backup: *backup_service.Service,
        };

        const PendingKind = enum {
            reply,
            set_password,
            verify_password,
            verify_scram,
            verify_dummy,
        };

        const DeferredMeta = struct {
            kind: PendingKind = .reply,
            id: []const u8 = "",
            phc: ?crypto_pool.Phc = null,
        };

        /// Where a deferred crypto reply goes. The id and password hash
        /// copies are not secret, so entries need no wiping.
        const Pending = struct {
            slot: u32,
            generation: u32,
            request_id: u32,
            kind: PendingKind,
            id: [validate.MAX_ID_LEN]u8 = undefined,
            id_len: u8 = 0,
            phc: crypto_pool.Phc = .{},

            fn idSlice(self: *const Pending) []const u8 {
                return self.id[0..self.id_len];
            }
        };

        index: u16,
        counting: CountingAllocator,
        /// Connection input and output buffers retained for reuse.
        pool: buffer_pool.BufferPool,
        /// Payload encoding space for the one reply being encoded.
        reply_scratch: []u8,
        reply_encoder_outstanding: bool = false,
        db: *Backend,
        links: Links,
        options: Options,
        ring: *const credential_crypto.KeyRing,
        /// Unlocked scratch for decrypted credential plaintext.
        work: credential_crypto.Work = .{},
        /// This worker's index in the writer, crypto pool and backup service.
        writer_loop: u16,
        pool_loop: u16,
        backup_loop: u16,

        ep: born.EvPort,
        slots: []Connection,
        free_slots: []u32,
        free_count: usize,
        reap_list: []u32,
        reap_count: usize = 0,
        /// Ring of slots with replies to flush at the end of the batch.
        flush_ring: []u32,
        flush_head: usize = 0,
        flush_len: usize = 0,
        /// Ring of slots whose input dispatch continues once per batch.
        resume_ring: []u32,
        resume_head: usize = 0,
        resume_len: usize = 0,
        active: usize = 0,
        pending: std.AutoHashMapUnmanaged(u64, Pending) = .empty,

        /// The batch's read transaction: renewed by the first read of a
        /// batch, reset at its end. Created on first use and aborted when
        /// the worker finishes, on this thread (the environment binds a
        /// read transaction to its thread).
        read_txn: ?Backend.ReadTxn = null,
        /// Copies of the ids of the last `reachable` query.
        reachable_result: edge_store_mod.ReachableResult = .{},

        /// Accepted descriptors handed over by the daemon, guarded by
        /// `handoff_mutex`. Holds at most `max_connections`: the daemon
        /// counts a descriptor in `connections` before pushing it.
        handoff_mutex: std.Thread.Mutex = .{},
        handoff: []HandoffEntry,
        handoff_head: usize = 0,
        handoff_len: usize = 0,
        /// Connections assigned to this worker, active plus handed over and
        /// not yet reaped. Guarded by `handoff_mutex`; the handshake pool
        /// checks it before reserving a slot.
        reserved: u32 = 0,

        /// Connections assigned to this worker: open, or handed off and not
        /// attached yet. Incremented before or under the handoff push,
        /// decremented here once a slot is free again.
        connections: std.atomic.Value(u32) = .init(0),
        /// Set once the worker served its last connection. Release: the
        /// daemon's acquire load sees everything the worker did.
        finished: std.atomic.Value(bool) = .init(false),
        /// Set when the worker stopped on an error, before it wakes the
        /// daemon, so the daemon's acquire load in the wake handler sees
        /// it and shuts down.
        failed: std.atomic.Value(bool) = .init(false),
        /// Cleared, under `handoff_mutex`, when the worker stops taking
        /// connections (it failed or finished); `push` refuses from then
        /// on. The daemon reads it (acquire) to skip the worker.
        accepting: std.atomic.Value(bool) = .init(true),

        draining: bool = false,
        aborting: bool = false,
        done: bool = false,
        /// Number of the batch being handled; dispatch budgets key on it.
        batch_seq: u64 = 0,
        /// Per-worker credential damage log limiter, shared in code with
        /// the writer: at most 16 lines per 60-second monotonic window, so
        /// a client repeating a damaged request cannot drive unbounded
        /// synchronous log output on the loop thread.
        damage_log: credential_store_mod.DamageLogLimiter = .{},
        stats: Stats = .{},

        /// Initialize in place; the worker must not move afterwards (the
        /// writer and the pool keep pointers to `ep`). Registers with the
        /// writer and the pool, which must not be started yet.
        pub fn init(
            self: *Self,
            parent: std.mem.Allocator,
            db: *Backend,
            links: Links,
            index: u16,
            options: Options,
        ) !void {
            if (options.max_connections == 0) return error.InvalidMaxConnections;
            if (options.client_names.len == 0) return error.InvalidClientNames;
            if ((options.audit_read_bits.len != 0 and
                options.audit_read_bits.len != options.client_names.len) or
                (options.audit_expunge_bits.len != 0 and
                    options.audit_expunge_bits.len != options.client_names.len))
            {
                return error.InvalidAuditPermissions;
            }
            for (options.client_names) |name| {
                if (name.len == 0 or name.len > writer_mod.CLIENT_NAME_MAX or
                    !std.unicode.utf8ValidateSlice(name) or
                    std.mem.indexOfScalar(u8, name, 0) != null)
                {
                    return error.InvalidClientNames;
                }
            }
            const n: usize = options.max_connections;
            // One slot costs 144 bytes: 120 for Connection, four 4-byte
            // entries in the free, reap, flush and resume tables and the
            // 8-byte fd + client handoff entry.
            const slots = try parent.alloc(Connection, n);
            errdefer parent.free(slots);
            @memset(slots, .{});
            const free_slots = try parent.alloc(u32, n);
            errdefer parent.free(free_slots);
            // Pop order hands out slot 0 first.
            for (free_slots, 0..) |*s, i| s.* = @intCast(n - 1 - i);
            const reap_list = try parent.alloc(u32, n);
            errdefer parent.free(reap_list);
            const flush_ring = try parent.alloc(u32, n);
            errdefer parent.free(flush_ring);
            const resume_ring = try parent.alloc(u32, n);
            errdefer parent.free(resume_ring);
            const handoff = try parent.alloc(HandoffEntry, n);
            errdefer parent.free(handoff);
            const reply_scratch = try parent.alloc(u8, protocol.MAX_PAYLOAD_LEN);
            errdefer parent.free(reply_scratch);

            var pending: std.AutoHashMapUnmanaged(u64, Pending) = .empty;
            try pending.ensureTotalCapacity(parent, crypto_pool.MAX_JOBS);
            errdefer pending.deinit(parent);

            self.* = .{
                .index = index,
                .counting = .{ .parent = parent },
                .pool = undefined,
                .reply_scratch = reply_scratch,
                .db = db,
                .links = links,
                .options = options,
                .ring = options.ring,
                .work = .{},
                .writer_loop = undefined,
                .pool_loop = undefined,
                .backup_loop = undefined,
                .ep = undefined,
                .slots = slots,
                .free_slots = free_slots,
                .free_count = n,
                .reap_list = reap_list,
                .flush_ring = flush_ring,
                .resume_ring = resume_ring,
                .handoff = handoff,
                .pending = pending,
            };
            self.pool = buffer_pool.BufferPool.init(self.allocator());
            self.ep = try born.EvPort.init(self.allocator());
            errdefer self.ep.deinit();
            self.writer_loop = try links.writer.registerLoop(&self.ep);
            self.pool_loop = try links.pool.registerLoop(&self.ep);
            self.backup_loop = try links.backup.registerLoop(&self.ep);
            self.ep.monitorRead(links.drain_fd, udata(UD_DRAIN));
            self.ep.monitorRead(links.abort_fd, udata(UD_ABORT));
        }

        /// Close what is still open and free all memory. Runs after the
        /// worker finished, or on the thread that drove it (tests): a read
        /// transaction still held is aborted here.
        pub fn deinit(self: *Self) void {
            const parent = self.counting.parent;
            self.work.wipe();
            if (self.read_txn) |*txn| txn.abort();
            for (self.slots) |*conn| {
                if (conn.open) {
                    posix.close(conn.fd);
                    conn.detach(&self.pool);
                }
            }
            self.pool.deinit();
            for (0..self.handoff_len) |i| {
                switch (self.handoff[(self.handoff_head + i) % self.handoff.len]) {
                    .unix => |u| posix.close(u.fd),
                    .tls => |conn| {
                        posix.close(conn.fd);
                        conn.destroy();
                    },
                }
            }
            self.ep.deinit();
            self.pending.deinit(parent);
            parent.free(self.handoff);
            parent.free(self.flush_ring);
            parent.free(self.resume_ring);
            parent.free(self.reap_list);
            parent.free(self.free_slots);
            parent.free(self.slots);
            parent.free(self.reply_scratch);
        }

        /// Allocator for this worker's per-connection and per-write memory.
        pub fn allocator(self: *Self) std.mem.Allocator {
            return self.counting.allocator();
        }

        /// Open connections of this worker (tests).
        pub fn activeCount(self: *const Self) usize {
            return self.active;
        }

        /// Dispatch buffered input again in the current batch (tests).
        pub fn redispatch(self: *Self, slot: u32) void {
            comptime if (!builtin.is_test) @compileError("redispatch is a test seam");
            self.processInput(slot);
        }

        /// Invoke the worker's drain handler synchronously (tests).
        pub fn drainNowForTest(self: *Self) void {
            comptime if (!builtin.is_test) @compileError("drainNowForTest is a test seam");
            self.onDrain();
        }

        /// Run end-of-batch flush/reap and the drain-finish check without
        /// `ep.wait` (tests). Returns false once the worker finished.
        pub fn testEndBatch(self: *Self) bool {
            comptime if (!builtin.is_test) @compileError("testEndBatch is a test seam");
            self.endBatch();
            if (self.draining and self.active == 0 and self.handoffEmpty()) {
                self.finish();
                return false;
            }
            return true;
        }

        /// Hand an accepted descriptor, authenticated as client index
        /// `client` with peer uid `peer_uid`, to this worker. Called by the
        /// daemon after it counted the connection in `connections`. Returns
        /// false, keeping `fd`, once the worker stopped accepting or its
        /// slots are full.
        pub fn push(self: *Self, fd: posix.fd_t, client: u32, peer_uid: u64) bool {
            {
                self.handoff_mutex.lock();
                defer self.handoff_mutex.unlock();
                if (!self.accepting.load(.monotonic)) return false;
                if (self.reserved >= self.handoff.len) return false;
                self.handoff[(self.handoff_head + self.handoff_len) % self.handoff.len] = .{
                    .unix = .{ .fd = fd, .client = client, .peer_uid = peer_uid },
                };
                self.handoff_len += 1;
                self.reserved += 1;
            }
            self.ep.wake();
            return true;
        }

        /// Reserve a slot and queue an authorized TLS connection, taking
        /// ownership of its descriptor and SSL object on success. Returns
        /// false, keeping ownership with the caller, once the worker stopped
        /// accepting or its slots are full.
        pub fn tryReserveTls(self: *Self, conn: *tls.ServerConn) bool {
            {
                self.handoff_mutex.lock();
                defer self.handoff_mutex.unlock();
                if (!self.accepting.load(.monotonic)) return false;
                if (self.reserved >= self.handoff.len) return false;
                self.handoff[(self.handoff_head + self.handoff_len) % self.handoff.len] = .{
                    .tls = conn,
                };
                self.handoff_len += 1;
                self.reserved += 1;
                _ = self.connections.fetchAdd(1, .monotonic);
            }
            self.ep.wake();
            return true;
        }

        /// Connections currently assigned to this worker, active plus queued
        /// handovers.
        pub fn reservedCount(self: *Self) u32 {
            self.handoff_mutex.lock();
            defer self.handoff_mutex.unlock();
            return self.reserved;
        }

        /// The daemon may still assign connections to this worker.
        pub fn isAccepting(self: *const Self) bool {
            return self.accepting.load(.acquire);
        }

        /// Serve until the worker finished. An event port failure is
        /// logged and recorded in `failed` (see `fail`).
        pub fn run(self: *Self) void {
            while (true) {
                const more = self.step() catch |err| return self.fail(err);
                if (!more) return;
            }
        }

        /// Stop after `err`: record the failure for the daemon, refuse new
        /// connections, close every connection and finish (which wakes the
        /// daemon, after `failed` is visible).
        pub fn fail(self: *Self, err: StepError) void {
            assert(!self.done);
            internal_log("worker {d}: {s}; closing its connections", .{
                self.index,
                @errorName(err),
            });
            self.failed.store(true, .release);
            self.closeAllNow();
            self.finish();
            assert(!self.isAccepting());
        }

        pub const StepError = @typeInfo(@typeInfo(@TypeOf(born.EvPort.wait)).@"fn".return_type.?)
            .error_union.error_set;

        /// Wait for and handle one batch of events. Returns false once the
        /// worker finished.
        pub fn step(self: *Self) StepError!bool {
            if (self.done) return false;
            var events: [BATCH_EVENTS]born.Event = undefined;
            const resume_at_start = self.resume_len;
            const timeout: ?i32 = if (resume_at_start == 0) null else 0;
            const n = try self.ep.wait(&events, timeout);
            self.batch_seq += 1;
            const batch = events[0..n];
            self.stats.batches += 1;

            for (batch) |ev| {
                if (ev.wake) continue;
                switch (@intFromPtr(ev.udata)) {
                    UD_DRAIN => self.onDrain(),
                    UD_ABORT => self.onAbort(),
                    else => {},
                }
            }
            for (batch) |ev| {
                if (!ev.wake) continue;
                self.onWake();
                break;
            }
            for (batch) |ev| {
                if (ev.wake) continue;
                const ud = @intFromPtr(ev.udata);
                if (ud < UD_SLOT_BASE) continue;
                const slot: u32 = @intCast(ud - UD_SLOT_BASE);
                const conn = &self.slots[slot];
                if (!conn.open or conn.closing) continue;
                if (ev.err) {
                    self.markClose(slot);
                    continue;
                }
                if (ev.writable) self.onWritable(slot);
                if (ev.readable or ev.eof) self.processInput(slot);
            }

            self.processResumeRing(resume_at_start);
            self.endBatch();
            if (self.draining and self.active == 0 and self.handoffEmpty()) {
                self.finish();
                return false;
            }
            return true;
        }

        fn endBatch(self: *Self) void {
            // The flush may resume a paused connection and dispatch reads,
            // so the snapshot ends after it.
            self.flushAll();
            self.endRead();
            if (self.read_txn) |*txn| assert(!txn.active);
            self.reap();
            if (self.links.writer.quiesceRequested()) {
                self.links.writer.quiesceAck(self.writer_loop);
            }
        }

        // -- Lifecycle --

        fn onDrain(self: *Self) void {
            if (self.draining) return;
            self.draining = true;
            self.ep.unmonitorRead(self.links.drain_fd);
            {
                self.handoff_mutex.lock();
                defer self.handoff_mutex.unlock();
                self.accepting.store(false, .release);
                self.dropHandoffsLocked();
            }
            for (self.slots, 0..) |*conn, i| {
                if (conn.open) self.maybeFinish(@intCast(i));
            }
        }

        fn onAbort(self: *Self) void {
            if (self.aborting) return;
            self.onDrain();
            self.aborting = true;
            self.ep.unmonitorRead(self.links.abort_fd);
            for (self.slots, 0..) |*conn, i| {
                if (conn.open) self.markClose(@intCast(i));
            }
        }

        /// Close every connection at once, outside a batch (error path).
        fn closeAllNow(self: *Self) void {
            self.draining = true;
            self.aborting = true;
            for (self.slots, 0..) |*conn, i| {
                if (conn.open) self.markClose(@intCast(i));
            }
            self.endRead();
            self.reap();
            {
                self.handoff_mutex.lock();
                defer self.handoff_mutex.unlock();
                self.accepting.store(false, .release);
                self.dropHandoffsLocked();
                assert(self.reserved == 0);
            }
        }

        /// Free queued handovers; the ring entries served no request. The
        /// caller holds `handoff_mutex`.
        fn dropHandoffsLocked(self: *Self) void {
            while (self.handoff_len > 0) {
                const entry = self.handoff[self.handoff_head];
                self.handoff_head = (self.handoff_head + 1) % self.handoff.len;
                self.handoff_len -= 1;
                switch (entry) {
                    .unix => |u| posix.close(u.fd),
                    .tls => |conn| {
                        posix.close(conn.fd);
                        conn.destroy();
                        _ = self.links.tls_connections.fetchSub(1, .monotonic);
                    },
                }
                const prev = self.connections.fetchSub(1, .monotonic);
                assert(prev > 0);
                assert(self.reserved > 0);
                self.reserved -= 1;
                _ = self.links.total_connections.fetchSub(1, .monotonic);
                _ = self.links.all_closes.fetchAdd(1, .seq_cst);
            }
        }

        fn finish(self: *Self) void {
            assert(!self.done);
            {
                self.handoff_mutex.lock();
                defer self.handoff_mutex.unlock();
                // Draining finishes only with an empty ring; a failed
                // worker emptied it in `closeAllNow`.
                assert(self.handoff_len == 0);
                assert(self.reserved == 0);
                self.accepting.store(false, .release);
            }
            if (self.read_txn) |*txn| {
                if (txn.active) txn.reset();
                txn.abort();
                self.read_txn = null;
            }
            self.links.writer.detachLoop(self.writer_loop);
            self.done = true;
            self.finished.store(true, .release);
            self.links.daemon_ep.wake();
        }

        fn handoffEmpty(self: *Self) bool {
            self.handoff_mutex.lock();
            defer self.handoff_mutex.unlock();
            return self.handoff_len == 0;
        }

        fn onWake(self: *Self) void {
            self.attachHandoffs();
            self.drainCompletions();
            self.drainWriteCompletions();
            self.drainBackupCompletions();
        }

        // -- Connections --

        fn attachHandoffs(self: *Self) void {
            var entries: [BATCH_EVENTS]HandoffEntry = undefined;
            while (true) {
                const n = self.takeHandoffs(&entries);
                if (n == 0) return;
                for (entries[0..n]) |entry| switch (entry) {
                    .unix => |u| self.attach(u.fd, u.client, u.peer_uid),
                    .tls => |conn| self.attachTls(conn),
                };
            }
        }

        fn takeHandoffs(self: *Self, out: []HandoffEntry) usize {
            self.handoff_mutex.lock();
            defer self.handoff_mutex.unlock();
            const n = @min(out.len, self.handoff_len);
            for (out[0..n]) |*entry| {
                entry.* = self.handoff[self.handoff_head];
                self.handoff_head = (self.handoff_head + 1) % self.handoff.len;
            }
            self.handoff_len -= n;
            return n;
        }

        fn attach(self: *Self, fd: posix.fd_t, client: u32, peer_uid: u64) void {
            // `connections` counts this descriptor, so a slot is free.
            assert(self.free_count > 0);
            const slot = self.free_slots[self.free_count - 1];
            self.slots[slot].attachUnix(fd, client, peer_uid);
            self.free_count -= 1;
            self.active += 1;
            self.stats.accepted += 1;
            self.ep.monitorRead(fd, udata(UD_SLOT_BASE + slot));
            // A connection that arrives while draining closes at once.
            if (self.draining) self.maybeFinish(slot);
        }

        fn attachTls(self: *Self, conn: *tls.ServerConn) void {
            assert(self.free_count > 0);
            const client = conn.client orelse {
                // Authorization always sets the client before handover.
                posix.close(conn.fd);
                conn.destroy();
                _ = self.links.tls_connections.fetchSub(1, .monotonic);
                _ = self.links.total_connections.fetchSub(1, .monotonic);
                self.reservedSub();
                _ = self.connections.fetchSub(1, .monotonic);
                _ = self.links.all_closes.fetchAdd(1, .seq_cst);
                return;
            };
            const slot = self.free_slots[self.free_count - 1];
            self.slots[slot].attachTls(conn, client);
            self.free_count -= 1;
            self.active += 1;
            self.stats.accepted += 1;
            self.stats.tls_accepted += 1;
            self.ep.monitorRead(conn.fd, udata(UD_SLOT_BASE + slot));
            if (self.draining) {
                // A connection handed over during drain served no request;
                // close it without an SSL read or shutdown.
                self.markClose(slot);
                return;
            }
            // The client may already have sent its first request behind its
            // Finished message: drive SSL_read once before waiting.
            self.processInput(slot);
        }

        fn reservedSub(self: *Self) void {
            self.handoff_mutex.lock();
            defer self.handoff_mutex.unlock();
            assert(self.reserved > 0);
            self.reserved -= 1;
        }

        /// One assigned connection is gone: release its counters and, if any
        /// listener is paused for lack of descriptors, wake the daemon.
        fn releaseConnection(self: *Self, was_tls: bool) void {
            const prev = self.connections.fetchSub(1, .monotonic);
            assert(prev > 0);
            self.reservedSub();
            _ = self.links.total_connections.fetchSub(1, .monotonic);
            if (was_tls) _ = self.links.tls_connections.fetchSub(1, .monotonic);
            // Seq_cst store-load pair with a listener pause: either the
            // paused listener sees this close or this load sees the pause.
            _ = self.links.all_closes.fetchAdd(1, .seq_cst);
            if (self.links.paused_listeners.load(.seq_cst) != 0) {
                self.links.daemon_ep.wake();
            }
        }

        fn markClose(self: *Self, slot: u32) void {
            const conn = &self.slots[slot];
            if (conn.closing) return;
            conn.closing = true;
            assert(self.reap_count < self.reap_list.len);
            self.reap_list[self.reap_count] = slot;
            self.reap_count += 1;
        }

        fn reap(self: *Self) void {
            // The flush ring is empty (reap runs after `flushAll`, or outside
            // a batch), so no entry can name a slot freed here, and
            // `detach` clearing `flush_queued` cannot admit a duplicate.
            assert(self.flush_len == 0);
            for (self.reap_list[0..self.reap_count]) |slot| {
                const conn = &self.slots[slot];
                const fd = conn.fd;
                const was_tls = conn.tls != null;
                if (conn.tls) |tc| self.stats.tls_sent_records += tc.sent_records;
                self.ep.purgeFd(fd);
                conn.detach(&self.pool);
                posix.close(fd);
                self.free_slots[self.free_count] = slot;
                self.free_count += 1;
                self.active -= 1;
                self.releaseConnection(was_tls);
            }
            self.reap_count = 0;
        }

        /// Close a connection that has nothing left to send once it is done:
        /// the peer closed its side, the sent-record bound was reached, or
        /// the worker is draining. TLS connections finish with one
        /// non-blocking close_notify attempt; Unix connections close at once.
        fn maybeFinish(self: *Self, slot: u32) void {
            const conn = &self.slots[slot];
            if (!conn.open or conn.closing) return;
            const wants_close = self.draining or conn.peer_eof or conn.tls_draining;
            if (!wants_close or !conn.idle()) return;
            if (conn.tls != null) {
                self.beginTlsShutdown(slot);
                return;
            }
            self.markClose(slot);
        }

        fn beginTlsShutdown(self: *Self, slot: u32) void {
            const conn = &self.slots[slot];
            if (conn.tls == null) return;
            conn.tls_shutdown_pending = true;
            self.retryTlsShutdown(slot);
        }

        fn retryTlsShutdown(self: *Self, slot: u32) void {
            const conn = &self.slots[slot];
            const tc = conn.tls orelse return;
            if (!conn.tls_shutdown_pending) return;
            const result = tc.shutdown() catch |err| {
                if (err == error.ShutdownFailed) {
                    self.stats.tls_shutdown_failures += 1;
                    self.logTlsFailure(slot, "shutdown");
                }
                conn.tls_shutdown_pending = false;
                self.markClose(slot);
                return;
            };
            switch (result) {
                .done => {
                    conn.tls_shutdown_pending = false;
                    self.markClose(slot);
                },
                .want_write => self.armTlsWrite(slot),
            }
        }

        fn logTlsFailure(self: *Self, slot: u32, what: []const u8) void {
            const tc = self.slots[slot].tls orelse return;
            if (tc.last_failure) |f| {
                log.warn("tls slot {d}: {s} failed class={d} errno={s} reason={s}", .{
                    slot,
                    what,
                    f.class,
                    @tagName(f.errno),
                    tc.failureReason(),
                });
            } else {
                log.warn("tls slot {d}: {s} failed", .{ slot, what });
            }
        }

        /// Parse and dispatch buffered frames, then read more, until the
        /// socket is drained, the peer closed, backpressure stops parsing,
        /// or a read must wait for the connection's writes in flight. The
        /// replies are flushed at the end of the batch.
        fn queueResume(self: *Self, slot: u32) void {
            const conn = &self.slots[slot];
            if (conn.resume_queued) return;
            conn.resume_queued = true;
            // Each slot is queued at most once at a time.
            assert(self.resume_len < self.resume_ring.len);
            self.resume_ring[(self.resume_head + self.resume_len) % self.resume_ring.len] = slot;
            self.resume_len += 1;
        }

        /// Run every slot waiting at the start of this pass once. A slot
        /// that uses its budget again waits for the next step.
        fn processResumeRing(self: *Self, count_at_start: usize) void {
            var count = count_at_start;
            while (count > 0) : (count -= 1) {
                const slot = self.resume_ring[self.resume_head];
                self.resume_head = (self.resume_head + 1) % self.resume_ring.len;
                self.resume_len -= 1;
                const conn = &self.slots[slot];
                conn.resume_queued = false;
                if (!conn.open or conn.closing) continue;
                self.processInput(slot);
            }
        }

        fn processInput(self: *Self, slot: u32) void {
            const conn = &self.slots[slot];
            if (conn.closing or conn.paused or conn.waiting) return;
            // Unix connections stop parsing on drain and mark dirty so
            // flushAll flushes remaining replies and runs maybeFinish. TLS
            // answers complete frames already buffered, then stops reading.
            if (self.draining and conn.tls == null) {
                self.markDirty(slot);
                return;
            }
            if (conn.budget_seq != self.batch_seq) {
                conn.budget_seq = self.batch_seq;
                conn.dispatched = 0;
            }
            defer self.markDirty(slot);
            while (true) {
                var pos: usize = 0;
                while (true) {
                    if (conn.waiting) {
                        conn.discardInput(&self.pool, pos);
                        return;
                    }
                    if (!conn.canDispatch()) {
                        // The write buffer is full: write now to make room.
                        self.flushConn(slot);
                        if (conn.closing) return;
                        if (!conn.canDispatch()) {
                            conn.paused = true;
                            conn.discardInput(&self.pool, pos);
                            return;
                        }
                    }
                    if (conn.dispatched == DISPATCH_BUDGET) {
                        conn.discardInput(&self.pool, pos);
                        if (!conn.closing and !conn.paused and !conn.waiting) {
                            self.queueResume(slot);
                        }
                        return;
                    }
                    const frame = protocol.parseFrame(conn.input()[pos..]) catch |err| {
                        log.warn("closing connection: {s}", .{@errorName(err)});
                        self.markClose(slot);
                        return;
                    } orelse break;
                    const password_request =
                        frame.tag == .set_password or frame.tag == .verify_password;
                    if (conn.staged_writes > 0 or
                        (conn.writes > 0 and !isWrite(frame.tag)) or
                        (password_request and conn.crypto_jobs >= CRYPTO_JOBS_PER_CONNECTION_MAX))
                    {
                        // A deferred completion resumes parsing and re-evaluates this rule.
                        conn.waiting = true;
                        conn.discardInput(&self.pool, pos);
                        return;
                    }
                    self.dispatch(slot, frame) catch |err| {
                        if (err == error.OutOfMemory) {
                            log.warn("closing connection: {s}", .{@errorName(err)});
                        } else {
                            log.err("closing connection: {s}", .{@errorName(err)});
                        }
                        self.markClose(slot);
                        return;
                    };
                    pos += frame.consumed;
                    conn.dispatched += 1;
                    if (frame.tag == .audit_query) {
                        // Audit queries get one slot per connection and batch;
                        // the next batch resumes the rest of the pipeline.
                        conn.dispatched = DISPATCH_BUDGET;
                    }
                }
                conn.discardInput(&self.pool, pos);
                const tls_parse_only = if (conn.tls) |tc|
                    tc.draining or tc.state == .draining
                else
                    false;
                if (conn.peer_eof or self.draining or tls_parse_only) break;
                if (conn.tls_read_want_write) break;
                const r = conn.fill(&self.pool) catch |err| {
                    if (err == error.PeerKeyUpdate) {
                        self.stats.tls_key_update_failures += 1;
                        self.logTlsFailure(slot, "peer KeyUpdate");
                    } else if (err == error.TlsReadFailed) {
                        self.stats.tls_eof_errors += 1;
                        self.logTlsFailure(slot, "read");
                    } else if (err == error.OutOfMemory) {
                        log.warn("closing connection: {s}", .{@errorName(err)});
                    }
                    self.markClose(slot);
                    return;
                };
                switch (r) {
                    .progress => continue,
                    .again => break,
                    .want_write => {
                        conn.tls_read_want_write = true;
                        self.armTlsWrite(slot);
                        break;
                    },
                    .eof => {
                        conn.peer_eof = true;
                        break;
                    },
                }
            }
        }

        fn markDirty(self: *Self, slot: u32) void {
            const conn = &self.slots[slot];
            if (conn.flush_queued) return;
            conn.flush_queued = true;
            // Each slot is queued at most once at a time.
            assert(self.flush_len < self.flush_ring.len);
            self.flush_ring[(self.flush_head + self.flush_len) % self.flush_ring.len] = slot;
            self.flush_len += 1;
        }

        /// Write every connection that queued replies in this batch once.
        /// A connection paused while deferred replies held its space
        /// resumes parsing when the space is back.
        fn flushAll(self: *Self) void {
            while (self.flush_len > 0) {
                const slot = self.flush_ring[self.flush_head];
                self.flush_head = (self.flush_head + 1) % self.flush_ring.len;
                self.flush_len -= 1;
                const conn = &self.slots[slot];
                conn.flush_queued = false;
                if (!conn.open or conn.closing) continue;
                self.flushConn(slot);
                if (conn.closing) continue;
                if (conn.paused and conn.canDispatch()) {
                    conn.paused = false;
                    // Marks the slot dirty again (or queues new replies);
                    // the next pass flushes it and runs maybeFinish.
                    self.processInput(slot);
                    continue;
                }
                self.maybeFinish(slot);
            }
        }

        /// Write what is queued; arm write interest only after EAGAIN and
        /// drop it once the buffer is empty.
        fn flushConn(self: *Self, slot: u32) void {
            const conn = &self.slots[slot];
            if (conn.closing) return;
            if (conn.tls != null) {
                self.flushTlsConn(slot);
                return;
            }
            const r = conn.flush(&self.pool) catch {
                self.markClose(slot);
                return;
            };
            switch (r) {
                .done => if (conn.write_armed) {
                    self.ep.cancelWrite(conn.fd);
                    conn.write_armed = false;
                },
                .again => {
                    self.ep.wantWrite(conn.fd, udata(UD_SLOT_BASE + slot));
                    conn.write_armed = true;
                },
            }
        }

        fn armTlsWrite(self: *Self, slot: u32) void {
            const conn = &self.slots[slot];
            if (conn.write_armed) return;
            self.ep.wantWrite(conn.fd, udata(UD_SLOT_BASE + slot));
            conn.write_armed = true;
        }

        fn cancelTlsWrite(self: *Self, slot: u32) void {
            const conn = &self.slots[slot];
            if (!conn.write_armed) return;
            self.ep.cancelWrite(conn.fd);
            conn.write_armed = false;
        }

        fn releaseTlsChunk(self: *Self, conn: *Connection) void {
            if (conn.tls_chunk.len == 0) return;
            const chunk = conn.tls_chunk;
            if (conn.sensitive) std.crypto.secureZero(u8, chunk);
            self.pool.release(chunk);
            conn.tls_chunk = &.{};
        }

        fn noteTlsDraining(self: *Self, slot: u32) void {
            const conn = &self.slots[slot];
            if (conn.tls_draining) return;
            conn.tls_draining = true;
            self.stats.tls_drained += 1;
        }

        fn tlsWriteFailed(self: *Self, slot: u32, err: anyerror) void {
            if (err == error.PeerKeyUpdate) {
                self.stats.tls_key_update_failures += 1;
                self.logTlsFailure(slot, "peer KeyUpdate");
            } else if (err == error.WriteFailed) {
                self.logTlsFailure(slot, "write");
            }
            self.markClose(slot);
        }

        /// Flush a TLS connection through one stable 16 KiB pooled chunk.
        /// The logical write buffer may grow or compact while the chunk is
        /// pending; the chunk pointer and length never move during a retry.
        fn flushTlsConn(self: *Self, slot: u32) void {
            const conn = &self.slots[slot];
            const tc = conn.tls orelse return;
            if (conn.closing) return;
            if (conn.tls_shutdown_pending) {
                self.retryTlsShutdown(slot);
                return;
            }
            while (true) {
                if (tc.flushing) {
                    std.debug.assert(conn.tls_chunk.len == tls.CHUNK_SIZE);
                    const retry = tc.retry(conn.tls_chunk) catch |err| {
                        self.releaseTlsChunk(conn);
                        self.tlsWriteFailed(slot, err);
                        return;
                    };
                    if (retry.draining) self.noteTlsDraining(slot);
                    if (retry.pending) {
                        self.armTlsWrite(slot);
                        return;
                    }
                    self.releaseTlsChunk(conn);
                    conn.releaseWriteIfEmpty(&self.pool);
                }
                if (conn.pending() == 0) break;
                if (conn.tls_chunk.len == 0) {
                    const class = buffer_pool.classFor(tls.CHUNK_SIZE);
                    conn.tls_chunk = self.pool.acquire(class) catch {
                        log.warn("closing connection: OutOfMemory", .{});
                        self.markClose(slot);
                        return;
                    };
                }
                const data = conn.write_buf[conn.write_start..conn.write_end];
                const wr = tc.write(conn.tls_chunk, data) catch |err| {
                    self.releaseTlsChunk(conn);
                    self.tlsWriteFailed(slot, err);
                    return;
                };
                if (wr.accepted > 0) {
                    conn.write_start += wr.accepted;
                    if (conn.write_start == conn.write_end) {
                        conn.write_start = 0;
                        conn.write_end = 0;
                    }
                }
                if (wr.draining) self.noteTlsDraining(slot);
                if (wr.pending) {
                    self.armTlsWrite(slot);
                    return;
                }
                self.releaseTlsChunk(conn);
                if (wr.accepted == 0) break;
            }
            conn.releaseWriteIfEmpty(&self.pool);
            if (!conn.tls_read_want_write and !conn.tls_shutdown_pending) {
                self.cancelTlsWrite(slot);
            }
            self.maybeFinish(slot);
        }

        /// Flush, then resume parsing a connection paused by backpressure
        /// once a request can be dispatched again.
        fn onWritable(self: *Self, slot: u32) void {
            const conn = &self.slots[slot];
            if (conn.tls != null) {
                conn.write_armed = false; // one-shot interest consumed
                if (conn.tls_read_want_write) {
                    conn.tls_read_want_write = false;
                    self.processInput(slot);
                    if (conn.closing) return;
                }
                self.flushConn(slot);
                if (conn.closing) return;
                if (conn.paused and conn.canDispatch()) {
                    conn.paused = false;
                    self.processInput(slot);
                    if (conn.closing) return;
                }
                if (!conn.tls_read_want_write and !conn.tls_shutdown_pending and
                    conn.tls_chunk.len == 0 and conn.pending() == 0)
                {
                    self.cancelTlsWrite(slot);
                }
                self.markDirty(slot);
                return;
            }
            self.flushConn(slot);
            if (conn.closing) return;
            if (conn.paused and conn.canDispatch()) {
                conn.paused = false;
                self.processInput(slot);
            }
            self.markDirty(slot);
        }

        // -- Read transaction --

        /// The batch's read transaction, renewed on first use.
        fn beginRead(self: *Self) Backend.Error!*Backend.ReadTxn {
            if (self.read_txn) |*txn| {
                if (!txn.active) try txn.renew();
                return txn;
            }
            self.read_txn = try self.db.readTxn();
            return &self.read_txn.?;
        }

        /// The batch's read transaction for a read request, or null once the
        /// request was answered with the failure.
        fn readTxnOrReply(self: *Self, slot: u32, rid: u32, tag: Tag) !?*Backend.ReadTxn {
            return self.beginRead() catch |err| {
                try self.queueReadError(slot, rid, tag, err);
                return null;
            };
        }

        /// End the batch's snapshot; nothing read through it may be used
        /// after.
        fn endRead(self: *Self) void {
            if (self.read_txn) |*txn| {
                if (txn.active) txn.reset();
            }
        }

        // -- Responses --

        const QueueFailure = error{ NoSpace, OutOfMemory };

        fn closeAfterQueueFailure(self: *Self, slot: u32, err: QueueFailure) void {
            if (err == error.OutOfMemory) {
                log.warn("closing connection: {s}", .{@errorName(err)});
            } else {
                log.err("closing connection: {s}", .{@errorName(err)});
            }
            self.markClose(slot);
        }

        fn queue(
            self: *Self,
            slot: u32,
            request_id: u32,
            tag: Tag,
            payload: []const u8,
        ) QueueFailure!void {
            const conn = &self.slots[slot];
            conn.queueFrame(&self.pool, request_id, tag, payload) catch |err| switch (err) {
                error.PayloadTooLarge => {
                    return self.queueInternal(slot, request_id, tagName(tag), "ResponseTooLarge");
                },
                error.NoSpace => return error.NoSpace,
                error.OutOfMemory => return error.OutOfMemory,
            };
            self.markDirty(slot);
        }

        /// An encoder over the worker's scratch buffer for one reply.
        fn replyEncoder(self: *Self, slot: u32) FixedEncoder {
            assert(slot < self.slots.len);
            assert(!self.reply_encoder_outstanding);
            self.reply_encoder_outstanding = true;
            return .init(self.reply_scratch);
        }

        /// Abandon the reply being encoded.
        fn discardReply(self: *Self) void {
            assert(self.reply_encoder_outstanding);
            self.reply_encoder_outstanding = false;
        }

        /// Queue the reply written through `replyEncoder`.
        fn commitReply(
            self: *Self,
            slot: u32,
            request_id: u32,
            tag: Tag,
            enc: *const FixedEncoder,
        ) QueueFailure!void {
            assert(self.reply_encoder_outstanding);
            self.reply_encoder_outstanding = false;
            try self.queue(slot, request_id, tag, enc.written());
        }

        /// Log an internal error with its request context, then answer
        /// `internal` with `detail` (an error name, never request data).
        fn queueInternal(
            self: *Self,
            slot: u32,
            request_id: u32,
            context: []const u8,
            detail: []const u8,
        ) QueueFailure!void {
            self.stats.internal_replies += 1;
            const fmt = "internal error: {s} worker={d} slot={d} generation={d} " ++
                "request_id={d}: {s}";
            internal_log(fmt, .{
                context,
                self.index,
                slot,
                self.slots[slot].generation,
                request_id,
                detail,
            });
            try self.queueError(slot, request_id, .internal, detail);
        }

        /// Answer a failed read: limits map to their codes, a resize
        /// back-off is retryable `busy`, credential damage is logged with
        /// its record metadata and answered internal immediately, everything
        /// else is internal (logged).
        fn queueReadError(self: *Self, slot: u32, rid: u32, tag: Tag, read_err: anytype) !void {
            const err: ReadError = read_err;
            return switch (err) {
                error.KeyTooLong => self.queueError(slot, rid, .key_too_long, "KeyTooLong"),
                error.Resizing => self.queueError(slot, rid, .busy, "Resizing"),
                error.TraversalLimit => {
                    return self.queueError(slot, rid, .invalid_request, "TraversalLimit");
                },
                error.CredentialDamaged => {
                    const damage = credential_store_mod.lastDamage();
                    self.stats.internal_replies += 1;
                    const decision = self.damage_log.allow(
                        credential_store_mod.monotonicNowNs(),
                    );
                    if (decision.suppressed_previous > 0) {
                        internal_log(
                            "suppressed {d} credential damage error lines",
                            .{decision.suppressed_previous},
                        );
                    }
                    if (decision.log_line) {
                        internal_log(
                            "internal error: {s} worker={d} slot={d} generation={d} " ++
                                "request_id={d}: CredentialDamaged namespace=credentials " ++
                                "identity={s} type={s} key_id={d} version={d} reason={s}",
                            .{
                                tagName(tag),
                                self.index,
                                slot,
                                self.slots[slot].generation,
                                rid,
                                damage.identity(),
                                damage.type_name,
                                damage.key_id,
                                damage.version,
                                damage.reason,
                            },
                        );
                    }
                    try self.queueError(slot, rid, .internal, "CredentialDamaged");
                },
                else => |e| self.queueInternal(slot, rid, tagName(tag), @errorName(e)),
            };
        }

        /// Reply for a write: at once (busy, or a failure before queueing)
        /// or from its completion.
        fn queueWriteFailure(self: *Self, slot: u32, rid: u32, tag: Tag, f: Failure) !void {
            const code = opErrorCode(f.err);
            if (code == .internal) {
                // The writer already logged the one credential damage line
                // with the record fields and route context.
                if (f.credential_damage != null) {
                    self.stats.internal_replies += 1;
                    return self.queueError(slot, rid, .internal, "CredentialDamaged");
                }
                return self.queueInternal(slot, rid, tagName(tag), f.detail);
            }
            try self.queueError(slot, rid, code, f.detail);
        }

        /// Answer a create with the assigned id as a `str` payload.
        fn queueCreatedId(self: *Self, r: writer_mod.Route, id: []const u8) !void {
            assert(id.len <= validate.MAX_ID_LEN);
            var buf: [2 + validate.MAX_ID_LEN]u8 = undefined;
            std.mem.writeInt(u16, buf[0..2], @intCast(id.len), .little);
            @memcpy(buf[2..][0..id.len], id);
            try self.queue(r.slot, r.request_id, .ok, buf[0 .. 2 + id.len]);
        }

        /// Answer an accepted expunge with its 32-char lowercase hex receipt id.
        fn queueExpungeReceipt(self: *Self, r: writer_mod.Route, receipt: [16]u8) !void {
            const hex_digits = "0123456789abcdef";
            var hex: [32]u8 = undefined;
            for (receipt, 0..) |byte, i| {
                hex[2 * i] = hex_digits[byte >> 4];
                hex[2 * i + 1] = hex_digits[byte & 0x0f];
            }
            var buf: [2 + 32]u8 = undefined;
            std.mem.writeInt(u16, buf[0..2], 32, .little);
            @memcpy(buf[2..], &hex);
            try self.queue(r.slot, r.request_id, .ok, &buf);
        }

        /// Answer a TOTP installation with the secret as a `str` payload.
        fn queueTotpSecret(self: *Self, r: writer_mod.Route, secret: []const u8) !void {
            assert(secret.len == crypto.TOTP_SECRET_LEN);
            var buf: [2 + crypto.TOTP_SECRET_LEN]u8 = undefined;
            defer crypto.secureZero(&buf);
            std.mem.writeInt(u16, buf[0..2], crypto.TOTP_SECRET_LEN, .little);
            @memcpy(buf[2..][0..secret.len], secret);
            try self.queue(r.slot, r.request_id, .ok, &buf);
            self.slots[r.slot].sensitive = true;
        }

        /// Queue an error response without allocating.
        fn queueError(
            self: *Self,
            slot: u32,
            request_id: u32,
            code: ErrorCode,
            msg: []const u8,
        ) QueueFailure!void {
            comptime {
                std.debug.assert(3 + 128 <= protocol.MAX_PAYLOAD_LEN);
            }
            var buf: [3 + 128]u8 = undefined;
            const m = msg[0..@min(msg.len, 128)];
            buf[0] = @intFromEnum(code);
            std.mem.writeInt(u16, buf[1..3], @intCast(m.len), .little);
            @memcpy(buf[3..][0..m.len], m);
            const frame = buf[0 .. 3 + m.len];
            self.slots[slot].queueFrame(
                &self.pool,
                request_id,
                .err,
                frame,
            ) catch |err| switch (err) {
                error.PayloadTooLarge => unreachable,
                error.NoSpace => return error.NoSpace,
                error.OutOfMemory => return error.OutOfMemory,
            };
            self.markDirty(slot);
        }

        /// Answer a request that failed decoding or validation.
        fn reject(self: *Self, slot: u32, request_id: u32, err: anytype) !void {
            try self.queueError(slot, request_id, .invalid_request, @errorName(err));
        }

        const SubmitFailure = error{ OutOfMemory, WriterQueueFull, WriterStopped };

        /// Create and submit a write op; on success the writer owns it.
        fn createAndSubmit(
            self: *Self,
            slot: u32,
            rid: u32,
            fields: WriteFields,
        ) SubmitFailure!void {
            const conn = &self.slots[slot];
            assert(conn.client < self.options.client_names.len);
            const name = self.options.client_names[conn.client];
            assert(name.len > 0 and name.len <= writer_mod.CLIENT_NAME_MAX);
            assert(std.unicode.utf8ValidateSlice(name));
            assert(std.mem.indexOfScalar(u8, name, 0) == null);
            var context: writer_mod.ClientContext = undefined;
            context.setName(name);
            if (conn.is_tls) {
                context.setTls(conn.peer_bytes[0..conn.peer_len]);
            } else {
                context.setUnix(conn.peer_uid);
            }
            const route = writer_mod.Route{
                .loop = self.writer_loop,
                .slot = slot,
                .generation = conn.generation,
                .request_id = rid,
                .context = context,
            };
            const op = writer_mod.Op.create(self.allocator(), route, fields) catch
                return error.OutOfMemory;
            self.links.writer.submit(op) catch |err| {
                op.destroy(self.allocator());
                return switch (err) {
                    error.Busy => error.WriterQueueFull,
                    error.Stopped => error.WriterStopped,
                };
            };
        }

        /// Answer a write that could not be queued.
        fn answerSubmitFailure(
            self: *Self,
            slot: u32,
            rid: u32,
            tag: Tag,
            err: SubmitFailure,
        ) !void {
            switch (err) {
                error.OutOfMemory => return self.queueWriteFailure(slot, rid, tag, .{
                    .err = error.Storage,
                    .detail = "OutOfMemory",
                }),
                error.WriterQueueFull => return self.queueError(
                    slot,
                    rid,
                    .busy,
                    "WriterQueueFull",
                ),
                error.WriterStopped => return self.queueWriteFailure(slot, rid, tag, .{
                    .err = error.Storage,
                    .detail = "WriterStopped",
                }),
            }
        }

        /// Hand a write to the writer thread. Queued: reserve its reply
        /// space and count it for read-your-writes. Otherwise answer now.
        fn submitWrite(self: *Self, slot: u32, rid: u32, tag: Tag, fields: WriteFields) !void {
            self.createAndSubmit(slot, rid, fields) catch |err|
                return self.answerSubmitFailure(slot, rid, tag, err);
            const conn = &self.slots[slot];
            conn.beginDeferred();
            conn.writes += 1;
            assert(conn.writes <= conn.deferred);
        }

        /// Submit a write into the reply reservation its crypto stage kept.
        /// On failure the reservation is released and the caller answers.
        fn submitWriteReserved(
            self: *Self,
            slot: u32,
            rid: u32,
            fields: WriteFields,
        ) SubmitFailure!void {
            self.createAndSubmit(slot, rid, fields) catch |err| {
                self.slots[slot].endDeferred();
                return err;
            };
            const conn = &self.slots[slot];
            conn.writes += 1;
            assert(conn.writes <= conn.deferred);
        }

        /// Pop and answer every finished write. The read transaction is
        /// reset before each pop, so a read resumed by a completion renews
        /// it after that write committed.
        fn drainWriteCompletions(self: *Self) void {
            var ops: [POP_BATCH]*writer_mod.Op = undefined;
            while (true) {
                self.endRead();
                const n = self.links.writer.popCompletions(self.writer_loop, &ops);
                if (n == 0) break;
                for (ops[0..n]) |op| {
                    self.deliverWrite(op);
                    op.destroy(self.allocator());
                }
            }
        }

        /// Queue the reply of a finished write if its connection is still
        /// the one that asked, and resume a read that waited for it.
        fn deliverWrite(self: *Self, op: *const writer_mod.Op) void {
            const r = op.route;
            assert(r.loop == self.writer_loop);
            const conn = &self.slots[r.slot];
            if (!conn.open or conn.closing or conn.generation != r.generation) {
                self.stats.completions_dropped += 1;
                return;
            }
            assert(conn.writes > 0);
            conn.endDeferred();
            conn.writes -= 1;
            const tag = writeTag(op.kind());
            const queued = if (op.kind() == .upgrade_scram)
                // The password already verified; the upgrade is best-effort.
                self.queue(r.slot, r.request_id, .bool_result, &[_]u8{1})
            else switch (op.result) {
                .ok => switch (op.fields) {
                    // Creates answer with the assigned id so generated ids
                    // reach the caller.
                    .create_identity => |i| self.queueCreatedId(r, i.id),
                    .create_group => |g| self.queueCreatedId(r, g.id),
                    .set_totp => |*f| self.queueTotpSecret(r, f.secret),
                    .audit_expunge => |*f| self.queueExpungeReceipt(r, f.job.?.receipt_id),
                    else => self.queue(r.slot, r.request_id, .ok, ""),
                },
                .verified => |v| self.queue(
                    r.slot,
                    r.request_id,
                    .bool_result,
                    &[_]u8{@intFromBool(v)},
                ),
                .failed => |f| self.queueWriteFailure(r.slot, r.request_id, tag, f),
            };
            queued catch |err| {
                if (err == error.OutOfMemory) {
                    log.warn("closing connection: {s}", .{@errorName(err)});
                } else {
                    // The reservation guarantees logical space; anything else
                    // is a bug in the accounting.
                    log.err("no reply space for a write completion on slot {d}", .{r.slot});
                }
                self.markClose(r.slot);
                return;
            };
            if (conn.waiting) {
                conn.waiting = false;
                self.processInput(r.slot);
            }
        }

        // -- Dispatch --

        fn dispatch(self: *Self, slot: u32, frame: protocol.ParsedFrame) !void {
            const rid = frame.request_id;
            const p = frame.payload;
            self.stats.requests += 1;
            const read = isRead(frame.tag);
            const allocations_before = self.counting.count;
            defer if (read) {
                self.stats.reads += 1;
                self.stats.read_allocations += self.counting.count - allocations_before;
            };
            if (builtin.is_test and @intFromEnum(frame.tag) == TEST_DEFERRED_TAG) {
                return self.handleTestDeferred(slot, rid, p);
            }
            switch (frame.tag) {
                .create_identity => try self.handleCreateIdentity(slot, rid, p),
                .get_identity => try self.handleGetIdentity(slot, rid, p),
                .delete_identity => try self.handleDeleteIdentity(slot, rid, p),
                .lookup_by_email => try self.handleLookupByEmail(slot, rid, p),
                .lookup_by_handle => try self.handleLookupByHandle(slot, rid, p),
                .set_handle => try self.handleSetHandle(slot, rid, p),
                .create_group => try self.handleCreateGroup(slot, rid, p),
                .get_group => try self.handleGetGroup(slot, rid, p),
                .delete_group => try self.handleDeleteGroup(slot, rid, p),
                .lookup_by_name => try self.handleLookupByName(slot, rid, p),
                .add_edge => try self.handleAddEdge(slot, rid, p),
                .remove_edge => try self.handleRemoveEdge(slot, rid, p),
                .has_edge => try self.handleHasEdge(slot, rid, p),
                .get_edge => try self.handleGetEdge(slot, rid, p),
                .has_path => try self.handleHasPath(slot, rid, p),
                .reachable => try self.handleReachable(slot, rid, p),
                .set_password => try self.handleSetPassword(slot, rid, p),
                .verify_password => try self.handleVerifyPassword(slot, rid, p),
                .set_totp => try self.handleSetTotp(slot, rid, p),
                .verify_totp => try self.handleVerifyTotp(slot, rid, p),
                .remove_credential => try self.handleRemoveCredential(slot, rid, p),
                .get_scram_credential => try self.handleGetScramCredential(slot, rid, p),
                .audit_query => try self.handleAuditQuery(slot, rid, p),
                .audit_expunge => try self.handleAuditExpunge(slot, rid, p),
                .backup => try self.handleBackup(slot, rid, p),
                else => try self.queueError(slot, rid, .invalid_request, "UnknownTag"),
            }
        }

        // -- Identity handlers --

        fn handleCreateIdentity(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            var dec = protocol.FieldDecoder.init(payload);
            const fields = decodeCreateIdentity(&dec) catch |err|
                return self.reject(slot, rid, err);
            validate.displayName(fields.display_name) catch |err|
                return self.reject(slot, rid, err);
            if (fields.email) |email| {
                validate.email(email) catch |err| return self.reject(slot, rid, err);
            }
            const IdentityType = identity_store_mod.IdentityType;
            const identity_type = std.meta.intToEnum(IdentityType, fields.identity_type) catch
                return self.reject(slot, rid, error.InvalidIdentityType);
            const IdentityStatus = identity_store_mod.IdentityStatus;
            const status = std.meta.intToEnum(IdentityStatus, fields.status) catch
                return self.reject(slot, rid, error.InvalidStatus);

            // Users and bots get a generated opaque id (empty or the bare
            // type prefix); other types keep caller-chosen ids, which must
            // carry the type's own registered prefix so no caller can name
            // an id in a generated namespace.
            var id_buf: [64]u8 = undefined;
            const id = switch (identity_type) {
                .user, .bot => generatedId(&id_buf, typePrefix(identity_type), fields.id) catch
                    return self.reject(slot, rid, error.IdNotAssignable),
                .service_account => blk: {
                    validate.id(fields.id) catch |err| return self.reject(slot, rid, err);
                    if (!chosenId(fields.id, typePrefix(identity_type)))
                        return self.reject(slot, rid, error.IdNotAssignable);
                    break :blk fields.id;
                },
            };

            var hbuf: [validate.MAX_HANDLE_LEN]u8 = undefined;
            const handle: ?[]const u8 = if (fields.handle) |raw| blk: {
                switch (identity_type) {
                    .user, .bot => {},
                    else => return self.reject(slot, rid, error.HandleNotAllowed),
                }
                break :blk validate.normalizeHandle(&hbuf, raw) catch |err|
                    return self.reject(slot, rid, err);
            } else null;

            try self.submitWrite(slot, rid, .create_identity, .{ .create_identity = .{
                .id = id,
                .display_name = fields.display_name,
                .email = fields.email,
                .handle = handle,
                .identity_type = identity_type,
                .status = status,
                .created_at = fields.created_at,
                .updated_at = fields.updated_at,
                .attributes = &.{},
            } });
        }

        fn handleGetIdentity(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            const id = decodeId(payload) catch |err| return self.reject(slot, rid, err);
            const txn = try self.readTxnOrReply(slot, rid, .get_identity) orelse return;
            const view = IdentityStore.lookupIn(txn, id) catch |err|
                return self.queueReadError(slot, rid, .get_identity, err);
            const found = view orelse
                return self.queueError(slot, rid, .not_found, "identity not found");
            var enc = self.replyEncoder(slot);
            encodeIdentity(&enc, id, &found) catch {
                self.discardReply();
                return self.queueInternal(slot, rid, "get_identity", "ResponseTooLarge");
            };
            try self.commitReply(slot, rid, .identity_result, &enc);
        }

        fn handleDeleteIdentity(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            const id = decodeId(payload) catch |err| return self.reject(slot, rid, err);
            try self.submitWrite(slot, rid, .delete_identity, .{ .delete_identity = id });
        }

        /// Resolve a unique index row to a live identity. A row whose
        /// record is missing or deleted is stale and answers not_found.
        fn liveIndexOwner(
            self: *Self,
            slot: u32,
            rid: u32,
            txn: *Backend.ReadTxn,
            tag: Tag,
            owner: []const u8,
            context: []const u8,
            not_found_msg: []const u8,
        ) !bool {
            const view = IdentityStore.lookupIn(txn, owner) catch |err| {
                try self.queueReadError(slot, rid, tag, err);
                return false;
            };
            const found = view orelse {
                internal_log("{s}: index row names missing identity {s}", .{ context, owner });
                try self.queueError(slot, rid, .not_found, not_found_msg);
                return false;
            };
            if (found.status == .deleted) {
                try self.queueError(slot, rid, .not_found, not_found_msg);
                return false;
            }
            return true;
        }

        fn handleLookupByEmail(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            var dec = protocol.FieldDecoder.init(payload);
            const email = decodeOne(&dec) catch |err| return self.reject(slot, rid, err);
            validate.email(email) catch |err| return self.reject(slot, rid, err);
            const txn = try self.readTxnOrReply(slot, rid, .lookup_by_email) orelse return;
            const id = IdentityStore.lookupByEmailIn(txn, email) catch |err|
                return self.queueReadError(slot, rid, .lookup_by_email, err);

            const found = id orelse
                return self.queueError(slot, rid, .not_found, "email not found");
            if (!try self.liveIndexOwner(
                slot,
                rid,
                txn,
                .lookup_by_email,
                found,
                "lookup_by_email",
                "email not found",
            )) return;
            try self.queueIdList(slot, rid, "lookup_by_email", &.{found});
        }

        fn handleLookupByHandle(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            var dec = protocol.FieldDecoder.init(payload);
            const raw = decodeOne(&dec) catch |err| return self.reject(slot, rid, err);
            var hbuf: [validate.MAX_HANDLE_LEN]u8 = undefined;
            const handle = validate.normalizeHandle(&hbuf, raw) catch |err|
                return self.reject(slot, rid, err);
            const txn = try self.readTxnOrReply(slot, rid, .lookup_by_handle) orelse return;
            const id = IdentityStore.lookupByHandleIn(txn, handle) catch |err|
                return self.queueReadError(slot, rid, .lookup_by_handle, err);

            const found = id orelse
                return self.queueError(slot, rid, .not_found, "handle not found");
            if (!try self.liveIndexOwner(
                slot,
                rid,
                txn,
                .lookup_by_handle,
                found,
                "lookup_by_handle",
                "handle not found",
            )) return;
            try self.queueIdList(slot, rid, "lookup_by_handle", &.{found});
        }

        fn handleSetHandle(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            var dec = protocol.FieldDecoder.init(payload);
            const fields = decodeSetHandle(&dec) catch |err| return self.reject(slot, rid, err);
            validate.id(fields.id) catch |err| return self.reject(slot, rid, err);
            var hbuf: [validate.MAX_HANDLE_LEN]u8 = undefined;
            const handle: ?[]const u8 = if (fields.handle) |raw|
                validate.normalizeHandle(&hbuf, raw) catch |err|
                    return self.reject(slot, rid, err)
            else
                null;
            try self.submitWrite(slot, rid, .set_handle, .{ .set_handle = .{
                .id = fields.id,
                .handle = handle,
                .updated_at = fields.updated_at,
            } });
        }

        /// Answer an id list result.
        fn queueIdList(
            self: *Self,
            slot: u32,
            rid: u32,
            context: []const u8,
            ids: []const []const u8,
        ) !void {
            var enc = self.replyEncoder(slot);
            enc.writeIdList(ids) catch {
                self.discardReply();
                return self.queueInternal(slot, rid, context, "ResponseTooLarge");
            };
            try self.commitReply(slot, rid, .id_list_result, &enc);
        }

        // -- Group handlers --

        fn handleCreateGroup(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            var dec = protocol.FieldDecoder.init(payload);
            const fields = decodeCreateGroup(&dec) catch |err| return self.reject(slot, rid, err);
            var id_buf: [64]u8 = undefined;
            const id = generatedId(&id_buf, "group:", fields.id) catch
                return self.reject(slot, rid, error.IdNotAssignable);
            validate.id(fields.name) catch |err| return self.reject(slot, rid, err);
            if (fields.description) |d| {
                validate.displayName(d) catch |err| return self.reject(slot, rid, err);
            }
            const GroupType = group_store_mod.GroupType;
            const group_type = std.meta.intToEnum(GroupType, fields.group_type) catch
                return self.reject(slot, rid, error.InvalidGroupType);

            try self.submitWrite(slot, rid, .create_group, .{ .create_group = .{
                .id = id,
                .name = fields.name,
                .description = fields.description,
                .group_type = group_type,
                .created_at = fields.created_at,
                .updated_at = fields.updated_at,
                .attributes = &.{},
            } });
        }

        fn handleGetGroup(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            const id = decodeId(payload) catch |err| return self.reject(slot, rid, err);
            const txn = try self.readTxnOrReply(slot, rid, .get_group) orelse return;
            const view = GroupStore.lookupIn(txn, id) catch |err|
                return self.queueReadError(slot, rid, .get_group, err);
            const found = view orelse
                return self.queueError(slot, rid, .not_found, "group not found");
            var enc = self.replyEncoder(slot);
            encodeGroup(&enc, id, &found) catch {
                self.discardReply();
                return self.queueInternal(slot, rid, "get_group", "ResponseTooLarge");
            };
            try self.commitReply(slot, rid, .group_result, &enc);
        }

        fn handleDeleteGroup(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            const id = decodeId(payload) catch |err| return self.reject(slot, rid, err);
            try self.submitWrite(slot, rid, .delete_group, .{ .delete_group = id });
        }

        fn handleLookupByName(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            const name = decodeId(payload) catch |err| return self.reject(slot, rid, err);
            const txn = try self.readTxnOrReply(slot, rid, .lookup_by_name) orelse return;
            const id = GroupStore.lookupByNameIn(txn, name) catch |err|
                return self.queueReadError(slot, rid, .lookup_by_name, err);
            const found = id orelse return self.queueError(slot, rid, .not_found, "name not found");
            try self.queueIdList(slot, rid, "lookup_by_name", &.{found});
        }

        // -- Edge handlers --

        fn handleAddEdge(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            var dec = protocol.FieldDecoder.init(payload);
            const from = dec.readStr() catch |err| return self.reject(slot, rid, err);
            const edge_type = dec.readStr() catch |err| return self.reject(slot, rid, err);
            const to = dec.readStr() catch |err| return self.reject(slot, rid, err);
            const data = dec.readStr() catch |err| return self.reject(slot, rid, err);
            expectEnd(&dec) catch |err| return self.reject(slot, rid, err);
            validateEdge(from, edge_type, to) catch |err| return self.reject(slot, rid, err);
            try self.submitWrite(slot, rid, .add_edge, .{ .add_edge = .{
                .from = from,
                .edge_type = edge_type,
                .to = to,
                .data = data,
            } });
        }

        fn handleRemoveEdge(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            const e = decodeEdge(payload) catch |err| return self.reject(slot, rid, err);
            try self.submitWrite(slot, rid, .remove_edge, .{ .remove_edge = .{
                .from = e.from,
                .edge_type = e.edge_type,
                .to = e.to,
            } });
        }

        fn handleHasEdge(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            const e = decodeEdge(payload) catch |err| return self.reject(slot, rid, err);
            const txn = try self.readTxnOrReply(slot, rid, .has_edge) orelse return;
            const exists = EdgeStore.hasEdgeIn(txn, e.from, e.edge_type, e.to) catch |err|
                return self.queueReadError(slot, rid, .has_edge, err);
            try self.queue(slot, rid, .bool_result, &[_]u8{@intFromBool(exists)});
        }

        fn handleGetEdge(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            const e = decodeEdge(payload) catch |err| return self.reject(slot, rid, err);
            const txn = try self.readTxnOrReply(slot, rid, .get_edge) orelse return;
            const data = EdgeStore.getEdgeIn(txn, e.from, e.edge_type, e.to) catch |err|
                return self.queueReadError(slot, rid, .get_edge, err);
            const found = data orelse
                return self.queueError(slot, rid, .not_found, "edge not found");
            var enc = self.replyEncoder(slot);
            enc.writeStr(found) catch {
                self.discardReply();
                return self.queueInternal(slot, rid, "get_edge", "ResponseTooLarge");
            };
            try self.commitReply(slot, rid, .edge_data_result, &enc);
        }

        // -- Graph query handlers --

        fn handleHasPath(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            var dec = protocol.FieldDecoder.init(payload);
            const start = dec.readStr() catch |err| return self.reject(slot, rid, err);
            const target = dec.readStr() catch |err| return self.reject(slot, rid, err);
            const edge_type = dec.readStr() catch |err| return self.reject(slot, rid, err);
            const max_depth = dec.readU8() catch |err| return self.reject(slot, rid, err);
            expectEnd(&dec) catch |err| return self.reject(slot, rid, err);
            validateEdge(start, edge_type, target) catch |err| return self.reject(slot, rid, err);
            const txn = try self.readTxnOrReply(slot, rid, .has_path) orelse return;
            const found = EdgeStore.hasPath(txn, start, target, edge_type, max_depth) catch |err|
                return self.queueReadError(slot, rid, .has_path, err);
            try self.queue(slot, rid, .bool_result, &[_]u8{@intFromBool(found)});
        }

        fn handleReachable(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            var dec = protocol.FieldDecoder.init(payload);
            const start = dec.readStr() catch |err| return self.reject(slot, rid, err);
            const edge_type = dec.readStr() catch |err| return self.reject(slot, rid, err);
            const max_depth = dec.readU8() catch |err| return self.reject(slot, rid, err);
            expectEnd(&dec) catch |err| return self.reject(slot, rid, err);
            validate.id(start) catch |err| return self.reject(slot, rid, err);
            validate.edgeType(edge_type) catch |err| return self.reject(slot, rid, err);
            const txn = try self.readTxnOrReply(slot, rid, .reachable) orelse return;
            const result = &self.reachable_result;
            EdgeStore.reachable(txn, start, edge_type, max_depth, result) catch |err|
                return self.queueReadError(slot, rid, .reachable, err);
            try self.queueIdList(slot, rid, "reachable", result.items());
        }

        // -- Credential handlers --

        fn handleSetPassword(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            const fields = decodePasswordRequest(payload) catch |err|
                return self.reject(slot, rid, err);
            const txn = try self.readTxnOrReply(slot, rid, .set_password) orelse return;
            const view = IdentityStore.lookupIn(txn, fields.id) catch |err|
                return self.queueReadError(slot, rid, .set_password, err);
            const found = view orelse
                return self.queueError(slot, rid, .not_found, "IdentityNotFound");
            if (found.status == .deleted)
                return self.queueError(slot, rid, .not_found, "IdentityDeleted");

            var secret = crypto_pool.Secret.init(fields.password) catch |err|
                return self.reject(slot, rid, err);
            defer crypto.secureZero(std.mem.asBytes(&secret));
            var job: crypto_pool.Job = .{ .password_set = .{
                .password = secret,
                .params = self.options.argon2,
                .scram_iterations = self.options.scram_iterations,
            } };
            const meta: DeferredMeta = .{
                .kind = .set_password,
                .id = fields.id,
            };
            const submitted = try self.submitDeferred(slot, rid, &job, &meta);
            if (submitted) {
                const conn = &self.slots[slot];
                conn.crypto_jobs += 1;
                conn.staged_writes += 1;
            }
        }

        fn handleVerifyPassword(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            const fields = decodePasswordRequest(payload) catch |err|
                return self.reject(slot, rid, err);
            const txn = try self.readTxnOrReply(slot, rid, .verify_password) orelse return;
            const view = IdentityStore.lookupIn(txn, fields.id) catch |err|
                return self.queueReadError(slot, rid, .verify_password, err);
            const active = if (view) |found| found.status == .active else false;

            var phc: ?crypto_pool.Phc = null;
            defer crypto.secureZero(std.mem.asBytes(&phc));
            var scram: ?crypto.ScramCredential = null;
            defer crypto.secureZero(std.mem.asBytes(&scram));
            var scram_present = false;
            if (active) {
                self.work.plain.wipe();
                defer self.work.plain.wipe();
                const phc_plain = CredentialStore.lookupIn(
                    txn,
                    fields.id,
                    .argon2id,
                    self.ring,
                    &self.work.plain,
                ) catch |err| return self.queueReadError(slot, rid, .verify_password, err);
                if (phc_plain) |bytes| {
                    phc = crypto_pool.Phc.init(bytes) catch
                        return self.queueInternal(slot, rid, "verify_password", "InvalidPhc");
                    self.work.plain.wipe();
                }
                scram_present = CredentialStore.presenceInTxn(txn, fields.id, .password) catch |err|
                    return self.queueReadError(slot, rid, .verify_password, err);
                if (phc == null and scram_present) {
                    const scram_plain = CredentialStore.lookupIn(
                        txn,
                        fields.id,
                        .password,
                        self.ring,
                        &self.work.plain,
                    ) catch |err| return self.queueReadError(
                        slot,
                        rid,
                        .verify_password,
                        err,
                    );
                    if (scram_plain) |bytes| {
                        scram = crypto.ScramCredential.fromBytes(bytes[0..crypto.CREDENTIAL_LEN]);
                        self.work.plain.wipe();
                    }
                }
            }

            var secret = crypto_pool.Secret.init(fields.password) catch |err|
                return self.reject(slot, rid, err);
            defer crypto.secureZero(std.mem.asBytes(&secret));
            var kind = PendingKind.verify_dummy;
            var tracked_phc: ?crypto_pool.Phc = null;
            defer crypto.secureZero(std.mem.asBytes(&tracked_phc));
            var job: crypto_pool.Job = .{ .argon2_hash = .{
                .password = secret,
                .params = self.options.argon2,
            } };
            if (active and phc != null) {
                kind = .verify_password;
                tracked_phc = phc;
                job = .{ .password_verify = .{
                    .password = secret,
                    .phc = phc.?,
                    .scram_iterations = if (scram_present) 0 else self.options.scram_iterations,
                } };
            } else if (active and scram != null) {
                kind = .verify_scram;
                job = .{ .scram_verify = .{
                    .password = secret,
                    .credential = scram.?,
                } };
            }
            const meta: DeferredMeta = .{
                .kind = kind,
                .id = fields.id,
                .phc = tracked_phc,
            };
            const submitted = try self.submitDeferred(slot, rid, &job, &meta);
            if (submitted) self.slots[slot].crypto_jobs += 1;
        }

        fn handleSetTotp(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            const fields = decodeSetTotpRequest(payload) catch |err|
                return self.reject(slot, rid, err);
            var generated: [crypto.TOTP_SECRET_LEN]u8 = @splat(0);
            defer crypto.secureZero(&generated);
            const secret: []const u8 = if (fields.secret) |supplied| blk: {
                if (supplied.len != crypto.TOTP_SECRET_LEN)
                    return self.reject(slot, rid, error.InvalidTotpSecret);
                break :blk supplied;
            } else blk: {
                generated = crypto.generateTotpSecret();
                break :blk &generated;
            };
            try self.submitWrite(slot, rid, .set_totp, .{ .set_totp = .{
                .id = fields.id,
                .secret = secret,
            } });
        }

        /// Wall-clock seconds since the Unix epoch, 0 before it. 64-bit
        /// arithmetic only: std.time.timestamp() divides an i128, and that
        /// division links compiler_rt, whose byte-loop memcmp and memcpy
        /// then replace libc's in the whole binary, LMDB included.
        fn unixSeconds() error{ClockUnavailable}!u64 {
            const ts = std.posix.clock_gettime(std.posix.CLOCK.REALTIME) catch
                return error.ClockUnavailable;
            return @intCast(@max(ts.sec, 0));
        }

        fn handleVerifyTotp(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            const fields = decodeVerifyTotpRequest(payload) catch |err|
                return self.reject(slot, rid, err);
            if (fields.code.len != protocol.TOTP_CODE_LEN)
                return self.reject(slot, rid, error.InvalidCode);
            var code: u32 = 0;
            for (fields.code) |digit| {
                if (digit < '0' or digit > '9')
                    return self.reject(slot, rid, error.InvalidCode);
                code = code * 10 + @as(u32, digit - '0');
            }
            const now = unixSeconds() catch
                return self.queueInternal(slot, rid, "verify_totp", "ClockUnavailable");
            try self.submitWrite(slot, rid, .verify_totp, .{ .verify_totp = .{
                .id = fields.id,
                .code = code,
                .now = now,
            } });
        }

        fn handleRemoveCredential(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            const fields = decodeRemoveCredentialRequest(payload) catch |err|
                return self.reject(slot, rid, err);
            const kind = std.meta.intToEnum(
                credential_store_mod.CredentialKind,
                fields.kind,
            ) catch return self.reject(slot, rid, error.InvalidCredentialKind);
            try self.submitWrite(slot, rid, .remove_credential, .{ .remove_credential = .{
                .id = fields.id,
                .kind = kind,
            } });
        }

        fn handleGetScramCredential(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            const id = decodeId(payload) catch |err| return self.reject(slot, rid, err);
            const txn = try self.readTxnOrReply(slot, rid, .get_scram_credential) orelse return;
            const view = IdentityStore.lookupIn(txn, id) catch |err|
                return self.queueReadError(slot, rid, .get_scram_credential, err);
            const active = if (view) |found| found.status == .active else false;
            if (!active) return self.queueError(slot, rid, .not_found, "CredentialNotFound");
            self.work.plain.wipe();
            defer self.work.plain.wipe();
            const row = CredentialStore.lookupIn(
                txn,
                id,
                .password,
                self.ring,
                &self.work.plain,
            ) catch |err| return self.queueReadError(slot, rid, .get_scram_credential, err);
            const stored = row orelse
                return self.queueError(slot, rid, .not_found, "CredentialNotFound");
            var enc = self.replyEncoder(slot);
            defer crypto.secureZero(self.reply_scratch[0..enc.len]);
            enc.writeStr(stored) catch {
                self.discardReply();
                return self.queueInternal(slot, rid, "get_scram_credential", "ResponseTooLarge");
            };
            try self.commitReply(slot, rid, .scram_credential_result, &enc);
            self.slots[slot].sensitive = true;
        }

        // -- Audit read queries --

        fn handleAuditQuery(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            const conn = &self.slots[slot];
            // Permission is checked before any read transaction is opened.
            if (conn.client >= self.options.audit_read_bits.len or
                self.options.audit_read_bits[conn.client].load(.acquire) != 1)
            {
                return self.queueError(slot, rid, .invalid_request, "AuditForbidden");
            }

            const req = protocol.decodeAuditQueryFields(payload) catch |err|
                return self.reject(slot, rid, err);
            audit_query.validateRequest(&req) catch |err|
                return self.reject(slot, rid, err);

            // Use one fresh snapshot for this page and end it before returning.
            // Earlier replies from this batch were already encoded into write buffers.
            self.endRead();
            const txn = try self.readTxnOrReply(slot, rid, .audit_query) orelse return;
            defer self.endRead();
            var failure: audit_query.Failure = .{};
            const len = audit_query.runIn(
                Backend,
                txn,
                &req,
                self.reply_scratch,
                &failure,
                .{
                    .retention = self.options.audit_retention_value,
                    .disk_stats = self.options.audit_disk_stats,
                    .expunge_stats = self.options.expunge_stats,
                },
            ) catch |err| return self.queueAuditFailure(slot, rid, err, &failure);
            try self.queue(slot, rid, .audit_page_result, self.reply_scratch[0..len]);
        }

        fn handleAuditExpunge(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            const conn = &self.slots[slot];
            // Unix socket only. Check transport and permission before decode
            // or any transaction work. Never log or echo the target id.
            if (conn.is_tls or conn.tls != null) {
                return self.queueError(slot, rid, .invalid_request, "AuditExpungeForbidden");
            }
            if (conn.client >= self.options.audit_expunge_bits.len or
                self.options.audit_expunge_bits[conn.client].load(.acquire) != 1)
            {
                return self.queueError(slot, rid, .invalid_request, "AuditExpungeForbidden");
            }
            const target = protocol.decodeAuditExpungeRequest(payload) catch |err|
                return self.reject(slot, rid, err);
            validate.id(target) catch |err| return self.reject(slot, rid, err);
            try self.submitWrite(
                slot,
                rid,
                .audit_expunge,
                .{ .audit_expunge = .{ .target = target } },
            );
        }

        fn queueAuditFailure(
            self: *Self,
            slot: u32,
            rid: u32,
            err: AuditErrorSet,
            failure: *const audit_query.Failure,
        ) !void {
            return switch (err) {
                error.Resizing => self.queueError(slot, rid, .busy, "Resizing"),
                error.Empty,
                error.TooLong,
                error.InvalidUtf8,
                error.ContainsNul,
                error.InvalidEmail,
                error.InvalidCbor,
                error.InvalidHandle,
                error.AuditValueNotAllowed,
                error.AuditInvalidClientName,
                error.AuditRangeInvalid,
                error.AuditLimitInvalid,
                error.AuditCursorInvalid,
                error.AuditCursorPhase,
                error.AuditCursorBlock,
                error.AuditCursorSequence,
                => self.queueError(slot, rid, .invalid_request, @errorName(err)),
                error.AuditStateMissing,
                error.AuditStateInvalid,
                error.AuditPruneMissing,
                error.AuditPruneInvalid,
                error.AuditFilterMissing,
                error.AuditFilterInvalid,
                error.AuditBlockStateMissing,
                error.AuditBlockStateInvalid,
                error.AuditRecordKeyInvalid,
                error.AuditRecordDecode,
                error.AuditRecordPartMismatch,
                error.AuditSequenceAboveState,
                error.AuditRecordMissing,
                => self.queueAuditDamage(slot, rid, err, failure),
                else => |e| self.queueInternal(slot, rid, "audit_query", @errorName(e)),
            };
        }

        fn queueAuditDamage(
            self: *Self,
            slot: u32,
            rid: u32,
            err: anyerror,
            failure: *const audit_query.Failure,
        ) !void {
            var buf: [128]u8 = undefined;
            const label = @errorName(err);
            const msg = switch (failure.subject) {
                .record => std.fmt.bufPrint(&buf, "{s} seq={d} part={d}", .{
                    label, failure.sequence, failure.part,
                }) catch label,
                .block => std.fmt.bufPrint(&buf, "{s} block={d}", .{
                    label, failure.block,
                }) catch label,
                .meta => std.fmt.bufPrint(&buf, "{s} key={s}", .{
                    label, failure.meta_key,
                }) catch label,
                .none => label,
            };
            self.stats.internal_replies += 1;
            internal_log("audit_query damage worker={d} slot={d} generation={d} " ++
                "request_id={d}: {s}", .{
                self.index, slot, self.slots[slot].generation, rid, msg,
            });
            return self.queueError(slot, rid, .internal, msg);
        }

        // -- Backup requests and completions --

        fn handleBackup(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            if (payload.len != 0) return self.reject(slot, rid, error.TrailingBytes);
            const conn = &self.slots[slot];
            if (conn.tls != null) {
                return self.queueError(slot, rid, .invalid_request, "BackupUnixOnly");
            }
            if (conn.client >= self.options.backup_clients.len or
                !self.options.backup_clients[conn.client])
            {
                return self.queueError(slot, rid, .invalid_request, "BackupForbidden");
            }
            self.links.backup.submit(self.backup_loop, slot, conn.generation, rid) catch |err| switch (err) {
                error.Disabled => return self.queueError(slot, rid, .internal, "BackupDisabled"),
                error.Closed => return self.queueError(slot, rid, .canceled, "BackupCanceled"),
                error.QueueFull => return self.queueError(slot, rid, .busy, "BackupBusy"),
                error.NotStarted => return self.queueError(slot, rid, .internal, "BackupFailed"),
            };
            conn.beginDeferredSized(backup_service.REPLY_RESERVE);
            conn.backup_jobs += 1;
            conn.waiting = true;
        }

        fn drainBackupCompletions(self: *Self) void {
            var completion: backup_service.Completion = undefined;
            while (self.links.backup.popCompletion(self.backup_loop, &completion)) {
                self.deliverBackupCompletion(&completion);
            }
        }

        fn deliverBackupCompletion(
            self: *Self,
            completion: *const backup_service.Completion,
        ) void {
            if (completion.slot >= self.slots.len) {
                self.stats.completions_dropped += 1;
                return;
            }
            const slot = completion.slot;
            const conn = &self.slots[slot];
            if (!conn.open or conn.closing or conn.generation != completion.generation) {
                self.stats.completions_dropped += 1;
                return;
            }
            assert(conn.backup_jobs > 0);
            conn.endDeferredSized(backup_service.REPLY_RESERVE);
            conn.backup_jobs -= 1;
            if (completion.kind == .drop) {
                conn.waiting = false;
                self.markClose(slot);
                return;
            }
            const queued = switch (completion.kind) {
                .ok => blk: {
                    var buf: [2 + posix.PATH_MAX]u8 = undefined;
                    const path = completion.path();
                    std.mem.writeInt(u16, buf[0..2], @intCast(path.len), .little);
                    @memcpy(buf[2..][0..path.len], path);
                    break :blk self.queue(slot, completion.request_id, .ok, buf[0 .. 2 + path.len]);
                },
                .canceled => self.queueError(
                    slot,
                    completion.request_id,
                    .canceled,
                    "BackupCanceled",
                ),
                .busy => self.queueError(slot, completion.request_id, .busy, "BackupBusy"),
                .disabled => self.queueError(
                    slot,
                    completion.request_id,
                    .internal,
                    "BackupDisabled",
                ),
                .failed => self.queueError(
                    slot,
                    completion.request_id,
                    .internal,
                    if (completion.detail().len != 0) completion.detail() else "BackupFailed",
                ),
                .drop => unreachable,
            };
            queued catch |err| {
                if (err == error.OutOfMemory) {
                    log.warn("closing connection: {s}", .{@errorName(err)});
                } else {
                    log.err("no reply space for a backup completion on slot {d}", .{slot});
                }
                self.markClose(slot);
                return;
            };
            if (conn.waiting) {
                conn.waiting = false;
                self.processInput(slot);
            }
        }

        // -- Deferred crypto replies --

        /// Submit password work for a request and register where its reply
        /// goes. The job copy held by the caller is zeroed here. False
        /// means the pool refused the job and the refusal was answered.
        fn submitDeferred(
            self: *Self,
            slot: u32,
            rid: u32,
            job: *crypto_pool.Job,
            meta: *const DeferredMeta,
        ) !bool {
            defer crypto.secureZero(std.mem.asBytes(job));
            const id = self.links.pool.submit(self.pool_loop, job) catch |err| {
                switch (err) {
                    error.QueueFull => try self.queueError(slot, rid, .busy, "CryptoQueueFull"),
                    error.NotStarted => {
                        try self.queueInternal(slot, rid, "crypto job", "CryptoPoolNotStarted");
                    },
                }
                return false;
            };
            self.trackPending(slot, rid, id, meta);
            return true;
        }

        /// Record where the reply of crypto job `job_id` goes.
        pub fn trackDeferred(self: *Self, slot: u32, rid: u32, job_id: u64) void {
            const meta: DeferredMeta = .{};
            self.trackPending(slot, rid, job_id, &meta);
        }

        fn trackPending(
            self: *Self,
            slot: u32,
            rid: u32,
            job_id: u64,
            meta: *const DeferredMeta,
        ) void {
            const conn = &self.slots[slot];
            conn.beginDeferred();
            assert(meta.id.len <= validate.MAX_ID_LEN);
            var pending_entry = Pending{
                .slot = slot,
                .generation = conn.generation,
                .request_id = rid,
                .kind = meta.kind,
                .id_len = @intCast(meta.id.len),
            };
            @memcpy(pending_entry.id[0..meta.id.len], meta.id);
            if (meta.phc) |phc| pending_entry.phc = phc;
            // At most MAX_JOBS jobs are outstanding, the reserved capacity.
            self.pending.putAssumeCapacity(job_id, pending_entry);
        }

        fn drainCompletions(self: *Self) void {
            var completion: crypto_pool.Completion = undefined;
            while (self.links.pool.popCompletion(self.pool_loop, &completion)) {
                defer crypto.secureZero(std.mem.asBytes(&completion));
                _ = self.deliverCompletion(&completion);
            }
        }

        /// Queue the reply for a finished job if its connection is still the
        /// one that asked. Returns false when the reply was dropped.
        pub fn deliverCompletion(self: *Self, c: *const crypto_pool.Completion) bool {
            const entry = self.pending.fetchRemove(c.id) orelse {
                self.stats.completions_dropped += 1;
                return false;
            };
            var target = entry.value;
            defer crypto.secureZero(std.mem.asBytes(&target));
            const conn = &self.slots[target.slot];
            if (!conn.open or conn.closing or conn.generation != target.generation) {
                self.stats.completions_dropped += 1;
                return false;
            }
            const delivered = switch (target.kind) {
                .reply => self.deliverReplyCompletion(&target, c),
                .set_password => self.deliverSetPasswordCompletion(&target, c),
                .verify_password => self.deliverVerifyPasswordCompletion(&target, c),
                .verify_scram => self.deliverVerifyScramCompletion(&target, c),
                .verify_dummy => self.deliverVerifyDummyCompletion(&target),
            };
            if (!delivered) return false;
            if (conn.waiting) {
                conn.waiting = false;
                self.processInput(target.slot);
            }
            return true;
        }

        fn deliverReplyCompletion(
            self: *Self,
            target: *const Pending,
            c: *const crypto_pool.Completion,
        ) bool {
            const conn = &self.slots[target.slot];
            conn.endDeferred();
            self.queueCompletion(target.slot, target.request_id, c.result) catch |err| {
                self.closeAfterQueueFailure(target.slot, err);
                return false;
            };
            return true;
        }

        fn deliverSetPasswordCompletion(
            self: *Self,
            target: *const Pending,
            c: *const crypto_pool.Completion,
        ) bool {
            const conn = &self.slots[target.slot];
            assert(conn.crypto_jobs > 0);
            assert(conn.staged_writes > 0);
            conn.crypto_jobs -= 1;
            conn.staged_writes -= 1;
            switch (c.result) {
                .password_material => |*material| {
                    var scram_bytes: [crypto.CREDENTIAL_LEN]u8 = undefined;
                    defer crypto.secureZero(&scram_bytes);
                    const scram: ?[]const u8 = if (material.scram) |*cred| blk: {
                        cred.toBytesInto(&scram_bytes);
                        break :blk &scram_bytes;
                    } else null;
                    self.submitWriteReserved(target.slot, target.request_id, .{ .set_password = .{
                        .id = target.idSlice(),
                        .phc = material.phc.slice(),
                        .scram = scram,
                    } }) catch |err| {
                        return self.answerSubmitFailureOrClose(
                            target.slot,
                            target.request_id,
                            .set_password,
                            err,
                        );
                    };
                    return true;
                },
                .failed => |err| return self.completionInternalRelease(target, @errorName(err)),
                else => return self.completionInternalRelease(target, "UnexpectedCryptoResult"),
            }
        }

        fn deliverVerifyPasswordCompletion(
            self: *Self,
            target: *const Pending,
            c: *const crypto_pool.Completion,
        ) bool {
            const conn = &self.slots[target.slot];
            assert(conn.crypto_jobs > 0);
            conn.crypto_jobs -= 1;
            switch (c.result) {
                .password_verified => |*verified| {
                    if (!verified.ok) return self.completionBoolRelease(target, false);
                    if (verified.scram) |*cred| {
                        var scram_bytes: [crypto.CREDENTIAL_LEN]u8 = undefined;
                        defer crypto.secureZero(&scram_bytes);
                        cred.toBytesInto(&scram_bytes);
                        self.submitWriteReserved(
                            target.slot,
                            target.request_id,
                            .{ .upgrade_scram = .{
                                .id = target.idSlice(),
                                .phc = target.phc.slice(),
                                .scram = &scram_bytes,
                            } },
                        ) catch {
                            return self.completionBool(target, true);
                        };
                        return true;
                    }
                    return self.completionBoolRelease(target, true);
                },
                .failed => |err| return self.completionInternalRelease(target, @errorName(err)),
                else => return self.completionInternalRelease(target, "UnexpectedCryptoResult"),
            }
        }

        fn deliverVerifyScramCompletion(
            self: *Self,
            target: *const Pending,
            c: *const crypto_pool.Completion,
        ) bool {
            const conn = &self.slots[target.slot];
            assert(conn.crypto_jobs > 0);
            conn.crypto_jobs -= 1;
            return switch (c.result) {
                .verified => |verified| self.completionBoolRelease(target, verified),
                .failed => |err| self.completionInternalRelease(target, @errorName(err)),
                else => self.completionInternalRelease(target, "UnexpectedCryptoResult"),
            };
        }

        fn deliverVerifyDummyCompletion(self: *Self, target: *const Pending) bool {
            const conn = &self.slots[target.slot];
            assert(conn.crypto_jobs > 0);
            conn.crypto_jobs -= 1;
            return self.completionBoolRelease(target, false);
        }

        fn completionBoolRelease(self: *Self, target: *const Pending, value: bool) bool {
            self.slots[target.slot].endDeferred();
            return self.completionBool(target, value);
        }

        fn completionBool(self: *Self, target: *const Pending, value: bool) bool {
            self.queue(
                target.slot,
                target.request_id,
                .bool_result,
                &[_]u8{@intFromBool(value)},
            ) catch |err| {
                self.closeAfterQueueFailure(target.slot, err);
                return false;
            };
            return true;
        }

        fn completionInternalRelease(self: *Self, target: *const Pending, detail: []const u8) bool {
            self.slots[target.slot].endDeferred();
            self.queueInternal(target.slot, target.request_id, "crypto job", detail) catch |err| {
                self.closeAfterQueueFailure(target.slot, err);
                return false;
            };
            return true;
        }

        fn answerSubmitFailureOrClose(
            self: *Self,
            slot: u32,
            rid: u32,
            tag: Tag,
            err: SubmitFailure,
        ) bool {
            self.answerSubmitFailure(slot, rid, tag, err) catch |queue_err| {
                self.closeAfterQueueFailure(slot, queue_err);
                return false;
            };
            return true;
        }

        fn queueCompletion(self: *Self, slot: u32, rid: u32, result: crypto_pool.Result) !void {
            switch (result) {
                .verified => |v| try self.queue(slot, rid, .bool_result, &[_]u8{@intFromBool(v)}),
                .argon2_phc => |phc| try self.queue(slot, rid, .ok, phc.slice()),
                .scram => |cred| {
                    var bytes: [crypto.CREDENTIAL_LEN]u8 = undefined;
                    defer crypto.secureZero(&bytes);
                    cred.toBytesInto(&bytes);
                    try self.queue(slot, rid, .ok, &bytes);
                },
                .password_material, .password_verified => try self.queueInternal(
                    slot,
                    rid,
                    "crypto job",
                    "UnexpectedCryptoResult",
                ),
                .failed => |err| try self.queueInternal(slot, rid, "crypto job", @errorName(err)),
            }
        }

        /// Test-only request: payload is a password string and a u64
        /// iteration count; the reply carries the derived SCRAM credential.
        fn handleTestDeferred(self: *Self, slot: u32, rid: u32, payload: []const u8) !void {
            var dec = protocol.FieldDecoder.init(payload);
            const password = dec.readStr() catch |err| return self.reject(slot, rid, err);
            const iterations = dec.readU64() catch |err| return self.reject(slot, rid, err);
            const secret = crypto_pool.Secret.init(password) catch |err|
                return self.reject(slot, rid, err);
            const rounds = std.math.cast(u32, iterations) orelse
                return self.reject(slot, rid, error.InvalidIterations);
            var job: crypto_pool.Job = .{ .scram_derive = .{
                .password = secret,
                .salt = @splat(0x5a),
                .iterations = rounds,
            } };
            const meta: DeferredMeta = .{};
            _ = try self.submitDeferred(slot, rid, &job, &meta);
        }
    };
}

// ============================================================================
// Reply encoding
// ============================================================================

fn encodeIdentity(
    enc: *FixedEncoder,
    id: []const u8,
    view: *const identity_store_mod.IdentityView,
) FixedEncoder.Error!void {
    try enc.writeStr(id);
    try enc.writeStr(view.display_name);
    try enc.writeOptionalStr(view.email);
    try enc.writeU8(@intFromEnum(view.identity_type));
    try enc.writeU8(@intFromEnum(view.status));
    try enc.writeU64(view.created_at);
    try enc.writeU64(view.updated_at);
    try enc.writeOptionalStr(view.handle);
}

fn encodeGroup(
    enc: *FixedEncoder,
    id: []const u8,
    view: *const group_store_mod.GroupView,
) FixedEncoder.Error!void {
    try enc.writeStr(id);
    try enc.writeStr(view.name);
    try enc.writeOptionalStr(view.description);
    try enc.writeU8(@intFromEnum(view.group_type));
    try enc.writeU64(view.created_at);
    try enc.writeU64(view.updated_at);
}

// ============================================================================
// Request decoding
// ============================================================================

const CreateIdentityFields = struct {
    id: []const u8,
    display_name: []const u8,
    email: ?[]const u8,
    identity_type: u8,
    status: u8,
    created_at: u64,
    updated_at: u64,
    handle: ?[]const u8,
};

fn decodeCreateIdentity(dec: *protocol.FieldDecoder) !CreateIdentityFields {
    const fields = CreateIdentityFields{
        .id = try dec.readStr(),
        .display_name = try dec.readStr(),
        .email = try dec.readOptionalStr(),
        .identity_type = try dec.readU8(),
        .status = try dec.readU8(),
        .created_at = try dec.readU64(),
        .updated_at = try dec.readU64(),
        .handle = if (dec.remaining().len > 0) try dec.readOptionalStr() else null,
    };
    try expectEnd(dec);
    return fields;
}

const SetHandleFields = struct {
    id: []const u8,
    handle: ?[]const u8,
    updated_at: u64,
};

fn decodeSetHandle(dec: *protocol.FieldDecoder) !SetHandleFields {
    const fields = SetHandleFields{
        .id = try dec.readStr(),
        .handle = try dec.readOptionalStr(),
        .updated_at = try dec.readU64(),
    };
    try expectEnd(dec);
    return fields;
}

const ID_BODY_LEN = 26;
const ID_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";

/// Registered prefix of an identity type: generated types generate under
/// it, caller-chosen types require it.
fn typePrefix(identity_type: identity_store_mod.IdentityType) []const u8 {
    return switch (identity_type) {
        .user => "user:",
        .bot => "bot:",
        .service_account => "svc:",
    };
}

/// A caller-chosen id must carry its type's registered prefix with a
/// non-empty body, so a caller can never name an id in a generated
/// namespace (`user:`, `bot:`, `group:`).
fn chosenId(id: []const u8, prefix: []const u8) bool {
    return id.len > prefix.len and std.mem.startsWith(u8, id, prefix);
}

/// Fill `out` with `prefix` followed by a random 128-bit body in
/// lowercase base32. `requested` must be empty or equal to the prefix;
/// anything else fails `error.IdNotAssignable`.
fn generatedId(
    out: *[64]u8,
    prefix: []const u8,
    requested: []const u8,
) error{IdNotAssignable}![]const u8 {
    if (requested.len != 0 and !std.mem.eql(u8, requested, prefix))
        return error.IdNotAssignable;
    var padded: [17]u8 = undefined;
    std.crypto.random.bytes(padded[0..16]);
    padded[16] = 0;
    var bits: u32 = 0;
    var nbits: u5 = 0;
    var in: usize = 0;
    for (out[0..prefix.len], prefix) |*c, p| c.* = p;
    for (out[prefix.len..][0..ID_BODY_LEN]) |*c| {
        while (nbits < 5) {
            bits = (bits << 8) | padded[in];
            in += 1;
            nbits += 8;
        }
        nbits -= 5;
        c.* = ID_ALPHABET[(bits >> nbits) & 31];
    }
    return out[0 .. prefix.len + ID_BODY_LEN];
}

const CreateGroupFields = struct {
    id: []const u8,
    name: []const u8,
    description: ?[]const u8,
    group_type: u8,
    created_at: u64,
    updated_at: u64,
};

fn decodeCreateGroup(dec: *protocol.FieldDecoder) !CreateGroupFields {
    const fields = CreateGroupFields{
        .id = try dec.readStr(),
        .name = try dec.readStr(),
        .description = try dec.readOptionalStr(),
        .group_type = try dec.readU8(),
        .created_at = try dec.readU64(),
        .updated_at = try dec.readU64(),
    };
    try expectEnd(dec);
    return fields;
}

const EdgeFields = struct { from: []const u8, edge_type: []const u8, to: []const u8 };

/// from, edge_type, to; all validated.
fn decodeEdge(payload: []const u8) !EdgeFields {
    var dec = protocol.FieldDecoder.init(payload);
    const e = EdgeFields{
        .from = try dec.readStr(),
        .edge_type = try dec.readStr(),
        .to = try dec.readStr(),
    };
    try expectEnd(&dec);
    try validateEdge(e.from, e.edge_type, e.to);
    return e;
}

fn validateEdge(from: []const u8, edge_type: []const u8, to: []const u8) !void {
    try validate.id(from);
    try validate.edgeType(edge_type);
    try validate.id(to);
}

const PasswordRequestFields = struct {
    id: []const u8,
    password: []const u8,
};

/// A payload holding exactly an id and a non-empty bounded password.
fn decodePasswordRequest(payload: []const u8) !PasswordRequestFields {
    var dec = protocol.FieldDecoder.init(payload);
    const fields = PasswordRequestFields{
        .id = try dec.readStr(),
        .password = try dec.readStr(),
    };
    try expectEnd(&dec);
    try validate.id(fields.id);
    if (fields.password.len == 0) return error.Empty;
    if (fields.password.len > protocol.MAX_PASSWORD_LEN) return error.TooLong;
    return fields;
}

const SetTotpRequestFields = struct {
    id: []const u8,
    secret: ?[]const u8,
};

/// A payload holding exactly an id and an optional TOTP secret.
fn decodeSetTotpRequest(payload: []const u8) !SetTotpRequestFields {
    var dec = protocol.FieldDecoder.init(payload);
    const fields = SetTotpRequestFields{
        .id = try dec.readStr(),
        .secret = try dec.readOptionalStr(),
    };
    try expectEnd(&dec);
    try validate.id(fields.id);
    return fields;
}

const VerifyTotpRequestFields = struct {
    id: []const u8,
    code: []const u8,
};

/// A payload holding exactly an id and a TOTP code string.
fn decodeVerifyTotpRequest(payload: []const u8) !VerifyTotpRequestFields {
    var dec = protocol.FieldDecoder.init(payload);
    const fields = VerifyTotpRequestFields{
        .id = try dec.readStr(),
        .code = try dec.readStr(),
    };
    try expectEnd(&dec);
    try validate.id(fields.id);
    return fields;
}

const RemoveCredentialRequestFields = struct {
    id: []const u8,
    kind: u8,
};

/// A payload holding exactly an id and a credential kind byte.
fn decodeRemoveCredentialRequest(payload: []const u8) !RemoveCredentialRequestFields {
    var dec = protocol.FieldDecoder.init(payload);
    const fields = RemoveCredentialRequestFields{
        .id = try dec.readStr(),
        .kind = try dec.readU8(),
    };
    try expectEnd(&dec);
    try validate.id(fields.id);
    return fields;
}

/// A payload holding exactly one validated id.
fn decodeId(payload: []const u8) ![]const u8 {
    var dec = protocol.FieldDecoder.init(payload);
    const id = try decodeOne(&dec);
    try validate.id(id);
    return id;
}

/// A payload holding exactly one string.
fn decodeOne(dec: *protocol.FieldDecoder) ![]const u8 {
    const s = try dec.readStr();
    try expectEnd(dec);
    return s;
}

fn expectEnd(dec: *const protocol.FieldDecoder) !void {
    if (dec.remaining().len != 0) return error.TrailingBytes;
}
