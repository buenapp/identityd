//! # Writer thread with group commit
//!
//! Every mutating request runs on one writer thread. Event loops `submit`
//! ops to a bounded queue; the writer takes everything queued (up to
//! `Config.batch_max`), opens one write transaction, applies each op in a
//! nested child transaction (a failing op rolls back alone), commits once
//! (one sync for the whole group) and pushes each op onto the completion
//! ring of the loop that submitted it, then calls that loop's born
//! `wake()`. On `Event.wake` a loop calls `popCompletions` and frees each
//! op after replying. The pattern mirrors `crypto_pool.zig`.
//!
//! ## Threads and ownership
//!
//! - Loop threads: `submit`, `popCompletions`, `quiesceRequested`,
//!   `quiesceAck`. An op belongs to its loop until `submit` succeeds, to
//!   the writer until it is pushed onto a completion ring, and to the loop
//!   again once popped; the loop frees it (`Op.destroy`).
//! - Writer thread: everything else between `start` and `stop`.
//! - Shared: the submission queue (`mutex` + `cond`), each loop's
//!   completion ring (its own mutex, taken once per group), the barrier
//!   state (`barrier_mutex` + `barrier_cond`) and `outstanding`.
//!
//! ## Capacity
//!
//! An op counts against `Config.queue_capacity` from `submit` until its
//! completion is popped, so the queue and every completion ring (each sized
//! `queue_capacity`) can never overflow. A full writer answers `error.Busy`.
//!
//! ## Group limits
//!
//! A group closes early when the keys written so far plus the next op's
//! written maximum (`Op.keysMax`) would exceed `Config.dirty_keys_max`:
//! LMDB cannot spill a parent's dirty pages for a child transaction, so the
//! budget keeps a group clear of `MDB_TXN_FULL`. An op whose maximum alone
//! exceeds the budget runs alone in its own group. An op that still hits
//! `TxnFull` with earlier ops in its group is retried first in the next
//! group, so it never fails the ops before it.
//!
//! ## Map growth (gate and quiesce barrier)
//!
//! The writer shares a backup copy/growth gate with the backup jobs
//! (`backup.Manager`). Before raising the barrier it takes the gate; when a
//! compacting copy holds it, the writer cancels the copy and waits only for
//! the copy thread to finish before raising the barrier. While the copy
//! unwinds, loops keep serving reads. The gate stays in grow-waiting through
//! the barrier and map resize.
//!
//! When a group fails with `MapFull` the writer aborts it, takes the gate,
//! raises the barrier, wakes every loop and waits until each has acknowledged
//! (a loop acknowledges only while it holds no read transaction and stays
//! parked in `quiesceAck` until release). With no transaction active in the
//! process it doubles the map (`Backend.growMap`), releases the loops and
//! gate, and runs the same group again. A loop that stops serving calls
//! `detachLoop` and need not acknowledge any more; `stop` detaches every
//! loop.
//!
//! If growing fails, or `GROW_ATTEMPTS_MAX` doublings do not make the group
//! fit, every op of the group fails with `Storage` "MapFull" (the full map
//! may come from any op of the group or from its commit). After a failed
//! growth, later groups that meet `MapFull` fail at once without another
//! barrier until a group commits again.
//!
//! A read transaction still open when the barrier completes means a bug in
//! the caller: every read transaction must belong to a registered loop,
//! which parks it for the barrier. A compacting copy active without the gate
//! is the same class of bug. The group then fails with `Storage`
//! "ReadersActive" or "CopyActive" and the sticky failure is not set, so a
//! later full map retries normally.
//!
//! ## Shutdown
//!
//! `stop` lets the writer apply everything still queued, then joins it.
//! Completions left on the rings are popped and freed by their loops.

const std = @import("std");
const builtin = @import("builtin");
const born = @import("born");
const backend_mod = @import("backend");
const identity_store_mod = @import("identity_store");
const group_store_mod = @import("group_store");
const edge_store_mod = @import("edge_store");
const credential_crypto = @import("credential_crypto");
const credential_store_mod = @import("credential_store");
const audit_store = @import("audit_store");
const audit_retention = @import("audit_retention");
const config_mod = @import("config");
const crypto = @import("crypto");
const backup = @import("backup");

const log = std.log.scoped(.writer);
const assert = std.debug.assert;

pub const ClockSample = struct {
    wall_sec: u64,
    wall_nsec: u32,
    mono_ns: u64,
};

/// FreeBSD `struct statvfs` from <sys/statvfs.h> (all counters u64 on amd64).
const Statvfs = extern struct {
    bavail: u64 = 0,
    bfree: u64 = 0,
    blocks: u64 = 0,
    favail: u64 = 0,
    ffree: u64 = 0,
    files: u64 = 0,
    bsize: c_ulong = 0,
    flag: c_ulong = 0,
    frsize: c_ulong = 0,
    fsid: c_ulong = 0,
    namemax: c_ulong = 0,
};
extern "c" fn statvfs(path: [*:0]const u8, buf: *Statvfs) c_int;

/// Event loops a writer can serve.
pub const LOOPS_MAX: usize = 256;
/// Map doublings tried for one group before its ops fail.
pub const GROW_ATTEMPTS_MAX: u8 = 8;
/// Queue capacity in full groups: loops can queue the next groups while
/// one commits.
pub const QUEUE_GROUPS: u32 = 4;

/// Every namespace the writer and the read path use; the backend is opened
/// with all of them (`OpenOptions.namespaces`).
pub const NAMESPACES = identity_store_mod.NAMESPACES ++ group_store_mod.NAMESPACES ++
    credential_store_mod.NAMESPACES ++
    [_][]const u8{ edge_store_mod.NS_EDGES, edge_store_mod.NS_EDGES_REV } ++
    audit_store.NAMESPACES;

comptime {
    assert(identity_store_mod.DELETE_EDGES_MAX_DEFAULT == config_mod.DELETE_EDGES_MAX_DEFAULT);
    assert(group_store_mod.DELETE_EDGES_MAX_DEFAULT == config_mod.DELETE_EDGES_MAX_DEFAULT);
    // Every op but a delete with edges fits a group of the smallest budget.
    assert(identity_store_mod.CREATE_KEYS_MAX <= config_mod.WRITER_DIRTY_KEYS_MIN);
    // Each store checks the other's primary namespace for a shared id.
    assert(std.mem.eql(u8, identity_store_mod.NS_GROUPS, group_store_mod.NS_GROUPS));
    assert(std.mem.eql(u8, group_store_mod.NS_IDENTITIES, identity_store_mod.NS_IDENTITIES));
}

comptime {
    assert(NAMESPACES.len == 9);
    assert(config_mod.DELETE_EDGES_MAX_LIMIT == audit_store.MAX_DELETE_EDGES);
    assert(audit_store.deletePartsMax(config_mod.DELETE_EDGES_MAX_LIMIT) ==
        audit_store.MAX_DELETE_PARTS);
    assert(audit_store.PENDING_BYTES_MAX >= audit_store.MAX_DELETE_BYTES_BOUND);
    assert(audit_store.MAX_NORMAL_RECORD_RESERVE <= audit_store.PENDING_BYTES_MAX);
    assert(audit_store.RECORD_MAX_BYTES <= audit_store.PENDING_BYTES_MAX);
    assert(config_mod.WRITER_BATCH_LIMIT > 0);
}

pub const PublishedExpunge = audit_store.PublishedExpunge;
pub const CLIENT_NAME_MAX = audit_store.DEFAULT_CLIENT_NAME_MAX;
pub const PEER_BYTES_MAX = audit_store.TLS_PEER_BYTES_MAX;
pub const AUDIT_PENDING_BYTES_MAX = audit_store.PENDING_BYTES_MAX;

/// Incremental exact filter/min-max builder for one block. Standalone chunk
/// rebuilders advance `pos_seq`/`pos_part`; the expunge planner keeps the build
/// cursor in lockstep with `job.pos_seq`/`job.pos_part`.
const FilterBuild = struct {
    active: bool = false,
    block: u64 = 0,
    pos_seq: u64 = 0,
    pos_part: u16 = 0,
    filter: [audit_store.BLOOM_BYTES]u8 = [_]u8{0} ** audit_store.BLOOM_BYTES,
    has_any: bool = false,
    min_s: u64 = 0,
    min_n: u32 = 0,
    max_s: u64 = 0,
    max_n: u32 = 0,
    /// Logical sequence count (open-block accumulator).
    count: u32 = 0,
    last_seq: ?u64 = null,
    /// Set after commit when watched block content changed outside this
    /// build; next chunk restarts the build from block start and clears it.
    invalid: bool = false,
    t0_mono_ns: u64 = 0,

    fn initBlock(block: u64) FilterBuild {
        return .{
            .active = true,
            .block = block,
            .pos_seq = audit_store.blockFirstSeq(block),
            .pos_part = 0,
        };
    }

    fn addPart(self: *FilterBuild, d: *const audit_store.DecodedRecord) void {
        audit_store.addDecodedIdsToFilter(d, &self.filter);
        if (!self.has_any) {
            self.has_any = true;
            self.min_s = d.wall_sec;
            self.min_n = d.wall_nsec;
            self.max_s = d.wall_sec;
            self.max_n = d.wall_nsec;
        } else {
            const mn = audit_store.timeMin(self.min_s, self.min_n, d.wall_sec, d.wall_nsec);
            self.min_s = mn.sec;
            self.min_n = mn.nsec;
            const mx = audit_store.timeMax(self.max_s, self.max_n, d.wall_sec, d.wall_nsec);
            self.max_s = mx.sec;
            self.max_n = mx.nsec;
        }
    }

    fn addLogical(self: *FilterBuild, seq: u64) void {
        if (self.last_seq == null or self.last_seq.? != seq) {
            self.count += 1;
            self.last_seq = seq;
        }
    }
};

/// Connection metadata copied into every writer op and audit record.
pub const ClientContext = struct {
    name_bytes: [CLIENT_NAME_MAX]u8,
    name_len: u8,
    transport: u8,
    peer_uid: ?u64,
    peer_bytes: [PEER_BYTES_MAX]u8,
    peer_len: u8,

    pub fn name(self: *const ClientContext) []const u8 {
        assert(self.name_len <= CLIENT_NAME_MAX);
        return self.name_bytes[0..self.name_len];
    }

    pub fn peerBytes(self: *const ClientContext) []const u8 {
        assert(self.peer_len <= PEER_BYTES_MAX);
        return self.peer_bytes[0..self.peer_len];
    }

    pub fn setName(self: *ClientContext, value: []const u8) void {
        assert(value.len > 0 and value.len <= CLIENT_NAME_MAX);
        @memset(&self.name_bytes, 0);
        @memcpy(self.name_bytes[0..value.len], value);
        self.name_len = @intCast(value.len);
    }

    pub fn setPeerBytes(self: *ClientContext, value: []const u8) void {
        assert(value.len <= PEER_BYTES_MAX);
        @memset(&self.peer_bytes, 0);
        @memcpy(self.peer_bytes[0..value.len], value);
        self.peer_len = @intCast(value.len);
    }

    pub fn setUnix(self: *ClientContext, uid: u64) void {
        self.transport = @intFromEnum(audit_store.Transport.unix);
        self.peer_uid = uid;
        self.peer_len = 0;
        @memset(&self.peer_bytes, 0);
    }

    pub fn setTls(self: *ClientContext, peer: []const u8) void {
        self.transport = @intFromEnum(audit_store.Transport.tls);
        self.peer_uid = null;
        self.setPeerBytes(peer);
    }
};

pub const Config = struct {
    /// `[database] writer_batch`: ops per group.
    batch_max: u32 = config_mod.WRITER_BATCH_DEFAULT,
    /// `[database] writer_dirty_keys`: keys per group before it closes.
    dirty_keys_max: u32 = config_mod.WRITER_DIRTY_KEYS_DEFAULT,
    /// `[database] delete_edges_max`.
    delete_edges_max: u32 = config_mod.DELETE_EDGES_MAX_DEFAULT,
    /// Ops accepted and not yet popped as completions, across all loops.
    queue_capacity: u32 = QUEUE_GROUPS * config_mod.WRITER_BATCH_DEFAULT,
    /// `[audit] retention_days`: days to keep; null = `forever`. Startup only.
    retention_days: ?u64 = config_mod.AUDIT_RETENTION_DAYS_DEFAULT,
    /// Database directory for statvfs; empty skips statvfs publication.
    db_dir: []const u8 = "",
    /// Injected clock for retention tests; null uses CLOCK_REALTIME / MONOTONIC.
    clock_fn: ?*const fn (ctx: ?*anyopaque) ClockSample = null,
    clock_ctx: ?*anyopaque = null,
};

pub const OpKind = enum {
    create_identity,
    delete_identity,
    create_group,
    delete_group,
    add_edge,
    remove_edge,
    set_handle,
    set_password,
    upgrade_scram,
    set_totp,
    verify_totp,
    remove_credential,
    audit_expunge,
};

/// Why a write failed. Domain errors map to protocol codes; `Storage`
/// covers every backend and resource failure (reported as internal).
pub const OpError = error{
    IdentityAlreadyExists,
    AuditExpungeEntityPresent,
    AuditExpungeHasEdges,
    AuditExpungeInvalidTarget,
    Busy,
    EmailAlreadyExists,
    GroupAlreadyExists,
    NameAlreadyExists,
    /// The id is taken by an entity of the other kind (identity or group).
    IdInUse,
    IdentityNotFound,
    GroupNotFound,
    KeyTooLong,
    HasEdges,
    /// The handle is taken by another identity.
    HandleTaken,
    /// The identity's type may not carry a handle.
    HandleNotAllowed,
    /// A deleted identity may not carry an email.
    EmailNotAllowed,
    /// The identity is deleted; it is treated as nonexistent.
    IdentityDeleted,
    Storage,
};

pub const Failure = struct {
    err: OpError,
    /// Static name of the underlying error, for messages and logs.
    detail: []const u8,
    /// Credential damage context for the single error line, when applicable.
    credential_damage: ?credential_store_mod.Damage = null,
};

pub const Result = union(enum) {
    ok,
    verified: bool,
    failed: Failure,
};

pub const EdgeFields = struct {
    from: []const u8,
    edge_type: []const u8,
    to: []const u8,
    data: []const u8 = "",
};

/// `set_handle` fields; `handle` is already normalized, null removes it.
pub const SetHandleFields = struct {
    id: []const u8,
    handle: ?[]const u8,
    updated_at: u64,
};

pub const AuditExpungeFields = struct {
    target: []const u8,
    /// Filled by the writer when job creation commits.
    job: ?audit_store.ExpungeJob = null,
};

/// Request fields of a write. Slices are borrowed by `Op.create`, which
/// copies them; inside an op they point into the op's own allocation.
pub const Fields = union(OpKind) {
    /// Attributes are not copied; they must be empty.
    create_identity: identity_store_mod.Identity,
    delete_identity: []const u8,
    /// Attributes are not copied; they must be empty.
    create_group: group_store_mod.Group,
    delete_group: []const u8,
    add_edge: EdgeFields,
    remove_edge: EdgeFields,
    set_handle: SetHandleFields,
    set_password: struct { id: []const u8, phc: []const u8, scram: ?[]const u8 },
    upgrade_scram: struct { id: []const u8, phc: []const u8, scram: []const u8 },
    set_totp: struct { id: []const u8, secret: []const u8 },
    verify_totp: struct { id: []const u8, code: u32, now: u64 },
    remove_credential: struct { id: []const u8, kind: credential_store_mod.CredentialKind },
    audit_expunge: AuditExpungeFields,
};

/// Where a completed op's reply goes and the copied client context.
pub const Route = struct {
    loop: u16,
    slot: u32,
    generation: u32,
    request_id: u32,
    context: ClientContext,
};

/// One write request: routing, a private copy of its fields and, once the
/// writer is done, its result. Header and strings share one allocation.
pub const Op = struct {
    route: Route,
    fields: Fields,
    result: Result = .ok,
    alloc_len: usize,

    const Bytes = []align(@alignOf(Op)) u8;

    /// Allocate an op holding a copy of every string in `fields`.
    pub fn create(
        allocator: std.mem.Allocator,
        route: Route,
        fields: Fields,
    ) error{OutOfMemory}!*Op {
        switch (fields) {
            .set_password => |*f| if (f.scram) |scram| {
                assert(scram.len == crypto.CREDENTIAL_LEN);
            },
            .upgrade_scram => |*f| assert(f.scram.len == crypto.CREDENTIAL_LEN),
            .set_totp => |*f| assert(f.secret.len == crypto.TOTP_SECRET_LEN),
            else => {},
        }
        const len = @sizeOf(Op) + stringBytes(&fields);
        const bytes: Bytes = try allocator.alignedAlloc(u8, .of(Op), len);
        const op: *Op = @ptrCast(bytes.ptr);
        var tail: []u8 = bytes[@sizeOf(Op)..];
        op.* = .{ .route = route, .fields = copyFields(&fields, &tail), .alloc_len = len };
        assert(tail.len == 0);
        return op;
    }

    pub fn destroy(self: *Op, allocator: std.mem.Allocator) void {
        const bytes: Bytes = @as([*]align(@alignOf(Op)) u8, @ptrCast(self))[0..self.alloc_len];
        crypto.secureZero(bytes);
        allocator.free(bytes);
    }

    pub fn kind(self: *const Op) OpKind {
        return std.meta.activeTag(self.fields);
    }

    /// Written maximum of store keys this op puts or deletes.
    pub fn storeKeysMax(self: *const Op, delete_edges_max: u32) u32 {
        return switch (self.fields) {
            .create_identity => identity_store_mod.CREATE_KEYS_MAX,
            .delete_identity => identity_store_mod.removeKeysMax(delete_edges_max),
            .create_group => group_store_mod.CREATE_KEYS_MAX,
            .delete_group => group_store_mod.removeKeysMax(delete_edges_max),
            .add_edge, .remove_edge => 2,
            .set_handle => identity_store_mod.SET_HANDLE_KEYS_MAX,
            .set_password => 2,
            .upgrade_scram, .set_totp, .verify_totp => 1,
            .remove_credential => credential_store_mod.KEYS_MAX,
            .audit_expunge => 2,
        };
    }

    /// Worst-case audit keys reserved for this recorded op: record parts
    /// and the two keys of a closed block (filter and block state).
    pub fn auditKeysMax(self: *const Op, delete_edges_max: u32) u32 {
        return switch (self.fields) {
            .set_handle, .upgrade_scram, .verify_totp, .audit_expunge => 0,
            .delete_identity, .delete_group => blk: {
                const parts: u32 = @intCast(audit_store.deletePartsMax(delete_edges_max));
                break :blk parts + 2;
            },
            else => 1 + 2,
        };
    }

    /// Worst-case pending bytes reserved before admission, including part
    /// headers and record keys in the pending buffer budget.
    pub fn auditBytesMax(self: *const Op, delete_edges_max: u32) usize {
        return switch (self.fields) {
            .set_handle, .upgrade_scram, .verify_totp, .audit_expunge => 0,
            .delete_identity, .delete_group => blk: {
                const parts = audit_store.deletePartsMax(delete_edges_max);
                break :blk parts * audit_store.MAX_DELETE_PART_BYTES;
            },
            else => audit_store.MAX_NORMAL_RECORD_RESERVE,
        };
    }

    /// Written maximum of keys this op puts or deletes.
    pub fn keysMax(self: *const Op, delete_edges_max: u32) u32 {
        return self.storeKeysMax(delete_edges_max) + self.auditKeysMax(delete_edges_max);
    }

    pub fn isRecorded(op_kind: OpKind) bool {
        return switch (op_kind) {
            .set_handle, .upgrade_scram, .verify_totp, .audit_expunge => false,
            else => true,
        };
    }

    fn stringBytes(fields: *const Fields) usize {
        return switch (fields.*) {
            .create_identity => |*i| blk: {
                assert(i.attributes.len == 0);
                break :blk i.id.len + i.display_name.len + (if (i.email) |e| e.len else 0) +
                    (if (i.handle) |hd| hd.len else 0);
            },
            .create_group => |*g| blk: {
                assert(g.attributes.len == 0);
                break :blk g.id.len + g.name.len + if (g.description) |d| d.len else 0;
            },
            .delete_identity, .delete_group => |id| id.len,
            .add_edge, .remove_edge => |*e| e.from.len + e.edge_type.len + e.to.len + e.data.len,
            .set_handle => |*s| s.id.len + if (s.handle) |h| h.len else 0,
            .set_password => |*f| f.id.len + f.phc.len + (if (f.scram) |s| s.len else 0),
            .upgrade_scram => |*f| f.id.len + f.phc.len + f.scram.len,
            .set_totp => |*f| f.id.len + f.secret.len,
            .verify_totp => |*f| f.id.len,
            .remove_credential => |*f| f.id.len,
            .audit_expunge => |*f| f.target.len,
        };
    }

    fn copyFields(fields: *const Fields, tail: *[]u8) Fields {
        return switch (fields.*) {
            .create_identity => |i| .{ .create_identity = .{
                .id = take(tail, i.id),
                .display_name = take(tail, i.display_name),
                .email = if (i.email) |e| take(tail, e) else null,
                .handle = if (i.handle) |hd| take(tail, hd) else null,
                .identity_type = i.identity_type,
                .status = i.status,
                .created_at = i.created_at,
                .updated_at = i.updated_at,
                .attributes = &.{},
            } },
            .create_group => |g| .{ .create_group = .{
                .id = take(tail, g.id),
                .name = take(tail, g.name),
                .description = if (g.description) |d| take(tail, d) else null,
                .group_type = g.group_type,
                .created_at = g.created_at,
                .updated_at = g.updated_at,
                .attributes = &.{},
            } },
            .delete_identity => |id| .{ .delete_identity = take(tail, id) },
            .delete_group => |id| .{ .delete_group = take(tail, id) },
            .add_edge => |e| .{ .add_edge = copyEdge(tail, e) },
            .remove_edge => |e| .{ .remove_edge = copyEdge(tail, e) },
            .set_handle => |s| .{ .set_handle = .{
                .id = take(tail, s.id),
                .handle = if (s.handle) |h| take(tail, h) else null,
                .updated_at = s.updated_at,
            } },
            .set_password => |f| .{ .set_password = .{
                .id = take(tail, f.id),
                .phc = take(tail, f.phc),
                .scram = if (f.scram) |s| take(tail, s) else null,
            } },
            .upgrade_scram => |f| .{ .upgrade_scram = .{
                .id = take(tail, f.id),
                .phc = take(tail, f.phc),
                .scram = take(tail, f.scram),
            } },
            .set_totp => |f| .{ .set_totp = .{
                .id = take(tail, f.id),
                .secret = take(tail, f.secret),
            } },
            .verify_totp => |f| .{ .verify_totp = .{
                .id = take(tail, f.id),
                .code = f.code,
                .now = f.now,
            } },
            .remove_credential => |f| .{ .remove_credential = .{
                .id = take(tail, f.id),
                .kind = f.kind,
            } },
            .audit_expunge => |f| .{ .audit_expunge = .{
                .target = take(tail, f.target),
                .job = f.job,
            } },
        };
    }

    fn copyEdge(tail: *[]u8, e: EdgeFields) EdgeFields {
        return .{
            .from = take(tail, e.from),
            .edge_type = take(tail, e.edge_type),
            .to = take(tail, e.to),
            .data = take(tail, e.data),
        };
    }

    fn take(tail: *[]u8, s: []const u8) []const u8 {
        assert(tail.len >= s.len);
        const out = tail.*[0..s.len];
        @memcpy(out, s);
        tail.* = tail.*[s.len..];
        return out;
    }
};

pub const SubmitError = error{ Busy, Stopped };

fn storageFailure(detail: []const u8) Result {
    return .{ .failed = .{ .err = error.Storage, .detail = detail } };
}

pub fn Writer(comptime Backend: type) type {
    const IdentityStore = identity_store_mod.IdentityStore(Backend);
    const GroupStore = group_store_mod.GroupStore(Backend);
    const EdgeStore = edge_store_mod.EdgeStore(Backend);
    const CredentialStore = credential_store_mod.CredentialStore(Backend);

    return struct {
        const Self = @This();
        const Batch = Backend.WriteBatch;
        const AuditStore = audit_store.AuditStore(Backend);

        /// Every error a store operation inside the writer can return.
        /// Coercing to it checks at compile time that `classify` sees each.
        const StoreError = Backend.Error || EdgeStore.RecordSinkError || error{
            IdentityAlreadyExists,
            EmailAlreadyExists,
            GroupAlreadyExists,
            NameAlreadyExists,
            IdInUse,
            IdentityNotFound,
            GroupNotFound,
            KeyTooLong,
            HandleTaken,
            HandleNotAllowed,
            EmailNotAllowed,
            IdentityDeleted,
            MalformedEdgeKey,
            InvalidPhc,
            InvalidTotpSecret,
            CredentialDamaged,
            OutOfMemory,
        };

        /// Outcome of one op inside its child transaction.
        const Applied = union(enum) {
            ok,
            no_record,
            verified: bool,
            failed: Failure,
            map_full,
            txn_full,
        };

        const PendingRecord = struct {
            start: u32,
            end: u32,
            parts: u16,
            wall_sec: u64,
            wall_nsec: u32,
        };

        /// Outcome of one group.
        const GroupOutcome = union(enum) {
            /// The first `n` ops committed (each succeeded or failed alone).
            committed: usize,
            /// The first `n` ops failed together: their transaction could
            /// not begin or commit.
            failed: usize,
            /// Nothing committed after the first `n` ops were tried; grow
            /// the map and run the group again.
            map_full: usize,
        };

        /// Outcome of one quiesce-and-grow attempt.
        const GrowOutcome = enum {
            /// The map grew; retry the group.
            grown,
            /// Growing failed; the sticky `grow_failed` applies.
            failed,
            /// A read transaction was active outside the barrier: a bug in
            /// the caller, not map exhaustion.
            readers_active,
            /// A compacting copy was active without the gate: the same class
            /// of bug as an unregistered reader, not map exhaustion.
            copy_active,
        };

        const Loop = struct {
            ep: *born.EvPort,
            mutex: std.Thread.Mutex = .{},
            ring: []*Op = &.{},
            head: usize = 0,
            len: usize = 0,
            /// Barrier epoch this loop last acknowledged.
            acked_epoch: u64 = 0,
            /// Stopped serving: counts as acknowledged for every barrier.
            detached: bool = false,
        };

        /// Thread-safe; ops and the writer's scratch arena come from it.
        allocator: std.mem.Allocator,
        db: *Backend,
        ring: *const credential_crypto.KeyRing,
        /// Shared backup copy/growth gate; null only in tests that do not
        /// exercise backup growth.
        backup: ?*backup.Manager = null,
        work: credential_crypto.Work = .{},
        /// Writer-thread credential damage log limiter, shared in code
        /// with the workers.
        damage_log: credential_store_mod.DamageLogLimiter = .{},
        config: Config,

        loops: [LOOPS_MAX]Loop = undefined,
        loop_count: u16 = 0,
        thread: ?std.Thread = null,

        // Submission queue, guarded by `mutex`; the writer waits on `cond`.
        mutex: std.Thread.Mutex = .{},
        cond: std.Thread.Condition = .{},
        queue: []*Op = &.{},
        queue_head: usize = 0,
        queue_len: usize = 0,
        stopping: bool = false,
        /// Ops submitted and not yet popped as completions. Incremented
        /// under `mutex`, decremented by loops without it; monotonic
        /// ordering suffices because the rings carry the data under their
        /// own mutexes and a stale value only makes `submit` stricter.
        outstanding: std.atomic.Value(u32) = .init(0),

        // Quiesce barrier, guarded by `barrier_mutex`.
        barrier_mutex: std.Thread.Mutex = .{},
        barrier_cond: std.Thread.Condition = .{},
        barrier_epoch: u64 = 0,
        /// Read by loops without the mutex on every wake: acquire pairs
        /// with the writer's release so a loop that sees it set also sees
        /// the new epoch once it takes the mutex.
        barrier_active: std.atomic.Value(bool) = .init(false),

        // Writer-thread state.
        taken: []*Op = &.{},
        /// Destination loop of each op of the group being routed.
        route_loops: []u16 = &.{},
        /// Tests only: runs on the writer thread right after `route` pushed
        /// a group's ops to one loop, standing in for that loop popping
        /// them at once.
        test_after_push: if (builtin.is_test) ?*const fn (*Self, u16) void else void =
            if (builtin.is_test) null else {},
        /// Tests only: runs on the writer thread after taking the growth
        /// gate and cancelling an active copy, before raising the barrier.
        test_before_barrier: if (builtin.is_test) ?*const fn (*Self) void else void =
            if (builtin.is_test) null else {},
        /// Tests only: runs after apply and before child commit with the
        /// child batch opaque pointer.
        test_after_apply: if (builtin.is_test) ?*const fn (*anyopaque, *anyopaque) void else void =
            if (builtin.is_test) null else {},
        test_after_apply_ctx: if (builtin.is_test) ?*anyopaque else void =
            if (builtin.is_test) null else {},
        /// Tests only: runs after the parent audit append and before the
        /// parent commit.
        test_before_commit: if (builtin.is_test) ?*const fn (*anyopaque, *Self) void else void =
            if (builtin.is_test) null else {},
        test_before_commit_ctx: if (builtin.is_test) ?*anyopaque else void =
            if (builtin.is_test) null else {},
        /// Tests only: runs on writer thread before a cleanup write batch opens.
        test_before_cleanup_txn: if (builtin.is_test) ?*const fn (?*anyopaque, *Self) void else void =
            if (builtin.is_test) null else {},
        test_before_cleanup_txn_ctx: if (builtin.is_test) ?*anyopaque else void =
            if (builtin.is_test) null else {},
        /// Tests only: runs on writer thread after a cleanup delete txn commits.
        test_after_cleanup_txn: if (builtin.is_test) ?*const fn (?*anyopaque, *Self) void else void =
            if (builtin.is_test) null else {},
        test_after_cleanup_txn_ctx: if (builtin.is_test) ?*anyopaque else void =
            if (builtin.is_test) null else {},
        /// Tests only: runs when a pass summary is logged, before counters reset.
        test_pass_summary: if (builtin.is_test) ?*const fn (?*anyopaque, *Self, []const u8) void else void =
            if (builtin.is_test) null else {},
        test_pass_summary_ctx: if (builtin.is_test) ?*anyopaque else void =
            if (builtin.is_test) null else {},
        /// Tests only: runs at the top of each writer loop turn before locks and drain.
        test_loop_pre_drain: if (builtin.is_test) ?*const fn (?*anyopaque, *Self, u64) void else void =
            if (builtin.is_test) null else {},
        test_loop_pre_drain_ctx: if (builtin.is_test) ?*anyopaque else void =
            if (builtin.is_test) null else {},
        /// Tests only: runs for each rate-limited rebuild failure summary line.
        test_rebuild_warn: if (builtin.is_test) ?*const fn (?*anyopaque, []const u8, u64, u32) void else void =
            if (builtin.is_test) null else {},
        test_rebuild_warn_ctx: if (builtin.is_test) ?*anyopaque else void =
            if (builtin.is_test) null else {},
        /// Tests only: runs on writer thread just before a cleanup maintenance unit.
        test_pre_maintenance: if (builtin.is_test) ?*const fn (?*anyopaque, *Self) void else void =
            if (builtin.is_test) null else {},
        test_pre_maintenance_ctx: if (builtin.is_test) ?*anyopaque else void =
            if (builtin.is_test) null else {},
        scratch: std.heap.ArenaAllocator,
        /// Growing the map failed; until a group commits, `MapFull` fails
        /// its group without another barrier.
        grow_failed: bool = false,

        // Audit writer state. The pending buffer is reused for every group.
        audit_pending_bytes: []u8 = &.{},
        audit_pending: []PendingRecord = &.{},
        audit_pending_len: usize = 0,
        audit_pending_count: usize = 0,
        audit_reserved_keys: u32 = 0,
        audit_attempt_has_record: bool = false,
        audit_attempt_parts: u32 = 0,
        audit_attempt_wall_sec: u64 = 0,
        audit_attempt_wall_nsec: u32 = 0,
        audit_state: audit_store.State = .{},
        audit_guard_sec: u64 = 0,
        audit_guard_nsec: u32 = 0,
        audit_guard_mono_ns: u64 = 0,
        audit_open_block: u64 = 0,
        audit_open_count: u32 = 0,
        audit_open_filter: [audit_store.BLOOM_BYTES]u8 =
            [_]u8{0} ** audit_store.BLOOM_BYTES,
        audit_open_min_sec: u64 = 0,
        audit_open_min_nsec: u32 = 0,
        audit_open_max_sec: u64 = 0,
        audit_open_max_nsec: u32 = 0,
        audit_snapshot_filter: [audit_store.BLOOM_BYTES]u8 =
            [_]u8{0} ** audit_store.BLOOM_BYTES,
        audit_snapshot_seq: u64 = 0,
        audit_snapshot_block: u64 = 0,
        audit_snapshot_count: u32 = 0,
        audit_snapshot_min_sec: u64 = 0,
        audit_snapshot_min_nsec: u32 = 0,
        audit_snapshot_max_sec: u64 = 0,
        audit_snapshot_max_nsec: u32 = 0,
        audit_snapshot_open_dirty: bool = false,
        audit_snapshot_open_rebuild: FilterBuild = .{},
        audit_snapshot_open_rebuild_timer: u64 = std.math.maxInt(u64),

        // Bounded incremental filter/accumulator rebuild state (writer thread).
        open_accum_dirty: bool = false,
        open_rebuild: FilterBuild = .{},
        /// Own read-only schedule due time for open_rebuild; maxInt when idle.
        next_open_rebuild_mono_ns: u64 = std.math.maxInt(u64),
        open_rebuild_steps_completed: u64 = 0,
        dirty_rebuild: FilterBuild = .{},
        exp_build: FilterBuild = .{},

        // Test-only decoded-record counter for the current maintenance step.
        test_step_decodes: u64 = 0,
        test_step_decodes_max: u64 = 0,

        // Retention, cleanup and disk space state owned by the writer thread.
        audit_prune: audit_store.PruneState = .{},
        published_disk: audit_retention.PublishedDiskStats = .{},
        next_cleanup_mono_ns: u64 = 0,
        next_guard_persist_mono_ns: u64 = 0,
        next_disk_check_mono_ns: u64 = 0,
        cleanup_pass_txns: u16 = 0,
        cleanup_pass_examined: u64 = 0,
        pass_removed_records: u64 = 0,
        pass_removed_bytes: u64 = 0,
        /// Next block number context for the dirty scan; 0 at prefix start or wrap.
        dirty_scan_block: u64 = 0,
        /// Exact last `0x11` key consumed in this check's block scan; next seek
        /// starts at it and skips an exact match so removed or malformed keys
        /// never restart the scan within a check.
        dirty_scan_resume_key: [backend_mod.KEY_LEN_MAX]u8 = undefined,
        dirty_scan_resume_len: usize = 0,
        /// Independent due times for record sweep, block scan, expunge and
        /// open-accumulator rebuild schedules. `next_cleanup_mono_ns` is the
        /// minimum of all four due times.
        next_record_cleanup_mono_ns: u64 = 0,
        next_block_scan_mono_ns: u64 = 0,
        /// Third independent schedule: active expunge job only. Dormant jobs
        /// keep this at `maxInt(u64)` so expunge never parks a timer.
        next_expunge_mono_ns: u64 = std.math.maxInt(u64),
        expunge_window_txns: u32 = 0,
        expunge_job: ?audit_store.ExpungeJob = null,
        published_expunge: audit_store.PublishedExpunge = .{},
        maint_rr: u2 = 2,
        /// Tests only: forces this many upcoming expunge steps to fail.
        test_expunge_fail_budget: u32 = 0,
        test_pre_expunge_step: if (builtin.is_test) ?*const fn (?*anyopaque, *Self) void else void =
            if (builtin.is_test) null else {},
        test_pre_expunge_step_ctx: if (builtin.is_test) ?*anyopaque else void =
            if (builtin.is_test) null else {},
        /// Alternates which half runs when both are due on the same turn.
        next_record_turn: bool = false,
        /// Block scan's own write-transaction budget (1 s pause at 16 attempts,
        /// counting failed rebuilds). `cleanup_pass_txns` and pass totals below
        /// belong to the record half only.
        rebuild_pass_txns: u16 = 0,
        rebuild_failures_pending: u32 = 0,
        rebuild_last_fail_block: u64 = 0,
        rebuild_last_fail_err: anyerror = error.CommitFailed,
        /// Monotonic counts of each half's own 60 s idle timer settings.
        record_idle_cycles: u64 = 0,
        block_idle_cycles: u64 = 0,
        /// Total block-scan steps executed by this writer (test-readable).
        dirty_steps_completed: u64 = 0,
        disk_warn_below: bool = false,
        disk_warn_last_mono_ns: u64 = 0,
        gap_warn_last_mono_ns: u64 = 0,
        stats_cleanup_scans: std.atomic.Value(u64) = .init(0),
        stats_cleanup_txns: std.atomic.Value(u64) = .init(0),
        stats_cleanup_records: std.atomic.Value(u64) = .init(0),
        stats_cleanup_bytes: std.atomic.Value(u64) = .init(0),
        stats_cleanup_failures: std.atomic.Value(u64) = .init(0),
        stats_filter_rebuilds: std.atomic.Value(u64) = .init(0),
        stats_filter_rebuild_ns_total: std.atomic.Value(u64) = .init(0),
        stats_filter_rebuild_ns_max: std.atomic.Value(u64) = .init(0),
        stats_guard_persists: std.atomic.Value(u64) = .init(0),

        /// Statistics, monotonic counters read after joins or for logs.
        stats_groups: std.atomic.Value(u64) = .init(0),
        stats_ops: std.atomic.Value(u64) = .init(0),
        stats_group_ops_max: std.atomic.Value(u64) = .init(0),
        stats_grows: std.atomic.Value(u64) = .init(0),

        /// Initialize in place; the writer must not move afterwards.
        pub fn init(
            self: *Self,
            allocator: std.mem.Allocator,
            db: *Backend,
            ring: *const credential_crypto.KeyRing,
            config: Config,
        ) !void {
            if (config.batch_max == 0 or config.batch_max > config_mod.WRITER_BATCH_LIMIT) {
                return error.InvalidBatch;
            }
            if (config.dirty_keys_max == 0) return error.InvalidDirtyKeys;
            if (config.queue_capacity < config.batch_max) return error.InvalidQueueCapacity;
            const queue = try allocator.alloc(*Op, config.queue_capacity);
            errdefer allocator.free(queue);
            const taken = try allocator.alloc(*Op, config.batch_max);
            errdefer allocator.free(taken);
            const route_loops = try allocator.alloc(u16, config.batch_max);
            errdefer allocator.free(route_loops);
            const pending_bytes = try allocator.alloc(u8, AUDIT_PENDING_BYTES_MAX);
            errdefer allocator.free(pending_bytes);
            const pending = try allocator.alloc(PendingRecord, config.batch_max);
            errdefer allocator.free(pending);
            self.* = .{
                .allocator = allocator,
                .db = db,
                .ring = ring,
                .work = .{},
                .damage_log = .{},
                .config = config,
                .queue = queue,
                .taken = taken,
                .route_loops = route_loops,
                .scratch = std.heap.ArenaAllocator.init(allocator),
                .audit_pending_bytes = pending_bytes,
                .audit_pending = pending,
            };
            errdefer self.scratch.deinit();
            try self.initAuditState();
            self.refreshDiskStats();
        }

        /// Free the queue and rings. The writer is stopped and every loop
        /// has popped its completions.
        pub fn deinit(self: *Self) void {
            assert(self.thread == null);
            assert(self.queue_len == 0);
            assert(self.outstanding.load(.monotonic) == 0);
            for (self.loops[0..self.loop_count]) |*l| {
                assert(l.len == 0);
                self.allocator.free(l.ring);
            }
            self.allocator.free(self.queue);
            self.allocator.free(self.taken);
            self.allocator.free(self.route_loops);
            self.allocator.free(self.audit_pending_bytes);
            self.allocator.free(self.audit_pending);
            self.work.wipe();
            self.scratch.deinit();
            self.* = undefined;
        }

        fn initAuditState(self: *Self) !void {
            var txn = try self.db.readTxn();
            defer txn.abort();
            const state = try AuditStore.validateStartupIn(&txn);
            const prune = (AuditStore.loadPruneIn(&txn) catch return error.InvalidPruneState) orelse
                return error.InvalidPruneState;
            if (state.schema_version != audit_store.SCHEMA_VERSION or state.next_seq == 0) {
                return error.InvalidAuditState;
            }
            self.audit_state = state;
            self.audit_prune = prune;
            // Startup begins a fresh idle check from the oldest present record,
            // never from a persisted mid-log cursor.
            self.audit_prune.cursor_seq = 0;
            self.audit_prune.cursor_part = 0;
            self.dirty_scan_block = 0;
            self.dirty_scan_resume_len = 0;
            const init_due = self.nowMonoNs();
            self.next_record_cleanup_mono_ns = if (self.config.retention_days == null)
                std.math.maxInt(u64)
            else
                init_due;
            self.next_block_scan_mono_ns = init_due;
            if (try txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE)) |raw_job| {
                self.expunge_job = audit_store.decodeExpungeJob(raw_job) catch
                    return error.InvalidAuditState;
            } else {
                self.expunge_job = null;
            }
            if (self.expunge_job) |job| {
                if (job.pos_seq > state.next_seq) return error.InvalidAuditState;
                self.next_expunge_mono_ns = init_due;
            } else {
                self.next_expunge_mono_ns = std.math.maxInt(u64);
            }
            self.published_expunge.storeJob(if (self.expunge_job) |*j| j else null);
            self.next_open_rebuild_mono_ns = std.math.maxInt(u64);
            self.syncCleanupMinDue();
            self.next_record_turn = false;
            self.rebuild_pass_txns = 0;
            self.rebuild_failures_pending = 0;
            self.audit_guard_sec = prune.guard_sec;
            self.audit_guard_nsec = prune.guard_nsec;
            self.audit_guard_mono_ns = self.nowMonoNs();
            self.audit_open_block = (self.audit_state.next_seq - 1) /
                audit_store.BLOOM_BLOCK_RECORDS;
            self.audit_open_count = 0;
            self.audit_open_min_sec = 0;
            self.audit_open_min_nsec = 0;
            self.audit_open_max_sec = 0;
            self.audit_open_max_nsec = 0;
            audit_store.bloomClear(&self.audit_open_filter);
            try self.rebuildOpenBlockIn(&txn);
            self.open_accum_dirty = false;
            self.open_rebuild = .{};
            self.dirty_rebuild = .{};
            self.exp_build = .{};
        }

        fn decodeMaint(self: *Self, bytes: []const u8) !audit_store.DecodedRecord {
            if (comptime builtin.is_test) self.test_step_decodes += 1;
            return audit_store.decodeRecord(bytes);
        }

        /// Startup-only exact open-block rebuild. Maintenance steps never call
        /// this whole-block scan; they use bounded incremental builders.
        fn rebuildOpenBlockIn(self: *Self, txn: anytype) !void {
            self.audit_open_count = 0;
            self.audit_open_min_sec = 0;
            self.audit_open_min_nsec = 0;
            self.audit_open_max_sec = 0;
            self.audit_open_max_nsec = 0;
            audit_store.bloomClear(&self.audit_open_filter);
            const block = self.audit_open_block;
            const first = audit_store.blockFirstSeq(block);
            const end_seq = self.audit_state.next_seq;
            var key_buf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            const start_key = audit_store.recordKey(&key_buf, first, 0);
            var it = try txn.iteratorFrom(
                audit_store.NS_AUDIT,
                &[_]u8{audit_store.RECORD_PREFIX},
                start_key,
            );
            defer it.deinit();
            var found: u32 = 0;
            var last_seq: ?u64 = null;
            var first_time = true;
            while (try it.next()) |entry| {
                const seq = audit_store.keySeq(entry.key) orelse return error.InvalidAuditState;
                if (seq < first) continue;
                if (seq >= end_seq) break;
                const record = self.decodeMaint(entry.value) catch
                    return error.InvalidAuditState;
                audit_store.addDecodedIdsToFilter(&record, &self.audit_open_filter);
                const new_seq = if (last_seq) |s| s != seq else true;
                if (new_seq) {
                    if (first_time) {
                        self.audit_open_min_sec = record.wall_sec;
                        self.audit_open_min_nsec = record.wall_nsec;
                        self.audit_open_max_sec = record.wall_sec;
                        self.audit_open_max_nsec = record.wall_nsec;
                        first_time = false;
                    } else {
                        const mn = audit_store.timeMin(
                            self.audit_open_min_sec,
                            self.audit_open_min_nsec,
                            record.wall_sec,
                            record.wall_nsec,
                        );
                        self.audit_open_min_sec = mn.sec;
                        self.audit_open_min_nsec = mn.nsec;
                        const mx = audit_store.timeMax(
                            self.audit_open_max_sec,
                            self.audit_open_max_nsec,
                            record.wall_sec,
                            record.wall_nsec,
                        );
                        self.audit_open_max_sec = mx.sec;
                        self.audit_open_max_nsec = mx.nsec;
                    }
                    found += 1;
                    last_seq = seq;
                }
            }
            self.audit_open_count = found;
        }

        const WallTime = struct { sec: u64, nsec: u32 };
        const TimeSample = struct {
            wall_sec: u64,
            wall_nsec: u32,
            guard_sec: u64,
            guard_nsec: u32,
        };

        fn realtimeNow() WallTime {
            const ts = std.posix.clock_gettime(.REALTIME) catch return .{ .sec = 0, .nsec = 0 };
            return .{
                .sec = @intCast(@max(ts.sec, 0)),
                .nsec = @intCast(@max(ts.nsec, 0)),
            };
        }

        fn monotonicNowNs() u64 {
            const ts = std.posix.clock_gettime(.MONOTONIC) catch return 0;
            const sec: u64 = @intCast(@max(ts.sec, 0));
            const nsec: u64 = @intCast(@max(ts.nsec, 0));
            const base_ns = std.math.mul(u64, sec, std.time.ns_per_s) catch
                std.math.maxInt(u64);
            return base_ns +| nsec;
        }

        fn nowMonoNs(self: *Self) u64 {
            if (self.config.clock_fn) |f| return f(self.config.clock_ctx).mono_ns;
            return monotonicNowNs();
        }

        fn nowWall(self: *Self) WallTime {
            if (self.config.clock_fn) |f| {
                const s = f(self.config.clock_ctx);
                return .{ .sec = s.wall_sec, .nsec = s.wall_nsec };
            }
            return realtimeNow();
        }

        fn advanceGuard(self: *Self, wall_sec: u64, wall_nsec: u32) WallTime {
            const step = audit_retention.advanceGuard(
                .{ .sec = self.audit_guard_sec, .nsec = self.audit_guard_nsec },
                self.audit_guard_mono_ns,
                self.nowMonoNs(),
                .{ .sec = wall_sec, .nsec = wall_nsec },
            );
            self.audit_guard_sec = step.guard.sec;
            self.audit_guard_nsec = step.guard.nsec;
            self.audit_guard_mono_ns = step.mono_ns;
            return .{ .sec = step.guard.sec, .nsec = step.guard.nsec };
        }

        fn sampleTime(self: *Self) TimeSample {
            const wall = self.nowWall();
            const guard = self.advanceGuard(wall.sec, wall.nsec);
            return .{
                .wall_sec = wall.sec,
                .wall_nsec = wall.nsec,
                .guard_sec = guard.sec,
                .guard_nsec = guard.nsec,
            };
        }

        /// Register an event loop before `start`; returns its index for
        /// `Route.loop`, `popCompletions` and `quiesceAck`.
        pub fn registerLoop(self: *Self, ep: *born.EvPort) !u16 {
            assert(self.thread == null);
            if (self.loop_count == LOOPS_MAX) return error.TooManyLoops;
            const ring = try self.allocator.alloc(*Op, self.config.queue_capacity);
            const index = self.loop_count;
            self.loops[index] = .{ .ep = ep, .ring = ring };
            self.loop_count += 1;
            return index;
        }

        /// Spawn the writer thread. Every loop is registered.
        pub fn start(self: *Self) !void {
            assert(self.thread == null);
            self.stopping = false;
            self.thread = try std.Thread.spawn(.{}, run, .{self});
        }

        /// Apply everything still queued, then join the thread. Every loop
        /// is detached from the barrier: the caller serves no more requests
        /// and holds no read transaction.
        pub fn stop(self: *Self) void {
            const thread = self.thread orelse return;
            {
                self.barrier_mutex.lock();
                defer self.barrier_mutex.unlock();
                for (self.loops[0..self.loop_count]) |*l| l.detached = true;
                self.barrier_cond.broadcast();
            }
            {
                self.mutex.lock();
                defer self.mutex.unlock();
                self.stopping = true;
                self.cond.signal();
            }
            thread.join();
            self.thread = null;
        }

        /// Queue an op. On success the writer owns it until its completion
        /// is popped. Ops queued before `start` wait for it. `error.Busy`:
        /// the queue is at capacity; `error.Stopped`: `stop` has begun. In
        /// both cases the caller still owns the op.
        pub fn submit(self: *Self, op: *Op) SubmitError!void {
            assert(op.route.loop < self.loop_count);
            self.mutex.lock();
            defer self.mutex.unlock();
            if (self.stopping) return error.Stopped;
            if (self.outstanding.load(.monotonic) >= self.config.queue_capacity) return error.Busy;
            assert(self.queue_len < self.queue.len);
            self.queue[(self.queue_head + self.queue_len) % self.queue.len] = op;
            self.queue_len += 1;
            _ = self.outstanding.fetchAdd(1, .monotonic);
            self.cond.signal();
        }

        /// Move up to `out.len` completed ops of `loop` into `out`; returns
        /// how many. The caller replies and destroys each.
        pub fn popCompletions(self: *Self, loop: u16, out: []*Op) usize {
            const l = &self.loops[loop];
            var n: usize = 0;
            {
                l.mutex.lock();
                defer l.mutex.unlock();
                while (n < out.len and l.len > 0) : (n += 1) {
                    out[n] = l.ring[l.head];
                    l.head = (l.head + 1) % l.ring.len;
                    l.len -= 1;
                }
            }
            if (n > 0) _ = self.outstanding.fetchSub(@intCast(n), .monotonic);
            return n;
        }

        /// A barrier waits for this loop's acknowledgement.
        pub fn quiesceRequested(self: *Self) bool {
            return self.barrier_active.load(.acquire);
        }

        /// Acknowledge a pending barrier and wait for its release. The
        /// caller holds no read transaction. Returns at once without one.
        pub fn quiesceAck(self: *Self, loop: u16) void {
            self.barrier_mutex.lock();
            defer self.barrier_mutex.unlock();
            const l = &self.loops[loop];
            if (!self.barrier_active.load(.monotonic)) return;
            const epoch = self.barrier_epoch;
            if (l.acked_epoch == epoch) return;
            l.acked_epoch = epoch;
            self.barrier_cond.broadcast();
            while (self.barrier_active.load(.monotonic) and self.barrier_epoch == epoch) {
                self.barrier_cond.wait(&self.barrier_mutex);
            }
        }

        /// The loop stops serving: barriers no longer wait for it. It holds
        /// no read transaction and never calls `quiesceAck` again. Its
        /// completions stay on its ring for the owner to free after `stop`.
        pub fn detachLoop(self: *Self, loop: u16) void {
            assert(loop < self.loop_count);
            self.barrier_mutex.lock();
            defer self.barrier_mutex.unlock();
            self.loops[loop].detached = true;
            // A barrier waiting in `quiesceAndGrow` re-checks `allAcked`.
            self.barrier_cond.broadcast();
        }

        // -- Writer thread --

        /// Writer loop. Queued writes run first every iteration; each loop
        /// turn runs at most one maintenance write unit afterwards, so
        /// cleanup transactions never run back to back without checking for
        /// queued writes and writes are served before the next one. Waits on
        /// the existing condition variable with a relative deadline to the
        /// next maintenance deadline.
        fn run(self: *Self) void {
            const start_mono = self.nowMonoNs();
            // Startup pass for both schedules is due now.
            self.next_record_cleanup_mono_ns = if (self.config.retention_days == null)
                std.math.maxInt(u64)
            else
                start_mono;
            self.next_block_scan_mono_ns = start_mono;
            self.next_expunge_mono_ns = if (self.expunge_job != null)
                start_mono
            else
                std.math.maxInt(u64);
            self.next_open_rebuild_mono_ns = std.math.maxInt(u64);
            self.syncCleanupMinDue();
            self.next_guard_persist_mono_ns = start_mono +|
                audit_retention.GUARD_PERSIST_INTERVAL_NS;
            self.next_disk_check_mono_ns = start_mono +|
                audit_retention.DISK_CHECK_INTERVAL_NS; // startup statvfs already published

            while (true) {
                if (comptime builtin.is_test) {
                    if (self.test_loop_pre_drain) |hook| {
                        hook(self.test_loop_pre_drain_ctx, self, self.dirty_steps_completed);
                    }
                }
                var n: usize = 0;
                var stopping_now = false;
                self.mutex.lock();
                if (self.queue_len == 0 and !self.stopping and
                    !self.maintenanceDueNowLocked())
                {
                    const timeout_ns = self.maintenanceWaitTimeoutLocked();
                    self.cond.timedWait(&self.mutex, timeout_ns) catch {};
                }
                n = self.drainQueueLocked();
                stopping_now = self.stopping and self.queue_len == 0 and n == 0;
                self.mutex.unlock();

                if (n > 0) self.processTaken(self.taken[0..n]);
                if (stopping_now) break;
                self.runDueMaintenanceStep();
            }
            self.persistShutdownState();
            _ = self.scratch.reset(.free_all);
        }

        /// Caller holds `mutex`. Moves up to `batch_max` queued ops into
        /// `taken` without blocking.
        fn drainQueueLocked(self: *Self) usize {
            const n = @min(self.queue_len, self.taken.len);
            for (self.taken[0..n]) |*slot| {
                slot.* = self.queue[self.queue_head];
                self.queue_head = (self.queue_head + 1) % self.queue.len;
            }
            self.queue_len -= n;
            return n;
        }

        fn maintenanceDueNowLocked(self: *Self) bool {
            const now = self.nowMonoNs();
            return now >= self.next_cleanup_mono_ns or
                now >= self.next_expunge_mono_ns or
                now >= self.next_guard_persist_mono_ns or
                now >= self.next_disk_check_mono_ns;
        }

        fn maintenanceWaitTimeoutLocked(self: *Self) u64 {
            const now = self.nowMonoNs();
            const d1 = @min(self.next_cleanup_mono_ns, self.next_expunge_mono_ns);
            const d2 = @min(d1, self.next_guard_persist_mono_ns);
            const next = @min(d2, self.next_disk_check_mono_ns);
            const diff = next -| now;
            return if (diff == 0) 1 else diff;
        }

        /// Wake the writer's existing wait so it re-evaluates injected-clock
        /// deadlines immediately without waiting real time.
        pub fn signalMaintenanceForTest(self: *Self) void {
            self.mutex.lock();
            defer self.mutex.unlock();
            self.cond.signal();
        }

        /// Commit `ops` in as many groups as the limits require and route
        /// every result.
        fn processTaken(self: *Self, ops: []*Op) void {
            var start_index: usize = 0;
            while (start_index < ops.len) {
                const n = self.commitWithGrowth(ops[start_index..]);
                assert(n >= 1);
                assert(start_index + n <= ops.len);
                self.route(ops[start_index..][0..n]);
                start_index += n;
            }
        }

        /// Commit one group from the front of `ops`, growing the map as
        /// needed. Returns how many ops it finished.
        fn commitWithGrowth(self: *Self, ops: []*Op) usize {
            var attempts: u8 = 0;
            while (true) {
                switch (self.commitGroup(ops)) {
                    .committed => |n| {
                        self.grow_failed = false;
                        return n;
                    },
                    .failed => |n| return n,
                    .map_full => |n| {
                        assert(n >= 1);
                        assert(n <= ops.len);
                        attempts += 1;
                        if (self.grow_failed or attempts > GROW_ATTEMPTS_MAX) {
                            return failMapFull(ops[0..n], attempts);
                        }
                        switch (self.quiesceAndGrow()) {
                            .grown => {},
                            .readers_active => {
                                // A bug, not exhaustion: no sticky failure.
                                _ = failGroup(ops[0..n], "ReadersActive");
                                return n;
                            },
                            .copy_active => {
                                _ = failGroup(ops[0..n], "CopyActive");
                                return n;
                            },
                            .failed => {
                                self.grow_failed = true;
                                return failMapFull(ops[0..n], attempts);
                            },
                        }
                    },
                }
            }
        }

        /// The map cannot hold the group: every op tried in it fails. An op
        /// that had already failed alone in an aborted attempt (for example
        /// `already_exists`) is reported as MapFull too, on purpose: nothing
        /// of the group committed, and a retry may answer differently.
        fn failMapFull(ops: []*Op, attempts: u8) usize {
            failure_log("write group of {d} ops failed: MapFull after {d} attempts", .{
                ops.len,
                attempts,
            });
            for (ops) |op| op.result = storageFailure("MapFull");
            return ops.len;
        }

        fn takeAuditSnapshot(self: *Self) void {
            self.audit_snapshot_seq = self.audit_state.next_seq;
            self.audit_snapshot_block = self.audit_open_block;
            self.audit_snapshot_count = self.audit_open_count;
            self.audit_snapshot_min_sec = self.audit_open_min_sec;
            self.audit_snapshot_min_nsec = self.audit_open_min_nsec;
            self.audit_snapshot_max_sec = self.audit_open_max_sec;
            self.audit_snapshot_max_nsec = self.audit_open_max_nsec;
            @memcpy(&self.audit_snapshot_filter, &self.audit_open_filter);
            self.audit_snapshot_open_dirty = self.open_accum_dirty;
            self.audit_snapshot_open_rebuild = self.open_rebuild;
            self.audit_snapshot_open_rebuild_timer = self.next_open_rebuild_mono_ns;
        }

        fn restoreAuditSnapshot(self: *Self) void {
            self.audit_state.next_seq = self.audit_snapshot_seq;
            self.audit_open_block = self.audit_snapshot_block;
            self.audit_open_count = self.audit_snapshot_count;
            self.audit_open_min_sec = self.audit_snapshot_min_sec;
            self.audit_open_min_nsec = self.audit_snapshot_min_nsec;
            self.audit_open_max_sec = self.audit_snapshot_max_sec;
            self.audit_open_max_nsec = self.audit_snapshot_max_nsec;
            @memcpy(&self.audit_open_filter, &self.audit_snapshot_filter);
            self.open_accum_dirty = self.audit_snapshot_open_dirty;
            self.open_rebuild = self.audit_snapshot_open_rebuild;
            self.next_open_rebuild_mono_ns = self.audit_snapshot_open_rebuild_timer;
        }

        fn resetAuditGroup(self: *Self) void {
            self.audit_pending_len = 0;
            self.audit_pending_count = 0;
            self.audit_reserved_keys = 0;
            self.audit_attempt_has_record = false;
            self.audit_attempt_parts = 0;
        }

        fn releaseAuditReservation(self: *Self, keys: u32) void {
            assert(self.audit_reserved_keys >= keys);
            self.audit_reserved_keys -= keys;
        }

        fn settleAuditReservation(
            self: *Self,
            reserved_keys: u32,
            used_keys: u32,
        ) void {
            assert(used_keys <= reserved_keys);
            self.releaseAuditReservation(reserved_keys);
            self.audit_reserved_keys += used_keys;
        }

        fn pendingAuditParts(self: *const Self) u32 {
            var total: u32 = 0;
            for (self.audit_pending[0..self.audit_pending_count]) |pending| {
                total += pending.parts;
            }
            return total;
        }

        fn noteAuditAttempt(self: *Self, t: TimeSample) void {
            self.audit_attempt_has_record = true;
            self.audit_attempt_wall_sec = t.wall_sec;
            self.audit_attempt_wall_nsec = t.wall_nsec;
        }

        fn appendPendingPart(
            self: *Self,
            record_bytes: []const u8,
            part: u16,
            bloom_positions: []const u32,
        ) error{RecordTooLarge}!void {
            if (record_bytes.len > audit_store.RECORD_MAX_BYTES) return error.RecordTooLarge;
            if (bloom_positions.len > audit_store.MAX_DELETE_BLOOM_POSITIONS) {
                return error.RecordTooLarge;
            }
            const pos = self.audit_pending_len;
            const positions_bytes = bloom_positions.len * audit_store.BLOOM_POSITION_BYTES;
            const needed = audit_store.PART_FIXED_BYTES + positions_bytes + record_bytes.len;
            if (pos > self.audit_pending_bytes.len or
                needed > self.audit_pending_bytes.len - pos)
            {
                return error.RecordTooLarge;
            }
            const bytes = self.audit_pending_bytes;
            @memset(bytes[pos..][0..audit_store.RECORD_KEY_LEN], 0);
            const header = pos + audit_store.RECORD_KEY_LEN;
            std.mem.writeInt(
                u32,
                bytes[header..][0..audit_store.PART_HEADER_BYTES],
                @intCast(record_bytes.len),
                .big,
            );
            std.mem.writeInt(u16, bytes[header + 4 ..][0..2], part, .big);
            bytes[header + 6] = @intCast(bloom_positions.len);
            var p = header + 7;
            for (bloom_positions) |bit| {
                std.mem.writeInt(
                    u32,
                    bytes[p..][0..audit_store.BLOOM_POSITION_BYTES],
                    bit,
                    .big,
                );
                p += audit_store.BLOOM_POSITION_BYTES;
            }
            @memcpy(bytes[p..][0..record_bytes.len], record_bytes);
            self.audit_pending_len = pos + needed;
            self.audit_attempt_parts += 1;
        }

        fn fillRecordContext(
            self: *Self,
            fields: *audit_store.RecordFields,
            op: *const Op,
            t: TimeSample,
        ) void {
            fields.wall_sec = t.wall_sec;
            fields.wall_nsec = t.wall_nsec;
            fields.guard_sec = t.guard_sec;
            fields.guard_nsec = t.guard_nsec;
            fields.log_id = self.audit_state.log_id;
            const ctx = &op.route.context;
            fields.client = ctx.name();
            fields.transport = ctx.transport;
            fields.peer_uid = ctx.peer_uid;
            fields.peer_bytes = ctx.peerBytes();
        }

        fn recordFailure(err: anytype) Applied {
            return .{ .failed = .{ .err = error.Storage, .detail = @errorName(err) } };
        }

        fn buildRecord(
            self: *Self,
            op: *const Op,
            credential_kind: ?u8,
            credential_types: ?u8,
        ) Applied {
            const t = self.sampleTime();
            var fields = audit_store.RecordFields{ .op = .set_password };
            switch (op.fields) {
                .create_identity => |i| {
                    fields.op = .create_identity;
                    fields.id = i.id;
                    fields.kind_type = @intFromEnum(i.identity_type);
                },
                .create_group => |g| {
                    fields.op = .create_group;
                    fields.id = g.id;
                    fields.kind_type = @intFromEnum(g.group_type);
                },
                .add_edge => |e| {
                    fields.op = .add_edge;
                    fields.from = e.from;
                    fields.edge_type = e.edge_type;
                    fields.to = e.to;
                },
                .remove_edge => |e| {
                    fields.op = .remove_edge;
                    fields.from = e.from;
                    fields.edge_type = e.edge_type;
                    fields.to = e.to;
                },
                .set_password => |f| {
                    fields.op = .set_password;
                    fields.id = f.id;
                },
                .set_totp => |f| {
                    fields.op = .set_totp;
                    fields.id = f.id;
                },
                .remove_credential => |f| {
                    fields.op = .remove_credential;
                    fields.id = f.id;
                    fields.credential_kind = @intFromEnum(f.kind);
                    fields.credential_types = credential_types;
                    assert(credential_kind != null);
                },
                .delete_identity, .delete_group, .set_handle, .upgrade_scram, .verify_totp, .audit_expunge => {
                    unreachable;
                },
            }
            self.fillRecordContext(&fields, op, t);
            var buf: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
            const encoded = audit_store.encodeRecord(&buf, &fields) catch |err|
                return recordFailure(err);
            const decoded = audit_store.decodeRecord(encoded) catch |err|
                return recordFailure(err);
            var positions: [audit_store.MAX_DELETE_BLOOM_POSITIONS]u32 = undefined;
            const count = audit_store.decodedBloomPositions(&decoded, &positions);
            if (count > audit_store.MAX_NORMAL_BLOOM_POSITIONS) {
                return recordFailure(error.RecordTooLarge);
            }
            self.appendPendingPart(encoded, 0, positions[0..count]) catch |err|
                return recordFailure(err);
            self.noteAuditAttempt(t);
            return .ok;
        }

        const DeleteBuilder = struct {
            w: *Self,
            op: *const Op,
            id: []const u8,
            credential_types: u8,
            time: TimeSample,
            part_index: u16 = 0,
            edge_count: usize = 0,
            edges: [audit_store.DELETE_EDGES_PER_PART]EdgeCopy = undefined,

            const EdgeCopy = struct {
                from: [audit_store.MAX_ID_LEN]u8 = undefined,
                from_len: u16 = 0,
                edge_type: [audit_store.MAX_EDGE_TYPE_LEN]u8 = undefined,
                edge_type_len: u8 = 0,
                to: [audit_store.MAX_ID_LEN]u8 = undefined,
                to_len: u16 = 0,
            };

            fn sinkCallback(
                ctx: *anyopaque,
                from: []const u8,
                edge_type: []const u8,
                to: []const u8,
            ) EdgeStore.RecordSinkError!void {
                const self: *DeleteBuilder = @ptrCast(@alignCast(ctx));
                try self.addEdge(from, edge_type, to);
            }

            fn addEdge(
                self: *DeleteBuilder,
                from: []const u8,
                edge_type: []const u8,
                to: []const u8,
            ) EdgeStore.RecordSinkError!void {
                if (from.len > audit_store.MAX_ID_LEN or
                    edge_type.len > audit_store.MAX_EDGE_TYPE_LEN or
                    to.len > audit_store.MAX_ID_LEN)
                {
                    return error.RecordTooLarge;
                }
                if (self.edge_count == audit_store.DELETE_EDGES_PER_PART) {
                    try self.flushPart(true);
                }
                const slot = &self.edges[self.edge_count];
                @memcpy(slot.from[0..from.len], from);
                slot.from_len = @intCast(from.len);
                @memcpy(slot.edge_type[0..edge_type.len], edge_type);
                slot.edge_type_len = @intCast(edge_type.len);
                @memcpy(slot.to[0..to.len], to);
                slot.to_len = @intCast(to.len);
                self.edge_count += 1;
            }

            fn flushPart(self: *DeleteBuilder, more: bool) EdgeStore.RecordSinkError!void {
                var triples: [audit_store.DELETE_EDGES_PER_PART]audit_store.EdgeTriple =
                    undefined;
                var i: usize = 0;
                while (i < self.edge_count) : (i += 1) {
                    const slot = &self.edges[i];
                    triples[i] = .{
                        .from = slot.from[0..slot.from_len],
                        .edge_type = slot.edge_type[0..slot.edge_type_len],
                        .to = slot.to[0..slot.to_len],
                    };
                }
                const op_code: audit_store.OpCode = switch (self.op.fields) {
                    .delete_identity => .delete_identity,
                    .delete_group => .delete_group,
                    else => unreachable,
                };
                var fields = audit_store.RecordFields{
                    .op = op_code,
                    .id = self.id,
                    .credential_types = self.credential_types,
                    .edges = triples[0..self.edge_count],
                    .part = self.part_index,
                    .more = more,
                };
                self.w.fillRecordContext(&fields, self.op, self.time);
                var buf: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                const encoded = audit_store.encodeRecord(&buf, &fields) catch |err|
                    return err;
                const decoded = audit_store.decodeRecord(encoded) catch |err|
                    return err;
                var positions: [audit_store.MAX_DELETE_BLOOM_POSITIONS]u32 = undefined;
                const count = audit_store.decodedBloomPositions(&decoded, &positions);
                self.w.appendPendingPart(encoded, self.part_index, positions[0..count]) catch |err|
                    return err;
                self.w.noteAuditAttempt(self.time);
                self.part_index += 1;
                self.edge_count = 0;
            }
        };

        /// One write transaction: each op in a child, then one commit.
        fn commitGroup(self: *Self, ops: []*Op) GroupOutcome {
            _ = self.scratch.reset(.retain_capacity);
            self.resetAuditGroup();
            var parent = self.db.writeBatch() catch |err| {
                self.resetAuditGroup();
                return failGroup(ops[0..1], @errorName(err));
            };
            self.takeAuditSnapshot();
            const edges_max = self.config.delete_edges_max;
            var n: usize = 0;
            while (n < ops.len) {
                const op = ops[n];
                // Job creation commits in its own top-level write transaction
                // and runs its refusals and job-key write atomically there.
                if (n > 0 and op.kind() == .audit_expunge) break;
                const recorded = Op.isRecorded(op.kind());
                const store_keys = op.storeKeysMax(edges_max);
                const audit_keys: u32 = if (recorded) op.auditKeysMax(edges_max) else 0;
                const audit_bytes: usize = if (recorded) op.auditBytesMax(edges_max) else 0;
                const state_key: u32 = if (self.audit_pending_count > 0 or recorded) 1 else 0;
                const keys_needed = parent.writes + self.audit_reserved_keys +
                    state_key + store_keys + audit_keys;
                const bytes_needed = self.audit_pending_len + audit_bytes;
                if (n > 0 and (keys_needed > self.config.dirty_keys_max or
                    bytes_needed > AUDIT_PENDING_BYTES_MAX))
                {
                    break;
                }
                self.audit_reserved_keys += audit_keys;
                switch (self.applyInChild(&parent, op, audit_keys, audit_bytes)) {
                    .ok => op.result = .ok,
                    .no_record => op.result = .ok,
                    .verified => |v| op.result = .{ .verified = v },
                    .failed => |f| op.result = .{ .failed = f },
                    .map_full => {
                        parent.abort();
                        self.resetAuditGroup();
                        return .{ .map_full = n + 1 };
                    },
                    .txn_full => {
                        // Retried first in the next group; alone it fails.
                        if (n > 0) break;
                        op.result = storageFailure("TxnFull");
                    },
                }
                n += 1;
                // An op above the budget runs alone; job creation also runs alone.
                if (op.kind() == .audit_expunge or
                    op.keysMax(edges_max) > self.config.dirty_keys_max) break;
            }
            assert(n >= 1);
            assert(self.audit_pending_len <= self.audit_pending_bytes.len);
            assert(self.audit_reserved_keys ==
                self.pendingAuditParts() + 2 * @as(u32, @intCast(self.audit_pending_count)));
            if (self.audit_pending_count > 0) {
                self.appendAuditRecords(&parent) catch |err| {
                    parent.abort();
                    self.restoreAuditSnapshot();
                    self.resetAuditGroup();
                    if (err == error.MapFull) return .{ .map_full = n };
                    return failGroup(ops[0..n], @errorName(err));
                };
            }
            if (builtin.is_test) {
                if (self.test_before_commit) |hook| {
                    hook(self.test_before_commit_ctx.?, self);
                }
            }
            parent.commit() catch |err| switch (err) {
                error.MapFull => {
                    self.restoreAuditSnapshot();
                    self.resetAuditGroup();
                    return .{ .map_full = n };
                },
                else => {
                    self.restoreAuditSnapshot();
                    self.resetAuditGroup();
                    return failGroup(ops[0..n], @errorName(err));
                },
            };
            self.resetAuditGroup();
            if (n == 1 and ops[0].kind() == .audit_expunge and ops[0].result == .ok) {
                self.expunge_job = ops[0].fields.audit_expunge.job.?;
                self.expunge_window_txns = 0;
                self.next_expunge_mono_ns = self.nowMonoNs();
                self.next_cleanup_mono_ns = @min(
                    self.next_cleanup_mono_ns,
                    self.next_expunge_mono_ns,
                );
                self.published_expunge.storeJob(&self.expunge_job.?);
            }
            _ = self.stats_groups.fetchAdd(1, .monotonic);
            _ = self.stats_ops.fetchAdd(n, .monotonic);
            _ = self.stats_group_ops_max.fetchMax(n, .monotonic);
            for (ops[0..n]) |op| {
                if (op.result == .failed and op.result.failed.err == error.Storage) {
                    self.logFailure(op);
                }
            }
            return .{ .committed = n };
        }

        fn appendAuditRecords(self: *Self, parent: *Batch) !void {
            assert(self.audit_pending_count > 0);
            var seq = self.audit_state.next_seq;
            for (self.audit_pending[0..self.audit_pending_count]) |pending| {
                const block = audit_store.blockNumberOfSeq(seq);
                if (block != self.audit_open_block) return error.InvalidAuditState;
                var pos: usize = pending.start;
                var part_index: u16 = 0;
                while (pos < pending.end) {
                    if (pending.end - pos < audit_store.PART_FIXED_BYTES) {
                        return error.InvalidAuditState;
                    }
                    const bytes = self.audit_pending_bytes;
                    const header = pos + audit_store.RECORD_KEY_LEN;
                    const len = std.mem.readInt(
                        u32,
                        bytes[header..][0..audit_store.PART_HEADER_BYTES],
                        .big,
                    );
                    if (len > audit_store.RECORD_MAX_BYTES) return error.InvalidAuditState;
                    const part = std.mem.readInt(u16, bytes[header + 4 ..][0..2], .big);
                    if (part != part_index) return error.InvalidAuditState;
                    const bloom_count = bytes[header + 6];
                    if (bloom_count > audit_store.MAX_DELETE_BLOOM_POSITIONS) {
                        return error.InvalidAuditState;
                    }
                    const positions_start = pos + audit_store.PART_FIXED_BYTES;
                    const positions_end = positions_start +
                        @as(usize, bloom_count) * audit_store.BLOOM_POSITION_BYTES;
                    const value_end = positions_end + len;
                    if (positions_end < positions_start or value_end > pending.end or
                        value_end < positions_end)
                    {
                        return error.InvalidAuditState;
                    }
                    var p = positions_start;
                    var bi: usize = 0;
                    while (bi < bloom_count) : (bi += 1) {
                        const bit = std.mem.readInt(
                            u32,
                            bytes[p..][0..audit_store.BLOOM_POSITION_BYTES],
                            .big,
                        );
                        audit_store.bloomSetPosition(&self.audit_open_filter, bit);
                        p += audit_store.BLOOM_POSITION_BYTES;
                    }
                    const value = bytes[positions_end..value_end];
                    var key_buf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
                    const key = audit_store.recordKey(&key_buf, seq, part);
                    @memcpy(bytes[pos..][0..audit_store.RECORD_KEY_LEN], key);
                    try parent.putAppend(audit_store.NS_AUDIT, key, value);
                    pos = value_end;
                    part_index += 1;
                }
                if (part_index == 0) return error.InvalidAuditState;
                assert(part_index == pending.parts);
                if (self.audit_open_count == 0) {
                    self.audit_open_min_sec = pending.wall_sec;
                    self.audit_open_min_nsec = pending.wall_nsec;
                    self.audit_open_max_sec = pending.wall_sec;
                    self.audit_open_max_nsec = pending.wall_nsec;
                } else {
                    const mn = audit_store.timeMin(
                        self.audit_open_min_sec,
                        self.audit_open_min_nsec,
                        pending.wall_sec,
                        pending.wall_nsec,
                    );
                    self.audit_open_min_sec = mn.sec;
                    self.audit_open_min_nsec = mn.nsec;
                    const mx = audit_store.timeMax(
                        self.audit_open_max_sec,
                        self.audit_open_max_nsec,
                        pending.wall_sec,
                        pending.wall_nsec,
                    );
                    self.audit_open_max_sec = mx.sec;
                    self.audit_open_max_nsec = mx.nsec;
                }
                self.audit_open_count += 1;
                if (seq == audit_store.blockLastSeq(block)) {
                    try self.writeClosingBlockMetaIn(parent, block);
                    self.audit_open_block = block + 1;
                    self.audit_open_count = 0;
                    audit_store.bloomClear(&self.audit_open_filter);
                    self.audit_open_min_sec = 0;
                    self.audit_open_min_nsec = 0;
                    self.audit_open_max_sec = 0;
                    self.audit_open_max_nsec = 0;
                }
                seq += 1;
            }
            self.audit_state.next_seq = seq;
            try AuditStore.putState(parent, &self.audit_state);
        }

        const CleanupSelection = struct {
            seqs: [audit_retention.CLEANUP_RECORDS_PER_TXN_MAX]u64 = undefined,
            sel_count: usize = 0,
            bytes_selected: u64 = 0,
            examined_count: u64 = 0,
            next_cursor_seq: u64 = 0,
            /// Sweep reached end of log or the first record whose guard time is
            /// still inside retention; next idle check starts from sequence 1.
            sweep_done: bool = false,
        };

        const PassDelta = struct { records: u64 = 0, bytes: u64 = 0 };

        fn runDueMaintenanceStep(self: *Self) void {
            const wall = self.nowWall();
            _ = self.advanceGuard(wall.sec, wall.nsec);
            const now = self.nowMonoNs();
            if (now >= self.next_disk_check_mono_ns) {
                self.refreshDiskStats();
                self.checkWallGuardGap();
                self.next_disk_check_mono_ns = now +|
                    audit_retention.DISK_CHECK_INTERVAL_NS;
                return;
            }
            if (now >= self.next_guard_persist_mono_ns) {
                if (self.commitGuardOnly()) {
                    _ = self.stats_guard_persists.fetchAdd(1, .monotonic);
                } else {
                    log.warn("persisting audit guard clock failed", .{});
                }
                self.next_guard_persist_mono_ns = now +|
                    audit_retention.GUARD_PERSIST_INTERVAL_NS;
                return;
            }
            if (now >= self.next_cleanup_mono_ns or now >= self.next_expunge_mono_ns) {
                if (comptime builtin.is_test) {
                    if (self.test_pre_maintenance) |hook| hook(self.test_pre_maintenance_ctx, self);
                }
                self.runOneCleanupStep(now);
            }
        }

        fn checkWallGuardGap(self: *Self) void {
            const wall = self.nowWall();
            const guard = audit_retention.Time{
                .sec = self.audit_guard_sec,
                .nsec = self.audit_guard_nsec,
            };
            if (!audit_retention.wallGuardGapOverLimit(
                .{ .sec = wall.sec, .nsec = wall.nsec },
                guard,
            )) return;
            const now = self.nowMonoNs();
            if (self.gap_warn_last_mono_ns != 0 and
                (now <= self.gap_warn_last_mono_ns or
                    now - self.gap_warn_last_mono_ns < audit_retention.WARNING_REPEAT_INTERVAL_NS))
            {
                return;
            }
            self.gap_warn_last_mono_ns = now;
            log.warn("audit wall/guard clock gap over {d} seconds: wall_sec={d} guard_sec={d}", .{
                audit_retention.WALL_GUARD_GAP_LOG_SEC,
                wall.sec,
                guard.sec,
            });
        }

        /// Writer-thread statvfs and data.mdb size read; publishes atomics for
        /// workers and evaluates the rate-limited free-space warning. Workers
        /// never call the filesystem.
        fn refreshDiskStats(self: *Self) void {
            // `Statvfs` below is the FreeBSD layout. On other targets publish
            // nothing so status reports disk fields and warning as not_available.
            if (comptime builtin.os.tag != .freebsd) return;
            if (self.config.db_dir.len == 0) return;
            if (self.config.db_dir.len >= std.fs.max_path_bytes) return;
            var path_buf: [std.fs.max_path_bytes]u8 = undefined;
            @memcpy(path_buf[0..self.config.db_dir.len], self.config.db_dir);
            path_buf[self.config.db_dir.len] = 0;
            const path_z: [*:0]const u8 = @ptrCast(&path_buf);

            var sv: Statvfs = .{};
            if (statvfs(path_z, &sv) != 0) {
                log.warn("statvfs on audit database directory failed", .{});
                return;
            }
            var file_size: ?u64 = null;
            if (comptime @hasDecl(Backend, "dataFileStat")) {
                if (self.db.dataFileStat()) |st| {
                    if (st.size >= 0) file_size = @intCast(st.size);
                }
            }
            const fsize = file_size orelse {
                log.warn("stat of data.mdb file size failed", .{});
                return;
            };
            const frsize: u64 = if (sv.frsize > 0) sv.frsize else sv.bsize;
            const total = sv.blocks *| frsize;
            const free_b = audit_retention.nonNegativeStatBlocks(sv.bfree) *| frsize;
            const avail = audit_retention.nonNegativeStatBlocks(sv.bavail) *| frsize;
            const threshold = audit_retention.warningThreshold(fsize);
            const below = avail < threshold;
            const now = self.nowMonoNs();
            const dec = audit_retention.decideDiskWarning(
                self.disk_warn_below,
                self.disk_warn_last_mono_ns,
                now,
                below,
            );
            self.disk_warn_below = dec.below;
            self.disk_warn_last_mono_ns = dec.last_log_mono_ns;
            if (dec.log_now) {
                log.warn("audit free space below threshold: file_size_bytes={d} available_bytes={d} free_bytes={d} threshold_bytes={d}", .{
                    fsize,
                    avail,
                    free_b,
                    threshold,
                });
            }
            self.published_disk.store(fsize, total, free_b, avail, threshold, dec.below);
        }

        fn commitGuardOnly(self: *Self) bool {
            var new_prune = self.audit_prune;
            new_prune.guard_sec = self.audit_guard_sec;
            new_prune.guard_nsec = self.audit_guard_nsec;
            var batch = self.db.writeBatch() catch return false;
            var done = false;
            defer if (!done) batch.abort();
            AuditStore.putPrune(&batch, &new_prune) catch return false;
            done = true;
            batch.commit() catch return false;
            self.audit_prune = new_prune;
            return true;
        }

        fn persistShutdownState(self: *Self) void {
            const wall = self.nowWall();
            _ = self.advanceGuard(wall.sec, wall.nsec);
            if (!self.commitGuardOnly()) {
                log.warn("persisting audit guard at shutdown failed", .{});
            }
        }

        fn resetPassCounters(self: *Self) void {
            self.cleanup_pass_txns = 0;
            self.cleanup_pass_examined = 0;
            self.pass_removed_records = 0;
            self.pass_removed_bytes = 0;
        }

        fn logPassSummaryIfRemoved(self: *Self) void {
            if (self.pass_removed_records == 0) return;
            log.info("audit prune pass removed={d} bytes={d} txns={d} total_removed={d} ranges={d} ranges_evicted={d}", .{
                self.pass_removed_records,
                self.pass_removed_bytes,
                self.cleanup_pass_txns,
                self.audit_prune.removed_records,
                self.audit_prune.ranges_len,
                self.audit_prune.ranges_evicted,
            });
            if (comptime builtin.is_test) {
                if (self.test_pass_summary) |hook| {
                    var buf: [512]u8 = undefined;
                    const line = std.fmt.bufPrint(&buf, "audit prune pass removed={d} bytes={d} txns={d} total_removed={d} ranges={d} ranges_evicted={d}", .{
                        self.pass_removed_records,
                        self.pass_removed_bytes,
                        self.cleanup_pass_txns,
                        self.audit_prune.removed_records,
                        self.audit_prune.ranges_len,
                        self.audit_prune.ranges_evicted,
                    }) catch return;
                    hook(self.test_pass_summary_ctx, self, line);
                }
            }
        }

        /// Logs unlogged record pass totals before clearing record pass counters.
        fn resetPassAfterSummary(self: *Self) void {
            self.logPassSummaryIfRemoved();
            self.resetPassCounters();
        }

        /// Ends the record half's current pass on its own 60 s idle timer:
        /// logs any unlogged record pass totals before resetting counters.
        fn finishRecordPassIdle(self: *Self, now_mono: u64) void {
            self.resetPassAfterSummary();
            self.audit_prune.cursor_seq = 0;
            self.audit_prune.cursor_part = 0;
            self.record_idle_cycles += 1;
            self.next_record_cleanup_mono_ns = now_mono +|
                audit_retention.IDLE_CHECK_INTERVAL_NS;
        }

        fn failRecordCleanupPass(self: *Self, now_mono: u64) void {
            _ = self.stats_cleanup_failures.fetchAdd(1, .monotonic);
            self.finishRecordPassIdle(now_mono);
        }

        /// Runs at most one maintenance unit per writer loop turn, and only
        /// from a schedule whose own due time has passed. Due schedules take
        /// cyclic round-robin turns among due schedules only (two retention
        /// schedules alternate via `next_record_turn` when expunge and open
        /// rebuild are not due). Queued writes are served by the writer loop
        /// before every unit. `next_cleanup_mono_ns` is always the minimum of
        /// the record, block, expunge and open-rebuild due times.
        fn runOneCleanupStep(self: *Self, now_mono: u64) void {
            const record_due = self.config.retention_days != null and
                now_mono >= self.next_record_cleanup_mono_ns;
            const block_due = now_mono >= self.next_block_scan_mono_ns;
            const expunge_due = self.expunge_job != null and
                now_mono >= self.next_expunge_mono_ns;
            const open_due = self.open_rebuild.active and
                now_mono >= self.next_open_rebuild_mono_ns;
            if (open_due) {
                // Four schedules: rotate among due schedules only (0 record,
                // 1 block, 2 expunge, 3 open rebuild). Open rebuild steps are
                // read-only and never modify record cleanup timers.
                var pick: ?u2 = null;
                var off: u3 = 1;
                while (off <= 4) : (off += 1) {
                    const cand: u2 = @intCast((@as(u3, self.maint_rr) + off) % 4);
                    const due = switch (cand) {
                        0 => record_due,
                        1 => block_due,
                        2 => expunge_due,
                        3 => open_due,
                    };
                    if (due) {
                        pick = cand;
                        break;
                    }
                }
                if (pick) |p| {
                    self.maint_rr = p;
                    switch (p) {
                        0 => {
                            self.runRecordCleanupStep(now_mono);
                            self.next_record_turn = false;
                        },
                        1 => {
                            self.runDirtyStep(now_mono);
                            self.next_record_turn = true;
                        },
                        2 => self.runExpungeStep(now_mono),
                        3 => self.runOpenRebuildStep(now_mono),
                    }
                }
                self.syncCleanupMinDue();
                return;
            }
            if (!expunge_due) {
                if (record_due and block_due) {
                    if (self.next_record_turn) {
                        self.runRecordCleanupStep(now_mono);
                    } else {
                        self.runDirtyStep(now_mono);
                    }
                    self.next_record_turn = !self.next_record_turn;
                    self.maint_rr = if (self.next_record_turn) 0 else 1;
                } else if (record_due) {
                    self.runRecordCleanupStep(now_mono);
                    self.maint_rr = 0;
                } else if (block_due) {
                    self.runDirtyStep(now_mono);
                    self.maint_rr = 1;
                }
            } else {
                // Three schedules: rotate strictly among due schedules only,
                // so none runs during its own 1 s or 60 s pause and none
                // delays another past its turn. Every schedule runs at most
                // once per writer loop turn, after queued writes.
                var pick: ?u2 = null;
                var off: u3 = 1;
                while (off <= 3) : (off += 1) {
                    const cand: u2 = @intCast((@as(u3, self.maint_rr) + off) % 3);
                    const due = switch (cand) {
                        0 => record_due,
                        1 => block_due,
                        2 => expunge_due,
                        else => false,
                    };
                    if (due) {
                        pick = cand;
                        break;
                    }
                }
                if (pick) |p| {
                    self.maint_rr = p;
                    switch (p) {
                        0 => {
                            self.runRecordCleanupStep(now_mono);
                            self.next_record_turn = false;
                        },
                        1 => {
                            self.runDirtyStep(now_mono);
                            self.next_record_turn = true;
                        },
                        2 => self.runExpungeStep(now_mono),
                        else => unreachable,
                    }
                }
            }
            self.syncCleanupMinDue();
        }

        fn syncCleanupMinDue(self: *Self) void {
            self.next_cleanup_mono_ns = @min(
                self.next_record_cleanup_mono_ns,
                @min(
                    self.next_block_scan_mono_ns,
                    @min(self.next_expunge_mono_ns, self.next_open_rebuild_mono_ns),
                ),
            );
        }

        const ExpungeRewriteItem = struct {
            key: [audit_store.RECORD_KEY_LEN]u8,
            seq: u64,
            part: u16,
            fields_delta: u32,
            digest: [32]u8,
            value: []u8,
        };

        const ExpungePlan = struct {
            finish_requested: bool = false,
            open_caught_up: bool = false,
        };

        fn blockHasRecordsInSpan(
            txn: *Backend.ReadTxn,
            block: u64,
            next_seq: u64,
        ) !bool {
            var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            const start_key = audit_store.recordKey(
                &kb,
                audit_store.blockFirstSeq(block),
                0,
            );
            var it = try txn.iteratorFrom(
                audit_store.NS_AUDIT,
                &[_]u8{audit_store.RECORD_PREFIX},
                start_key,
            );
            defer it.deinit();
            const entry = (try it.next()) orelse return false;
            const seq = audit_store.keySeq(entry.key) orelse
                return error.InvalidAuditState;
            return seq <= audit_store.blockLastSeq(block) and seq < next_seq;
        }

        fn listHasBlock(list: []const u64, block: u64) bool {
            for (list) |b| if (b == block) return true;
            return false;
        }

        /// Read phase of one expunge step. Advances `job` cursor and staged
        /// `rewrites` only over positions that would be committed together;
        /// mutates nothing in persistent state and opens no write txn.
        fn planExpungeStep(
            self: *Self,
            alloc: std.mem.Allocator,
            job: *audit_store.ExpungeJob,
            rewrites: *std.ArrayList(ExpungeRewriteItem),
            dirty_blocks: *std.ArrayList(u64),
            rebuild_blocks: *std.ArrayList(u64),
            completed_filters: *std.ArrayList(FilterBuild),
            build: *FilterBuild,
            bad_seq: *u64,
            bad_part: *u16,
            open_block_rewritten: *bool,
        ) !ExpungePlan {
            const target = job.target();
            const read_next_seq = self.audit_state.next_seq;
            const open_block = self.audit_open_block;
            var examined_step: u64 = 0;
            var probes_step: u64 = 0;
            var rewrite_bytes_step: u64 = 0;
            var open_caught_up = false;

            var txn = try self.db.readTxn();
            defer txn.abort();

            var outer_guard: u32 = 0;
            while (true) {
                outer_guard += 1;
                if (outer_guard > 65_536) return error.ExpungeStepBound;
                if (job.pos_seq >= read_next_seq) return .{
                    .finish_requested = true,
                    .open_caught_up = open_caught_up or (build.active and build.block == open_block),
                };
                const b = audit_store.blockNumberOfSeq(job.pos_seq);
                const is_open = (b >= open_block);

                if (!is_open and !job.block_started) {
                    if (probes_step >= audit_retention.EXPUNGE_FILTERS_STEP_MAX) break;
                    probes_step += 1;
                    job.filters_probed += 1;
                    var fkb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
                    const fkey = audit_store.blockKey(
                        &fkb,
                        audit_store.FILTER_PREFIX,
                        b,
                    );
                    const fraw_opt = try txn.get(audit_store.NS_AUDIT_META, fkey);
                    if (fraw_opt == null) {
                        if (try blockHasRecordsInSpan(&txn, b, read_next_seq)) {
                            return error.ExpungeFilterMissing;
                        }
                        build.active = false;
                        job.pos_seq = audit_store.blockFirstSeq(b + 1);
                        job.pos_part = 0;
                        job.block_started = false;
                        job.block_changed = false;
                        continue;
                    }
                    const fraw = fraw_opt.?;
                    if (fraw.len != audit_store.BLOOM_BYTES) {
                        return error.ExpungeFilterInvalid;
                    }
                    const fptr: *const [audit_store.BLOOM_BYTES]u8 =
                        @ptrCast(fraw.ptr);
                    if (!audit_store.bloomHas(fptr, target)) {
                        build.active = false;
                        job.blocks_skipped += 1;
                        job.pos_seq = audit_store.blockFirstSeq(b + 1);
                        job.pos_part = 0;
                        job.block_started = false;
                        job.block_changed = false;
                        continue;
                    }
                    job.block_started = true;
                }

                // Start (or restart after behind-cursor cleanup) exact filter
                // accumulation at block start. Redaction is idempotent, so
                // re-examining an already redacted prefix never double counts.
                // For the open block the same build also rebuilds the writer
                // open accumulator from post-redaction records.
                if (!build.active or build.block != b or build.invalid) {
                    build.* = FilterBuild.initBlock(b);
                    job.pos_seq = audit_store.blockFirstSeq(b);
                    job.pos_part = 0;
                }

                var block_done = false;
                var step_stopped = false;
                {
                    var skb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
                    const skey = audit_store.recordKey(&skb, job.pos_seq, job.pos_part);
                    var it = try txn.iteratorFrom(
                        audit_store.NS_AUDIT,
                        &[_]u8{audit_store.RECORD_PREFIX},
                        skey,
                    );
                    defer it.deinit();
                    while (true) {
                        const entry_opt = try it.next();
                        if (entry_opt == null) {
                            block_done = true;
                            break;
                        }
                        const entry = entry_opt.?;
                        if (entry.key.len != audit_store.RECORD_KEY_LEN) {
                            return error.InvalidAuditState;
                        }
                        const seq = audit_store.keySeq(entry.key) orelse
                            return error.InvalidAuditState;
                        const part = audit_store.keyPart(entry.key) orelse
                            return error.InvalidAuditState;
                        if (seq >= read_next_seq or
                            audit_store.blockNumberOfSeq(seq) != b)
                        {
                            block_done = true;
                            break;
                        }
                        // Stop before decoding or rewriting another record once
                        // any per-step budget would be exceeded. Cursor stays
                        // at this unexamined position.
                        const bytes_left_fits_first = rewrites.items.len == 0;
                        if (examined_step >= audit_retention.EXPUNGE_EXAMINED_STEP_MAX or
                            rewrites.items.len >= audit_retention.EXPUNGE_REWRITE_RECORDS_STEP_MAX or
                            (!bytes_left_fits_first and
                                rewrite_bytes_step + audit_store.RECORD_MAX_BYTES +
                                    audit_store.RECORD_KEY_LEN >
                                    audit_retention.EXPUNGE_REWRITE_BYTES_STEP_MAX))
                        {
                            step_stopped = true;
                            break;
                        }

                        const d = self.decodeMaint(entry.value) catch {
                            bad_seq.* = seq;
                            bad_part.* = part;
                            return error.ExpungeRecordUndecodable;
                        };
                        if ((d.part orelse 0) != part or part == std.math.maxInt(u16)) {
                            return error.InvalidAuditState;
                        }

                        if (d.op != .expunge_marker and
                            audit_store.recordHasId(&d, target))
                        {
                            var red_edges: [audit_store.DELETE_EDGES_PER_PART]audit_store.EdgeTriple =
                                undefined;
                            var rf = audit_store.RecordFields{
                                .op = d.op,
                                .wall_sec = d.wall_sec,
                                .wall_nsec = d.wall_nsec,
                                .guard_sec = d.guard_sec,
                                .guard_nsec = d.guard_nsec,
                                .log_id = d.log_id,
                                .client = d.client,
                                .transport = d.transport,
                                .peer_uid = d.peer_uint,
                                .peer_bytes = d.peer_bytes,
                                .edge_type = d.edge_type,
                                .credential_kind = d.credential_kind,
                                .credential_types = d.credential_types,
                                .part = d.part,
                                .more = d.more,
                                .kind_type = d.kind_type,
                            };
                            var fields_delta: u32 = 0;
                            if (d.id) |s| {
                                if (std.mem.eql(u8, s, target)) {
                                    rf.id = "";
                                    fields_delta += 1;
                                } else rf.id = s;
                            }
                            if (d.from) |s| {
                                if (std.mem.eql(u8, s, target)) {
                                    rf.from = "";
                                    fields_delta += 1;
                                } else rf.from = s;
                            }
                            if (d.to) |s| {
                                if (std.mem.eql(u8, s, target)) {
                                    rf.to = "";
                                    fields_delta += 1;
                                } else rf.to = s;
                            }
                            for (d.edges[0..d.edge_count], 0..) |edge, ei| {
                                var ef = edge.from;
                                var et = edge.to;
                                if (std.mem.eql(u8, ef, target)) {
                                    ef = "";
                                    fields_delta += 1;
                                }
                                if (std.mem.eql(u8, et, target)) {
                                    et = "";
                                    fields_delta += 1;
                                }
                                red_edges[ei] = .{
                                    .from = ef,
                                    .edge_type = edge.edge_type,
                                    .to = et,
                                };
                            }
                            rf.edges = red_edges[0..d.edge_count];
                            std.debug.assert(fields_delta > 0);
                            rf.redaction_count = (d.redaction_count orelse 0) + fields_delta;

                            var enc_buf: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                            const encoded = audit_store.encodeRecord(&enc_buf, &rf) catch
                                return error.InvalidAuditState;
                            var key_arr: [audit_store.RECORD_KEY_LEN]u8 = undefined;
                            @memcpy(&key_arr, entry.key);
                            var digest: [32]u8 = undefined;
                            std.crypto.hash.sha2.Sha256.hash(encoded, &digest, .{});
                            const owned_value = try alloc.dupe(u8, encoded);
                            try rewrites.append(alloc, .{
                                .key = key_arr,
                                .seq = seq,
                                .part = part,
                                .fields_delta = fields_delta,
                                .digest = digest,
                                .value = owned_value,
                            });
                            rewrite_bytes_step += encoded.len +
                                audit_store.RECORD_KEY_LEN;
                            job.records_changed += 1;
                            job.fields_redacted += fields_delta;
                            job.block_changed = true;
                            if (is_open) {
                                open_block_rewritten.* = true;
                            } else if (dirty_blocks.items.len == 0 or
                                dirty_blocks.items[dirty_blocks.items.len - 1] != b)
                            {
                                try dirty_blocks.append(alloc, b);
                            }
                            // Filter input from post-redaction fields: no extra decode.
                            var post_d = d;
                            post_d.id = rf.id;
                            post_d.from = rf.from;
                            post_d.to = rf.to;
                            post_d.edges = red_edges;
                            build.addPart(&post_d);
                        } else {
                            build.addPart(&d);
                        }
                        build.addLogical(seq);

                        examined_step += 1;
                        job.examined += 1;
                        job.pos_seq = seq;
                        job.pos_part = part + 1;
                    }
                }

                if (step_stopped) break;
                if (block_done) {
                    if (!is_open and audit_store.blockLastSeq(b) < read_next_seq) {
                        var need_rebuild = job.block_changed;
                        if (!need_rebuild) {
                            // A block closed mid-scan from a dirty superset or
                            // partially cleaned block keeps dirty = true until
                            // its filter is exact; job must not finish dirty.
                            var sk_b: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
                            const sk_key = audit_store.blockKey(
                                &sk_b,
                                audit_store.BLOCK_STATE_PREFIX,
                                b,
                            );
                            if (try txn.get(audit_store.NS_AUDIT_META, sk_key)) |sraw| {
                                const bs = audit_store.decodeBlockState(sraw) catch
                                    return error.InvalidAuditState;
                                need_rebuild = bs.dirty;
                            }
                        }
                        if (need_rebuild) {
                            try rebuild_blocks.append(alloc, b);
                            try completed_filters.append(alloc, build.*);
                        }
                        build.active = false;
                        job.block_changed = false;
                        job.pos_seq = audit_store.blockFirstSeq(b + 1);
                        job.pos_part = 0;
                        job.block_started = false;
                    } else {
                        // Open block caught up with current next_seq; `build`
                        // now holds its exact post-redaction accumulator.
                        open_caught_up = true;
                        job.pos_seq = read_next_seq;
                        job.pos_part = 0;
                    }
                }
            }
            return .{ .open_caught_up = open_caught_up };
        }

        /// Appends one expunge marker record (zero Bloom id positions) at
        /// `next_seq` inside `batch` and maintains open/closed block state and
        /// `0x00state.next_seq` exactly like group appends. Returns its seq.
        fn appendExpungeMetaRecord(
            self: *Self,
            batch: *Batch,
            value_bytes: []const u8,
            wall_sec: u64,
            wall_nsec: u32,
        ) !u64 {
            if (value_bytes.len == 0 or value_bytes.len > audit_store.RECORD_MAX_BYTES or
                wall_nsec >= std.time.ns_per_s) return error.InvalidAuditState;
            const seq = self.audit_state.next_seq;
            const block = audit_store.blockNumberOfSeq(seq);
            if (block != self.audit_open_block) return error.InvalidAuditState;
            var key_buf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            const key = audit_store.recordKey(&key_buf, seq, 0);
            try batch.putAppend(audit_store.NS_AUDIT, key, value_bytes);

            if (self.audit_open_count == 0) {
                self.audit_open_min_sec = wall_sec;
                self.audit_open_min_nsec = wall_nsec;
                self.audit_open_max_sec = wall_sec;
                self.audit_open_max_nsec = wall_nsec;
            } else {
                const mn = audit_store.timeMin(
                    self.audit_open_min_sec,
                    self.audit_open_min_nsec,
                    wall_sec,
                    wall_nsec,
                );
                self.audit_open_min_sec = mn.sec;
                self.audit_open_min_nsec = mn.nsec;
                const mx = audit_store.timeMax(
                    self.audit_open_max_sec,
                    self.audit_open_max_nsec,
                    wall_sec,
                    wall_nsec,
                );
                self.audit_open_max_sec = mx.sec;
                self.audit_open_max_nsec = mx.nsec;
            }
            self.audit_open_count += 1;
            if (seq == audit_store.blockLastSeq(block)) {
                try self.writeClosingBlockMetaIn(batch, block);
                self.audit_open_block = block + 1;
                self.audit_open_count = 0;
                audit_store.bloomClear(&self.audit_open_filter);
                self.audit_open_min_sec = 0;
                self.audit_open_min_nsec = 0;
                self.audit_open_max_sec = 0;
                self.audit_open_max_nsec = 0;
            }
            self.audit_state.next_seq = seq + 1;
            try AuditStore.putState(batch, &self.audit_state);
            return seq;
        }

        fn persistExpungeJobState(self: *Self, job: *const audit_store.ExpungeJob) bool {
            var batch = self.db.writeBatch() catch return false;
            var closed = false;
            defer if (!closed) batch.abort();
            AuditStore.putExpungeJob(&batch, job) catch return false;
            closed = true;
            batch.commit() catch return false;
            return true;
        }

        fn noteExpungeBlocked(
            self: *Self,
            orig: *const audit_store.ExpungeJob,
            bad_seq: u64,
            bad_part: u16,
            now_mono: u64,
        ) void {
            var blocked_job = orig.*;
            blocked_job.blocked = true;
            blocked_job.blocked_seq = bad_seq;
            blocked_job.failures += 1;
            blocked_job.last_error = .decode;
            blocked_job.steps += 1;
            if (self.persistExpungeJobState(&blocked_job)) {
                self.expunge_window_txns += 1;
            }
            self.expunge_job = blocked_job;
            self.published_expunge.storeJob(&self.expunge_job.?);
            self.next_expunge_mono_ns = now_mono +|
                audit_retention.EXPUNGE_BLOCKED_RETRY_INTERVAL_NS;
            self.syncCleanupMinDue();
            // Target id never appears in logs; sequence and part only.
            log.warn("audit expunge blocked on undecodable record seq={d} part={d} failures={d}", .{
                bad_seq,
                bad_part,
                blocked_job.failures,
            });
        }

        /// After a committed expunge batch: closed-block filter scan rebuilds
        /// and cleanup open rebuilds watching rewritten blocks must restart
        /// their partial builds from block start. `exp_build` already counted
        /// these rewrites via post-redaction fields so it is not invalidated.
        fn noteExpungeRewritesCommitted(
            self: *Self,
            closed_blocks: []const u64,
            pre_open_block: u64,
            open_rewritten: bool,
        ) void {
            for (closed_blocks) |b| {
                if (self.dirty_rebuild.active and self.dirty_rebuild.block == b) {
                    self.dirty_rebuild.invalid = true;
                }
            }
            if (open_rewritten) {
                if (self.dirty_rebuild.active and self.dirty_rebuild.block == pre_open_block) {
                    self.dirty_rebuild.invalid = true;
                }
                if (self.open_rebuild.active and self.open_rebuild.block == pre_open_block) {
                    self.open_rebuild.invalid = true;
                }
            }
        }

        fn noteExpungeStepFailure(self: *Self, err: anyerror, now_mono: u64) void {
            var job = self.expunge_job orelse return;
            job.failures += 1;
            const is_meta = switch (err) {
                error.ExpungeFilterMissing,
                error.ExpungeFilterInvalid,
                error.InvalidAuditState,
                => true,
                else => false,
            };
            job.last_error = if (is_meta) .meta else .write;
            job.steps += 1;
            _ = self.persistExpungeJobState(&job);
            self.expunge_job = job;
            self.published_expunge.storeJob(&self.expunge_job.?);
            self.next_expunge_mono_ns = now_mono +| (if (is_meta)
                audit_retention.EXPUNGE_BLOCKED_RETRY_INTERVAL_NS
            else
                audit_retention.EXPUNGE_RETRY_INTERVAL_NS);
            self.syncCleanupMinDue();
            if (is_meta) {
                // Never log target id; static error name only. Retry in 60 s.
                log.warn("audit expunge metadata error failures={d} error={s} retry_s=60", .{
                    job.failures,
                    @errorName(err),
                });
            } else {
                log.warn("audit expunge step failed failures={d} error={s}", .{
                    job.failures,
                    @errorName(err),
                });
            }
        }

        fn runExpungeStep(self: *Self, now_mono: u64) void {
            self.test_step_decodes = 0;
            defer self.test_step_decodes_max =
                @max(self.test_step_decodes_max, self.test_step_decodes);
            if (self.expunge_job == null) {
                self.next_expunge_mono_ns = std.math.maxInt(u64);
                self.syncCleanupMinDue();
                return;
            }
            if (now_mono < self.next_expunge_mono_ns) return;
            if (comptime builtin.is_test) {
                if (self.test_pre_expunge_step) |hook| {
                    hook(self.test_pre_expunge_step_ctx, self);
                }
                if (self.test_expunge_fail_budget > 0) {
                    self.test_expunge_fail_budget -= 1;
                    self.noteExpungeStepFailure(error.ExpungeInjectedFailure, now_mono);
                    return;
                }
            }
            var grow_attempts: u8 = 0;
            while (true) {
                self.runExpungeStepReal(now_mono) catch |err| {
                    if (err == error.MapFull) {
                        grow_attempts += 1;
                        if (self.grow_failed or grow_attempts > GROW_ATTEMPTS_MAX) {
                            self.noteExpungeStepFailure(error.MapFull, now_mono);
                            return;
                        }
                        switch (self.quiesceAndGrow()) {
                            .grown => {
                                self.grow_failed = false;
                                continue;
                            },
                            .readers_active => {
                                log.warn("audit expunge map growth failed: ReadersActive", .{});
                                self.noteExpungeStepFailure(error.MapFull, now_mono);
                                return;
                            },
                            .copy_active => {
                                log.warn("audit expunge map growth failed: CopyActive", .{});
                                self.noteExpungeStepFailure(error.MapFull, now_mono);
                                return;
                            },
                            .failed => {
                                self.grow_failed = true;
                                self.noteExpungeStepFailure(error.MapFull, now_mono);
                                return;
                            },
                        }
                    }
                    self.noteExpungeStepFailure(err, now_mono);
                    return;
                };
                return;
            }
        }

        fn runExpungeStepReal(self: *Self, now_mono: u64) !void {
            const orig_job = self.expunge_job.?;
            var job = orig_job;
            _ = self.scratch.reset(.retain_capacity);
            const alloc = self.scratch.allocator();
            var rewrites: std.ArrayList(ExpungeRewriteItem) = .empty;
            var dirty_blocks: std.ArrayList(u64) = .empty;
            var rebuild_blocks: std.ArrayList(u64) = .empty;
            var completed_filters: std.ArrayList(FilterBuild) = .empty;
            var build = self.exp_build;
            var bad_seq: u64 = 0;
            var bad_part: u16 = 0;
            var open_block_rewritten = false;
            const pre_open_block = self.audit_open_block;

            const plan = self.planExpungeStep(
                alloc,
                &job,
                &rewrites,
                &dirty_blocks,
                &rebuild_blocks,
                &completed_filters,
                &build,
                &bad_seq,
                &bad_part,
                &open_block_rewritten,
            ) catch |err| {
                if (err == error.ExpungeRecordUndecodable) {
                    self.noteExpungeBlocked(&orig_job, bad_seq, bad_part, now_mono);
                    return;
                }
                return err;
            };
            job.blocked = false;
            job.blocked_seq = 0;

            const needs_write = rewrites.items.len > 0 or rebuild_blocks.items.len > 0 or
                dirty_blocks.items.len > 0 or plan.finish_requested;

            if (!needs_write) {
                // Pure read step: no write transaction, nothing added to the
                // 16 write txns/s budget. Cursor and counts advance in memory
                // and in the live status atomics; a restart resumes from the
                // last committed cursor, which is idempotent.
                self.exp_build = build;
                job.steps += 1;
                self.expunge_job = job;
                self.published_expunge.storeJob(&self.expunge_job.?);
                self.next_expunge_mono_ns = now_mono;
                self.syncCleanupMinDue();
                return;
            }

            const wall = self.nowWall();
            var batch = try self.db.writeBatch();
            var closed = false;
            defer if (!closed) batch.abort();
            self.takeAuditSnapshot();
            errdefer self.restoreAuditSnapshot();

            for (rewrites.items) |item| {
                try batch.put(audit_store.NS_AUDIT, &item.key, item.value);
            }
            // Install exact post-redaction open accumulator once its build
            // covers the whole open block up to current next_seq, BEFORE any
            // marker append can close the block. Decoded zero extra records.
            const install_open = build.active and !build.invalid and
                build.block == pre_open_block and
                job.pos_seq >= self.audit_state.next_seq;
            if (install_open) {
                @memcpy(&self.audit_open_filter, &build.filter);
                self.audit_open_min_sec = build.min_s;
                self.audit_open_min_nsec = build.min_n;
                self.audit_open_max_sec = build.max_s;
                self.audit_open_max_nsec = build.max_n;
                self.audit_open_count = build.count;
                self.open_accum_dirty = false;
                self.open_rebuild = .{};
                self.next_open_rebuild_mono_ns = std.math.maxInt(u64);
                job.block_changed = false;
            } else if (open_block_rewritten) {
                // Accumulator still a superset until its build catches up;
                // block close with open_accum_dirty writes dirty superset and
                // job.block_changed stays recorded until exact filter rebuild.
                self.open_accum_dirty = true;
            }

            for (dirty_blocks.items) |b| {
                if (listHasBlock(rebuild_blocks.items, b)) continue;
                if (b >= self.audit_open_block) continue;
                if (audit_store.blockLastSeq(b) >= self.audit_state.next_seq) continue;
                if (!try self.blockHasRecordsInBatch(&batch, b)) continue;
                var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
                const skey = audit_store.blockKey(
                    &skb,
                    audit_store.BLOCK_STATE_PREFIX,
                    b,
                );
                const raw_s = (try batch.get(audit_store.NS_AUDIT_META, skey)) orelse
                    return error.InvalidAuditState;
                var bs = audit_store.decodeBlockState(raw_s) catch
                    return error.InvalidAuditState;
                // Intermediate step: filter is not rebuilt until block finish,
                // so keep it superset-valid for a backup taken mid-block.
                bs.dirty = true;
                var bs_buf: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
                const bs_raw = audit_store.encodeBlockState(&bs_buf, &bs) catch
                    return error.InvalidAuditState;
                try batch.put(audit_store.NS_AUDIT_META, skey, bs_raw);
            }

            std.debug.assert(rebuild_blocks.items.len == completed_filters.items.len);
            for (rebuild_blocks.items, 0..) |b, ri| {
                try self.putExactBlockFilterIn(&batch, b, &completed_filters.items[ri]);
            }

            // Marker parts: one per group of at most 32 rewritten records,
            // appended in the same transaction as those rewrites.
            var gstart: usize = 0;
            while (gstart < rewrites.items.len) : (gstart += audit_store.EXPUNGE_PROOFS_MAX) {
                const gend = @min(
                    gstart + audit_store.EXPUNGE_PROOFS_MAX,
                    rewrites.items.len,
                );
                var proofs: [audit_store.EXPUNGE_PROOFS_MAX]audit_store.ExpungeProof =
                    undefined;
                var fields_sum: u64 = 0;
                for (rewrites.items[gstart..gend], 0..) |item, i| {
                    proofs[i] = .{ .seq = item.seq, .part = item.part, .digest = item.digest };
                    fields_sum += item.fields_delta;
                }
                var mid: [16]u8 = undefined;
                std.crypto.random.bytes(&mid);
                const rf = audit_store.RecordFields{
                    .op = .expunge_marker,
                    .wall_sec = wall.sec,
                    .wall_nsec = wall.nsec,
                    .guard_sec = self.audit_guard_sec,
                    .guard_nsec = self.audit_guard_nsec,
                    .log_id = self.audit_state.log_id,
                    .client = job.client(),
                    .transport = @intFromEnum(audit_store.Transport.unix),
                    .peer_uid = job.peer_uid,
                    .marker_id = mid,
                    .expunge_records_changed = gend - gstart,
                    .expunge_fields_redacted = fields_sum,
                    .expunge_proofs = proofs[0 .. gend - gstart],
                };
                var mbuf: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                const encoded = audit_store.encodeRecord(&mbuf, &rf) catch
                    return error.InvalidAuditState;
                _ = try self.appendExpungeMetaRecord(&batch, encoded, wall.sec, wall.nsec);
                job.markers_written += 1;
            }

            job.steps += 1;
            job.write_txns += 1;

            // Finishing transaction: cursor must have reached next_seq inside
            // this transaction AFTER proof marker appends above (so records
            // appended during the job, including cascade records and expunge
            // proof markers, were examined first).
            if (plan.finish_requested and job.pos_seq >= self.audit_state.next_seq) {
                const summary_seq = self.audit_state.next_seq;
                const srf = audit_store.RecordFields{
                    .op = .expunge_marker,
                    .wall_sec = wall.sec,
                    .wall_nsec = wall.nsec,
                    .guard_sec = self.audit_guard_sec,
                    .guard_nsec = self.audit_guard_nsec,
                    .log_id = self.audit_state.log_id,
                    .client = job.client(),
                    .transport = @intFromEnum(audit_store.Transport.unix),
                    .peer_uid = job.peer_uid,
                    .marker_id = job.receipt_id,
                    .expunge_records_changed = job.records_changed,
                    .expunge_fields_redacted = job.fields_redacted,
                    .expunge_proofs = &.{},
                };
                var sbuf: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                const sencoded = audit_store.encodeRecord(&sbuf, &srf) catch
                    return error.InvalidAuditState;
                _ = try self.appendExpungeMetaRecord(
                    &batch,
                    sencoded,
                    wall.sec,
                    wall.nsec,
                );
                const last = audit_store.ExpungeLast{
                    .receipt_id = job.receipt_id,
                    .records_changed = job.records_changed,
                    .fields_redacted = job.fields_redacted,
                    .markers_written = job.markers_written,
                    .wall_sec = wall.sec,
                    .wall_nsec = wall.nsec,
                    .summary_seq = summary_seq,
                    .filters_probed = job.filters_probed,
                    .examined = job.examined,
                    .steps = job.steps,
                    .write_txns = job.write_txns,
                    .blocks_skipped = job.blocks_skipped,
                };
                try AuditStore.putExpungeLast(&batch, &last);
                try batch.delete(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE);
                closed = true;
                try batch.commit();
                self.noteExpungeRewritesCommitted(
                    dirty_blocks.items,
                    pre_open_block,
                    open_block_rewritten,
                );
                self.exp_build = .{};
                self.grow_failed = false;
                self.expunge_job = null;
                self.expunge_window_txns = 0;
                self.next_expunge_mono_ns = std.math.maxInt(u64);
                self.published_expunge.storeJob(null);
                self.syncCleanupMinDue();
                log.info("audit expunge finished records={d} fields={d} filters_probed={d} steps={d} write_txns={d}", .{
                    last.records_changed,
                    last.fields_redacted,
                    last.filters_probed,
                    last.steps,
                    last.write_txns,
                });
                return;
            }

            try AuditStore.putExpungeJob(&batch, &job);
            closed = true;
            try batch.commit();
            self.noteExpungeRewritesCommitted(
                dirty_blocks.items,
                pre_open_block,
                open_block_rewritten,
            );
            self.exp_build = build;
            self.grow_failed = false;
            self.expunge_job = job;
            self.published_expunge.storeJob(&self.expunge_job.?);
            self.expunge_window_txns += 1;
            if (self.expunge_window_txns >= audit_retention.EXPUNGE_TXNS_PER_SEC_MAX) {
                self.expunge_window_txns = 0;
                self.next_expunge_mono_ns = now_mono +|
                    audit_retention.BUSY_CHECK_INTERVAL_NS;
            } else {
                self.next_expunge_mono_ns = now_mono;
            }
            self.syncCleanupMinDue();
        }

        /// Rate-limited rebuild failure log: at most one line per pass window
        /// of at most 16 attempts, reporting failure counts and the last
        /// failed block and error in the window; counter counts every failure.
        fn flushRebuildFailureLog(self: *Self, attempts: u64) void {
            if (self.rebuild_failures_pending > 0) {
                var lbuf: [384]u8 = undefined;
                const line = std.fmt.bufPrint(&lbuf, "filter rebuild failures in pass attempts={d} failures={d} total_failures={d} last_block={d} last_error={s}", .{
                    attempts,
                    self.rebuild_failures_pending,
                    self.stats_cleanup_failures.load(.monotonic),
                    self.rebuild_last_fail_block,
                    @errorName(self.rebuild_last_fail_err),
                }) catch |err| {
                    log.warn("filter rebuild failure log format failed: {s}", .{@errorName(err)});
                    self.rebuild_failures_pending = 0;
                    return;
                };
                log.warn("{s}", .{line});
                if (comptime builtin.is_test) {
                    if (self.test_rebuild_warn) |hook| {
                        hook(self.test_rebuild_warn_ctx, line, attempts, self.rebuild_failures_pending);
                    }
                }
                self.rebuild_failures_pending = 0;
            }
        }

        /// One block scan step on the block scan's own schedule: at most 256
        /// existing `0x11` keys examined and at most `FILTER_REBUILD_STEP_MAX`
        /// records decoded for closed-filter rebuild chunks. Write budget
        /// counts committed rebuild transactions and failed rebuild attempts
        /// and pauses the block schedule for 1 s after 16; a finished scan
        /// wraps and sets the 60 s idle timer.
        fn runDirtyStep(self: *Self, now_mono: u64) void {
            self.test_step_decodes = 0;
            defer {
                self.test_step_decodes_max =
                    @max(self.test_step_decodes_max, self.test_step_decodes);
                self.dirty_steps_completed += 1;
            }
            const budget_left: u64 = audit_retention.FILTER_REBUILD_STEP_MAX;

            if (!self.dirty_rebuild.active) {
                const scan = self.selectDueDirtyBlock();
                if (scan.due_block) |block| {
                    self.dirty_rebuild = FilterBuild.initBlock(block);
                    self.dirty_rebuild.t0_mono_ns = now_mono;
                } else {
                    if (scan.complete) {
                        self.flushRebuildFailureLog(self.rebuild_pass_txns);
                        self.rebuild_pass_txns = 0;
                        self.dirty_scan_block = 0;
                        self.dirty_scan_resume_len = 0;
                        self.block_idle_cycles += 1;
                        self.next_block_scan_mono_ns = now_mono +|
                            audit_retention.IDLE_CHECK_INTERVAL_NS;
                    } else {
                        self.next_block_scan_mono_ns = now_mono;
                    }
                    self.syncCleanupMinDue();
                    return;
                }
            }

            const block = self.dirty_rebuild.block;
            const r = self.advanceDirtyRebuild(block, budget_left) catch |err| {
                self.dirty_rebuild = .{};
                // Failed rebuild attempt consumes one write budget slot; the
                // resume key already advanced past this block so the scan
                // continues behind it after any pause.
                _ = self.stats_cleanup_failures.fetchAdd(1, .monotonic);
                self.rebuild_failures_pending += 1;
                self.rebuild_last_fail_block = block;
                self.rebuild_last_fail_err = err;
                self.rebuild_pass_txns += 1;
                if (self.rebuild_pass_txns >= audit_retention.CLEANUP_TXNS_PER_PASS_MAX) {
                    self.flushRebuildFailureLog(self.rebuild_pass_txns);
                    self.rebuild_pass_txns = 0;
                    self.next_block_scan_mono_ns = now_mono +|
                        audit_retention.BUSY_CHECK_INTERVAL_NS;
                } else {
                    self.next_block_scan_mono_ns = now_mono;
                }
                self.syncCleanupMinDue();
                return;
            };

            if (r.committed) {
                _ = self.stats_filter_rebuilds.fetchAdd(1, .monotonic);
                const dt = self.nowMonoNs() -| r.t0_mono_ns;
                _ = self.stats_filter_rebuild_ns_total.fetchAdd(dt, .monotonic);
                _ = self.stats_filter_rebuild_ns_max.fetchMax(dt, .monotonic);
                self.rebuild_pass_txns += 1;
            }
            if (self.rebuild_pass_txns >= audit_retention.CLEANUP_TXNS_PER_PASS_MAX) {
                self.flushRebuildFailureLog(self.rebuild_pass_txns);
                self.rebuild_pass_txns = 0;
                self.next_block_scan_mono_ns = now_mono +|
                    audit_retention.BUSY_CHECK_INTERVAL_NS;
            } else {
                self.next_block_scan_mono_ns = now_mono;
            }
            self.syncCleanupMinDue();
        }

        fn runRecordCleanupStep(self: *Self, now_mono: u64) void {
            self.test_step_decodes = 0;
            defer self.test_step_decodes_max =
                @max(self.test_step_decodes_max, self.test_step_decodes);
            if (self.config.retention_days == null) {
                self.next_record_cleanup_mono_ns = std.math.maxInt(u64);
                return;
            }

            var sel = self.selectCleanupBatch() catch |err| {
                log.warn("cleanup scan failed: {s}", .{@errorName(err)});
                self.failRecordCleanupPass(now_mono);
                return;
            };
            if (sel.sel_count == 0) {
                self.scheduleSkippedRecordWindow(now_mono, &sel);
                return;
            }
            self.commitAndScheduleRecordBatch(now_mono, &sel);
        }

        /// One step of the open-block accumulator rebuild schedule: decodes
        /// at most `FILTER_REBUILD_STEP_MAX` records in a read-only pass and
        /// never opens a write transaction or touches record cleanup timers.
        /// While active, next chunk is due immediately on this schedule (or
        /// after 1 s backoff on error); when finished the schedule goes dormant.
        fn runOpenRebuildStep(self: *Self, now_mono: u64) void {
            self.test_step_decodes = 0;
            defer {
                self.test_step_decodes_max =
                    @max(self.test_step_decodes_max, self.test_step_decodes);
                self.open_rebuild_steps_completed += 1;
            }
            if (!self.open_rebuild.active) {
                self.next_open_rebuild_mono_ns = std.math.maxInt(u64);
                self.syncCleanupMinDue();
                return;
            }
            const used = self.advanceOpenRebuild(audit_retention.FILTER_REBUILD_STEP_MAX) catch |err| {
                _ = self.stats_cleanup_failures.fetchAdd(1, .monotonic);
                self.next_open_rebuild_mono_ns = now_mono +|
                    audit_retention.BUSY_CHECK_INTERVAL_NS;
                self.syncCleanupMinDue();
                log.warn("open audit filter rebuild step failed error={s}", .{
                    @errorName(err),
                });
                return;
            };
            _ = used;
            self.next_open_rebuild_mono_ns = if (self.open_rebuild.active)
                now_mono
            else
                std.math.maxInt(u64);
            self.syncCleanupMinDue();
        }

        fn scheduleSkippedRecordWindow(self: *Self, now_mono: u64, sel: *const CleanupSelection) void {
            const after_examined = self.cleanup_pass_examined + sel.examined_count;
            self.audit_prune.cursor_seq = if (sel.sweep_done) 0 else sel.next_cursor_seq;
            self.audit_prune.cursor_part = 0;
            if (sel.sweep_done) {
                self.finishRecordPassIdle(now_mono);
                return;
            }
            // Long future-wall area: continue immediately inside pass budget,
            // then after 1 s once the pass examine budget is exhausted.
            if (after_examined >= audit_retention.CLEANUP_EXAMINED_PER_PASS_MAX) {
                self.resetPassAfterSummary();
                self.next_record_cleanup_mono_ns = now_mono +|
                    audit_retention.BUSY_CHECK_INTERVAL_NS;
                return;
            }
            self.cleanup_pass_examined = after_examined;
            self.next_record_cleanup_mono_ns = now_mono;
        }

        fn commitAndScheduleRecordBatch(self: *Self, now_mono: u64, sel: *const CleanupSelection) void {
            const after_txns: u16 = self.cleanup_pass_txns + 1;
            const after_examined = self.cleanup_pass_examined + sel.examined_count;
            const pass_budget_hit = after_txns >= audit_retention.CLEANUP_TXNS_PER_PASS_MAX or
                after_examined >= audit_retention.CLEANUP_EXAMINED_PER_PASS_MAX;
            const pass_stops = pass_budget_hit or sel.sweep_done;

            var new_prune = self.audit_prune;
            new_prune.guard_sec = self.audit_guard_sec;
            new_prune.guard_nsec = self.audit_guard_nsec;
            new_prune.cursor_seq = if (sel.sweep_done) 0 else sel.next_cursor_seq;
            new_prune.cursor_part = 0;

            const delta = self.applyCleanupDelete(sel.seqs[0..sel.sel_count], &new_prune) catch |err| {
                log.warn("cleanup transaction failed records={d}: {s}", .{
                    sel.sel_count,
                    @errorName(err),
                });
                self.failRecordCleanupPass(now_mono);
                return;
            };
            self.audit_prune = new_prune;
            self.cleanup_pass_txns = after_txns;
            self.cleanup_pass_examined = after_examined;
            self.pass_removed_records += delta.records;
            self.pass_removed_bytes += delta.bytes;
            if (!pass_stops) {
                self.next_record_cleanup_mono_ns = now_mono;
                return;
            }

            if (sel.sweep_done) {
                self.finishRecordPassIdle(now_mono);
            } else {
                self.resetPassAfterSummary();
                self.next_record_cleanup_mono_ns = now_mono +|
                    audit_retention.BUSY_CHECK_INTERVAL_NS;
            }
        }

        const DirtyScanStep = struct {
            due_block: ?u64 = null,
            complete: bool = false,
        };

        /// Scans at most `FILTER_DIRTY_CHECK_MAX_PER_PASS` existing `0x11` keys
        /// starting strictly after the last consumed key of this block scan
        /// pass, so it visits only blocks that still exist and a malformed key
        /// never resets the scan to 0. Bad-length keys and undecodable values
        /// are logged and counted once each per scan pass and do not stop the
        /// scan. Returns `complete = true` only on wrap past the last key or a
        /// scan-level read failure (so the block schedule always reaches rest).
        fn selectDueDirtyBlock(self: *Self) DirtyScanStep {
            const prefix = [_]u8{audit_store.BLOCK_STATE_PREFIX};
            const start_key: []const u8 = if (self.dirty_scan_resume_len == 0)
                &prefix
            else
                self.dirty_scan_resume_key[0..self.dirty_scan_resume_len];

            var txn = self.db.readTxn() catch |err| {
                log.warn("dirty block scan open read txn failed block={d}: {s}", .{
                    self.dirty_scan_block,
                    @errorName(err),
                });
                _ = self.stats_cleanup_failures.fetchAdd(1, .monotonic);
                self.dirty_scan_block = 0;
                self.dirty_scan_resume_len = 0;
                return .{ .complete = true };
            };
            defer txn.abort();
            var it = txn.iteratorFrom(audit_store.NS_AUDIT_META, &prefix, start_key) catch |err| {
                log.warn("dirty block scan iterator failed block={d}: {s}", .{
                    self.dirty_scan_block,
                    @errorName(err),
                });
                _ = self.stats_cleanup_failures.fetchAdd(1, .monotonic);
                self.dirty_scan_block = 0;
                self.dirty_scan_resume_len = 0;
                return .{ .complete = true };
            };
            defer it.deinit();

            var skip_resume = self.dirty_scan_resume_len != 0;
            var checked: usize = 0;
            while (checked < audit_retention.FILTER_DIRTY_CHECK_MAX_PER_PASS) {
                const entry_opt = it.next() catch |err| {
                    log.warn("dirty block scan read failed block={d}: {s}", .{
                        self.dirty_scan_block,
                        @errorName(err),
                    });
                    _ = self.stats_cleanup_failures.fetchAdd(1, .monotonic);
                    self.dirty_scan_block = 0;
                    self.dirty_scan_resume_len = 0;
                    return .{ .complete = true };
                };
                const entry = entry_opt orelse {
                    self.dirty_scan_block = 0;
                    self.dirty_scan_resume_len = 0;
                    return .{ .complete = true }; // wrapped past last existing key
                };
                if (skip_resume) {
                    skip_resume = false;
                    if (std.mem.eql(u8, entry.key, start_key)) continue;
                }
                std.debug.assert(entry.key.len <= self.dirty_scan_resume_key.len);
                @memcpy(self.dirty_scan_resume_key[0..entry.key.len], entry.key);
                self.dirty_scan_resume_len = entry.key.len;
                checked += 1;

                if (entry.key.len != audit_store.BLOCK_KEY_LEN) {
                    log.warn("dirty block state bad key length len={d} after_block={d}", .{
                        entry.key.len,
                        self.dirty_scan_block,
                    });
                    _ = self.stats_cleanup_failures.fetchAdd(1, .monotonic);
                    continue;
                }
                const b = std.mem.readInt(u64, entry.key[1..9], .big);
                self.dirty_scan_block = b +| 1;
                const bs = audit_store.decodeBlockState(entry.value) catch |err| {
                    log.warn("audit block state decode failed block={d}: {s}", .{
                        b,
                        @errorName(err),
                    });
                    _ = self.stats_cleanup_failures.fetchAdd(1, .monotonic);
                    continue;
                };
                if (bs.dirty and audit_retention.filterRebuildDue(
                    &bs,
                    self.audit_guard_sec,
                    self.audit_guard_nsec,
                )) {
                    return .{ .due_block = b, .complete = false };
                }
            }
            return .{};
        }

        /// Advances open-block accumulator rebuild by at most `budget`
        /// decoded records in one read-only pass. Installs the exact
        /// accumulator only after every open record below `next_seq` has been
        /// scanned; until then the old accumulator remains a superset. Returns
        /// records decoded.
        fn advanceOpenRebuild(self: *Self, budget: u64) !u64 {
            if (!self.open_rebuild.active or budget == 0) return 0;
            var build = self.open_rebuild;
            const ob = self.audit_open_block;
            if (build.block != ob or build.invalid) {
                build = FilterBuild.initBlock(ob);
            }
            const end_seq = self.audit_state.next_seq;
            const first_seq = audit_store.blockFirstSeq(ob);
            const last_block_seq = audit_store.blockLastSeq(ob);
            var decodes: u64 = 0;
            var reached_end = false;
            {
                var txn = try self.db.readTxn();
                defer txn.abort();
                var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
                const start_key = audit_store.recordKey(&kb, build.pos_seq, build.pos_part);
                var it = try txn.iteratorFrom(
                    audit_store.NS_AUDIT,
                    &[_]u8{audit_store.RECORD_PREFIX},
                    start_key,
                );
                defer it.deinit();
                while (true) {
                    if (decodes >= budget) break;
                    const entry_opt = try it.next();
                    if (entry_opt == null) {
                        reached_end = true;
                        break;
                    }
                    const entry = entry_opt.?;
                    if (entry.key.len != audit_store.RECORD_KEY_LEN) {
                        return error.InvalidAuditState;
                    }
                    const seq = audit_store.keySeq(entry.key) orelse
                        return error.InvalidAuditState;
                    const part = audit_store.keyPart(entry.key) orelse
                        return error.InvalidAuditState;
                    if (seq < first_seq or seq > last_block_seq or seq >= end_seq) {
                        reached_end = true;
                        break;
                    }
                    if (part == std.math.maxInt(u16)) return error.InvalidAuditState;
                    const d = self.decodeMaint(entry.value) catch
                        return error.InvalidAuditState;
                    decodes += 1;
                    build.addPart(&d);
                    build.addLogical(seq);
                    build.pos_seq = seq;
                    build.pos_part = part + 1;
                }
            }
            if (reached_end) {
                @memcpy(&self.audit_open_filter, &build.filter);
                self.audit_open_min_sec = build.min_s;
                self.audit_open_min_nsec = build.min_n;
                self.audit_open_max_sec = build.max_s;
                self.audit_open_max_nsec = build.max_n;
                self.audit_open_count = build.count;
                self.open_accum_dirty = false;
                self.open_rebuild = .{};
            } else {
                self.open_rebuild = build;
            }
            return decodes;
        }

        const DirtyRebuildChunk = struct {
            committed: bool = false,
            decodes: u64 = 0,
            t0_mono_ns: u64 = 0,
        };

        /// Advances the active closed-block dirty filter rebuild by at most
        /// `budget` decoded records. Old stored filter and min/max stay
        /// untouched (`dirty = true`) during partial chunks. When the chunk
        /// reaches the end of the block, commits the accumulated exact filter
        /// and min/max (`dirty = false`, `last_rebuild = guard`) or deletes
        /// filter and state if no records remain.
        fn advanceDirtyRebuild(self: *Self, block: u64, budget: u64) !DirtyRebuildChunk {
            var build = self.dirty_rebuild;
            const t0 = build.t0_mono_ns;
            var sk: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const skey = audit_store.blockKey(&sk, audit_store.BLOCK_STATE_PREFIX, block);
            var decodes: u64 = 0;
            var reached_end = false;
            var still_due = true;
            {
                var txn = try self.db.readTxn();
                defer txn.abort();
                const raw_s = try txn.get(audit_store.NS_AUDIT_META, skey);
                if (raw_s == null) {
                    still_due = false;
                } else {
                    const bs = audit_store.decodeBlockState(raw_s.?) catch
                        return error.InvalidAuditState;
                    if (!bs.dirty) still_due = false;
                }
                if (still_due) {
                    if (build.invalid) {
                        build = FilterBuild.initBlock(block);
                        build.t0_mono_ns = t0;
                    }
                    const end_seq = self.audit_state.next_seq;
                    const first_seq = audit_store.blockFirstSeq(block);
                    const last_block_seq = audit_store.blockLastSeq(block);
                    var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
                    const start_key = audit_store.recordKey(&kb, build.pos_seq, build.pos_part);
                    var it = try txn.iteratorFrom(
                        audit_store.NS_AUDIT,
                        &[_]u8{audit_store.RECORD_PREFIX},
                        start_key,
                    );
                    defer it.deinit();
                    while (true) {
                        if (decodes >= budget) break;
                        const entry_opt = try it.next();
                        if (entry_opt == null) {
                            reached_end = true;
                            break;
                        }
                        const entry = entry_opt.?;
                        if (entry.key.len != audit_store.RECORD_KEY_LEN) {
                            return error.InvalidAuditState;
                        }
                        const seq = audit_store.keySeq(entry.key) orelse
                            return error.InvalidAuditState;
                        const part = audit_store.keyPart(entry.key) orelse
                            return error.InvalidAuditState;
                        if (seq < first_seq or seq > last_block_seq or seq >= end_seq) {
                            reached_end = true;
                            break;
                        }
                        if (part == std.math.maxInt(u16)) return error.InvalidAuditState;
                        const d = self.decodeMaint(entry.value) catch
                            return error.InvalidAuditState;
                        decodes += 1;
                        build.addPart(&d);
                        build.pos_seq = seq;
                        build.pos_part = part + 1;
                    }
                }
            }
            if (!still_due) {
                self.dirty_rebuild = .{};
                return .{ .t0_mono_ns = t0 };
            }
            if (!reached_end) {
                self.dirty_rebuild = build;
                return .{ .decodes = decodes, .t0_mono_ns = t0 };
            }

            var batch = try self.db.writeBatch();
            var closed = false;
            defer if (!closed) batch.abort();
            const raw_now = (try batch.get(audit_store.NS_AUDIT_META, skey)) orelse {
                self.dirty_rebuild = .{};
                return .{ .decodes = decodes, .t0_mono_ns = t0 };
            };
            const bs_now = audit_store.decodeBlockState(raw_now) catch
                return error.InvalidAuditState;
            if (!bs_now.dirty or build.invalid) {
                self.dirty_rebuild = .{};
                return .{ .decodes = decodes, .t0_mono_ns = t0 };
            }
            try self.putExactBlockFilterIn(&batch, block, &build);
            closed = true;
            try batch.commit();
            self.dirty_rebuild = .{};
            return .{ .committed = true, .decodes = decodes, .t0_mono_ns = t0 };
        }

        /// Selects up to 256 whole logical sequences for one cleanup transaction.
        /// Scans in sequence order from cursor (or sequence 1 for an idle check)
        /// using `iteratorFrom`, which seeks straight to the first present key
        /// so removed prefixes cost nothing. Stops at the first record whose
        /// guard time is still inside retention (later records are young too),
        /// and skips records with old guard but wall not yet old (future wall)
        /// without ending the sweep.
        fn selectCleanupBatch(self: *Self) !CleanupSelection {
            var sel = CleanupSelection{};
            _ = self.stats_cleanup_scans.fetchAdd(1, .monotonic);
            const next_seq = self.audit_state.next_seq;
            const budget_left = audit_retention.CLEANUP_EXAMINED_PER_PASS_MAX -|
                self.cleanup_pass_examined;
            const step_cap = @min(audit_retention.CLEANUP_EXAMINED_PER_STEP_MAX, budget_left);
            var start_seq: u64 = if (self.audit_prune.cursor_seq == 0)
                1
            else
                self.audit_prune.cursor_seq;
            if (start_seq >= next_seq) start_seq = 1;
            if (step_cap == 0) {
                sel.next_cursor_seq = start_seq;
                return sel;
            }

            var txn = try self.db.readTxn();
            defer txn.abort();
            {
                var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
                const start_key = audit_store.recordKey(&kb, start_seq, 0);
                var it = try txn.iteratorFrom(
                    audit_store.NS_AUDIT,
                    &[_]u8{audit_store.RECORD_PREFIX},
                    start_key,
                );
                defer it.deinit();

                var lookahead = try it.next();
                while (true) {
                    if (sel.examined_count >= step_cap) {
                        if (lookahead) |le| {
                            const nseq = audit_store.keySeq(le.key) orelse
                                return error.InvalidAuditState;
                            if (nseq >= next_seq) {
                                sel.sweep_done = true;
                                sel.next_cursor_seq = 0;
                            } else {
                                sel.next_cursor_seq = nseq;
                            }
                        } else {
                            sel.sweep_done = true;
                            sel.next_cursor_seq = 0;
                        }
                        break;
                    }
                    const first_e = lookahead orelse {
                        sel.sweep_done = true;
                        sel.next_cursor_seq = 0;
                        break;
                    };
                    const seq = audit_store.keySeq(first_e.key) orelse
                        return error.InvalidAuditState;
                    if (seq >= next_seq) {
                        sel.sweep_done = true;
                        sel.next_cursor_seq = 0;
                        break;
                    }
                    const d0 = self.decodeMaint(first_e.value) catch
                        return error.InvalidAuditState;
                    var rec_bytes: u64 = @as(u64, @intCast(first_e.key.len)) +|
                        @as(u64, @intCast(first_e.value.len));
                    lookahead = try it.next();
                    while (lookahead) |ne| {
                        const nseq = audit_store.keySeq(ne.key) orelse
                            return error.InvalidAuditState;
                        if (nseq != seq) break;
                        rec_bytes +|= @as(u64, @intCast(ne.key.len)) +|
                            @as(u64, @intCast(ne.value.len));
                        lookahead = try it.next();
                    }

                    if (audit_retention.recordGuardInsideRetention(
                        d0.guard_sec,
                        d0.guard_nsec,
                        self.audit_guard_sec,
                        self.audit_guard_nsec,
                        self.config.retention_days,
                    )) {
                        sel.sweep_done = true;
                        sel.next_cursor_seq = 0;
                        break;
                    }
                    sel.examined_count += 1;
                    sel.next_cursor_seq = seq + 1;
                    const eligible = audit_retention.recordEligible(
                        d0.wall_sec,
                        d0.wall_nsec,
                        d0.guard_sec,
                        d0.guard_nsec,
                        self.audit_guard_sec,
                        self.audit_guard_nsec,
                        self.config.retention_days,
                    );
                    if (!eligible) continue; // guard old, wall still young/future: skip

                    if (d0.op == .expunge_marker) {
                        // Keep a marker while any proven record remains (at
                        // most 32 lookups); a kept marker never stops the
                        // sweep and never blocks records behind it.
                        var still_proves = false;
                        for (d0.proofs[0..d0.proof_count]) |proof| {
                            var pkb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
                            const pk = audit_store.recordKey(&pkb, proof.seq, proof.part);
                            if ((try txn.get(audit_store.NS_AUDIT, pk)) != null) {
                                still_proves = true;
                                break;
                            }
                        }
                        if (still_proves) continue;
                    }

                    const fits = sel.sel_count < audit_retention.CLEANUP_RECORDS_PER_TXN_MAX and
                        (sel.sel_count == 0 or
                            sel.bytes_selected +| rec_bytes <= audit_retention.CLEANUP_BYTES_PER_TXN_MAX);
                    if (!fits and sel.sel_count > 0) {
                        sel.next_cursor_seq = seq;
                        break;
                    }
                    sel.seqs[sel.sel_count] = seq;
                    sel.sel_count += 1;
                    sel.bytes_selected +|= rec_bytes;
                }
            }
            return sel;
        }

        /// Writes `0x10`/`0x11` metadata for a block closing on `batch`.
        /// Normally exact (`dirty = false`). If open-accumulator rebuild work
        /// is pending, writes the live superset filter and bounding min/max
        /// with `dirty = true` and `last_rebuild = 0` (immediately due for
        /// bounded block-scan rebuild), or deletes keys when empty.
        fn writeClosingBlockMetaIn(self: *Self, batch: *Batch, block: u64) !void {
            var fkb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const fkey = audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, block);
            var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, block);
            const pending_dirty = self.open_accum_dirty or self.open_rebuild.active;
            if (pending_dirty and !try self.blockHasRecordsInBatch(batch, block)) {
                try batch.delete(audit_store.NS_AUDIT_META, fkey);
                try batch.delete(audit_store.NS_AUDIT_META, skey);
            } else {
                try batch.put(audit_store.NS_AUDIT_META, fkey, &self.audit_open_filter);
                const bs = audit_store.BlockState{
                    .min_wall_sec = self.audit_open_min_sec,
                    .min_wall_nsec = self.audit_open_min_nsec,
                    .max_wall_sec = self.audit_open_max_sec,
                    .max_wall_nsec = self.audit_open_max_nsec,
                    .last_rebuild_sec = if (pending_dirty) 0 else self.audit_guard_sec,
                    .last_rebuild_nsec = if (pending_dirty) 0 else self.audit_guard_nsec,
                    .dirty = pending_dirty,
                };
                var bs_buf: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
                const bs_raw = audit_store.encodeBlockState(&bs_buf, &bs) catch
                    return error.InvalidAuditState;
                try batch.put(audit_store.NS_AUDIT_META, skey, bs_raw);
            }
            self.open_accum_dirty = false;
            self.open_rebuild = .{};
            self.next_open_rebuild_mono_ns = std.math.maxInt(u64);
        }

        /// Writes an already accumulated exact filter and min/max for a
        /// closed block, or deletes `0x10` and `0x11` when no records remain.
        fn putExactBlockFilterIn(
            self: *Self,
            batch: *Batch,
            block: u64,
            build: *const FilterBuild,
        ) !void {
            var fkb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const fkey = audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, block);
            var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, block);
            if (!build.has_any) {
                try batch.delete(audit_store.NS_AUDIT_META, fkey);
                try batch.delete(audit_store.NS_AUDIT_META, skey);
            } else {
                try batch.put(audit_store.NS_AUDIT_META, fkey, &build.filter);
                const bs = audit_store.BlockState{
                    .min_wall_sec = build.min_s,
                    .min_wall_nsec = build.min_n,
                    .max_wall_sec = build.max_s,
                    .max_wall_nsec = build.max_n,
                    .last_rebuild_sec = self.audit_guard_sec,
                    .last_rebuild_nsec = self.audit_guard_nsec,
                    .dirty = false,
                };
                var bs_buf: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
                const bs_raw = audit_store.encodeBlockState(&bs_buf, &bs) catch
                    return error.InvalidAuditState;
                try batch.put(audit_store.NS_AUDIT_META, skey, bs_raw);
            }
        }

        fn blockHasRecordsInBatch(
            self: *Self,
            batch: *Batch,
            block: u64,
        ) !bool {
            var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            const start_key = audit_store.recordKey(
                &kb,
                audit_store.blockFirstSeq(block),
                0,
            );
            var it = try batch.iteratorFrom(
                audit_store.NS_AUDIT,
                &[_]u8{audit_store.RECORD_PREFIX},
                start_key,
            );
            defer it.deinit();
            const entry = (try it.next()) orelse return false;
            const seq = audit_store.keySeq(entry.key) orelse
                return error.InvalidAuditState;
            return audit_store.blockNumberOfSeq(seq) == block and
                seq < self.audit_state.next_seq;
        }

        fn applyCleanupDelete(
            self: *Self,
            seqs: []const u64,
            new_prune: *audit_store.PruneState,
        ) !PassDelta {
            if (comptime builtin.is_test) {
                if (self.test_before_cleanup_txn) |hook| hook(self.test_before_cleanup_txn_ctx, self);
            }
            const alloc = self.scratch.allocator();
            _ = self.scratch.reset(.retain_capacity);
            var part_keys: std.ArrayList([audit_store.RECORD_KEY_LEN]u8) = .empty;

            var batch = try self.db.writeBatch();
            var done = false;
            defer if (!done) batch.abort();
            self.takeAuditSnapshot();
            errdefer self.restoreAuditSnapshot();

            var removed_records: u64 = 0;
            var removed_bytes: u64 = 0;
            var touched_blocks: [audit_retention.CLEANUP_RECORDS_PER_TXN_MAX]u64 = undefined;
            var touched_len: usize = 0;
            var removed_in_open = false;
            var run_first: u64 = 0;
            var run_last: u64 = 0;
            var run_open = false;

            for (seqs) |seq| {
                part_keys.clearRetainingCapacity();
                var rec_bytes: u64 = 0;
                {
                    var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
                    const start_key = audit_store.recordKey(&kb, seq, 0);
                    var it = try batch.iteratorFrom(
                        audit_store.NS_AUDIT,
                        &[_]u8{audit_store.RECORD_PREFIX},
                        start_key,
                    );
                    defer it.deinit();
                    while (try it.next()) |entry| {
                        const kseq = audit_store.keySeq(entry.key) orelse
                            return error.InvalidAuditState;
                        if (kseq != seq) break;
                        if (kseq >= self.audit_state.next_seq) break;
                        var key_arr: [audit_store.RECORD_KEY_LEN]u8 = undefined;
                        @memcpy(&key_arr, entry.key[0..audit_store.RECORD_KEY_LEN]);
                        try part_keys.append(alloc, key_arr);
                        rec_bytes = std.math.add(
                            u64,
                            rec_bytes,
                            @as(u64, @intCast(entry.key.len)) +
                                @as(u64, @intCast(entry.value.len)),
                        ) catch return error.InvalidPruneState;
                    }
                }
                if (part_keys.items.len == 0) continue;
                for (part_keys.items) |*pk| {
                    try batch.delete(audit_store.NS_AUDIT, pk);
                }
                removed_records = std.math.add(u64, removed_records, 1) catch
                    return error.InvalidPruneState;
                removed_bytes = std.math.add(u64, removed_bytes, rec_bytes) catch
                    return error.InvalidPruneState;

                const b = audit_store.blockNumberOfSeq(seq);
                if (b == self.audit_open_block) {
                    removed_in_open = true;
                } else {
                    if (touched_len == 0 or touched_blocks[touched_len - 1] != b) {
                        touched_blocks[touched_len] = b;
                        touched_len += 1;
                    }
                }

                if (!run_open) {
                    run_open = true;
                    run_first = seq;
                    run_last = seq;
                } else if (run_last != std.math.maxInt(u64) and seq == run_last + 1) {
                    run_last = seq;
                } else {
                    audit_retention.addRemovedRange(new_prune, run_first, run_last);
                    run_first = seq;
                    run_last = seq;
                }
            }
            if (run_open) {
                audit_retention.addRemovedRange(new_prune, run_first, run_last);
            }

            // Closed blocks: delete filter and state with the last record;
            // otherwise keep filter and mark block state dirty preserving
            // original min/max and last rebuild guard time.
            for (touched_blocks[0..touched_len]) |b| {
                if (try self.blockHasRecordsInBatch(&batch, b)) {
                    var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
                    const skey = audit_store.blockKey(
                        &skb,
                        audit_store.BLOCK_STATE_PREFIX,
                        b,
                    );
                    const raw_s = (try batch.get(audit_store.NS_AUDIT_META, skey)) orelse
                        return error.InvalidAuditState;
                    var bs = audit_store.decodeBlockState(raw_s) catch
                        return error.InvalidAuditState;
                    bs.dirty = true;
                    var bs_buf: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
                    const bs_raw = audit_store.encodeBlockState(&bs_buf, &bs) catch
                        return error.InvalidAuditState;
                    try batch.put(audit_store.NS_AUDIT_META, skey, bs_raw);
                } else {
                    var fkb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
                    const fkey = audit_store.blockKey(
                        &fkb,
                        audit_store.FILTER_PREFIX,
                        b,
                    );
                    var skb2: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
                    const skey2 = audit_store.blockKey(
                        &skb2,
                        audit_store.BLOCK_STATE_PREFIX,
                        b,
                    );
                    try batch.delete(audit_store.NS_AUDIT_META, fkey);
                    try batch.delete(audit_store.NS_AUDIT_META, skey2);
                }
            }

            // Open-block accumulator rebuild runs in bounded read-only chunks
            // on its own open-rebuild schedule after this commit; never here.

            new_prune.removed_records = std.math.add(
                u64,
                new_prune.removed_records,
                removed_records,
            ) catch return error.InvalidPruneState;
            new_prune.removed_bytes = std.math.add(
                u64,
                new_prune.removed_bytes,
                removed_bytes,
            ) catch return error.InvalidPruneState;
            try AuditStore.putPrune(&batch, new_prune);

            done = true;
            batch.commit() catch |err| return err;
            for (touched_blocks[0..touched_len]) |b| {
                if (self.dirty_rebuild.active and self.dirty_rebuild.block == b) {
                    self.dirty_rebuild.invalid = true;
                }
                if (self.exp_build.active and self.exp_build.block == b) {
                    self.exp_build.invalid = true;
                }
            }
            if (removed_in_open) {
                const ob = self.audit_open_block;
                if (self.exp_build.active and self.exp_build.block == ob) {
                    self.exp_build.invalid = true;
                }
                self.open_accum_dirty = true;
                self.open_rebuild = FilterBuild.initBlock(ob);
                self.next_open_rebuild_mono_ns = self.nowMonoNs();
                self.syncCleanupMinDue();
            }
            _ = self.stats_cleanup_txns.fetchAdd(1, .monotonic);
            _ = self.stats_cleanup_records.fetchAdd(removed_records, .monotonic);
            _ = self.stats_cleanup_bytes.fetchAdd(removed_bytes, .monotonic);
            if (comptime builtin.is_test) {
                if (self.test_after_cleanup_txn) |hook| hook(self.test_after_cleanup_txn_ctx, self);
            }
            return .{ .records = removed_records, .bytes = removed_bytes };
        }

        /// Every op of a group whose transaction could not begin or commit
        /// fails with the storage error.
        fn failGroup(ops: []*Op, detail: []const u8) GroupOutcome {
            failure_log("write group of {d} ops failed: {s}", .{ ops.len, detail });
            for (ops) |op| op.result = storageFailure(detail);
            return .{ .failed = ops.len };
        }

        fn applyInChild(
            self: *Self,
            parent: *Batch,
            op: *Op,
            reserved_keys: u32,
            reserved_bytes: usize,
        ) Applied {
            const pending_start = self.audit_pending_len;
            self.audit_attempt_has_record = false;
            self.audit_attempt_parts = 0;
            var child = parent.child() catch |err| {
                self.releaseAuditReservation(reserved_keys);
                return classify(err);
            };
            const applied = self.apply(&child, op);
            if (builtin.is_test) {
                if (self.test_after_apply) |hook| {
                    hook(self.test_after_apply_ctx.?, @ptrCast(&child));
                }
            }
            switch (applied) {
                .ok, .no_record, .verified => {},
                else => {
                    child.abort();
                    self.audit_pending_len = pending_start;
                    self.releaseAuditReservation(reserved_keys);
                    return applied;
                },
            }
            child.commit() catch |err| {
                self.audit_pending_len = pending_start;
                self.releaseAuditReservation(reserved_keys);
                return classify(err);
            };
            if (applied == .no_record) {
                self.audit_pending_len = pending_start;
                self.releaseAuditReservation(reserved_keys);
                return applied;
            }
            if (Op.isRecorded(op.kind())) {
                assert(self.audit_attempt_has_record);
                const used_bytes = self.audit_pending_len - pending_start;
                const used_parts = self.audit_attempt_parts;
                assert(used_parts > 0);
                assert(used_bytes <= reserved_bytes);
                const used_keys = used_parts + 2;
                assert(used_keys <= reserved_keys);
                assert(used_parts <= std.math.maxInt(u16));
                const count = self.audit_pending_count;
                assert(count < self.audit_pending.len);
                self.audit_pending[count] = .{
                    .start = @intCast(pending_start),
                    .end = @intCast(self.audit_pending_len),
                    .parts = @intCast(used_parts),
                    .wall_sec = self.audit_attempt_wall_sec,
                    .wall_nsec = self.audit_attempt_wall_nsec,
                };
                self.audit_pending_count = count + 1;
                self.settleAuditReservation(reserved_keys, used_keys);
            } else {
                assert(self.audit_pending_len == pending_start);
                assert(self.audit_attempt_parts == 0);
                assert(reserved_keys == 0);
                assert(reserved_bytes == 0);
            }
            return applied;
        }

        fn opNamesExpungeTarget(op: *const Op, target: []const u8) bool {
            return switch (op.fields) {
                .create_identity => |i| std.mem.eql(u8, i.id, target),
                .create_group => |g| std.mem.eql(u8, g.id, target),
                .delete_identity, .delete_group => |id| std.mem.eql(u8, id, target),
                .add_edge, .remove_edge => |*e| std.mem.eql(u8, e.from, target) or
                    std.mem.eql(u8, e.to, target),
                .set_handle => |*s| std.mem.eql(u8, s.id, target),
                inline .set_password, .upgrade_scram, .set_totp, .verify_totp, .remove_credential => |*f| std.mem.eql(u8, f.id, target),
                .audit_expunge => |*f| std.mem.eql(u8, f.target, target),
            };
        }

        /// Runs inside the job-creation child transaction: one-at-a-time check,
        /// entity/tombstone absence, bounded two-direction edge existence and
        /// the `0x00expunge` write all commit or abort together. The target id
        /// is never placed in failure details or logs.
        fn applyAuditExpungeCreate(self: *Self, child: *Batch, op: *Op) Applied {
            const target = op.fields.audit_expunge.target;
            if (self.expunge_job != null) {
                return .{ .failed = .{ .err = error.Busy, .detail = "AuditExpungeBusy" } };
            }
            const existing_job = child.get(
                audit_store.NS_AUDIT_META,
                audit_store.KEY_EXPUNGE,
            ) catch |err| return classify(err);
            if (existing_job != null) {
                return .{ .failed = .{ .err = error.Busy, .detail = "AuditExpungeBusy" } };
            }
            var check_job = audit_store.ExpungeJob{};
            if (!check_job.setTarget(target)) {
                return .{ .failed = .{
                    .err = error.AuditExpungeInvalidTarget,
                    .detail = "AuditExpungeInvalidTarget",
                } };
            }
            for ([_][]const u8{ identity_store_mod.NS_IDENTITIES, group_store_mod.NS_GROUPS }) |ns| {
                const row = child.get(ns, target) catch |err| return classify(err);
                if (row != null) {
                    return .{ .failed = .{
                        .err = error.AuditExpungeEntityPresent,
                        .detail = "AuditExpungeEntityPresent: delete entity first",
                    } };
                }
            }

            var prefix_buf: [audit_store.MAX_ID_LEN + 1]u8 = undefined;
            @memcpy(prefix_buf[0..target.len], target);
            prefix_buf[target.len] = 0;
            const prefix = prefix_buf[0 .. target.len + 1];
            for ([_][]const u8{ edge_store_mod.NS_EDGES, edge_store_mod.NS_EDGES_REV }) |ns| {
                var it = child.iteratorFrom(ns, prefix, prefix) catch |err|
                    return classify(err);
                defer it.deinit();
                const entry = it.next() catch |err| return classify(err);
                if (entry) |e| {
                    if (std.mem.startsWith(u8, e.key, prefix)) {
                        return .{ .failed = .{
                            .err = error.AuditExpungeHasEdges,
                            .detail = "AuditExpungeHasEdges: remove edges first",
                        } };
                    }
                }
            }

            var job = check_job;
            _ = job.setClient(op.route.context.name());
            job.peer_uid = op.route.context.peer_uid orelse 0;
            std.crypto.random.bytes(&job.receipt_id);
            AuditStore.putExpungeJob(child, &job) catch |err| return classify(err);
            op.fields.audit_expunge.job = job;
            return .ok;
        }

        fn apply(self: *Self, child: *Batch, op: *Op) Applied {
            const scratch = self.scratch.allocator();
            if (self.expunge_job) |*job| {
                if (op.kind() != .audit_expunge and
                    opNamesExpungeTarget(op, job.target()))
                {
                    return .{ .failed = .{ .err = error.Busy, .detail = "AuditExpungeBusy" } };
                }
            }
            switch (op.fields) {
                .audit_expunge => return self.applyAuditExpungeCreate(child, op),
                .create_identity => |*i| {
                    IdentityStore.createIn(child, scratch, i) catch |err| return classify(err);
                    return self.buildRecord(op, null, null);
                },
                .delete_identity => |id| {
                    return self.applyDelete(child, op, id, true);
                },
                .create_group => |*g| {
                    GroupStore.createIn(child, scratch, g) catch |err| return classify(err);
                    return self.buildRecord(op, null, null);
                },
                .delete_group => |id| {
                    return self.applyDelete(child, op, id, false);
                },
                .add_edge => |*e| {
                    EdgeStore.addEdgeIn(child, e.from, e.edge_type, e.to, e.data) catch |err|
                        return classify(err);
                    return self.buildRecord(op, null, null);
                },
                .remove_edge => |*e| return self.applyRemoveEdge(child, op, e),
                .set_handle => |*s| {
                    IdentityStore.setHandleIn(
                        child,
                        scratch,
                        s.id,
                        s.handle,
                        s.updated_at,
                    ) catch |err| return classify(err);
                    return .ok;
                },
                .set_password => |*f| return self.applySetPassword(child, op, f),
                .upgrade_scram => |*f| return self.applyUpgradeScram(child, f),
                .set_totp => |*f| return self.applySetTotp(child, op, f),
                .verify_totp => |*f| return self.applyVerifyTotp(child, f),
                .remove_credential => |*f| return self.applyRemoveCredential(child, op, f),
            }
        }

        fn applyDelete(
            self: *Self,
            child: *Batch,
            op: *Op,
            id: []const u8,
            identity: bool,
        ) Applied {
            const scratch = self.scratch.allocator();
            const edges_max = self.config.delete_edges_max;
            const credential_types: u8 = if (identity)
                CredentialStore.presentMaskIn(child, id) catch |err| return classify(err)
            else
                0;
            const time = self.sampleTime();
            var builder = DeleteBuilder{
                .w = self,
                .op = op,
                .id = id,
                .credential_types = credential_types,
                .time = time,
            };
            var sink = EdgeStore.RecordSink{
                .ctx = @ptrCast(&builder),
                .add = DeleteBuilder.sinkCallback,
            };
            if (identity) {
                IdentityStore.removeInWithSink(
                    child,
                    scratch,
                    id,
                    edges_max,
                    &sink,
                ) catch |err| return classify(err);
            } else {
                GroupStore.removeInWithSink(
                    child,
                    scratch,
                    id,
                    edges_max,
                    &sink,
                ) catch |err| return classify(err);
            }
            builder.flushPart(false) catch |err| return recordFailure(err);
            return .ok;
        }

        fn applyRemoveEdge(
            self: *Self,
            child: *Batch,
            op: *Op,
            e: *const @FieldType(Fields, "remove_edge"),
        ) Applied {
            const present = EdgeStore.hasEdgeInBatch(
                child,
                e.from,
                e.edge_type,
                e.to,
            ) catch |err| return classify(err);
            if (!present) return .no_record;
            EdgeStore.removeEdgeIn(child, e.from, e.edge_type, e.to) catch |err|
                return classify(err);
            return self.buildRecord(op, null, null);
        }

        fn checkCredentialIdentity(child: *Batch, id: []const u8) StoreError!void {
            const status = try IdentityStore.statusIn(child, id);
            if (status == null) return error.IdentityNotFound;
            if (status.? == .deleted) return error.IdentityDeleted;
        }

        fn scramBytes(scram: []const u8) *const [crypto.CREDENTIAL_LEN]u8 {
            assert(scram.len == crypto.CREDENTIAL_LEN);
            return scram[0..crypto.CREDENTIAL_LEN];
        }

        fn totpSecretBytes(secret: []const u8) *const [crypto.TOTP_SECRET_LEN]u8 {
            assert(secret.len == crypto.TOTP_SECRET_LEN);
            return secret[0..crypto.TOTP_SECRET_LEN];
        }

        fn applySetPassword(
            self: *Self,
            child: *Batch,
            op: *Op,
            f: *const @FieldType(Fields, "set_password"),
        ) Applied {
            checkCredentialIdentity(child, f.id) catch |err| return classify(err);
            const scram = if (f.scram) |s| scramBytes(s) else null;
            CredentialStore.setPasswordIn(
                child,
                f.id,
                f.phc,
                scram,
                self.ring,
                &self.work,
            ) catch |err| return classify(err);
            return self.buildRecord(op, null, null);
        }

        fn applyUpgradeScram(
            self: *Self,
            child: *Batch,
            f: *const @FieldType(Fields, "upgrade_scram"),
        ) Applied {
            const status = IdentityStore.statusIn(child, f.id) catch |err| return classify(err);
            if (status == null or status.? != .active) return .ok;
            _ = CredentialStore.upgradeScramIn(
                child,
                f.id,
                f.phc,
                scramBytes(f.scram),
                self.ring,
                &self.work,
            ) catch |err| return classify(err);
            return .ok;
        }

        fn applySetTotp(
            self: *Self,
            child: *Batch,
            op: *Op,
            f: *const @FieldType(Fields, "set_totp"),
        ) Applied {
            checkCredentialIdentity(child, f.id) catch |err| return classify(err);
            CredentialStore.setTotpIn(
                child,
                f.id,
                totpSecretBytes(f.secret),
                self.ring,
                &self.work,
            ) catch |err| return classify(err);
            return self.buildRecord(op, null, null);
        }

        fn applyVerifyTotp(
            self: *Self,
            child: *Batch,
            f: *const @FieldType(Fields, "verify_totp"),
        ) Applied {
            const status = IdentityStore.statusIn(child, f.id) catch |err| return classify(err);
            if (status == null or status.? != .active) return .{ .verified = false };
            const verified = CredentialStore.verifyTotpIn(
                child,
                f.id,
                f.code,
                f.now,
                self.ring,
                &self.work,
            ) catch |err| return classify(err);
            return .{ .verified = verified };
        }

        fn applyRemoveCredential(
            self: *Self,
            child: *Batch,
            op: *Op,
            f: *const @FieldType(Fields, "remove_credential"),
        ) Applied {
            checkCredentialIdentity(child, f.id) catch |err| return classify(err);
            const mask = CredentialStore.presentMaskForKindIn(child, f.id, f.kind) catch |err|
                return classify(err);
            if (mask == 0) return .no_record;
            CredentialStore.removeIn(child, f.id, f.kind) catch |err| return classify(err);
            return self.buildRecord(op, @intFromEnum(f.kind), mask);
        }

        /// Fold a store error into the writer's explicit error set. The
        /// `else` prong is the one place where backend-specific storage
        /// errors (different per backend) become `Storage`.
        fn classify(store_err: anytype) Applied {
            const err: StoreError = store_err;
            const failed = struct {
                fn f(e: OpError) Applied {
                    return .{ .failed = .{ .err = e, .detail = @errorName(e) } };
                }
            }.f;
            return switch (err) {
                error.MapFull => .map_full,
                error.TxnFull => .txn_full,
                error.IdentityAlreadyExists => failed(error.IdentityAlreadyExists),
                error.EmailAlreadyExists => failed(error.EmailAlreadyExists),
                error.GroupAlreadyExists => failed(error.GroupAlreadyExists),
                error.NameAlreadyExists => failed(error.NameAlreadyExists),
                error.IdInUse => failed(error.IdInUse),
                error.IdentityNotFound => failed(error.IdentityNotFound),
                error.GroupNotFound => failed(error.GroupNotFound),
                error.KeyTooLong => failed(error.KeyTooLong),
                error.TooManyEdges => failed(error.HasEdges),
                error.HandleTaken => failed(error.HandleTaken),
                error.HandleNotAllowed => failed(error.HandleNotAllowed),
                error.EmailNotAllowed => failed(error.EmailNotAllowed),
                error.IdentityDeleted => failed(error.IdentityDeleted),
                error.CredentialDamaged => .{ .failed = .{
                    .err = error.Storage,
                    .detail = "CredentialDamaged",
                    .credential_damage = credential_store_mod.lastDamage(),
                } },
                else => |e| .{ .failed = storageFailure(@errorName(e)).failed },
            };
        }

        /// Push each op onto its loop's ring (one lock per loop) and wake
        /// every loop that received something. An op belongs to its loop
        /// as soon as it is pushed (the loop may pop and free it at once),
        /// so every destination is read before the first push and no op is
        /// touched after its own.
        fn route(self: *Self, ops: []*Op) void {
            assert(ops.len <= self.route_loops.len);
            const dest = self.route_loops[0..ops.len];
            for (ops, dest) |op, *d| d.* = op.route.loop;
            for (self.loops[0..self.loop_count], 0..) |*l, index| {
                var pushed: usize = 0;
                {
                    l.mutex.lock();
                    defer l.mutex.unlock();
                    for (ops, dest) |op, d| {
                        if (d != index) continue;
                        // `outstanding` accounting guarantees ring space.
                        assert(l.len < l.ring.len);
                        l.ring[(l.head + l.len) % l.ring.len] = op;
                        l.len += 1;
                        pushed += 1;
                    }
                }
                if (pushed > 0) l.ep.wake();
                if (builtin.is_test) {
                    if (self.test_after_push) |hook| hook(self, @intCast(index));
                }
            }
        }

        /// Take the copy gate, cancel an active copy before raising the
        /// barrier, wait for every attached loop, grow the map and release
        /// the loops and gate. Reads keep running until the barrier is
        /// raised, while the cancelled copy unwinds.
        fn quiesceAndGrow(self: *Self) GrowOutcome {
            var gate_held = false;
            if (self.backup) |manager| {
                if (manager.beginGrowth()) |job| job.cancel(.growth);
                gate_held = true;
            }
            defer if (gate_held) self.backup.?.endGrowth();
            if (builtin.is_test) {
                if (self.test_before_barrier) |hook| hook(self);
            }

            self.barrier_mutex.lock();
            self.barrier_epoch += 1;
            self.barrier_active.store(true, .release);
            self.barrier_mutex.unlock();

            for (self.loops[0..self.loop_count]) |*l| l.ep.wake();

            self.barrier_mutex.lock();
            defer self.barrier_mutex.unlock();
            while (!self.allAcked()) self.barrier_cond.wait(&self.barrier_mutex);
            const outcome: GrowOutcome = if (self.db.growMap()) |size| blk: {
                log.info("map grown to {d} bytes", .{size});
                _ = self.stats_grows.fetchAdd(1, .monotonic);
                break :blk .grown;
            } else |err| blk: {
                failure_log("map growth failed: {s}", .{@errorName(err)});
                // A reader or copy outside the gate is a violated
                // invariant, not a failed growth.
                break :blk switch (err) {
                    error.ReadersActive => .readers_active,
                    error.CopyActive => .copy_active,
                    else => .failed,
                };
            };
            self.barrier_active.store(false, .release);
            self.barrier_cond.broadcast();
            return outcome;
        }

        /// Caller holds `barrier_mutex`.
        fn allAcked(self: *Self) bool {
            for (self.loops[0..self.loop_count]) |*l| {
                if (!l.detached and l.acked_epoch != self.barrier_epoch) return false;
            }
            return true;
        }

        fn logFailure(self: *Self, op: *const Op) void {
            const failed = op.result.failed;
            if (failed.credential_damage) |d| {
                const decision = self.damage_log.allow(
                    credential_store_mod.monotonicNowNs(),
                );
                if (decision.suppressed_previous > 0) {
                    failure_log(
                        "suppressed {d} credential damage error lines",
                        .{decision.suppressed_previous},
                    );
                }
                if (decision.log_line) {
                    failure_log(
                        "write {s} failed: {s} namespace=credentials identity={s} type={s} " ++
                            "key_id={d} version={d} reason={s} loop={d} slot={d} request_id={d}",
                        .{
                            @tagName(op.kind()),
                            failed.detail,
                            d.identity(),
                            d.type_name,
                            d.key_id,
                            d.version,
                            d.reason,
                            op.route.loop,
                            op.route.slot,
                            op.route.request_id,
                        },
                    );
                }
                return;
            }
            failure_log("write {s} failed: {s}", .{ @tagName(op.kind()), failed.detail });
        }
    };
}

/// Storage failures are errors in production. The Zig test runner fails any
/// test that logs at error level, and the failure paths have tests, so test
/// builds log them as warnings.
pub const failure_log = if (builtin.is_test) log.warn else log.err;

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;
const MemoryBackend = backend_mod.MemoryBackend;
const lmdb_backend = @import("lmdb_backend");
const LmdbBackend = lmdb_backend.LmdbBackend;
const MemIdentityStore = identity_store_mod.IdentityStore(MemoryBackend);
const MemGroupStore = group_store_mod.GroupStore(MemoryBackend);
const MemEdgeStore = edge_store_mod.EdgeStore(MemoryBackend);
const MemCredentialStore = credential_store_mod.CredentialStore(MemoryBackend);

var test_credential_ring: credential_crypto.KeyRing = .{};
var test_credential_ring_ready = false;
var test_credential_work: credential_crypto.Work = .{};

fn testCredentialRing() *const credential_crypto.KeyRing {
    if (!test_credential_ring_ready) {
        var key: [credential_crypto.KEY_BYTES]u8 = undefined;
        for (&key, 0..) |*b, i| b.* = 0x40 +% @as(u8, @intCast(i));
        test_credential_ring.add(0x0a0b0c0d, &key) catch unreachable;
        test_credential_ring.active_key_id = 0x0a0b0c0d;
        test_credential_ring_ready = true;
    }
    return &test_credential_ring;
}

fn testCredentialWork() *credential_crypto.Work {
    return &test_credential_work;
}

fn identityFields(id: []const u8, email: ?[]const u8) Fields {
    return .{ .create_identity = .{
        .id = id,
        .display_name = "Test User",
        .email = email,
        .identity_type = .user,
        .status = .active,
        .created_at = 1,
        .updated_at = 1,
        .attributes = &.{},
    } };
}

/// Block until the port reports a wake event.
fn waitWake(ep: *born.EvPort) !void {
    var events: [8]born.Event = undefined;
    while (true) {
        const n = try ep.wait(&events, null);
        for (events[0..n]) |ev| if (ev.wake) return;
    }
}

fn testClientContext() ClientContext {
    var ctx: ClientContext = undefined;
    ctx.setName("test");
    ctx.setUnix(0);
    return ctx;
}

fn initTestAuditState(db: anytype) !void {
    const Backend = @TypeOf(db.*);
    const Store = audit_store.AuditStore(Backend);
    var batch = try db.writeBatch();
    const startup = Store.startupIn(&batch, 1700000000, 0) catch |err| {
        batch.abort();
        return err;
    };
    if (startup.created) {
        try batch.commit();
    } else {
        batch.abort();
    }
}

/// A writer with one registered loop whose port the test thread waits on.
fn Harness(comptime Backend: type) type {
    return struct {
        const Self = @This();
        const W = Writer(Backend);

        ep: born.EvPort,
        w: W,
        loop: u16,

        fn init(self: *Self, db: *Backend, config: Config) !void {
            self.ep = try born.EvPort.init(testing.allocator);
            errdefer self.ep.deinit();
            try initTestAuditState(db);
            try self.w.init(testing.allocator, db, testCredentialRing(), config);
            errdefer self.w.deinit();
            self.loop = try self.w.registerLoop(&self.ep);
        }

        /// Stop the writer, free leftover completions and all memory.
        fn deinit(self: *Self) void {
            self.w.stop();
            var ops: [16]*Op = undefined;
            while (true) {
                const n = self.w.popCompletions(self.loop, &ops);
                if (n == 0) break;
                for (ops[0..n]) |op| op.destroy(testing.allocator);
            }
            self.w.deinit();
            self.ep.deinit();
        }

        /// Queue an op whose request id is `index`.
        fn submit(self: *Self, index: u32, fields: Fields) !void {
            try self.submitContext(index, fields, testClientContext());
        }

        fn submitContext(
            self: *Self,
            index: u32,
            fields: Fields,
            context: ClientContext,
        ) !void {
            const route = Route{
                .loop = self.loop,
                .slot = 0,
                .generation = 0,
                .request_id = index,
                .context = context,
            };
            const op = try Op.create(testing.allocator, route, fields);
            errdefer op.destroy(testing.allocator);
            try self.w.submit(op);
        }

        /// Collect `out.len` completions into `out[request_id]`, waiting on
        /// the port between drains and acknowledging barriers.
        fn collect(self: *Self, out: []Result) !void {
            var got: usize = 0;
            while (got < out.len) {
                if (self.w.quiesceRequested()) self.w.quiesceAck(self.loop);
                var ops: [16]*Op = undefined;
                const n = self.w.popCompletions(self.loop, &ops);
                if (n == 0) {
                    try waitWake(&self.ep);
                    continue;
                }
                for (ops[0..n]) |op| {
                    out[op.route.request_id] = op.result;
                    op.destroy(testing.allocator);
                    got += 1;
                }
            }
        }
    };
}

fn expectFailed(expected: OpError, result: Result) !void {
    try testing.expect(result == .failed);
    try testing.expectEqual(expected, result.failed.err);
}

fn expectVerified(expected: bool, result: Result) !void {
    try testing.expect(result == .verified);
    try testing.expectEqual(expected, result.verified);
}

const TEST_PHC = "$argon2id$v=19$m=64,t=1,p=1$c2FsdA$aGFzaA";

fn testBytes(comptime len: usize, seed: u8) [len]u8 {
    var out: [len]u8 = undefined;
    for (&out, 0..) |*b, i| b.* = seed +% @as(u8, @intCast(i));
    return out;
}

fn createIdentityWithStatus(
    comptime Backend: type,
    db: *Backend,
    id: []const u8,
    status: identity_store_mod.IdentityStatus,
) !void {
    var store = identity_store_mod.IdentityStore(Backend).init(db);
    var identity = identityFields(id, null).create_identity;
    identity.status = status;
    try store.create(testing.allocator, identity);
}

fn credentialRow(
    comptime Backend: type,
    db: *Backend,
    id: []const u8,
    t: credential_store_mod.CredentialType,
) !?[]u8 {
    var key_buf: [256]u8 = undefined;
    if (id.len + 2 > key_buf.len) return error.KeyTooLong;
    @memcpy(key_buf[0..id.len], id);
    key_buf[id.len] = 0;
    key_buf[id.len + 1] = @intFromEnum(t);
    return db.get(testing.allocator, credential_store_mod.NS_CREDENTIALS, key_buf[0 .. id.len + 2]);
}

// Four ops queued before the thread starts form one group: two succeed,
// two fail alone, and the successes commit together.
test "group commit with mixed successes and failures in one transaction" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{});
    defer h.deinit();

    try h.submit(0, identityFields("alice", "a@example.com"));
    try h.submit(1, identityFields("alice", null));
    try h.submit(2, .{ .delete_identity = "nobody" });
    const edge = EdgeFields{ .from = "alice", .edge_type = "member_of", .to = "admins" };
    try h.submit(3, .{ .add_edge = edge });
    try h.w.start();

    var results: [4]Result = undefined;
    try h.collect(&results);
    try testing.expect(results[0] == .ok);
    try expectFailed(error.IdentityAlreadyExists, results[1]);
    try expectFailed(error.IdentityNotFound, results[2]);
    try testing.expect(results[3] == .ok);
    try testing.expectEqual(@as(u64, 1), h.w.stats_groups.load(.monotonic));
    try testing.expectEqual(@as(u64, 4), h.w.stats_group_ops_max.load(.monotonic));

    var edges = edge_store_mod.EdgeStore(MemoryBackend).init(&db);
    try testing.expect(try edges.hasEdge(testing.allocator, "alice", "member_of", "admins"));
    const doc = (try db.get(testing.allocator, "identities", "alice")).?;
    testing.allocator.free(doc);
}

// Capacity counts ops from submit until their completion is popped.
test "submit answers Busy at capacity until completions are popped" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{ .batch_max = 2, .queue_capacity = 3 });
    defer h.deinit();

    var ids: [4][8]u8 = undefined;
    for (0..3) |i| {
        const id = try std.fmt.bufPrint(&ids[i], "u{d}", .{i});
        try h.submit(@intCast(i), identityFields(id, null));
    }
    const extra = try std.fmt.bufPrint(&ids[3], "u3", .{});
    try testing.expectError(error.Busy, h.submit(3, identityFields(extra, null)));

    try h.w.start();
    var results: [3]Result = undefined;
    try h.collect(&results);
    for (results) |r| try testing.expect(r == .ok);
    // Two groups: batch_max is 2.
    try testing.expectEqual(@as(u64, 2), h.w.stats_groups.load(.monotonic));
    try h.submit(0, identityFields(extra, null));
    var last: [1]Result = undefined;
    try h.collect(&last);
    try testing.expect(last[0] == .ok);
}

// Stop right after start: everything queued is still applied and every
// op comes back as a completion.
test "stop applies queued writes before the thread exits" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{ .batch_max = 4 });
    defer h.deinit();

    var ids: [10][8]u8 = undefined;
    for (0..10) |i| {
        const id = try std.fmt.bufPrint(&ids[i], "s{d}", .{i});
        try h.submit(@intCast(i), identityFields(id, null));
    }
    try h.w.start();
    h.w.stop();
    try testing.expectError(error.Stopped, h.submit(10, .{ .delete_identity = "s0" }));

    var results: [10]Result = undefined;
    try h.collect(&results);
    for (results) |r| try testing.expect(r == .ok);
    for (ids[0..10], 0..) |*buf, i| {
        const id = try std.fmt.bufPrint(buf, "s{d}", .{i});
        const doc = (try db.get(testing.allocator, "identities", id)).?;
        testing.allocator.free(doc);
    }
}

// A commit failure fails every op of its group with Storage and the
// backend's error name; the next group is unaffected.
test "a failed commit surfaces as Storage on every op of the group" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{});
    defer h.deinit();
    db.fail_commit.store(1, .monotonic);

    try h.submit(0, identityFields("x", null));
    try h.submit(1, identityFields("y", null));
    try h.w.start();
    var results: [2]Result = undefined;
    try h.collect(&results);
    for (results) |r| {
        try expectFailed(error.Storage, r);
        try testing.expectEqualStrings("CommitFailed", r.failed.detail);
    }
    try testing.expect((try db.get(testing.allocator, "identities", "x")) == null);

    try h.submit(0, identityFields("x", null));
    var again: [1]Result = undefined;
    try h.collect(&again);
    try testing.expect(again[0] == .ok);
}

// With a 64-key budget, a delete whose written maximum (5 + credential
// types + 2 * 100 keys) exceeds it closes the group before it and runs
// alone; the ops around it share groups and nothing fails.
test "an op above the dirty-key budget runs alone in its own group" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = identity_store_mod.IdentityStore(MemoryBackend).init(&db);
    var edges = edge_store_mod.EdgeStore(MemoryBackend).init(&db);
    const z = identityFields("z", null).create_identity;
    try store.create(testing.allocator, z);
    for (0..30) |i| {
        var buf: [8]u8 = undefined;
        try edges.addEdge("z", "member_of", try std.fmt.bufPrint(&buf, "g{d}", .{i}), "");
    }

    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{ .dirty_keys_max = 64, .delete_edges_max = 100 });
    defer h.deinit();
    try h.submit(0, identityFields("x", null));
    try h.submit(1, identityFields("y", null));
    try h.submit(2, .{ .delete_identity = "z" });
    try h.submit(3, identityFields("w", null));
    try h.w.start();

    var results: [4]Result = undefined;
    try h.collect(&results);
    for (results) |r| try testing.expect(r == .ok);
    try testing.expectEqual(@as(u64, 3), h.w.stats_groups.load(.monotonic));
    try testing.expect((try db.get(testing.allocator, "identities", "z")) == null);
    try testing.expect(!try edges.hasEdge(testing.allocator, "z", "member_of", "g0"));
}

// TxnFull on an op that has earlier ops in its group closes the group
// before it and retries it first in the next one; alone it fails with
// Storage, and only it.
test "TxnFull never fails the ops before it in a group" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{});
    defer h.deinit();
    db.fail_child_txn_full_dirty.store(1, .monotonic);

    try h.submit(0, identityFields("a", null));
    try h.submit(1, identityFields("b", null));
    try h.submit(2, identityFields("c", null));
    try h.w.start();
    var results: [3]Result = undefined;
    try h.collect(&results);
    for (results) |r| try testing.expect(r == .ok);
    try testing.expectEqual(@as(u64, 2), h.w.stats_groups.load(.monotonic));

    db.fail_child_txn_full.store(1, .monotonic);
    try h.submit(0, identityFields("d", null));
    var alone: [1]Result = undefined;
    try h.collect(&alone);
    try expectFailed(error.Storage, alone[0]);
    try testing.expectEqualStrings("TxnFull", alone[0].failed.detail);
}

// MapFull aborts the group, the barrier waits for the loop's
// acknowledgement, the map grows and the same group commits.
test "MapFull runs the quiesce barrier and retries the group" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{});
    defer h.deinit();
    db.fail_map_full.store(2, .monotonic);

    try h.submit(0, identityFields("m", null));
    try h.w.start();
    var results: [1]Result = undefined;
    try h.collect(&results);
    try testing.expect(results[0] == .ok);
    try testing.expectEqual(@as(u32, 2), db.map_grows.load(.monotonic));
    try testing.expectEqual(@as(u64, 2), h.w.stats_grows.load(.monotonic));
}

// When the map cannot grow, every op of the group fails (the full
// map is not attributed to the first op), and the next MapFull fails at
// once without a barrier until a group commits again.
test "a failed map growth fails the whole group and later MapFull fails fast" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{});
    defer h.deinit();
    db.fail_map_full.store(1, .monotonic);
    db.fail_grow.store(1, .monotonic);

    for (0..3) |i| {
        var buf: [8]u8 = undefined;
        try h.submit(@intCast(i), identityFields(try std.fmt.bufPrint(&buf, "f{d}", .{i}), null));
    }
    try h.w.start();
    var failed: [3]Result = undefined;
    try h.collect(&failed);
    for (failed) |r| {
        try expectFailed(error.Storage, r);
        try testing.expectEqualStrings("MapFull", r.failed.detail);
    }
    try testing.expectEqual(@as(u32, 1), db.map_grows.load(.monotonic));

    // Sticky: no growth attempt, the op fails at once.
    db.fail_map_full.store(1, .monotonic);
    try h.submit(0, identityFields("g0", null));
    var fast: [1]Result = undefined;
    try h.collect(&fast);
    try expectFailed(error.Storage, fast[0]);
    try testing.expectEqual(@as(u32, 1), db.map_grows.load(.monotonic));

    // A commit clears it; the next MapFull grows the map again.
    try h.submit(0, identityFields("g1", null));
    var ok: [1]Result = undefined;
    try h.collect(&ok);
    try testing.expect(ok[0] == .ok);
    db.fail_map_full.store(1, .monotonic);
    try h.submit(0, identityFields("g2", null));
    try h.collect(&ok);
    try testing.expect(ok[0] == .ok);
    try testing.expectEqual(@as(u32, 2), db.map_grows.load(.monotonic));
}

// A read transaction that belongs to no registered loop violates the
// barrier: the group fails as an internal "ReadersActive" (not map
// exhaustion), the sticky fail-fast is not set, and once the reader
// parks the next MapFull grows the map without needing a commit first.
test "a reader outside the barrier fails the group as ReadersActive" {
    var t: TestLmdb = undefined;
    try t.init(64 << 10);
    defer t.deinit();
    var h: Harness(LmdbBackend) = undefined;
    try h.init(&t.db, .{});
    defer h.deinit();
    try h.w.start();

    // An unregistered reader: the barrier cannot park it.
    var reader = try t.db.readTxn();
    defer reader.abort();

    const name = [_]u8{'n'} ** 400;
    var results: [1]Result = undefined;
    var refusals: u32 = 0;
    var i: u32 = 0;
    while (i < 200 and refusals < 8) : (i += 1) {
        var buf: [16]u8 = undefined;
        const id = try std.fmt.bufPrint(&buf, "r{d}", .{i});
        var fields = identityFields(id, null);
        fields.create_identity.display_name = &name;
        try h.submit(0, fields);
        try h.collect(&results);
        const r = results[0];
        if (r == .ok) continue;
        try expectFailed(error.Storage, r);
        try testing.expectEqualStrings("ReadersActive", r.failed.detail);
        refusals += 1;
    }
    try testing.expect(refusals > 0);
    try testing.expectEqual(@as(u64, 0), h.w.stats_grows.load(.monotonic));

    // The reader parks; a later MapFull runs the barrier and grows. The
    // held snapshot was what filled the map (its pinned pages could not be
    // recycled), so refilling with committed data takes real writes until
    // the next grow. No commit is needed first: there is no sticky
    // failure to clear.
    reader.reset();
    while (i < 400 and h.w.stats_grows.load(.monotonic) == 0) : (i += 1) {
        var buf: [16]u8 = undefined;
        const id = try std.fmt.bufPrint(&buf, "r{d}", .{i});
        var fields = identityFields(id, null);
        fields.create_identity.display_name = &name;
        try h.submit(0, fields);
        try h.collect(&results);
        try testing.expect(results[0] == .ok);
    }
    try testing.expect(h.w.stats_grows.load(.monotonic) > 0);
}

/// Loop 0's completions as `routeHook` popped them, for the test below.
var routed_to_0: std.ArrayList(*Op) = .empty;

/// Stands in for loop 0 popping its ops the moment they are pushed and
/// its memory being reused by an op for loop 1: rewrites the destination.
fn routeHook(w: *Writer(MemoryBackend), loop: u16) void {
    if (loop != 0) return;
    var ops: [64]*Op = undefined;
    while (true) {
        const n = w.popCompletions(0, &ops);
        if (n == 0) return;
        for (ops[0..n]) |op| {
            op.route.loop = 1;
            routed_to_0.append(testing.allocator, op) catch |err| {
                std.debug.panic("routed_to_0: {s}", .{@errorName(err)});
            };
        }
    }
}

// The writer routes each group to N loops, and a loop may pop and reuse
// its ops while the writer still routes the same group to later loops.
// The hook rewrites every op loop 0 received to say "loop 1": a writer
// that read an op after pushing it would push loop 0's ops to loop 1 too.
test "routing never touches an op after a loop received it" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var eps: [2]born.EvPort = undefined;
    eps[0] = try born.EvPort.init(testing.allocator);
    defer eps[0].deinit();
    eps[1] = try born.EvPort.init(testing.allocator);
    defer eps[1].deinit();
    var w: Writer(MemoryBackend) = undefined;
    try initTestAuditState(&db);
    try w.init(
        testing.allocator,
        &db,
        testCredentialRing(),
        .{ .batch_max = 64, .queue_capacity = 256 },
    );
    for (&eps) |*ep| _ = try w.registerLoop(ep);
    w.test_after_push = routeHook;
    routed_to_0 = .empty;
    defer routed_to_0.deinit(testing.allocator);

    const total = 200;
    var names: [total][8]u8 = undefined;
    for (0..total) |i| {
        const id = try std.fmt.bufPrint(&names[i], "r{d}", .{i});
        const route = Route{
            .loop = @intCast(i % 2),
            .slot = 0,
            .generation = 0,
            .request_id = @intCast(i),
            .context = testClientContext(),
        };
        const op = try Op.create(testing.allocator, route, identityFields(id, null));
        w.submit(op) catch |err| {
            op.destroy(testing.allocator);
            return err;
        };
    }
    try w.start();
    w.stop();

    var loop1: usize = 0;
    var ops: [64]*Op = undefined;
    while (true) {
        const n = w.popCompletions(1, &ops);
        if (n == 0) break;
        for (ops[0..n]) |op| {
            try testing.expect(op.route.request_id % 2 == 1);
            op.destroy(testing.allocator);
        }
        loop1 += n;
    }
    for (routed_to_0.items) |op| op.destroy(testing.allocator);
    w.deinit();
    try testing.expectEqual(@as(usize, total / 2), routed_to_0.items.len);
    try testing.expectEqual(@as(usize, total / 2), loop1);
}

// A loop that detached (stopped serving) is not waited for: the barrier
// completes with only the attached loop acknowledging.
test "the barrier does not wait for a detached loop" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{});
    defer h.deinit();
    var idle_ep = try born.EvPort.init(testing.allocator);
    defer idle_ep.deinit();
    const idle = try h.w.registerLoop(&idle_ep);
    h.w.detachLoop(idle);
    db.fail_map_full.store(1, .monotonic);

    try h.submit(0, identityFields("d", null));
    try h.w.start();
    var results: [1]Result = undefined;
    try h.collect(&results);
    try testing.expect(results[0] == .ok);
    try testing.expectEqual(@as(u32, 1), db.map_grows.load(.monotonic));
}

test "Op.create copies every field into its own allocation" {
    var id = "edge-from".*;
    var data = "payload".*;
    var route = Route{
        .loop = 0,
        .slot = 1,
        .generation = 2,
        .request_id = 3,
        .context = testClientContext(),
    };
    route.context.setName("copied-client");
    const peer = [_]u8{ 6, 0, 80, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    route.context.setTls(&peer);
    const op = try Op.create(testing.allocator, route, .{
        .add_edge = .{ .from = &id, .edge_type = "t", .to = "to", .data = &data },
    });
    defer op.destroy(testing.allocator);
    route.context.setName("mutated");
    @memset(&id, 'x');
    @memset(&data, 'y');
    try testing.expectEqualStrings("edge-from", op.fields.add_edge.from);
    try testing.expectEqualStrings("payload", op.fields.add_edge.data);
    try testing.expectEqualStrings("copied-client", op.route.context.name());
    try testing.expectEqual(@as(?u64, null), op.route.context.peer_uid);
    try testing.expectEqualSlices(u8, &peer, op.route.context.peerBytes());
    try testing.expectEqual(@sizeOf(Op) + 9 + 1 + 2 + 7, op.alloc_len);
    try testing.expectEqual(@as(u32, 5), op.keysMax(1024));
    try testing.expectEqual(@as(u32, 3), op.auditKeysMax(1024));
    const del = try Op.create(testing.allocator, op.route, .{ .delete_identity = "z" });
    defer del.destroy(testing.allocator);
    const delete_store_keys_max = 5 + credential_store_mod.KEYS_MAX + 2 * 1024;
    const delete_parts = audit_store.deletePartsMax(1024);
    try testing.expectEqual(@as(usize, 147), delete_parts);
    try testing.expectEqual(@as(u32, delete_store_keys_max), del.storeKeysMax(1024));
    try testing.expectEqual(@as(u32, @intCast(delete_parts + 2)), del.auditKeysMax(1024));
    try testing.expectEqual(
        delete_store_keys_max + @as(u32, @intCast(delete_parts + 2)),
        del.keysMax(1024),
    );
    try testing.expectEqual(@as(usize, 2341), audit_store.deletePartsMax(16384));

    var cred_id = "cred-id".*;
    var phc = TEST_PHC.*;
    var scram = testBytes(crypto.CREDENTIAL_LEN, 0x20);
    var secret = testBytes(crypto.TOTP_SECRET_LEN, 0x80);
    const expected_scram = scram;
    const expected_secret = secret;
    const set_op = try Op.create(testing.allocator, route, .{ .set_password = .{
        .id = &cred_id,
        .phc = &phc,
        .scram = &scram,
    } });
    defer set_op.destroy(testing.allocator);
    const upgrade_op = try Op.create(testing.allocator, route, .{ .upgrade_scram = .{
        .id = &cred_id,
        .phc = &phc,
        .scram = &scram,
    } });
    defer upgrade_op.destroy(testing.allocator);
    const totp_op = try Op.create(testing.allocator, route, .{
        .set_totp = .{ .id = &cred_id, .secret = &secret },
    });
    defer totp_op.destroy(testing.allocator);
    const verify_op = try Op.create(testing.allocator, route, .{
        .verify_totp = .{ .id = &cred_id, .code = 123456, .now = 1717000000 },
    });
    defer verify_op.destroy(testing.allocator);
    const remove_op = try Op.create(testing.allocator, route, .{
        .remove_credential = .{ .id = &cred_id, .kind = .all },
    });
    defer remove_op.destroy(testing.allocator);

    @memset(&cred_id, 'x');
    @memset(&phc, 'y');
    @memset(&scram, 0);
    @memset(&secret, 0);
    try testing.expectEqualStrings("cred-id", set_op.fields.set_password.id);
    try testing.expectEqualStrings(TEST_PHC, set_op.fields.set_password.phc);
    try testing.expectEqualSlices(u8, &expected_scram, set_op.fields.set_password.scram.?);
    try testing.expectEqualStrings("cred-id", upgrade_op.fields.upgrade_scram.id);
    try testing.expectEqualStrings(TEST_PHC, upgrade_op.fields.upgrade_scram.phc);
    try testing.expectEqualSlices(u8, &expected_scram, upgrade_op.fields.upgrade_scram.scram);
    try testing.expectEqualStrings("cred-id", totp_op.fields.set_totp.id);
    try testing.expectEqualSlices(u8, &expected_secret, totp_op.fields.set_totp.secret);
    try testing.expectEqualStrings("cred-id", verify_op.fields.verify_totp.id);
    try testing.expectEqualStrings("cred-id", remove_op.fields.remove_credential.id);
    try testing.expectEqual(@as(u32, 5), set_op.keysMax(1024));
    try testing.expectEqual(@as(u32, 1), upgrade_op.keysMax(1024));
    try testing.expectEqual(@as(u32, 4), totp_op.keysMax(1024));
    try testing.expectEqual(@as(u32, 1), verify_op.keysMax(1024));
    try testing.expectEqual(
        @as(u32, credential_store_mod.KEYS_MAX + 3),
        remove_op.keysMax(1024),
    );
}

/// An LMDB environment in a fresh temporary directory.
const TestLmdb = struct {
    tmp: testing.TmpDir,
    path_buf: [128]u8,
    db: LmdbBackend,

    fn init(self: *TestLmdb, map_size: usize) !void {
        self.tmp = testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        const path = try backend_mod.testTmpPath(&self.tmp, &self.path_buf, "db");
        self.db = try LmdbBackend.open(path, .{
            .map_size = map_size,
            .map_reserve_size = 0,
            .namespaces = &NAMESPACES,
        });
    }

    fn deinit(self: *TestLmdb) void {
        self.db.close();
        self.tmp.cleanup();
    }
};

/// Second event loop for the growth test: reads continuously in fresh
/// read transactions and acknowledges barriers between reads.
const GrowthReader = struct {
    w: *Writer(LmdbBackend),
    db: *LmdbBackend,
    loop: u16,
    stop: std.atomic.Value(bool) = .init(false),
    reads: std.atomic.Value(u64) = .init(0),
    errors: u64 = 0,

    fn run(self: *GrowthReader) void {
        var txn = self.db.readTxn() catch {
            self.errors += 1;
            return;
        };
        defer txn.abort();
        txn.reset();
        var i: u64 = 0;
        // Acquire: the main thread's last results happen before the stop.
        while (!self.stop.load(.acquire)) : (i += 1) {
            if (self.w.quiesceRequested()) self.w.quiesceAck(self.loop);
            txn.renew() catch {
                self.errors += 1;
                return;
            };
            var buf: [16]u8 = undefined;
            const id = std.fmt.bufPrint(&buf, "g{d}", .{i % 2000}) catch {
                self.errors += 1;
                return;
            };
            if (txn.get("identities", id)) |v| {
                if (v) |doc| std.debug.assert(doc.len > 0);
            } else |_| self.errors += 1;
            txn.reset();
            _ = self.reads.fetchAdd(1, .monotonic);
        }
    }
};

// A 1 MiB map and 2000 creates with 1000-byte names force several map
// doublings while a second loop reads continuously; every write succeeds,
// no read fails, and the data is there afterwards.
test "map growth under load with a concurrent reading loop" {
    var t: TestLmdb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    var h: Harness(LmdbBackend) = undefined;
    try h.init(&t.db, .{ .batch_max = 64, .queue_capacity = 256 });
    defer h.deinit();
    var reader_ep = try born.EvPort.init(testing.allocator);
    defer reader_ep.deinit();
    var reader = GrowthReader{ .w = &h.w, .db = &t.db, .loop = try h.w.registerLoop(&reader_ep) };
    try h.w.start();
    const thread = try std.Thread.spawn(.{}, GrowthReader.run, .{&reader});

    const total: u32 = 2000;
    const name = [_]u8{'n'} ** 1000;
    var results: [total]Result = undefined;
    var submitted: u32 = 0;
    var done: u32 = 0;
    while (done < total) {
        while (submitted < total) {
            var buf: [16]u8 = undefined;
            const id = try std.fmt.bufPrint(&buf, "g{d}", .{submitted});
            var fields = identityFields(id, null);
            fields.create_identity.display_name = &name;
            h.submit(submitted, fields) catch |err| switch (err) {
                error.Busy => break,
                else => return err,
            };
            submitted += 1;
        }
        var ops: [16]*Op = undefined;
        if (h.w.quiesceRequested()) h.w.quiesceAck(h.loop);
        const n = h.w.popCompletions(h.loop, &ops);
        if (n == 0) {
            try waitWake(&h.ep);
            continue;
        }
        for (ops[0..n]) |op| {
            results[op.route.request_id] = op.result;
            op.destroy(testing.allocator);
        }
        done += @intCast(n);
    }
    reader.stop.store(true, .release);
    thread.join();

    for (results) |r| try testing.expect(r == .ok);
    try testing.expect(h.w.stats_grows.load(.monotonic) >= 1);
    try testing.expect(t.db.map_size > 1 << 20);
    try testing.expectEqual(@as(u64, 0), reader.errors);
    try testing.expect(reader.reads.load(.monotonic) > 0);
    const doc = (try t.db.get(testing.allocator, "identities", "g1999")).?;
    testing.allocator.free(doc);
}

/// Traverses a fixed chain over and over in fresh read transactions while
/// the writer commits churn on the same pages.
const Traverser = struct {
    db: *LmdbBackend,
    iterations: u32,
    wrong: u32 = 0,
    errors: u32 = 0,
    result: edge_store_mod.ReachableResult = .{},

    fn run(self: *Traverser) void {
        const Edges = edge_store_mod.EdgeStore(LmdbBackend);
        var txn = self.db.readTxn() catch {
            self.errors += 1;
            return;
        };
        defer txn.abort();
        txn.reset();
        for (0..self.iterations) |_| {
            txn.renew() catch {
                self.errors += 1;
                return;
            };
            const found = Edges.hasPath(&txn, "c0", "c9", "link", 16) catch false;
            if (!found) self.wrong += 1;
            Edges.reachable(&txn, "c0", "link", 16, &self.result) catch {
                self.errors += 1;
            };
            txn.reset();
            if (self.result.count != 9 or !self.result.contains("c9")) self.wrong += 1;
        }
    }
};

// A2: traversals run inside one read transaction while the writer commits
// churn that frees and reuses the pages holding the chain's keys; every
// traversal sees the whole chain. Four traversing threads stand for four
// workers, each with its own read transaction and cached cursors. A
// `reachable` result copied before the transaction ended stays intact
// after further commits.
test "traversals interleaved with writer commits return correct results" {
    var t: TestLmdb = undefined;
    try t.init(64 << 20);
    defer t.deinit();
    var h: Harness(LmdbBackend) = undefined;
    try h.init(&t.db, .{ .batch_max = 32, .queue_capacity = 128 });
    defer h.deinit();
    try h.w.start();

    var setup: [9]Result = undefined;
    var names: [10][4]u8 = undefined;
    for (0..9) |i| {
        const from = try std.fmt.bufPrint(&names[i], "c{d}", .{i});
        const to = try std.fmt.bufPrint(&names[i + 1], "c{d}", .{i + 1});
        const edge = EdgeFields{ .from = from, .edge_type = "link", .to = to };
        try h.submit(@intCast(i), .{ .add_edge = edge });
    }
    try h.collect(&setup);
    for (setup) |r| try testing.expect(r == .ok);

    var copied: edge_store_mod.ReachableResult = .{};
    {
        var txn = try t.db.readTxn();
        defer txn.abort();
        try edge_store_mod.EdgeStore(LmdbBackend).reachable(&txn, "c0", "link", 16, &copied);
    }

    var travs: [4]Traverser = @splat(.{ .db = &t.db, .iterations = 2000 });
    var threads: [4]std.Thread = undefined;
    for (&threads, &travs, 0..) |*thread, *trav, i| {
        thread.* = std.Thread.spawn(.{}, Traverser.run, .{trav}) catch |err| {
            for (threads[0..i]) |th| th.join();
            return err;
        };
    }
    // Churn: edges of another type sharing the chain's key prefixes,
    // added and removed again, many commits.
    var round: u32 = 0;
    while (round < 40) : (round += 1) {
        var churn: [64]Result = undefined;
        for (0..64) |i| {
            var from_buf: [8]u8 = undefined;
            var to_buf: [16]u8 = undefined;
            const from = try std.fmt.bufPrint(&from_buf, "c{d}", .{i % 10});
            // Odd rounds remove what the round before added.
            const to = try std.fmt.bufPrint(&to_buf, "z{d}-{d}", .{ round - round % 2, i });
            const e = EdgeFields{ .from = from, .edge_type = "linkz", .to = to, .data = "x" ** 64 };
            const add = round % 2 == 0;
            try h.submit(@intCast(i), if (add) .{ .add_edge = e } else .{ .remove_edge = e });
        }
        try h.collect(&churn);
        for (churn) |r| try testing.expect(r == .ok);
    }
    for (threads) |thread| thread.join();

    for (travs) |trav| {
        try testing.expectEqual(@as(u32, 0), trav.errors);
        try testing.expectEqual(@as(u32, 0), trav.wrong);
    }
    try testing.expectEqual(@as(usize, 9), copied.count);
    for (1..10) |i| {
        var buf: [4]u8 = undefined;
        try testing.expect(copied.contains(try std.fmt.bufPrint(&buf, "c{d}", .{i})));
    }
}

fn deletedUser(id: []const u8, handle: ?[]const u8) Fields {
    return handleUser(id, handle, .deleted);
}

fn emailUser(id: []const u8, email: ?[]const u8, status: identity_store_mod.IdentityStatus) Fields {
    var f = identityFields(id, email);
    f.create_identity.status = status;
    return f;
}

fn handleUser(
    id: []const u8,
    handle: ?[]const u8,
    status: identity_store_mod.IdentityStatus,
) Fields {
    var f = identityFields(id, null);
    f.create_identity.handle = handle;
    f.create_identity.status = status;
    return f;
}

fn setHandle(id: []const u8, handle: ?[]const u8) Fields {
    return .{ .set_handle = .{ .id = id, .handle = handle, .updated_at = 7 } };
}

/// Every `handle\0` index entry points at a document carrying that handle,
/// and every listed id's handle has exactly its own index entry.
/// Returns the entry count.
fn checkHandleIndex(db: *LmdbBackend, ids: []const []const u8) !usize {
    const Store = identity_store_mod.IdentityStore(LmdbBackend);
    var store = Store.init(db);
    var keys: [16][80]u8 = undefined;
    var klen: [16]usize = undefined;
    var vals: [16][80]u8 = undefined;
    var vlen: [16]usize = undefined;
    var n: usize = 0;
    {
        var it = try db.iterator("identity_idx", "handle\x00");
        defer it.deinit();
        while (try it.next()) |e| : (n += 1) {
            if (n == keys.len) return error.TooManyIndexEntries;
            @memcpy(keys[n][0..e.key.len], e.key);
            klen[n] = e.key.len;
            @memcpy(vals[n][0..e.value.len], e.value);
            vlen[n] = e.value.len;
        }
    }
    for (0..n) |i| {
        const handle = keys[i]["handle\x00".len..klen[i]];
        const doc = (try store.lookup(testing.allocator, vals[i][0..vlen[i]])) orelse
            return error.OrphanIndexEntry;
        defer identity_store_mod.freeIdentity(testing.allocator, doc);
        try testing.expect(doc.handle != null);
        try testing.expectEqualStrings(handle, doc.handle.?);
    }
    for (ids) |id| {
        const doc = (try store.lookup(testing.allocator, id)) orelse continue;
        defer identity_store_mod.freeIdentity(testing.allocator, doc);
        if (doc.handle) |handle| {
            const owner = (try store.lookupByHandle(testing.allocator, handle)) orelse
                return error.MissingIndexEntry;
            defer testing.allocator.free(owner);
            try testing.expectEqualStrings(id, owner);
        }
    }
    return n;
}

fn handleOwner(db: *LmdbBackend, handle: []const u8) !?[]u8 {
    var store = identity_store_mod.IdentityStore(LmdbBackend).init(db);
    return store.lookupByHandle(testing.allocator, handle);
}

// Queued back to back while the writer is idle, ops share one group:
// two set_handle calls and a create racing for one handle leave exactly
// one owner and no orphan or missing index entries.
test "racing set_handle and create on one handle in one group leave one owner" {
    var t: TestLmdb = undefined;
    try t.init(1 << 22);
    defer t.deinit();
    var h: Harness(LmdbBackend) = undefined;
    try h.init(&t.db, .{});
    defer h.deinit();
    try h.submit(0, handleUser("user:a", "alice", .active));
    try h.submit(1, handleUser("user:b", "bob", .active));
    try h.w.start();
    var setup: [2]Result = undefined;
    try h.collect(&setup);
    for (setup) |r| try testing.expect(r == .ok);

    try h.submit(0, setHandle("user:a", "carol"));
    try h.submit(1, setHandle("user:b", "carol"));
    try h.submit(2, handleUser("user:c", "carol", .active));
    try h.submit(3, handleUser("user:d", "dave", .active));
    try h.submit(4, setHandle("user:b", "dave"));
    var r: [5]Result = undefined;
    try h.collect(&r);
    try testing.expect(r[0] == .ok);
    try expectFailed(error.HandleTaken, r[1]);
    try expectFailed(error.HandleTaken, r[2]);
    try testing.expect(r[3] == .ok);
    try expectFailed(error.HandleTaken, r[4]);

    const carol = (try handleOwner(&t.db, "carol")).?;
    defer testing.allocator.free(carol);
    try testing.expectEqualStrings("user:a", carol);
    try testing.expect((try handleOwner(&t.db, "alice")) == null);
    const n = try checkHandleIndex(&t.db, &.{ "user:a", "user:b", "user:c", "user:d" });
    try testing.expectEqual(@as(usize, 3), n); // carol, bob, dave
}

// Handles swap through a free one inside one group, and renaming back
// to a handle the identity held before works; the index ends consistent.
test "swap through a free handle and rename back in one group" {
    var t: TestLmdb = undefined;
    try t.init(1 << 22);
    defer t.deinit();
    var h: Harness(LmdbBackend) = undefined;
    try h.init(&t.db, .{});
    defer h.deinit();
    try h.submit(0, handleUser("user:a", "alice", .active));
    try h.submit(1, handleUser("user:b", "bob", .active));
    try h.w.start();
    var setup: [2]Result = undefined;
    try h.collect(&setup);

    try h.submit(0, setHandle("user:a", "tmp"));
    try h.submit(1, setHandle("user:b", "alice"));
    try h.submit(2, setHandle("user:a", "bob"));
    try h.submit(3, setHandle("user:a", "tmp2"));
    try h.submit(4, setHandle("user:a", "bob")); // rename back to a handle it held
    try h.submit(5, setHandle("user:a", "BOB")); // unnormalized input never reaches the store
    var r: [6]Result = undefined;
    try h.collect(&r);
    for (r) |x| try testing.expect(x == .ok);
    try testing.expect((try handleOwner(&t.db, "bob")) == null);
    try testing.expect((try handleOwner(&t.db, "tmp")) == null);
    try testing.expect((try handleOwner(&t.db, "tmp2")) == null);
    const a = (try handleOwner(&t.db, "BOB")).?;
    defer testing.allocator.free(a);
    try testing.expectEqualStrings("user:a", a);
    const b = (try handleOwner(&t.db, "alice")).?;
    defer testing.allocator.free(b);
    try testing.expectEqualStrings("user:b", b);
    _ = try checkHandleIndex(&t.db, &.{ "user:a", "user:b" });
}

// A hard delete drops the handle index entry with the document, so the
// freed handle is usable by the next create in the same group.
test "hard delete frees the handle and drops its index entry" {
    var t: TestLmdb = undefined;
    try t.init(1 << 22);
    defer t.deinit();
    var h: Harness(LmdbBackend) = undefined;
    try h.init(&t.db, .{});
    defer h.deinit();
    try h.submit(0, handleUser("user:a", "eve", .active));
    try h.w.start();
    var s: [1]Result = undefined;
    try h.collect(&s);
    try h.submit(0, .{ .delete_identity = "user:a" });
    try h.submit(1, handleUser("user:b", "eve", .active));
    var r: [2]Result = undefined;
    try h.collect(&r);
    try testing.expect(r[0] == .ok);
    try testing.expect(r[1] == .ok);
    const o = (try handleOwner(&t.db, "eve")).?;
    defer testing.allocator.free(o);
    try testing.expectEqualStrings("user:b", o);
    try testing.expectEqual(@as(usize, 1), try checkHandleIndex(&t.db, &.{ "user:a", "user:b" }));
}

// Edges and credentials are keyed by id, so a rename in one write
// transaction keeps them all.
test "set_handle keeps edges and credentials keyed by id" {
    var t: TestLmdb = undefined;
    try t.init(1 << 22);
    defer t.deinit();
    var h: Harness(LmdbBackend) = undefined;
    try h.init(&t.db, .{});
    defer h.deinit();
    try h.submit(0, handleUser("user:a", "alice", .active));
    try h.submit(1, .{ .add_edge = .{
        .from = "user:a",
        .edge_type = "member_of",
        .to = "group:g",
    } });
    try h.submit(2, .{ .add_edge = .{
        .from = "group:h",
        .edge_type = "owner_of",
        .to = "user:a",
    } });
    try h.w.start();
    var s: [3]Result = undefined;
    try h.collect(&s);
    for (s) |x| try testing.expect(x == .ok);
    var creds = credential_store_mod.CredentialStore(LmdbBackend).init(&t.db);
    try creds.setPasswordWithIterations(
        testCredentialRing(),
        testCredentialWork(),
        "user:a",
        "hunter2",
        4096,
    );

    try h.submit(0, setHandle("user:a", "alicia"));
    var r: [1]Result = undefined;
    try h.collect(&r);
    try testing.expect(r[0] == .ok);

    var edges = edge_store_mod.EdgeStore(LmdbBackend).init(&t.db);
    try testing.expect(try edges.hasEdge(testing.allocator, "user:a", "member_of", "group:g"));
    try testing.expect(try edges.hasEdge(testing.allocator, "group:h", "owner_of", "user:a"));
    try testing.expect((try creds.verifyPassword(
        testing.allocator,
        testCredentialRing(),
        "user:a",
        "hunter2",
    )).?);
}

// A tombstone holds no handle: create refuses one on a deleted record,
// lookup_by_handle never resolves to it and set_handle on it fails
//.
test "a deleted identity holds no handle and set_handle fails on it" {
    var t: TestLmdb = undefined;
    try t.init(1 << 22);
    defer t.deinit();
    var h: Harness(LmdbBackend) = undefined;
    try h.init(&t.db, .{});
    defer h.deinit();
    try h.submit(0, deletedUser("user:t", "tomb"));
    try h.submit(1, deletedUser("user:x", null));
    try h.w.start();
    var setup: [2]Result = undefined;
    try h.collect(&setup);
    try expectFailed(error.HandleNotAllowed, setup[0]);
    try testing.expect(setup[1] == .ok);

    var store = identity_store_mod.IdentityStore(LmdbBackend).init(&t.db);
    try testing.expect((try store.lookupByHandle(testing.allocator, "tomb")) == null);

    try h.submit(0, .{ .set_handle = .{ .id = "user:x", .handle = "tomb", .updated_at = 7 } });
    try h.submit(1, .{ .set_handle = .{ .id = "user:x", .handle = null, .updated_at = 8 } });
    var r: [2]Result = undefined;
    try h.collect(&r);
    try expectFailed(error.IdentityDeleted, r[0]);
    try expectFailed(error.IdentityDeleted, r[1]);
}

// A tombstone holds no email: create refuses one on a deleted record so
// the email index never points at it, while a suspended record keeps its
// email and still resolves.
test "a deleted identity holds no email" {
    var t: TestLmdb = undefined;
    try t.init(1 << 22);
    defer t.deinit();
    var h: Harness(LmdbBackend) = undefined;
    try h.init(&t.db, .{});
    defer h.deinit();
    try h.submit(0, emailUser("user:t", "tomb@example.com", .deleted));
    try h.submit(1, emailUser("user:s", "susp@example.com", .suspended));
    try h.w.start();
    var setup: [2]Result = undefined;
    try h.collect(&setup);
    try expectFailed(error.EmailNotAllowed, setup[0]);
    try testing.expect(setup[1] == .ok);

    var store = identity_store_mod.IdentityStore(LmdbBackend).init(&t.db);
    try testing.expect((try store.lookupByEmail(testing.allocator, "tomb@example.com")) == null);
    const owner = (try store.lookupByEmail(testing.allocator, "susp@example.com")).?;
    defer testing.allocator.free(owner);
    try testing.expectEqualStrings("user:s", owner);
}

test "set_password stores both credential forms and refuses missing or deleted identities" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    try createIdentityWithStatus(MemoryBackend, &db, "user:a", .active);
    try createIdentityWithStatus(MemoryBackend, &db, "user:b", .active);
    try createIdentityWithStatus(MemoryBackend, &db, "user:d", .deleted);

    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{});
    defer h.deinit();
    const scram = testBytes(crypto.CREDENTIAL_LEN, 0x30);
    try h.submit(0, .{ .set_password = .{
        .id = "user:a",
        .phc = TEST_PHC,
        .scram = &scram,
    } });
    try h.submit(1, .{ .set_password = .{
        .id = "user:d",
        .phc = TEST_PHC,
        .scram = &scram,
    } });
    try h.submit(2, .{ .set_password = .{
        .id = "user:missing",
        .phc = TEST_PHC,
        .scram = &scram,
    } });
    try h.submit(3, .{ .set_password = .{
        .id = "user:b",
        .phc = TEST_PHC,
        .scram = null,
    } });
    try h.w.start();

    var results: [4]Result = undefined;
    try h.collect(&results);
    try testing.expect(results[0] == .ok);
    try expectFailed(error.IdentityDeleted, results[1]);
    try expectFailed(error.IdentityNotFound, results[2]);
    try testing.expect(results[3] == .ok);

    var creds = credential_store_mod.CredentialStore(MemoryBackend).init(&db);
    const phc = (try creds.getArgon2Phc(testing.allocator, testCredentialRing(), "user:a")).?;
    defer testing.allocator.free(phc);
    try testing.expectEqualStrings(TEST_PHC, phc);
    var stored = (try creds.getScramCredential(testing.allocator, testCredentialRing(), "user:a")).?;
    defer crypto.secureZero(std.mem.asBytes(&stored));
    const stored_bytes = stored.toBytes();
    try testing.expectEqualSlices(u8, &scram, &stored_bytes);

    try testing.expect(!(try creds.hasScram(testing.allocator, "user:b")));
    const phc_b = (try creds.getArgon2Phc(testing.allocator, testCredentialRing(), "user:b")).?;
    defer testing.allocator.free(phc_b);
    try testing.expectEqualStrings(TEST_PHC, phc_b);
}

test "upgrade_scram writes only for an active identity" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    try createIdentityWithStatus(MemoryBackend, &db, "user:a", .active);
    try createIdentityWithStatus(MemoryBackend, &db, "user:s", .suspended);
    try createIdentityWithStatus(MemoryBackend, &db, "user:d", .deleted);
    var creds = credential_store_mod.CredentialStore(MemoryBackend).init(&db);
    try creds.setArgon2Phc(testCredentialRing(), testCredentialWork(), "user:a", TEST_PHC);
    try creds.setArgon2Phc(testCredentialRing(), testCredentialWork(), "user:s", TEST_PHC);
    try creds.setArgon2Phc(testCredentialRing(), testCredentialWork(), "user:d", TEST_PHC);

    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{});
    defer h.deinit();
    const scram = testBytes(crypto.CREDENTIAL_LEN, 0x60);
    for ([_][]const u8{ "user:a", "user:s", "user:d", "user:missing" }, 0..) |id, i| {
        try h.submit(@intCast(i), .{ .upgrade_scram = .{
            .id = id,
            .phc = TEST_PHC,
            .scram = &scram,
        } });
    }
    try h.w.start();

    var results: [4]Result = undefined;
    try h.collect(&results);
    for (results) |r| try testing.expect(r == .ok);
    try testing.expect(try creds.hasScram(testing.allocator, "user:a"));
    try testing.expect(!(try creds.hasScram(testing.allocator, "user:s")));
    try testing.expect(!(try creds.hasScram(testing.allocator, "user:d")));
    try testing.expect(!(try creds.hasScram(testing.allocator, "user:missing")));
}

test "set_totp stores the secret and refuses missing or deleted identities" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    try createIdentityWithStatus(MemoryBackend, &db, "user:a", .active);
    try createIdentityWithStatus(MemoryBackend, &db, "user:d", .deleted);

    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{});
    defer h.deinit();
    const secret = testBytes(crypto.TOTP_SECRET_LEN, 0x90);
    for ([_][]const u8{ "user:a", "user:missing", "user:d" }, 0..) |id, i| {
        try h.submit(@intCast(i), .{ .set_totp = .{ .id = id, .secret = &secret } });
    }
    try h.w.start();

    var results: [3]Result = undefined;
    try h.collect(&results);
    try testing.expect(results[0] == .ok);
    try expectFailed(error.IdentityNotFound, results[1]);
    try expectFailed(error.IdentityDeleted, results[2]);

    const row = (try credentialRow(MemoryBackend, &db, "user:a", .totp)).?;
    defer {
        crypto.secureZero(row);
        testing.allocator.free(row);
    }
    try testing.expectEqual(
        credential_store_mod.TOTP_VALUE_LEN + credential_crypto.RECORD_OVERHEAD,
        row.len,
    );
    var txn = try db.readTxn();
    defer txn.abort();
    var out: credential_crypto.PlaintextBuf = .{};
    defer out.wipe();
    const plain = (try credential_store_mod.CredentialStore(MemoryBackend).lookupIn(
        &txn,
        "user:a",
        .totp,
        testCredentialRing(),
        &out,
    )).?;
    try testing.expectEqual(credential_store_mod.TOTP_VALUE_LEN, plain.len);
    try testing.expectEqualSlices(u8, &secret, plain[0..crypto.TOTP_SECRET_LEN]);
}

test "verify_totp verifies only an active identity" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    try createIdentityWithStatus(MemoryBackend, &db, "user:a", .active);
    try createIdentityWithStatus(MemoryBackend, &db, "user:s", .suspended);
    try createIdentityWithStatus(MemoryBackend, &db, "user:d", .deleted);
    var creds = credential_store_mod.CredentialStore(MemoryBackend).init(&db);
    const secret = testBytes(crypto.TOTP_SECRET_LEN, 0xb0);
    for ([_][]const u8{ "user:a", "user:s", "user:d" }) |id| {
        try creds.setTotpSecret(testCredentialRing(), testCredentialWork(), id, &secret);
    }

    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{});
    defer h.deinit();
    const now: u64 = 1717000000;
    const code = crypto.totpGenerate(&secret, now);
    for ([_][]const u8{ "user:a", "user:s", "user:d", "user:missing" }, 0..) |id, i| {
        try h.submit(@intCast(i), .{ .verify_totp = .{ .id = id, .code = code, .now = now } });
    }
    try h.w.start();

    var results: [4]Result = undefined;
    try h.collect(&results);
    try expectVerified(true, results[0]);
    try expectVerified(false, results[1]);
    try expectVerified(false, results[2]);
    try expectVerified(false, results[3]);
}

test "remove_credential removes credentials and refuses missing or deleted identities" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    try createIdentityWithStatus(MemoryBackend, &db, "user:a", .active);
    try createIdentityWithStatus(MemoryBackend, &db, "user:d", .deleted);
    var creds = credential_store_mod.CredentialStore(MemoryBackend).init(&db);
    try creds.setArgon2Phc(testCredentialRing(), testCredentialWork(), "user:a", TEST_PHC);
    try creds.setPasswordWithIterations(
        testCredentialRing(),
        testCredentialWork(),
        "user:a",
        "hunter2",
        16,
    );
    const secret = testBytes(crypto.TOTP_SECRET_LEN, 0xc0);
    try creds.setTotpSecret(testCredentialRing(), testCredentialWork(), "user:a", &secret);

    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{});
    defer h.deinit();
    try h.submit(0, .{ .remove_credential = .{ .id = "user:a", .kind = .password } });
    try h.submit(1, .{ .remove_credential = .{ .id = "user:a", .kind = .totp } });
    try h.submit(2, .{ .remove_credential = .{ .id = "user:missing", .kind = .all } });
    try h.submit(3, .{ .remove_credential = .{ .id = "user:d", .kind = .all } });
    try h.w.start();

    var results: [4]Result = undefined;
    try h.collect(&results);
    try testing.expect(results[0] == .ok);
    try testing.expect(results[1] == .ok);
    try expectFailed(error.IdentityNotFound, results[2]);
    try expectFailed(error.IdentityDeleted, results[3]);
    try testing.expect(!(try creds.hasScram(testing.allocator, "user:a")));
    try testing.expect((try creds.getArgon2Phc(
        testing.allocator,
        testCredentialRing(),
        "user:a",
    )) == null);
    try testing.expect(!(try creds.hasTotp(testing.allocator, "user:a")));
}

test "two verify_totp ops in one group accept a code once" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    try createIdentityWithStatus(MemoryBackend, &db, "user:a", .active);
    var creds = credential_store_mod.CredentialStore(MemoryBackend).init(&db);
    const secret = testBytes(crypto.TOTP_SECRET_LEN, 0xd0);
    try creds.setTotpSecret(testCredentialRing(), testCredentialWork(), "user:a", &secret);

    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{});
    defer h.deinit();
    const now: u64 = 1717000000;
    const code = crypto.totpGenerate(&secret, now);
    try h.submit(0, .{ .verify_totp = .{ .id = "user:a", .code = code, .now = now } });
    try h.submit(1, .{ .verify_totp = .{ .id = "user:a", .code = code, .now = now } });
    try h.w.start();

    var results: [2]Result = undefined;
    try h.collect(&results);
    try testing.expectEqual(@as(u64, 1), h.w.stats_groups.load(.monotonic));
    var accepted: u32 = 0;
    for (results) |r| {
        try testing.expect(r == .verified);
        if (r.verified) accepted += 1;
    }
    try testing.expectEqual(@as(u32, 1), accepted);
}

test "delete_identity removes every credential row on LMDB" {
    var t: TestLmdb = undefined;
    try t.init(1 << 22);
    defer t.deinit();
    try createIdentityWithStatus(LmdbBackend, &t.db, "user:a", .active);
    var creds = credential_store_mod.CredentialStore(LmdbBackend).init(&t.db);
    try creds.setArgon2Phc(testCredentialRing(), testCredentialWork(), "user:a", TEST_PHC);
    try creds.setPasswordWithIterations(
        testCredentialRing(),
        testCredentialWork(),
        "user:a",
        "hunter2",
        16,
    );
    const secret = testBytes(crypto.TOTP_SECRET_LEN, 0xe0);
    try creds.setTotpSecret(testCredentialRing(), testCredentialWork(), "user:a", &secret);

    var h: Harness(LmdbBackend) = undefined;
    try h.init(&t.db, .{});
    defer h.deinit();
    try h.submit(0, .{ .delete_identity = "user:a" });
    try h.w.start();
    var results: [1]Result = undefined;
    try h.collect(&results);
    try testing.expect(results[0] == .ok);

    const id = "user:a";
    var prefix: [64]u8 = undefined;
    @memcpy(prefix[0..id.len], id);
    prefix[id.len] = 0;
    var it = try t.db.iterator(credential_store_mod.NS_CREDENTIALS, prefix[0 .. id.len + 1]);
    defer it.deinit();
    try testing.expect((try it.next()) == null);
}

test "writer wipes work and captures CredentialDamaged context" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    try createIdentityWithStatus(MemoryBackend, &db, "user:a", .active);
    var key_buf: [32]u8 = undefined;
    @memcpy(key_buf[0.."user:a".len], "user:a");
    key_buf["user:a".len] = 0;
    key_buf["user:a".len + 1] = @intFromEnum(credential_store_mod.CredentialType.totp);
    try db.put(
        credential_store_mod.NS_CREDENTIALS,
        key_buf[0 .. "user:a".len + 2],
        "damaged",
    );

    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{});
    defer h.deinit();
    const now: u64 = 1717000000;
    try h.submit(0, .{ .verify_totp = .{
        .id = "user:a",
        .code = 123456,
        .now = now,
    } });
    const secret = testBytes(crypto.TOTP_SECRET_LEN, 0x42);
    try h.submit(1, .{ .set_totp = .{ .id = "user:a", .secret = &secret } });
    try h.w.start();
    var results: [2]Result = undefined;
    try h.collect(&results);
    try expectFailed(error.Storage, results[0]);
    try testing.expectEqualStrings("CredentialDamaged", results[0].failed.detail);
    const damage = results[0].failed.credential_damage.?;
    try testing.expectEqualStrings("user:a", damage.identity());
    try testing.expectEqualStrings("totp", damage.type_name);
    try testing.expectEqualStrings("BadLength", damage.reason);
    try testing.expect(results[1] == .ok);
    try testing.expect(std.mem.allEqual(u8, &h.w.work.plain.data, 0));
    try testing.expect(std.mem.allEqual(u8, &h.w.work.record.data, 0));
    try testing.expect(std.mem.allEqual(u8, &h.w.work.aad.data, 0));
}

test "a verify_totp op in a failed group ends failed" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    try createIdentityWithStatus(MemoryBackend, &db, "user:a", .active);
    var creds = credential_store_mod.CredentialStore(MemoryBackend).init(&db);
    const secret = testBytes(crypto.TOTP_SECRET_LEN, 0xf0);
    try creds.setTotpSecret(testCredentialRing(), testCredentialWork(), "user:a", &secret);
    const now: u64 = 1717000000;
    const code = crypto.totpGenerate(&secret, now);
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{});
    defer h.deinit();
    db.fail_commit.store(1, .monotonic);
    try h.submit(0, .{ .verify_totp = .{ .id = "user:a", .code = code, .now = now } });
    try h.w.start();
    var results: [1]Result = undefined;
    try h.collect(&results);
    try expectFailed(error.Storage, results[0]);
    try testing.expectEqualStrings("CommitFailed", results[0].failed.detail);
}

fn writerTestEmptyPipeHandler(_: i32) callconv(.c) void {}

fn installWriterTestSignals() void {
    const sa = std.posix.Sigaction{
        .handler = .{ .handler = writerTestEmptyPipeHandler },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.PIPE, &sa, null);
}

fn writerTestMonotonicNs() error{Timeout}!u64 {
    const ts = std.posix.clock_gettime(.MONOTONIC) catch return error.Timeout;
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

fn writerTestDeadlineAfterMs(timeout_ms: u64) error{Timeout}!u64 {
    const now = try writerTestMonotonicNs();
    const extra = std.math.mul(u64, timeout_ms, std.time.ns_per_ms) catch
        return error.Timeout;
    return std.math.add(u64, now, extra) catch std.math.maxInt(u64);
}

const StalledBackupSink = struct {
    mu: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    entered: bool = false,
    release_receive: bool = false,
    cleanup_count: u32 = 0,

    const vtable = backup.Sink.VTable{
        .prepare = prepareFn,
        .receive = receiveFn,
        .hash = hashFn,
        .publish = publishFn,
        .cleanup = cleanupFn,
    };

    fn interface(self: *StalledBackupSink) backup.Sink {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn release(self: *StalledBackupSink) void {
        self.mu.lock();
        self.release_receive = true;
        self.cond.broadcast();
        self.mu.unlock();
    }

    fn waitEntered(self: *StalledBackupSink, timeout_ms: u64) error{Timeout}!void {
        const deadline = try writerTestDeadlineAfterMs(timeout_ms);
        self.mu.lock();
        defer self.mu.unlock();
        while (!self.entered) {
            const now = try writerTestMonotonicNs();
            if (now >= deadline) return error.Timeout;
            self.cond.timedWait(&self.mu, deadline - now) catch |err| switch (err) {
                error.Timeout => {},
            };
        }
    }

    fn prepareFn(ctx: *anyopaque, job: *backup.Job) anyerror!void {
        _ = ctx;
        _ = job;
    }

    fn receiveFn(ctx: *anyopaque, job: *backup.Job, fd: std.posix.fd_t) anyerror!void {
        _ = job;
        const self: *StalledBackupSink = @ptrCast(@alignCast(ctx));
        self.mu.lock();
        self.entered = true;
        self.cond.broadcast();
        while (!self.release_receive) self.cond.wait(&self.mu);
        self.mu.unlock();
        var buf: [64 * 1024]u8 = undefined;
        while (true) {
            const n = std.posix.read(fd, &buf) catch |err| return err;
            if (n == 0) return;
        }
    }

    fn hashFn(ctx: *anyopaque, job: *backup.Job) anyerror!void {
        _ = ctx;
        _ = job;
    }

    fn publishFn(ctx: *anyopaque, job: *backup.Job) anyerror!void {
        _ = ctx;
        _ = job;
    }

    fn cleanupFn(ctx: *anyopaque, job: *backup.Job) void {
        _ = job;
        const self: *StalledBackupSink = @ptrCast(@alignCast(ctx));
        self.mu.lock();
        self.cleanup_count += 1;
        self.mu.unlock();
    }
};

var writer_growth_hook_entered = std.atomic.Value(bool).init(false);
var writer_growth_hook_release = std.atomic.Value(bool).init(false);

fn growthBeforeBarrierHook(self: *Writer(LmdbBackend)) void {
    _ = self;
    writer_growth_hook_entered.store(true, .release);
    while (!writer_growth_hook_release.load(.acquire)) {
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
}

fn waitActiveCopiesForTest(db: *LmdbBackend, want: u32, timeout_ms: u64) error{Timeout}!void {
    const deadline = try writerTestDeadlineAfterMs(timeout_ms);
    while (db.active_copies.load(.seq_cst) != want) {
        if (try writerTestMonotonicNs() >= deadline) return error.Timeout;
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
}

// Real map growth while a compacting copy is stalled: the writer takes the
// gate, cancels the copy, keeps serving reads until the barrier, grows the
// map and commits the group.
test "backup growth cancels a stalled copy, commits and serves reads" {
    installWriterTestSignals();
    var t: TestLmdb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    try t.db.put("identities", "seed", "seed value");

    var manager: backup.Manager = .{};
    var h: Harness(LmdbBackend) = undefined;
    try h.init(&t.db, .{ .batch_max = 64, .queue_capacity = 256 });
    defer h.deinit();
    h.w.backup = &manager;

    // Fill the map to MapFull before starting the backup.
    const fill = [_]u8{'f'} ** 1000;
    var fill_index: u32 = 0;
    while (true) {
        var batch = try t.db.writeBatch();
        var key_buf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "fill-{d}", .{fill_index});
        batch.put("identities", key, &fill) catch |err| switch (err) {
            error.MapFull => {
                batch.abort();
                break;
            },
            else => return err,
        };
        batch.commit() catch |err| switch (err) {
            error.MapFull => break,
            else => return err,
        };
        fill_index += 1;
        if (fill_index > 4000) return error.FillDidNotReachMapFull;
    }
    try testing.expect(fill_index > 0);

    var sink = StalledBackupSink{};
    var job: backup.Job = undefined;
    try job.init(&manager, &t.db, sink.interface());
    var job_cleaned = false;
    defer if (!job_cleaned) {
        job.cancel(.shutdown);
        sink.release();
        job.waitSinkExit(1000) catch {};
        job.deinit();
    };
    try job.start();
    try job.coordinatorStartCopy();
    try job.waitState(.copying, 5000);
    try waitActiveCopiesForTest(&t.db, 1, 5000);
    try sink.waitEntered(5000);
    try testing.expectEqual(backup.GateState.copying, manager.gateState());

    var reader_ep = try born.EvPort.init(testing.allocator);
    defer reader_ep.deinit();
    var reader = GrowthReader{ .w = &h.w, .db = &t.db, .loop = try h.w.registerLoop(&reader_ep) };
    writer_growth_hook_entered.store(false, .release);
    writer_growth_hook_release.store(false, .release);
    h.w.test_before_barrier = growthBeforeBarrierHook;
    try h.w.start();
    const reader_thread = try std.Thread.spawn(.{}, GrowthReader.run, .{&reader});
    var reader_joined = false;
    defer if (!reader_joined) {
        reader.stop.store(true, .release);
        reader_thread.join();
    };

    // Reads are served while the copy is active.
    const read_deadline = try writerTestDeadlineAfterMs(5000);
    while (reader.reads.load(.monotonic) < 100) {
        if (try writerTestMonotonicNs() >= read_deadline) return error.ReadsNotServed;
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }

    const big_name = [_]u8{'n'} ** 1000;
    var fields = identityFields("bgrow", null);
    fields.create_identity.display_name = &big_name;
    try h.submit(0, fields);

    // Wait for the writer to cancel the copy and reach the pre-barrier hook.
    const hook_deadline = try writerTestDeadlineAfterMs(5000);
    while (!writer_growth_hook_entered.load(.acquire)) {
        if (try writerTestMonotonicNs() >= hook_deadline) return error.GrowthHookNotReached;
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
    // Ordering at the hook: the copy is already cancelled and finished, the
    // gate is held for growth, and the sink is still blocked.
    const at_hook = job.snapshot();
    try testing.expectEqual(backup.State.cancelled, at_hook.state);
    try testing.expect(at_hook.copy_finished);
    try testing.expect(!at_hook.sink_exited);
    try testing.expectEqual(backup.GateState.grow_waiting, manager.gateState());
    const reads_at_hook = reader.reads.load(.monotonic);
    const hook_read_deadline = try writerTestDeadlineAfterMs(5000);
    while (reader.reads.load(.monotonic) < reads_at_hook + 100) {
        if (try writerTestMonotonicNs() >= hook_read_deadline) return error.ReadsNotServedInGrowth;
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
    writer_growth_hook_release.store(true, .release);

    var results: [1]Result = undefined;
    try h.collect(&results);
    try testing.expect(results[0] == .ok);
    reader.stop.store(true, .release);
    reader_thread.join();
    reader_joined = true;

    try testing.expectEqual(@as(u64, 0), reader.errors);
    try testing.expect(reader.reads.load(.monotonic) > reads_at_hook);
    try testing.expect(h.w.stats_grows.load(.monotonic) >= 1);
    try testing.expect(t.db.map_size > 1 << 20);
    try testing.expectEqual(backup.GateState.idle, manager.gateState());

    const snap = job.snapshot();
    try testing.expectEqual(backup.State.cancelled, snap.state);
    try testing.expect(snap.copy_finished);
    try testing.expect(snap.copy_rc != 0);
    try testing.expect(!snap.sink_exited);

    sink.release();
    try job.waitSinkExit(5000);
    try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
    job.deinit();
    job_cleaned = true;
}

fn testCountEntries(comptime Backend: type, db: *Backend, ns: []const u8) !u64 {
    var it = try db.iterator(ns, "");
    defer it.deinit();
    var count: u64 = 0;
    while (try it.next()) |_| count += 1;
    return count;
}

fn testCountAudit(comptime Backend: type, db: *Backend) !u64 {
    return testCountEntries(Backend, db, audit_store.NS_AUDIT);
}

fn testAuditKey(seq: u64, part: u16) [audit_store.RECORD_KEY_LEN]u8 {
    var buf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
    _ = audit_store.recordKey(&buf, seq, part);
    return buf;
}

fn testReadAuditValue(
    comptime Backend: type,
    db: *Backend,
    seq: u64,
    part: u16,
) !?[]u8 {
    const key = testAuditKey(seq, part);
    return db.get(testing.allocator, audit_store.NS_AUDIT, &key);
}

fn testReadAuditState(comptime Backend: type, db: *Backend) !audit_store.State {
    const raw = (try db.get(
        testing.allocator,
        audit_store.NS_AUDIT_META,
        audit_store.KEY_STATE,
    )).?;
    defer testing.allocator.free(raw);
    return try audit_store.decodeState(raw);
}

fn testExpectedFilter(comptime Backend: type, db: *Backend) ![audit_store.BLOOM_BYTES]u8 {
    var filter: [audit_store.BLOOM_BYTES]u8 = [_]u8{0} ** audit_store.BLOOM_BYTES;
    var it = try db.iterator(audit_store.NS_AUDIT, "");
    defer it.deinit();
    while (try it.next()) |entry| {
        try audit_store.addRecordIdsToFilter(entry.value, &filter);
    }
    return filter;
}

fn childAuditHook(ctx: *anyopaque, batch_ptr: *anyopaque) void {
    const batch: *MemoryBackend.WriteBatch = @ptrCast(@alignCast(batch_ptr));
    const flag: *bool = @ptrCast(@alignCast(ctx));
    if (batch.hasOverlayNamespace(audit_store.NS_AUDIT) or
        batch.hasOverlayNamespace(audit_store.NS_AUDIT_META))
    {
        flag.* = true;
    }
}

fn visibilityBeforeCommit(ctx: *anyopaque, w: *Writer(MemoryBackend)) void {
    const flag: *bool = @ptrCast(@alignCast(ctx));
    var it = w.db.iterator(audit_store.NS_AUDIT, "") catch unreachable;
    defer it.deinit();
    if ((it.next() catch unreachable) != null) flag.* = true;
}

const AuditGroupSnapshot = struct {
    calls: usize = 0,
    count: usize = 0,
    reserved_keys: u32 = 0,
    pending_len: usize = 0,
    parts: [8]u16 = [_]u16{0} ** 8,
    last_end: usize = 0,
};

fn snapshotAuditGroupHook(ctx: *anyopaque, w: *Writer(MemoryBackend)) void {
    const snap: *AuditGroupSnapshot = @ptrCast(@alignCast(ctx));
    snap.calls += 1;
    snap.count = w.audit_pending_count;
    snap.reserved_keys = w.audit_reserved_keys;
    snap.pending_len = w.audit_pending_len;
    @memset(&snap.parts, 0);
    for (w.audit_pending[0..w.audit_pending_count], 0..) |pending, i| {
        if (i < snap.parts.len) snap.parts[i] = pending.parts;
        snap.last_end = @intCast(pending.end);
    }
}

const PendingCapSnapshot = struct {
    calls: usize = 0,
    first_len: usize = 0,
    first_count: usize = 0,
    max_len: usize = 0,
    all_within_cap: bool = true,
};

fn pendingCapHook(ctx: *anyopaque, w: *Writer(LmdbBackend)) void {
    const snap: *PendingCapSnapshot = @ptrCast(@alignCast(ctx));
    if (w.audit_pending_len > AUDIT_PENDING_BYTES_MAX or
        w.audit_pending_len > w.audit_pending_bytes.len)
    {
        snap.all_within_cap = false;
    }
    if (snap.calls == 0) {
        snap.first_len = w.audit_pending_len;
        snap.first_count = w.audit_pending_count;
    }
    snap.calls += 1;
    if (w.audit_pending_len > snap.max_len) snap.max_len = w.audit_pending_len;
}

test "audit append records committed children only in group order" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var child_audit = false;
    var visible_before_commit = false;
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{ .batch_max = 16 });
    defer h.deinit();
    h.w.test_after_apply = childAuditHook;
    h.w.test_after_apply_ctx = @ptrCast(&child_audit);
    h.w.test_before_commit = visibilityBeforeCommit;
    h.w.test_before_commit_ctx = @ptrCast(&visible_before_commit);

    try h.submit(0, identityFields("alice", null));
    try h.submit(1, identityFields("alice", null));
    try h.submit(2, .{ .add_edge = .{ .from = "a", .edge_type = "t", .to = "b" } });
    try h.submit(3, .{ .remove_edge = .{ .from = "a", .edge_type = "t", .to = "nope" } });
    try h.submit(4, .{ .add_edge = .{ .from = "a", .edge_type = "t", .to = "b" } });
    try h.submit(5, .{ .create_group = .{
        .id = "g",
        .name = "g",
        .description = null,
        .group_type = .group,
        .created_at = 1,
        .updated_at = 1,
        .attributes = &.{},
    } });
    try h.submit(6, .{ .remove_credential = .{ .id = "alice", .kind = .password } });
    var results: [7]Result = undefined;
    try h.w.start();
    try h.collect(&results);

    try testing.expect(results[0] == .ok);
    try expectFailed(error.IdentityAlreadyExists, results[1]);
    for ([_]usize{ 2, 3, 4, 5, 6 }) |i| {
        try testing.expect(results[i] == .ok);
    }
    try testing.expect(!child_audit);
    try testing.expect(!visible_before_commit);
    const state = try testReadAuditState(MemoryBackend, &db);
    try testing.expectEqual(@as(u64, 5), state.next_seq);
    try testing.expectEqual(@as(u64, 4), try testCountAudit(MemoryBackend, &db));
    const expected_ops = [_]audit_store.OpCode{
        .create_identity,
        .add_edge,
        .add_edge,
        .create_group,
    };
    for (expected_ops, 0..) |op, i| {
        const raw = (try testReadAuditValue(MemoryBackend, &db, i + 1, 0)).?;
        defer testing.allocator.free(raw);
        const decoded = try audit_store.decodeRecord(raw);
        try testing.expectEqual(op, decoded.op);
        try testing.expectEqualStrings("test", decoded.client);
        try testing.expectEqual(
            @as(u8, @intFromEnum(audit_store.Transport.unix)),
            decoded.transport,
        );
        try testing.expectEqual(@as(?u64, 0), decoded.peer_uint);
        try testing.expectEqual(state.log_id, decoded.log_id);
        try testing.expect(decoded.wall_sec > 0);
        try testing.expect(decoded.guard_nsec < std.time.ns_per_s);
        switch (op) {
            .create_identity => {
                try testing.expectEqualStrings("alice", decoded.id.?);
                try testing.expectEqual(@as(?u8, 0), decoded.kind_type);
            },
            .add_edge => {
                try testing.expectEqualStrings("a", decoded.from.?);
                try testing.expectEqualStrings("t", decoded.edge_type.?);
                try testing.expectEqualStrings("b", decoded.to.?);
            },
            .create_group => {
                try testing.expectEqualStrings("g", decoded.id.?);
                try testing.expectEqual(@as(?u8, 0), decoded.kind_type);
            },
            else => unreachable,
        }
    }
    try testing.expect((try testReadAuditValue(MemoryBackend, &db, 5, 0)) == null);
    try testing.expectEqual(@as(u32, 4), h.w.audit_open_count);
    try testing.expect(audit_store.bloomHas(&h.w.audit_open_filter, "alice"));
    try testing.expect(audit_store.bloomHas(&h.w.audit_open_filter, "g"));
}

test "an unrecordable op fails alone in a group of three" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{ .batch_max = 8 });
    defer h.deinit();
    var bad_ctx = testClientContext();
    const bad_peer = [_]u8{ 1, 2, 3 };
    bad_ctx.setPeerBytes(&bad_peer);

    try h.submit(0, identityFields("first", null));
    try h.submitContext(1, identityFields("middle", null), bad_ctx);
    try h.submit(2, identityFields("third", null));
    try h.w.start();
    var results: [3]Result = undefined;
    try h.collect(&results);
    try testing.expect(results[0] == .ok);
    try expectFailed(error.Storage, results[1]);
    try testing.expectEqualStrings("BadField", results[1].failed.detail);
    try testing.expect(results[2] == .ok);
    try testing.expectEqual(
        @as(u64, 3),
        (try testReadAuditState(MemoryBackend, &db)).next_seq,
    );
    try testing.expectEqual(@as(u64, 2), try testCountAudit(MemoryBackend, &db));
    const first = (try testReadAuditValue(MemoryBackend, &db, 1, 0)).?;
    defer testing.allocator.free(first);
    try testing.expectEqualStrings("first", (try audit_store.decodeRecord(first)).id.?);
    const second = (try testReadAuditValue(MemoryBackend, &db, 2, 0)).?;
    defer testing.allocator.free(second);
    try testing.expectEqualStrings("third", (try audit_store.decodeRecord(second)).id.?);
    var txn = try db.readTxn();
    defer txn.abort();
    try testing.expect((try MemIdentityStore.lookupIn(&txn, "first")) != null);
    try testing.expect((try MemIdentityStore.lookupIn(&txn, "middle")) == null);
    try testing.expect((try MemIdentityStore.lookupIn(&txn, "third")) != null);
}

test "delete with an unrecordable stored edge fails alone with the real error" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var identities = MemIdentityStore.init(&db);
    try identities.create(testing.allocator, identityFields("victim", null).create_identity);
    var edges = MemEdgeStore.init(&db);
    try edges.addEdge("victim", "\xff", "target", "");
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{ .batch_max = 8 });
    defer h.deinit();
    try h.submit(0, .{ .delete_identity = "victim" });
    try h.submit(1, identityFields("other", null));
    try h.w.start();
    var results: [2]Result = undefined;
    try h.collect(&results);
    try expectFailed(error.Storage, results[0]);
    try testing.expectEqualStrings("BadField", results[0].failed.detail);
    try testing.expect(results[1] == .ok);
    try testing.expectEqual(@as(u64, 1), try testCountAudit(MemoryBackend, &db));
    try testing.expectEqual(
        @as(u64, 2),
        (try testReadAuditState(MemoryBackend, &db)).next_seq,
    );
    var txn = try db.readTxn();
    defer txn.abort();
    try testing.expect((try MemIdentityStore.lookupIn(&txn, "victim")) != null);
    try testing.expect((try MemIdentityStore.lookupIn(&txn, "other")) != null);
}

test "audit group admissions reserve keys and release a failed child" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var identities = MemIdentityStore.init(&db);
    try identities.create(testing.allocator, identityFields("victim", null).create_identity);
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{
        .batch_max = 8,
        .dirty_keys_max = 24,
        .delete_edges_max = 3,
    });
    defer h.deinit();
    var snap = AuditGroupSnapshot{};
    h.w.test_before_commit = snapshotAuditGroupHook;
    h.w.test_before_commit_ctx = @ptrCast(&snap);
    try h.submit(0, .{ .add_edge = .{ .from = "a", .edge_type = "t", .to = "b" } });
    try h.submit(1, identityFields("victim", null));
    try h.submit(2, .{ .delete_identity = "victim" });
    try h.w.start();
    var results: [3]Result = undefined;
    try h.collect(&results);
    try testing.expect(results[0] == .ok);
    try expectFailed(error.IdentityAlreadyExists, results[1]);
    try testing.expect(results[2] == .ok);
    try testing.expectEqual(@as(u64, 1), h.w.stats_groups.load(.monotonic));
    try testing.expectEqual(@as(u64, 3), h.w.stats_group_ops_max.load(.monotonic));
    try testing.expectEqual(@as(usize, 1), snap.calls);
    try testing.expectEqual(@as(usize, 2), snap.count);
    try testing.expectEqual(@as(u32, 6), snap.reserved_keys);
    try testing.expectEqual(@as(u16, 1), snap.parts[0]);
    try testing.expectEqual(@as(u16, 1), snap.parts[1]);
    try testing.expectEqual(snap.last_end, snap.pending_len);
    const state = try testReadAuditState(MemoryBackend, &db);
    try testing.expectEqual(@as(u64, 3), state.next_seq);
    try testing.expectEqual(@as(u64, 2), try testCountAudit(MemoryBackend, &db));
    const raw = (try testReadAuditValue(MemoryBackend, &db, 2, 0)).?;
    defer testing.allocator.free(raw);
    const decoded = try audit_store.decodeRecord(raw);
    try testing.expectEqual(audit_store.OpCode.delete_identity, decoded.op);
    try testing.expectEqualStrings("victim", decoded.id.?);
    try testing.expectEqual(@as(?u8, 0), decoded.credential_types);
    try testing.expectEqual(@as(u8, 0), decoded.edge_count);
    try testing.expectEqual(@as(?bool, false), decoded.more);
    try testing.expectEqual(@as(u32, 0), h.w.audit_reserved_keys);
    try testing.expectEqual(@as(usize, 0), h.w.audit_pending_len);
}

test "many edge-less deletes under default limits commit in one group" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const count: usize = 256;
    var batch = try db.writeBatch();
    for (0..count) |i| {
        var id_buf: [32]u8 = undefined;
        const id = try std.fmt.bufPrint(&id_buf, "d{d}", .{i});
        var fields = identityFields(id, null);
        try MemIdentityStore.createIn(&batch, testing.allocator, &fields.create_identity);
    }
    try batch.commit();
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{});
    defer h.deinit();
    var snap = AuditGroupSnapshot{};
    h.w.test_before_commit = snapshotAuditGroupHook;
    h.w.test_before_commit_ctx = @ptrCast(&snap);
    for (0..count) |i| {
        var id_buf: [32]u8 = undefined;
        const id = try std.fmt.bufPrint(&id_buf, "d{d}", .{i});
        try h.submit(@intCast(i), .{ .delete_identity = id });
    }
    try h.w.start();
    const results = try testing.allocator.alloc(Result, count);
    defer testing.allocator.free(results);
    try h.collect(results);
    for (results) |r| try testing.expect(r == .ok);
    try testing.expectEqual(@as(u64, 1), h.w.stats_groups.load(.monotonic));
    try testing.expectEqual(@as(u64, count), h.w.stats_group_ops_max.load(.monotonic));
    try testing.expectEqual(@as(usize, 1), snap.calls);
    try testing.expectEqual(count, snap.count);
    try testing.expectEqual(@as(u32, count * 3), snap.reserved_keys);
    try testing.expectEqual(snap.last_end, snap.pending_len);
    try testing.expectEqual(@as(u64, count), try testCountAudit(MemoryBackend, &db));
    try testing.expectEqual(
        @as(u64, count + 1),
        (try testReadAuditState(MemoryBackend, &db)).next_seq,
    );
}

test "delete with several parts keeps only used keys and bytes in the group" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var identities = MemIdentityStore.init(&db);
    var edges = MemEdgeStore.init(&db);
    for ([_][]const u8{ "victim0", "victim1" }) |id| {
        try identities.create(testing.allocator, identityFields(id, null).create_identity);
        for (0..8) |i| {
            var to_buf: [24]u8 = undefined;
            const to = try std.fmt.bufPrint(&to_buf, "{s}-g{d}", .{ id, i });
            try edges.addEdge(id, "member_of", to, "");
        }
    }
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{
        .batch_max = 4,
        .dirty_keys_max = 32768,
        .delete_edges_max = 13000,
    });
    defer h.deinit();
    var snap = AuditGroupSnapshot{};
    h.w.test_before_commit = snapshotAuditGroupHook;
    h.w.test_before_commit_ctx = @ptrCast(&snap);
    try h.submit(0, .{ .delete_identity = "victim0" });
    try h.submit(1, .{ .delete_identity = "victim1" });
    try h.w.start();
    var results: [2]Result = undefined;
    try h.collect(&results);
    try testing.expect(results[0] == .ok);
    try testing.expect(results[1] == .ok);
    try testing.expectEqual(@as(u64, 1), h.w.stats_groups.load(.monotonic));
    try testing.expectEqual(@as(u64, 2), h.w.stats_group_ops_max.load(.monotonic));
    try testing.expectEqual(@as(usize, 1), snap.calls);
    try testing.expectEqual(@as(usize, 2), snap.count);
    try testing.expectEqual(@as(u16, 2), snap.parts[0]);
    try testing.expectEqual(@as(u16, 2), snap.parts[1]);
    try testing.expectEqual(@as(u32, 8), snap.reserved_keys);
    try testing.expectEqual(snap.last_end, snap.pending_len);
    const delete_max = audit_store.deletePartsMax(13000) *
        audit_store.MAX_DELETE_PART_BYTES;
    try testing.expect(snap.pending_len < delete_max);
    try testing.expectEqual(@as(u64, 4), try testCountAudit(MemoryBackend, &db));
    try testing.expectEqual(
        @as(u64, 3),
        (try testReadAuditState(MemoryBackend, &db)).next_seq,
    );
}

test "audit group closes before exceeding the dirty key budget" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{ .batch_max = 16, .dirty_keys_max = 20 });
    defer h.deinit();
    for (0..5) |i| {
        try h.submit(@intCast(i), .{ .add_edge = .{
            .from = "a",
            .edge_type = "t",
            .to = "b",
        } });
    }
    try h.w.start();
    var results: [5]Result = undefined;
    try h.collect(&results);
    for (results) |r| try testing.expect(r == .ok);
    try testing.expectEqual(@as(u64, 2), h.w.stats_groups.load(.monotonic));
    try testing.expectEqual(@as(u64, 3), h.w.stats_group_ops_max.load(.monotonic));
    try testing.expectEqual(@as(u64, 5), try testCountAudit(MemoryBackend, &db));
    try testing.expectEqual(@as(u64, 6), (try testReadAuditState(MemoryBackend, &db)).next_seq);
}

test "MapFull during parent append retries without duplicates or stale filter bits" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{ .batch_max = 8 });
    defer h.deinit();
    db.fail_append_map_full.store(2, .monotonic);
    for (0..3) |i| {
        var to_buf: [16]u8 = undefined;
        const to = try std.fmt.bufPrint(&to_buf, "n{d}", .{i});
        try h.submit(@intCast(i), .{ .add_edge = .{
            .from = "a",
            .edge_type = "t",
            .to = to,
        } });
    }
    try h.w.start();
    var results: [3]Result = undefined;
    try h.collect(&results);
    for (results) |r| try testing.expect(r == .ok);
    try testing.expectEqual(@as(u64, 1), h.w.stats_groups.load(.monotonic));
    try testing.expectEqual(@as(u64, 1), h.w.stats_grows.load(.monotonic));
    try testing.expectEqual(@as(u64, 3), try testCountAudit(MemoryBackend, &db));
    try testing.expectEqual(@as(u64, 4), (try testReadAuditState(MemoryBackend, &db)).next_seq);
    try testing.expectEqual(@as(u64, 4), db.append_puts.load(.monotonic));
    const expected = try testExpectedFilter(MemoryBackend, &db);
    try testing.expectEqualSlices(
        u8,
        &expected,
        &h.w.audit_open_filter,
    );
}

test "TxnFull during parent append fails the whole group with Storage" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{ .batch_max = 8 });
    defer h.deinit();
    db.fail_append_txn_full.store(2, .monotonic);
    for (0..3) |i| {
        var to_buf: [16]u8 = undefined;
        const to = try std.fmt.bufPrint(&to_buf, "x{d}", .{i});
        try h.submit(@intCast(i), .{ .add_edge = .{
            .from = "a",
            .edge_type = "t",
            .to = to,
        } });
    }
    try h.w.start();
    var results: [3]Result = undefined;
    try h.collect(&results);
    for (results) |r| {
        try expectFailed(error.Storage, r);
        try testing.expectEqualStrings("TxnFull", r.failed.detail);
    }
    try testing.expectEqual(@as(u64, 0), h.w.stats_groups.load(.monotonic));
    try testing.expectEqual(@as(u64, 0), try testCountAudit(MemoryBackend, &db));
    try testing.expectEqual(@as(u64, 1), (try testReadAuditState(MemoryBackend, &db)).next_seq);
    var expected: [audit_store.BLOOM_BYTES]u8 = [_]u8{0} ** audit_store.BLOOM_BYTES;
    try testing.expectEqualSlices(u8, &expected, &h.w.audit_open_filter);
    // The failed parent left no edge behind, and a later group records normally.
    const rolled_back = try db.get(
        testing.allocator,
        edge_store_mod.NS_EDGES,
        "a\x00t\x00x0",
    );
    try testing.expect(rolled_back == null);
    try h.submit(0, .{ .add_edge = .{ .from = "a", .edge_type = "t", .to = "ok" } });
    var ok_result: [1]Result = undefined;
    try h.collect(&ok_result);
    try testing.expect(ok_result[0] == .ok);
    try testing.expectEqual(@as(u64, 1), try testCountAudit(MemoryBackend, &db));
    try testing.expectEqual(@as(u64, 2), (try testReadAuditState(MemoryBackend, &db)).next_seq);
}

test "closed block filter and state are written with the 4096th record" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    {
        var h: Harness(MemoryBackend) = undefined;
        try h.init(&db, .{ .batch_max = 64, .dirty_keys_max = 1000 });
        defer h.deinit();
        try h.w.start();
        var results: [64]Result = undefined;
        var remaining: usize = 4095;
        var index: u64 = 0;
        while (remaining > 0) {
            const count = @min(remaining, results.len);
            for (0..count) |j| {
                var to_buf: [32]u8 = undefined;
                const to = try std.fmt.bufPrint(&to_buf, "n{d}", .{index});
                index += 1;
                try h.submit(@intCast(j), .{ .add_edge = .{
                    .from = "a",
                    .edge_type = "t",
                    .to = to,
                } });
            }
            try h.collect(results[0..count]);
            for (results[0..count]) |r| try testing.expect(r == .ok);
            remaining -= count;
        }
    }
    try testing.expectEqual(
        @as(u64, 2),
        try testCountEntries(MemoryBackend, &db, audit_store.NS_AUDIT_META),
    );
    try testing.expectEqual(@as(u64, 4096), (try testReadAuditState(MemoryBackend, &db)).next_seq);
    var filter_key_buf: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
    const filter_key_0 = audit_store.blockKey(&filter_key_buf, audit_store.FILTER_PREFIX, 0);
    const open_filter_lookup = try db.get(
        testing.allocator,
        audit_store.NS_AUDIT_META,
        filter_key_0,
    );
    try testing.expect(open_filter_lookup == null);

    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{ .batch_max = 8, .dirty_keys_max = 1000 });
    defer h.deinit();
    try testing.expectEqual(@as(u32, 4095), h.w.audit_open_count);
    try testing.expect(audit_store.bloomHas(&h.w.audit_open_filter, "n4094"));
    // Record 4096 closes block 0, record 4097 opens block 1 in the same
    // group. Failing the second append rolls back the closure and rebuilds
    // it from the restored open-block snapshot on the retry.
    db.fail_append_map_full.store(2, .monotonic);
    try h.submit(0, .{ .add_edge = .{ .from = "a", .edge_type = "t", .to = "closing" } });
    try h.submit(1, .{ .add_edge = .{ .from = "a", .edge_type = "t", .to = "later" } });
    try h.w.start();
    var two: [2]Result = undefined;
    try h.collect(&two);
    try testing.expect(two[0] == .ok);
    try testing.expect(two[1] == .ok);
    try testing.expectEqual(@as(u64, 1), h.w.stats_grows.load(.monotonic));
    try testing.expectEqual(@as(u64, 1), h.w.stats_groups.load(.monotonic));
    const state = try testReadAuditState(MemoryBackend, &db);
    try testing.expectEqual(@as(u64, 4098), state.next_seq);
    try testing.expectEqual(
        @as(u64, 4097),
        try testCountAudit(MemoryBackend, &db),
    );
    const filter_raw = (try db.get(testing.allocator, audit_store.NS_AUDIT_META, filter_key_0)).?;
    defer testing.allocator.free(filter_raw);
    try testing.expectEqual(@as(usize, audit_store.BLOOM_BYTES), filter_raw.len);
    var filter: [audit_store.BLOOM_BYTES]u8 = undefined;
    @memcpy(&filter, filter_raw);
    try testing.expect(audit_store.bloomHas(&filter, "a"));
    try testing.expect(audit_store.bloomHas(&filter, "n0"));
    try testing.expect(audit_store.bloomHas(&filter, "n4094"));
    try testing.expect(audit_store.bloomHas(&filter, "closing"));
    try testing.expect(!audit_store.bloomHas(&filter, "later"));
    var state_key_buf: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
    const state_key_0 = audit_store.blockKey(
        &state_key_buf,
        audit_store.BLOCK_STATE_PREFIX,
        0,
    );
    const block_state_raw = (try db.get(
        testing.allocator,
        audit_store.NS_AUDIT_META,
        state_key_0,
    )).?;
    defer testing.allocator.free(block_state_raw);
    const block_state = try audit_store.decodeBlockState(block_state_raw);
    try testing.expect(!block_state.dirty);
    try testing.expect(block_state.min_wall_sec <= block_state.max_wall_sec);
    var min_time: struct { sec: u64, nsec: u32 } = .{
        .sec = std.math.maxInt(u64),
        .nsec = 0,
    };
    var max_time: struct { sec: u64, nsec: u32 } = .{ .sec = 0, .nsec = 0 };
    var audit_it = try db.iterator(audit_store.NS_AUDIT, "");
    defer audit_it.deinit();
    while (try audit_it.next()) |entry| {
        const seq = audit_store.keySeq(entry.key).?;
        if (seq > 4096) continue;
        const decoded = try audit_store.decodeRecord(entry.value);
        const mn = audit_store.timeMin(
            min_time.sec,
            min_time.nsec,
            decoded.wall_sec,
            decoded.wall_nsec,
        );
        min_time = .{ .sec = mn.sec, .nsec = mn.nsec };
        const mx = audit_store.timeMax(
            max_time.sec,
            max_time.nsec,
            decoded.wall_sec,
            decoded.wall_nsec,
        );
        max_time = .{ .sec = mx.sec, .nsec = mx.nsec };
    }
    try testing.expectEqual(block_state.min_wall_sec, min_time.sec);
    try testing.expectEqual(block_state.min_wall_nsec, min_time.nsec);
    try testing.expectEqual(block_state.max_wall_sec, max_time.sec);
    try testing.expectEqual(block_state.max_wall_nsec, max_time.nsec);
    try testing.expectEqual(@as(u32, 1), h.w.audit_open_count);
    try testing.expectEqual(@as(u64, 1), h.w.audit_open_block);
    try testing.expect(audit_store.bloomHas(&h.w.audit_open_filter, "later"));
    try testing.expect(!audit_store.bloomHas(&h.w.audit_open_filter, "closing"));
    try testing.expect(!audit_store.bloomHas(&h.w.audit_open_filter, "n0"));
}

test "writer startup reads audit state and never creates it" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var w: Writer(MemoryBackend) = undefined;
    try testing.expectError(
        error.MissingSchemaMarker,
        w.init(testing.allocator, &db, testCredentialRing(), .{}),
    );
    try testing.expect((try db.get(
        testing.allocator,
        audit_store.NS_AUDIT_META,
        audit_store.KEY_STATE,
    )) == null);
}

test "startup rebuilds the open block and rejects state below the highest record" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    {
        var h: Harness(MemoryBackend) = undefined;
        try h.init(&db, .{ .batch_max = 8 });
        try h.w.start();
        for (0..4) |i| {
            var to_buf: [16]u8 = undefined;
            const to = try std.fmt.bufPrint(&to_buf, "p{d}", .{i});
            try h.submit(@intCast(i), .{ .add_edge = .{
                .from = "a",
                .edge_type = "t",
                .to = to,
            } });
        }
        var results: [4]Result = undefined;
        try h.collect(&results);
        for (results) |r| try testing.expect(r == .ok);
        h.deinit();
    }
    {
        var h: Harness(MemoryBackend) = undefined;
        try h.init(&db, .{ .batch_max = 8 });
        defer h.deinit();
        try testing.expectEqual(@as(u32, 4), h.w.audit_open_count);
        try testing.expect(audit_store.bloomHas(&h.w.audit_open_filter, "p0"));
        try testing.expect(audit_store.bloomHas(&h.w.audit_open_filter, "p3"));
        try h.w.start();
        try h.submit(0, .{ .add_edge = .{ .from = "a", .edge_type = "t", .to = "p4" } });
        var result: [1]Result = undefined;
        try h.collect(&result);
        try testing.expect(result[0] == .ok);
        try testing.expectEqual(@as(u32, 5), h.w.audit_open_count);
        const expected = try testExpectedFilter(MemoryBackend, &db);
        try testing.expectEqualSlices(u8, &expected, &h.w.audit_open_filter);
    }
    // Deleting every stored record keeps next_seq and the writer restarts.
    var seq: u64 = 1;
    while (seq <= 5) : (seq += 1) {
        const key = testAuditKey(seq, 0);
        try db.delete(audit_store.NS_AUDIT, &key);
    }
    {
        var h: Harness(MemoryBackend) = undefined;
        try h.init(&db, .{ .batch_max = 8 });
        defer h.deinit();
        try testing.expectEqual(@as(u64, 6), h.w.audit_state.next_seq);
        try testing.expectEqual(@as(u32, 0), h.w.audit_open_count);
        try h.w.start();
        try h.submit(0, .{ .add_edge = .{ .from = "a", .edge_type = "t", .to = "after" } });
        var result: [1]Result = undefined;
        try h.collect(&result);
        try testing.expect(result[0] == .ok);
    }
    const state_raw = (try db.get(
        testing.allocator,
        audit_store.NS_AUDIT_META,
        audit_store.KEY_STATE,
    )).?;
    defer testing.allocator.free(state_raw);
    var state = try audit_store.decodeState(state_raw);
    try testing.expectEqual(@as(u64, 7), state.next_seq);
    const saved = try testReadAuditValue(MemoryBackend, &db, 6, 0);
    try testing.expect(saved != null);
    if (saved) |raw| testing.allocator.free(raw);
    state.next_seq = 3;
    var state_buf: [audit_store.MAX_STATE_BYTES]u8 = undefined;
    const encoded = try audit_store.encodeState(&state_buf, &state);
    try db.put(audit_store.NS_AUDIT_META, audit_store.KEY_STATE, encoded);
    var bad: Harness(MemoryBackend) = undefined;
    try testing.expectError(error.StateNotAboveHighest, bad.init(&db, .{}));
}

test "delete records collect edges and credentials into parts" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var identities = MemIdentityStore.init(&db);
    try identities.create(
        testing.allocator,
        identityFields("victim", "v@example.com").create_identity,
    );
    var creds = MemCredentialStore.init(&db);
    const secret = testBytes(crypto.TOTP_SECRET_LEN, 0x90);
    try creds.setTotpSecret(testCredentialRing(), testCredentialWork(), "victim", &secret);
    var edges = MemEdgeStore.init(&db);
    for (0..8) |i| {
        var to_buf: [24]u8 = undefined;
        const to = try std.fmt.bufPrint(&to_buf, "g{d}", .{i});
        try edges.addEdge("victim", "member_of", to, "ignored");
    }
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{ .batch_max = 8 });
    defer h.deinit();
    try h.w.start();
    try h.submit(0, .{ .delete_identity = "victim" });
    var result: [1]Result = undefined;
    try h.collect(&result);
    try testing.expect(result[0] == .ok);
    try testing.expectEqual(@as(u64, 2), try testCountAudit(MemoryBackend, &db));
    for (0..2) |part| {
        const raw = (try testReadAuditValue(MemoryBackend, &db, 1, @intCast(part))).?;
        defer testing.allocator.free(raw);
        const d = try audit_store.decodeRecord(raw);
        try testing.expectEqual(audit_store.OpCode.delete_identity, d.op);
        try testing.expectEqualStrings("victim", d.id.?);
        try testing.expectEqual(@as(?u8, MemCredentialStore.bitFor(.totp)), d.credential_types);
        try testing.expectEqual(@as(?u16, @intCast(part)), d.part);
        if (part == 0) {
            try testing.expectEqual(@as(u8, 7), d.edge_count);
            try testing.expectEqual(@as(?bool, true), d.more);
        } else {
            try testing.expectEqual(@as(u8, 1), d.edge_count);
            try testing.expectEqual(@as(?bool, false), d.more);
        }
    }
    try testing.expectEqual(@as(u64, 2), (try testReadAuditState(MemoryBackend, &db)).next_seq);
}

test "maximum delete record fits in one group and runs alone" {
    var t: TestLmdb = undefined;
    try t.init(64 << 20);
    defer t.deinit();
    const LmdbIdentityStore = identity_store_mod.IdentityStore(LmdbBackend);
    const LmdbEdgeStore = edge_store_mod.EdgeStore(LmdbBackend);
    var identities = LmdbIdentityStore.init(&t.db);
    const max_edges = audit_store.MAX_DELETE_EDGES;
    for (0..2) |victim_index| {
        var id_buf: [24]u8 = undefined;
        const id = try std.fmt.bufPrint(&id_buf, "victim{d}", .{victim_index});
        try identities.create(testing.allocator, identityFields(id, null).create_identity);
        var batch = try t.db.writeBatch();
        for (0..max_edges) |i| {
            var to_buf: [24]u8 = undefined;
            const to = try std.fmt.bufPrint(&to_buf, "e{d}", .{i});
            try LmdbEdgeStore.addEdgeIn(&batch, id, "member_of", to, "");
        }
        try batch.commit();
    }
    var h: Harness(LmdbBackend) = undefined;
    try h.init(&t.db, .{ .batch_max = 4, .delete_edges_max = @intCast(max_edges) });
    defer h.deinit();
    try h.submit(0, .{ .delete_identity = "victim0" });
    try h.submit(1, .{ .delete_identity = "victim1" });
    try h.w.start();
    var results: [2]Result = undefined;
    try h.collect(&results);
    try testing.expect(results[0] == .ok);
    try testing.expect(results[1] == .ok);
    try testing.expectEqual(@as(u64, 2), h.w.stats_groups.load(.monotonic));
    try testing.expectEqual(@as(u64, 1), h.w.stats_group_ops_max.load(.monotonic));
    try testing.expectEqual(@as(u64, 3), (try testReadAuditState(LmdbBackend, &t.db)).next_seq);
    const parts = audit_store.MAX_DELETE_PARTS;
    try testing.expectEqual(@as(u64, 2341), parts);
    try testing.expectEqual(
        @as(u64, @intCast(parts * 2)),
        try testCountEntries(LmdbBackend, &t.db, audit_store.NS_AUDIT),
    );
    const last_part: u16 = @intCast(parts - 1);
    const raw = (try testReadAuditValue(LmdbBackend, &t.db, 1, last_part)).?;
    defer testing.allocator.free(raw);
    const decoded = try audit_store.decodeRecord(raw);
    try testing.expectEqual(@as(u8, 4), decoded.edge_count);
    try testing.expectEqual(@as(?bool, false), decoded.more);
    const first = (try testReadAuditValue(LmdbBackend, &t.db, 2, 0)).?;
    defer testing.allocator.free(first);
    const first_decoded = try audit_store.decodeRecord(first);
    try testing.expectEqual(@as(u8, 7), first_decoded.edge_count);
    try testing.expectEqual(@as(?bool, true), first_decoded.more);
    try testing.expect(audit_store.MAX_DELETE_BYTES_BOUND <= audit_store.PENDING_BYTES_MAX);
}

test "pending byte cap closes the group before exceeding 16 MiB" {
    var t: TestLmdb = undefined;
    try t.init(128 << 20);
    defer t.deinit();
    const LmdbIdentityStore = identity_store_mod.IdentityStore(LmdbBackend);
    const LmdbEdgeStore = edge_store_mod.EdgeStore(LmdbBackend);
    var identities = LmdbIdentityStore.init(&t.db);
    const victims: usize = 32;
    const edges_per: usize = 1024;
    var victim_ids: [victims][audit_store.MAX_ID_LEN]u8 = undefined;
    var edge_type: [audit_store.MAX_EDGE_TYPE_LEN]u8 = undefined;
    @memset(&edge_type, 'x');
    for (0..victims) |v| {
        @memset(&victim_ids[v], 'v');
        _ = try std.fmt.bufPrint(victim_ids[v][0..16], "v{d}", .{v});
        try identities.create(
            testing.allocator,
            identityFields(&victim_ids[v], null).create_identity,
        );
        var batch = try t.db.writeBatch();
        for (0..edges_per) |e| {
            var target_buf: [audit_store.MAX_ID_LEN]u8 =
                [_]u8{'e'} ** audit_store.MAX_ID_LEN;
            _ = try std.fmt.bufPrint(target_buf[0..16], "e{d}", .{e});
            try LmdbEdgeStore.addEdgeIn(
                &batch,
                &victim_ids[v],
                &edge_type,
                &target_buf,
                "",
            );
        }
        try batch.commit();
    }
    var h: Harness(LmdbBackend) = undefined;
    try h.init(&t.db, .{
        .batch_max = 64,
        .dirty_keys_max = 100000,
        .delete_edges_max = @intCast(edges_per),
    });
    defer h.deinit();
    var snap = PendingCapSnapshot{};
    h.w.test_before_commit = pendingCapHook;
    h.w.test_before_commit_ctx = @ptrCast(&snap);
    for (0..victims) |v| {
        try h.submit(@intCast(v), .{ .delete_identity = &victim_ids[v] });
    }
    try h.w.start();
    const results = try testing.allocator.alloc(Result, victims);
    defer testing.allocator.free(results);
    try h.collect(results);
    for (results) |r| try testing.expect(r == .ok);
    try testing.expect(snap.all_within_cap);
    try testing.expectEqual(@as(u64, @intCast(snap.calls)), h.w.stats_groups.load(.monotonic));
    try testing.expect(snap.calls >= 2);
    try testing.expect(snap.first_count > 0 and snap.first_count < victims);
    const parts_per_delete = audit_store.deletePartsMax(@intCast(edges_per));
    const delete_max = parts_per_delete * audit_store.MAX_DELETE_PART_BYTES;
    try testing.expect(snap.first_len <= AUDIT_PENDING_BYTES_MAX);
    try testing.expect(snap.first_len + delete_max > AUDIT_PENDING_BYTES_MAX);
    try testing.expect(snap.max_len <= AUDIT_PENDING_BYTES_MAX);
    try testing.expectEqual(
        @as(u64, @intCast(victims * parts_per_delete)),
        try testCountEntries(LmdbBackend, &t.db, audit_store.NS_AUDIT),
    );
    try testing.expectEqual(
        @as(u64, victims + 1),
        (try testReadAuditState(LmdbBackend, &t.db)).next_seq,
    );
}

test "remove edge and credential record only when absent or present" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var identities = MemIdentityStore.init(&db);
    try identities.create(testing.allocator, identityFields("u", null).create_identity);
    var creds = MemCredentialStore.init(&db);
    const secret = testBytes(crypto.TOTP_SECRET_LEN, 0x91);
    try creds.setTotpSecret(testCredentialRing(), testCredentialWork(), "u", &secret);
    var edges = MemEdgeStore.init(&db);
    try edges.addEdge("a", "t", "b", "");
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{ .batch_max = 8 });
    defer h.deinit();
    var snap = AuditGroupSnapshot{};
    h.w.test_before_commit = snapshotAuditGroupHook;
    h.w.test_before_commit_ctx = @ptrCast(&snap);
    try h.submit(0, .{ .remove_edge = .{ .from = "a", .edge_type = "t", .to = "b" } });
    try h.submit(1, .{ .remove_edge = .{ .from = "a", .edge_type = "t", .to = "b" } });
    try h.submit(2, .{ .remove_credential = .{ .id = "u", .kind = .totp } });
    try h.submit(3, .{ .remove_credential = .{ .id = "u", .kind = .totp } });
    try h.w.start();
    var results: [4]Result = undefined;
    try h.collect(&results);
    for (results) |r| try testing.expect(r == .ok);
    try testing.expectEqual(@as(usize, 1), snap.calls);
    try testing.expectEqual(@as(usize, 2), snap.count);
    try testing.expectEqual(@as(u32, 6), snap.reserved_keys);
    try testing.expectEqual(snap.last_end, snap.pending_len);
    try testing.expectEqual(
        @as(u64, 2),
        try testCountAudit(MemoryBackend, &db),
    );
    const first_raw = (try testReadAuditValue(MemoryBackend, &db, 1, 0)).?;
    defer testing.allocator.free(first_raw);
    const first = try audit_store.decodeRecord(first_raw);
    try testing.expectEqual(audit_store.OpCode.remove_edge, first.op);
    try testing.expectEqualStrings("a", first.from.?);
    try testing.expectEqualStrings("t", first.edge_type.?);
    try testing.expectEqualStrings("b", first.to.?);
    const second_raw = (try testReadAuditValue(MemoryBackend, &db, 2, 0)).?;
    defer testing.allocator.free(second_raw);
    const second = try audit_store.decodeRecord(second_raw);
    try testing.expectEqual(audit_store.OpCode.remove_credential, second.op);
    try testing.expectEqualStrings("u", second.id.?);
    try testing.expectEqual(@as(?u8, 2), second.credential_kind);
    try testing.expectEqual(@as(?u8, MemCredentialStore.bitFor(.totp)), second.credential_types);
}

test "MapFull during parent commit retries without duplicate audit records" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{ .batch_max = 8 });
    defer h.deinit();
    db.fail_map_full.store(1, .monotonic);
    try h.submit(0, .{ .add_edge = .{ .from = "a", .edge_type = "t", .to = "one" } });
    try h.submit(1, .{ .add_edge = .{ .from = "a", .edge_type = "t", .to = "two" } });
    try h.w.start();
    var results: [2]Result = undefined;
    try h.collect(&results);
    try testing.expect(results[0] == .ok);
    try testing.expect(results[1] == .ok);
    try testing.expectEqual(@as(u64, 1), h.w.stats_groups.load(.monotonic));
    try testing.expectEqual(@as(u64, 1), h.w.stats_grows.load(.monotonic));
    try testing.expectEqual(
        @as(u64, 2),
        try testCountAudit(MemoryBackend, &db),
    );
    try testing.expectEqual(@as(u64, 3), (try testReadAuditState(MemoryBackend, &db)).next_seq);
    const expected = try testExpectedFilter(MemoryBackend, &db);
    try testing.expectEqualSlices(u8, &expected, &h.w.audit_open_filter);
}

test "audit namespaces contain no secret or descriptive fields" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{ .batch_max = 16 });
    defer h.deinit();
    const phc = "$argon2id$v=19$m=64,t=1,p=1$c2FsdA$aGFzaA";
    const scram = testBytes(crypto.CREDENTIAL_LEN, 0x20);
    const totp_secret = testBytes(crypto.TOTP_SECRET_LEN, 0x80);
    var create_fields = identityFields("svc:alice", "alice@example.com");
    create_fields.create_identity.display_name = "Alice Secret Display";
    create_fields.create_identity.handle = "alice-handle";
    try h.submit(0, create_fields);
    try h.submit(1, .{ .set_password = .{
        .id = "svc:alice",
        .phc = phc,
        .scram = &scram,
    } });
    try h.submit(2, .{ .set_totp = .{ .id = "svc:alice", .secret = &totp_secret } });
    try h.submit(3, .{ .add_edge = .{
        .from = "svc:alice",
        .edge_type = "member_of",
        .to = "grp:staff",
        .data = "edge-secret-payload",
    } });
    try h.submit(4, .{ .create_group = .{
        .id = "grp:staff",
        .name = "Staff Secret Name",
        .description = "Group Secret Description",
        .group_type = .group,
        .created_at = 1,
        .updated_at = 1,
        .attributes = &.{},
    } });
    try h.submit(5, .{ .remove_credential = .{ .id = "svc:alice", .kind = .password } });
    var results: [6]Result = undefined;
    try h.w.start();
    try h.collect(&results);
    for (results) |r| try testing.expect(r == .ok);

    const banned = [_][]const u8{
        "Alice Secret Display",
        "alice@example.com",
        "alice-handle",
        "Staff Secret Name",
        "Group Secret Description",
        "edge-secret-payload",
        phc,
    };
    var ns_index: usize = 0;
    for (audit_store.NAMESPACES) |ns| {
        var it = try db.iterator(ns, "");
        defer it.deinit();
        while (try it.next()) |entry| {
            for (banned) |needle| {
                try testing.expect(std.mem.indexOf(u8, entry.key, needle) == null);
                try testing.expect(std.mem.indexOf(u8, entry.value, needle) == null);
            }
            try testing.expect(std.mem.indexOf(u8, entry.value, &totp_secret) == null);
            try testing.expect(std.mem.indexOf(u8, entry.value, &scram) == null);
        }
        ns_index += 1;
    }
    try testing.expectEqual(@as(usize, 2), ns_index);
}

// -- Retention, cleanup, filter rebuild and disk space tests (step 3) --

const RetentionClock = struct {
    wall_sec: std.atomic.Value(u64) = .init(1_700_000_000),
    wall_nsec: std.atomic.Value(u32) = .init(0),
    mono_ns: std.atomic.Value(u64) = .init(10 * std.time.ns_per_s),

    fn sample(ctx: ?*anyopaque) ClockSample {
        const self: *RetentionClock = @ptrCast(@alignCast(ctx.?));
        return .{
            .wall_sec = self.wall_sec.load(.monotonic),
            .wall_nsec = self.wall_nsec.load(.monotonic),
            .mono_ns = self.mono_ns.load(.monotonic),
        };
    }

    fn set(self: *RetentionClock, wall_sec: u64, wall_nsec: u32, mono_ns: u64) void {
        self.wall_sec.store(wall_sec, .monotonic);
        self.wall_nsec.store(wall_nsec, .monotonic);
        self.mono_ns.store(mono_ns, .monotonic);
    }
};

const RET_BASE_WALL: u64 = 1_700_000_000;

const RetSeedRec = struct {
    seq: u64,
    wall_sec: u64,
    guard_sec: u64,
    parts: u16 = 1,
    big: bool = false,
};

fn retSeedRecords(
    comptime Backend: type,
    db: *Backend,
    recs: []const RetSeedRec,
    next_seq: u64,
) !void {
    const Store = audit_store.AuditStore(Backend);
    const big_str: []const u8 = &([_]u8{'x'} ** 200);
    var edges: [7]audit_store.EdgeTriple = undefined;
    for (&edges) |*e| e.* = .{ .from = big_str, .edge_type = "member_of", .to = big_str };

    {
        var batch = try db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        const state = (try Store.loadStateIn(&batch)).?;
        var st = state;
        if (next_seq > st.next_seq) st.next_seq = next_seq;
        var st_buf: [audit_store.MAX_STATE_BYTES]u8 = undefined;
        try batch.put(
            audit_store.NS_AUDIT_META,
            audit_store.KEY_STATE,
            try audit_store.encodeState(&st_buf, &st),
        );
        for (recs) |r| {
            var id_buf: [32]u8 = undefined;
            const id = try std.fmt.bufPrint(&id_buf, "u:ret-{d}", .{r.seq});
            for (0..r.parts) |pi| {
                const p16: u16 = @intCast(pi);
                const multi = r.parts > 1;
                const fields = audit_store.RecordFields{
                    .op = if (multi) .delete_identity else .set_password,
                    .wall_sec = r.wall_sec,
                    .wall_nsec = 0,
                    .guard_sec = r.guard_sec,
                    .guard_nsec = 0,
                    .log_id = st.log_id,
                    .client = "ret-client",
                    .transport = @intFromEnum(audit_store.Transport.unix),
                    .peer_uid = 1001,
                    .id = id,
                    .edges = if (r.big) &edges else &.{},
                    .part = if (multi) p16 else null,
                    .more = if (multi) (pi + 1 < r.parts) else null,
                    .credential_types = if (multi) 0 else null,
                };
                var vbuf: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                const val = try audit_store.encodeRecord(&vbuf, &fields);
                var kbuf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
                try batch.put(
                    audit_store.NS_AUDIT,
                    audit_store.recordKey(&kbuf, r.seq, p16),
                    val,
                );
            }
        }
        done = true;
        try batch.commit();
    }
    try retRebuildClosedMeta(Backend, db, next_seq, RET_BASE_WALL);
}

fn retRebuildClosedMeta(
    comptime Backend: type,
    db: *Backend,
    next_seq: u64,
    last_rebuild_sec: u64,
) !void {
    var filters: [64][audit_store.BLOOM_BYTES]u8 = undefined;
    var states: [64]audit_store.BlockState = undefined;
    var blocks: [64]u64 = undefined;
    var nblocks: usize = 0;

    {
        var txn = try db.readTxn();
        defer txn.abort();
        var b: u64 = 0;
        while (audit_store.blockLastSeq(b) < next_seq and nblocks < 64) : (b += 1) {
            var filter: [audit_store.BLOOM_BYTES]u8 = undefined;
            audit_store.bloomClear(&filter);
            var count: u64 = 0;
            var min_s: u64 = 0;
            var min_n: u32 = 0;
            var max_s: u64 = 0;
            var max_n: u32 = 0;
            var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            const sk = audit_store.recordKey(&kb, audit_store.blockFirstSeq(b), 0);
            var it = try txn.iteratorFrom(audit_store.NS_AUDIT, &[_]u8{audit_store.RECORD_PREFIX}, sk);
            defer it.deinit();
            while (try it.next()) |entry| {
                const seq = audit_store.keySeq(entry.key) orelse return error.InvalidAuditState;
                if (seq > audit_store.blockLastSeq(b)) break;
                const d = try audit_store.decodeRecord(entry.value);
                audit_store.addDecodedIdsToFilter(&d, &filter);
                if (count == 0) {
                    min_s = d.wall_sec;
                    min_n = d.wall_nsec;
                    max_s = d.wall_sec;
                    max_n = d.wall_nsec;
                } else {
                    const mn = audit_store.timeMin(min_s, min_n, d.wall_sec, d.wall_nsec);
                    min_s = mn.sec;
                    min_n = mn.nsec;
                    const mx = audit_store.timeMax(max_s, max_n, d.wall_sec, d.wall_nsec);
                    max_s = mx.sec;
                    max_n = mx.nsec;
                }
                count += 1;
            }
            if (count == 0) continue;
            filters[nblocks] = filter;
            states[nblocks] = .{
                .min_wall_sec = min_s,
                .min_wall_nsec = min_n,
                .max_wall_sec = max_s,
                .max_wall_nsec = max_n,
                .last_rebuild_sec = last_rebuild_sec,
                .last_rebuild_nsec = 0,
                .dirty = false,
            };
            blocks[nblocks] = b;
            nblocks += 1;
        }
    }

    var batch = try db.writeBatch();
    var done = false;
    defer if (!done) batch.abort();
    for (0..nblocks) |i| {
        var fkb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        try batch.put(
            audit_store.NS_AUDIT_META,
            audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, blocks[i]),
            &filters[i],
        );
        var bs_buf: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
        try batch.put(
            audit_store.NS_AUDIT_META,
            audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, blocks[i]),
            try audit_store.encodeBlockState(&bs_buf, &states[i]),
        );
    }
    done = true;
    try batch.commit();
}

fn retSetPruneGuard(
    comptime Backend: type,
    db: *Backend,
    guard_sec: u64,
    chain_anchor: ?[32]u8,
) !void {
    const Store = audit_store.AuditStore(Backend);
    var batch = try db.writeBatch();
    var done = false;
    defer if (!done) batch.abort();
    var prune = (try Store.loadPruneIn(&batch)).?;
    prune.guard_sec = guard_sec;
    prune.guard_nsec = 0;
    if (chain_anchor) |ca| prune.chain_anchor = ca;
    try Store.putPrune(&batch, &prune);
    done = true;
    try batch.commit();
}

fn retLoadPrune(comptime Backend: type, db: *Backend) !audit_store.PruneState {
    const Store = audit_store.AuditStore(Backend);
    var txn = try db.readTxn();
    defer txn.abort();
    return (try Store.loadPruneIn(&txn)).?;
}

fn retHasSeq(comptime Backend: type, db: *Backend, seq: u64) !bool {
    var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
    const raw = try db.get(testing.allocator, audit_store.NS_AUDIT, audit_store.recordKey(&kb, seq, 0));
    if (raw) |r| {
        testing.allocator.free(r);
        return true;
    }
    return false;
}

fn retRunStepAndSyncGuard(w: anytype, clk: *RetentionClock) void {
    const wall = clk.wall_sec.load(.monotonic);
    _ = w.advanceGuard(wall, 0);
    w.runOneCleanupStep(w.nowMonoNs());
}

/// Runs one writer maintenance step with the clock advanced to the writer's
/// next cleanup deadline when that deadline is in the future.
fn retStepAtNextDeadline(w: anytype, clk: *RetentionClock) void {
    const cur = clk.mono_ns.load(.monotonic);
    const at = if (w.next_cleanup_mono_ns > cur) w.next_cleanup_mono_ns else cur;
    const delta_s = (at - cur) / std.time.ns_per_s;
    const wall = clk.wall_sec.load(.monotonic) + delta_s;
    clk.set(wall, @intCast(at % std.time.ns_per_s), at);
    retRunStepAndSyncGuard(w, clk);
}

/// Runs steps until the record half schedules its own next 60 s idle timer.
fn retRunRecordUntilOwnIdle(w: anytype, max_steps: usize) !usize {
    const start_cycles = w.record_idle_cycles;
    var steps: usize = 0;
    while (steps < max_steps) : (steps += 1) {
        w.runOneCleanupStep(w.nowMonoNs());
        if (w.record_idle_cycles > start_cycles) return steps + 1;
    }
    return error.CleanupPassDidNotSettle;
}

fn retRunBlockUntilOwnIdle(w: anytype, max_steps: usize) !usize {
    const start_cycles = w.block_idle_cycles;
    var steps: usize = 0;
    while (steps < max_steps) : (steps += 1) {
        w.runOneCleanupStep(w.nowMonoNs());
        if (w.block_idle_cycles > start_cycles) return steps + 1;
    }
    return error.CleanupPassDidNotSettle;
}

/// Runs steps until BOTH independent schedules have set their own 60 s idle
/// timers (each at its own end).
fn retRunBothUntilOwnIdle(w: anytype, clk: *RetentionClock, max_steps: usize) !usize {
    const r0 = w.record_idle_cycles;
    const b0 = w.block_idle_cycles;
    var steps: usize = 0;
    while (steps < max_steps) : (steps += 1) {
        retStepAtNextDeadline(w, clk);
        if (w.record_idle_cycles > r0 and w.block_idle_cycles > b0) return steps + 1;
    }
    return error.CleanupPassDidNotSettle;
}

fn retRunRecordUntilIdleAdvancing(w: anytype, clk: *RetentionClock, max_steps: usize) !usize {
    const start_cycles = w.record_idle_cycles;
    var steps: usize = 0;
    while (steps < max_steps) : (steps += 1) {
        retStepAtNextDeadline(w, clk);
        if (w.record_idle_cycles > start_cycles) return steps + 1;
    }
    return error.CleanupPassDidNotSettle;
}

fn retRunUntilRecordTxns(w: anytype, target_txns: u64, max_steps: usize) !void {
    var steps: usize = 0;
    while (w.stats_cleanup_txns.load(.monotonic) < target_txns) : (steps += 1) {
        try testing.expect(steps < max_steps);
        w.runOneCleanupStep(w.nowMonoNs());
    }
}

/// Drives steps until the record half finishes its sweep and sets its own 60 s
/// idle timer (pass counters reset and record cursor back to 0).
fn retRunPassUntilIdle(w: anytype, clk: *RetentionClock, max_steps: usize) !usize {
    const r0 = w.record_idle_cycles;
    var steps: usize = 0;
    while (steps < max_steps) : (steps += 1) {
        retStepAtNextDeadline(w, clk);
        if (w.record_idle_cycles > r0 and
            w.audit_prune.cursor_seq == 0 and w.cleanup_pass_txns == 0 and
            w.cleanup_pass_examined == 0 and !w.open_rebuild.active)
        {
            return steps + 1;
        }
    }
    return error.CleanupPassDidNotSettle;
}

test "guard persists on 60s timer and clean shutdown not per group" {
    const G0 = RET_BASE_WALL;
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var clk = RetentionClock{};
    clk.set(G0, 0, 10 * std.time.ns_per_s);

    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{
        .retention_days = 365,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();

    // Persisted guard starts at G0; move clock 30s forward before loop starts.
    try testing.expectEqual(G0, h.w.audit_prune.guard_sec);
    clk.set(G0 + 30, 0, 40 * std.time.ns_per_s);

    try h.w.start();
    try h.submit(0, identityFields("g-user", null));
    var one: [1]Result = undefined;
    try h.collect(&one);
    try testing.expect(one[0] == .ok);
    // Writer guard advanced to G0+30 in memory, but write group did NOT persist prune guard.
    try testing.expectEqual(G0 + 30, h.w.audit_guard_sec);
    try testing.expectEqual(G0, (try retLoadPrune(MemoryBackend, &db)).guard_sec);

    // Advance past the 60s guard-persist deadline and wake the writer wait.
    // Loop start mono was 40s so deadline is 100s mono; set mono to 105s.
    clk.set(G0 + 95, 0, 105 * std.time.ns_per_s);
    h.w.signalMaintenanceForTest();
    const deadline_ns = std.time.nanoTimestamp() + 5 * std.time.ns_per_s;
    while (h.w.stats_guard_persists.load(.monotonic) == 0 and
        std.time.nanoTimestamp() < deadline_ns)
    {
        std.Thread.yield() catch {};
    }
    try testing.expect(h.w.stats_guard_persists.load(.monotonic) > 0);
    try testing.expectEqual(@as(u64, G0 + 95), (try retLoadPrune(MemoryBackend, &db)).guard_sec);

    // Clean shutdown persists latest guard (now advanced by shutdown call's elapsed mono).
    clk.set(G0 + 100, 0, 110 * std.time.ns_per_s);
    h.w.stop();
    try testing.expectEqual(@as(u64, G0 + 100), (try retLoadPrune(MemoryBackend, &db)).guard_sec);
}

test "persisted guard before crash never removes records early" {
    // Direct deterministic check of the crash invariant without thread kill:
    // stored prune guard G0 is 1 day behind an elapsed 30s-old batch; a record
    // whose age is between (stored guard - retention) and (current wall - retention)
    // must NOT be removed while writer only uses the persisted guard after restart.
    const G0 = RET_BASE_WALL;
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    {
        var b = try db.writeBatch();
        _ = try audit_store.AuditStore(MemoryBackend).startupIn(&b, G0, 0);
        try b.commit();
    }
    // Record at G0 - 86300s (100s short of 1 day at G0, but older than 1 day at G0+200s).
    const rec_wall = G0 - 86_300;
    try retSeedRecords(MemoryBackend, &db, &.{.{
        .seq = 1,
        .wall_sec = rec_wall,
        .guard_sec = rec_wall,
    }}, 2);

    var clk = RetentionClock{};
    clk.set(G0 + 200, 0, 100 * std.time.ns_per_s);
    var w: Writer(MemoryBackend) = undefined;
    try w.init(testing.allocator, &db, testCredentialRing(), .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();

    // At startup writer loads persisted guard G0 from 0x00prune (NOT wall G0+200).
    try testing.expectEqual(G0, w.audit_guard_sec);
    // Monotonic elapsed since init is 0, so guard stays at persisted G0 on this
    // step and eligibility uses G0 (the record is not yet old enough at G0).
    clk.set(G0 + 200, 0, 100 * std.time.ns_per_s);
    retRunStepAndSyncGuard(&w, &clk);
    try testing.expect(try retHasSeq(MemoryBackend, &db, 1));

    // Now monotonic clock advances 300s: guard catches up toward wall and record becomes old.
    clk.set(G0 + 200, 0, 400 * std.time.ns_per_s);
    retRunStepAndSyncGuard(&w, &clk);
    try testing.expect(!(try retHasSeq(MemoryBackend, &db, 1)));
    try testing.expectEqual(@as(u64, 1), (try retLoadPrune(MemoryBackend, &db)).removed_records);
}

test "future wall and old guard records skip without starving eligible records behind them" {
    // Skipped records all carry the same old guard (non-decreasing guard order)
    // and wall times in the future. Records behind them are eligible immediately.
    // Clock advances only to writer timer deadlines, so pass-internal steps take
    // zero simulated time.
    const W_old = RET_BASE_WALL - 10 * 86_400;
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    {
        var b = try db.writeBatch();
        _ = try audit_store.AuditStore(MemoryBackend).startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    var specs: [1220]RetSeedRec = undefined;
    for (0..1200) |i| {
        specs[i] = .{
            .seq = @intCast(i + 1),
            .wall_sec = RET_BASE_WALL + 2 * 86_400, // future wall relative to R
            .guard_sec = W_old,
        };
    }
    for (1200..1220) |i| {
        specs[i] = .{
            .seq = @intCast(i + 1),
            .wall_sec = W_old,
            .guard_sec = W_old,
        };
    }
    try retSeedRecords(MemoryBackend, &db, &specs, 1221);

    const mono0: u64 = 10 * std.time.ns_per_s;
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, mono0);
    var w: Writer(MemoryBackend) = undefined;
    try w.init(testing.allocator, &db, testCredentialRing(), .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();
    w.next_cleanup_mono_ns = mono0;

    var steps: usize = 0;
    while (w.audit_prune.removed_records == 0) : (steps += 1) {
        try testing.expect(steps < 50);
        const at = w.next_cleanup_mono_ns;
        clk.set(RET_BASE_WALL + (at - mono0) / std.time.ns_per_s, 0, at);
        retRunStepAndSyncGuard(&w, &clk);
    }
    const removed_at = (clk.mono_ns.load(.monotonic) - mono0) / std.time.ns_per_s;
    // Crossed 1,200 skipped records inside one pass budget with no 60 s per step
    // and no timer pause at all (elapsed simulated time is zero).
    try testing.expectEqual(@as(u64, 0), removed_at);
    try testing.expectEqual(@as(u64, 0), w.audit_prune.cursor_seq);
    try testing.expectEqual(@as(u64, 0), w.cleanup_pass_txns);
    try testing.expectEqual(@as(u64, 20), w.audit_prune.removed_records);
    for (1..1201) |s| {
        try testing.expect(try retHasSeq(MemoryBackend, &db, s));
    }
    for (1201..1221) |s| {
        try testing.expect(!(try retHasSeq(MemoryBackend, &db, s)));
    }
    try testing.expectEqual(@as(u64, 1221), (try testReadAuditState(MemoryBackend, &db)).next_seq);

    // Once future wall also ages past retention, skipped records are removed too.
    clk.set(RET_BASE_WALL + 5 * 86_400, 0, mono0 + 5 * 86_400 * std.time.ns_per_s);
    _ = try retRunPassUntilIdle(&w, &clk, 100);
    try testing.expectEqual(@as(u64, 1220), (try retLoadPrune(MemoryBackend, &db)).removed_records);
}

test "cleanup per transaction bounds 256 records 64 KiB and oversized multi-part alone" {
    // Count cap: 700 small aged records -> 256 per transaction.
    {
        var db = try MemoryBackend.open("", .{});
        defer db.close();
        {
            var b = try db.writeBatch();
            _ = try audit_store.AuditStore(MemoryBackend).startupIn(&b, RET_BASE_WALL, 0);
            try b.commit();
        }
        var specs: [700]RetSeedRec = undefined;
        for (0..700) |i| {
            specs[i] = .{
                .seq = @intCast(i + 1),
                .wall_sec = RET_BASE_WALL - 10 * 86_400,
                .guard_sec = RET_BASE_WALL - 10 * 86_400,
            };
        }
        try retSeedRecords(MemoryBackend, &db, &specs, 701);

        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var w: Writer(MemoryBackend) = undefined;
        try w.init(testing.allocator, &db, testCredentialRing(), .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();
        _ = w.advanceGuard(RET_BASE_WALL, 0);
        try retRunUntilRecordTxns(&w, 1, 20);
        try testing.expectEqual(@as(u64, 1), w.stats_cleanup_txns.load(.monotonic));
        try testing.expectEqual(@as(u64, 256), w.stats_cleanup_records.load(.monotonic));
        try testing.expect(w.stats_cleanup_bytes.load(.monotonic) < audit_retention.CLEANUP_BYTES_PER_TXN_MAX);
    }

    // Byte cap: four ~20 KB logical records (7 parts each) fit 3 per 64 KiB txn, not 4.
    {
        var db = try MemoryBackend.open("", .{});
        defer db.close();
        {
            var b = try db.writeBatch();
            _ = try audit_store.AuditStore(MemoryBackend).startupIn(&b, RET_BASE_WALL, 0);
            try b.commit();
        }
        const W_old = RET_BASE_WALL - 10 * 86_400;
        try retSeedRecords(MemoryBackend, &db, &.{
            .{ .seq = 1, .wall_sec = W_old, .guard_sec = W_old, .parts = 7, .big = true },
            .{ .seq = 2, .wall_sec = W_old, .guard_sec = W_old, .parts = 7, .big = true },
            .{ .seq = 3, .wall_sec = W_old, .guard_sec = W_old, .parts = 7, .big = true },
            .{ .seq = 4, .wall_sec = W_old, .guard_sec = W_old, .parts = 7, .big = true },
        }, 5);
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var w: Writer(MemoryBackend) = undefined;
        try w.init(testing.allocator, &db, testCredentialRing(), .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();
        _ = w.advanceGuard(RET_BASE_WALL, 0);
        try retRunUntilRecordTxns(&w, 1, 20);
        try testing.expectEqual(@as(u64, 3), w.stats_cleanup_records.load(.monotonic));
        const b1 = w.stats_cleanup_bytes.load(.monotonic);
        try testing.expect(b1 <= audit_retention.CLEANUP_BYTES_PER_TXN_MAX);
        try retRunUntilRecordTxns(&w, 2, 20);
        try testing.expectEqual(@as(u64, 4), w.stats_cleanup_records.load(.monotonic));
        try testing.expectEqual(@as(u64, 0), try testCountAudit(MemoryBackend, &db));
    }

    // Single logical record > 64 KiB runs alone in its own transaction and removes all parts.
    {
        var db = try MemoryBackend.open("", .{});
        defer db.close();
        {
            var b = try db.writeBatch();
            _ = try audit_store.AuditStore(MemoryBackend).startupIn(&b, RET_BASE_WALL, 0);
            try b.commit();
        }
        const W_old = RET_BASE_WALL - 10 * 86_400;
        try retSeedRecords(MemoryBackend, &db, &.{
            .{ .seq = 1, .wall_sec = W_old, .guard_sec = W_old },
            .{ .seq = 2, .wall_sec = W_old, .guard_sec = W_old, .parts = 25, .big = true },
            .{ .seq = 3, .wall_sec = W_old, .guard_sec = W_old },
        }, 4);

        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var w: Writer(MemoryBackend) = undefined;
        try w.init(testing.allocator, &db, testCredentialRing(), .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();

        try retRunUntilRecordTxns(&w, 1, 20);
        try testing.expectEqual(@as(u64, 1), (try retLoadPrune(MemoryBackend, &db)).removed_records);
        try testing.expect(!(try retHasSeq(MemoryBackend, &db, 1)));
        try testing.expect(try retHasSeq(MemoryBackend, &db, 2));
        try testing.expect(try retHasSeq(MemoryBackend, &db, 3));

        try retRunUntilRecordTxns(&w, 2, 40);
        // Oversized multi-part logical sequence removed whole and counted once.
        try testing.expectEqual(@as(u64, 2), (try retLoadPrune(MemoryBackend, &db)).removed_records);
        try testing.expectEqual(@as(u64, 1), try testCountAudit(MemoryBackend, &db));
        var it = try db.iterator(audit_store.NS_AUDIT, "");
        defer it.deinit();
        var remaining_parts: u64 = 0;
        while (try it.next()) |_| {
            remaining_parts += 1;
        }
        try testing.expectEqual(@as(u64, 1), remaining_parts); // only seq 3 left (seq 2's 25 parts all gone)

        try retRunUntilRecordTxns(&w, 3, 40);
        try testing.expectEqual(@as(u64, 3), (try retLoadPrune(MemoryBackend, &db)).removed_records);
        try testing.expectEqual(@as(u64, 0), try testCountAudit(MemoryBackend, &db));
    }
}

test "cleanup pass stops at 16 transactions with 1s timer and idles 60s when done" {
    var env: TestLmdb = undefined;
    try env.init(1 << 30);
    defer env.deinit();
    const db = &env.db;
    {
        var b = try db.writeBatch();
        _ = try audit_store.AuditStore(LmdbBackend).startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    var specs: [4400]RetSeedRec = undefined;
    for (0..4400) |i| {
        specs[i] = .{
            .seq = @intCast(i + 1),
            .wall_sec = RET_BASE_WALL - 10 * 86_400,
            .guard_sec = RET_BASE_WALL - 10 * 86_400,
        };
    }
    try retSeedRecords(LmdbBackend, db, &specs, 4401);

    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var w: Writer(LmdbBackend) = undefined;
    try w.init(testing.allocator, db, testCredentialRing(), .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();
    const now0 = clk.mono_ns.load(.monotonic);
    w.next_guard_persist_mono_ns = now0 + 60 * std.time.ns_per_s;
    w.next_disk_check_mono_ns = now0 + 60 * std.time.ns_per_s;
    _ = w.advanceGuard(RET_BASE_WALL, 0);

    var calls: usize = 0;
    while (w.stats_cleanup_txns.load(.monotonic) < 16) : (calls += 1) {
        try testing.expect(calls < 100);
        const now = w.nowMonoNs();
        w.runOneCleanupStep(now);
        if (w.stats_cleanup_txns.load(.monotonic) < 16) {
            // Every step runs at most one cleanup transaction and schedules
            // continuation without sleeping inside the writer loop.
            try testing.expect(w.next_cleanup_mono_ns == now);
        }
    }
    try testing.expectEqual(@as(u64, 4096), w.stats_cleanup_records.load(.monotonic));
    const now_after16 = w.nowMonoNs();
    try testing.expectEqual(now_after16 + audit_retention.BUSY_CHECK_INTERVAL_NS, w.next_record_cleanup_mono_ns);
    try testing.expect(w.audit_prune.cursor_seq != 0);
    {
        w.mutex.lock();
        const tw = w.maintenanceWaitTimeoutLocked();
        w.mutex.unlock();
        try testing.expectEqual(audit_retention.BUSY_CHECK_INTERVAL_NS, tw);
    }

    // One second later the pass resumes from its cursor and finishes at end,
    // scheduling the next check 60s out and wrapping cursor to 0.
    clk.set(RET_BASE_WALL + 1, 0, now_after16 + std.time.ns_per_s);
    var settle_calls: usize = 0;
    while (true) : (settle_calls += 1) {
        try testing.expect(settle_calls < 20);
        const now = w.nowMonoNs();
        w.runOneCleanupStep(now);
        if (w.next_record_cleanup_mono_ns >= now + audit_retention.IDLE_CHECK_INTERVAL_NS) break;
    }
    const stored = try retLoadPrune(LmdbBackend, db);
    try testing.expectEqual(@as(u64, 4400), stored.removed_records);
    try testing.expectEqual(@as(u64, 0), stored.cursor_seq);
    try testing.expectEqual(@as(u64, 0), try testCountAudit(LmdbBackend, db));
    try testing.expectEqual(@as(u64, 4401), (try testReadAuditState(LmdbBackend, db)).next_seq);
}

test "0x00prune merges ranges evicts past 64 keeps chain_anchor and exact totals" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    {
        var b = try db.writeBatch();
        _ = try audit_store.AuditStore(MemoryBackend).startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    const W_old = RET_BASE_WALL - 10 * 86_400;
    // Guard time constant across all 480 records (monotonic non-decreasing);
    // non-multiples of 3 have future wall time so they are skipped, not removed.
    var specs: [480]RetSeedRec = undefined;
    for (0..480) |i| {
        const s: u64 = @intCast(i + 1);
        const aged = (s % 3 == 0);
        specs[i] = .{
            .seq = s,
            .wall_sec = if (aged) W_old else RET_BASE_WALL + 20 * 86_400,
            .guard_sec = W_old,
        };
    }
    try retSeedRecords(MemoryBackend, &db, &specs, 481);
    const anchor = [_]u8{0xAB} ** 32;
    try retSetPruneGuard(MemoryBackend, &db, RET_BASE_WALL, anchor);

    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var w: Writer(MemoryBackend) = undefined;
    try w.init(testing.allocator, &db, testCredentialRing(), .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();

    _ = try retRunPassUntilIdle(&w, &clk, 200);
    const p1 = try retLoadPrune(MemoryBackend, &db);
    try testing.expectEqual(@as(u64, 160), p1.removed_records);
    try testing.expect(p1.removed_bytes > 0);
    try testing.expectEqual(@as(u8, 64), p1.ranges_len);
    try testing.expectEqual(@as(u64, 96), p1.ranges_evicted);
    try testing.expectEqual(anchor, p1.chain_anchor);
    // Oldest (lowest sequence) ranges evicted: first kept singleton is 3*97 = 291.
    try testing.expectEqual(@as(u64, 291), p1.ranges[0].first_seq);
    try testing.expectEqual(@as(u64, 480), p1.ranges[63].last_seq);
    for (p1.ranges[0..p1.ranges_len]) |r| {
        try testing.expectEqual(r.first_seq, r.last_seq);
        try testing.expectEqual(@as(u64, 0), r.first_seq % 3);
    }

    // Age the remaining future-wall records too: all 480 removed.
    clk.set(RET_BASE_WALL + 30 * 86_400, 0, 10 * std.time.ns_per_s + 30 * 86_400 * std.time.ns_per_s);
    _ = try retRunPassUntilIdle(&w, &clk, 200);
    const p2 = try retLoadPrune(MemoryBackend, &db);
    try testing.expectEqual(@as(u64, 480), p2.removed_records);
    try testing.expect(p2.ranges_len <= 64 and p2.ranges_len > 0);
    try testing.expect(p2.ranges_evicted >= 96);
    try testing.expectEqual(anchor, p2.chain_anchor);

    // Writer-path adjacency merge: sequential cleanup transactions of 3 records each
    // merge [1..3] + [4..6] + [7..9] into one [1..9] listed range.
    {
        var db2 = try MemoryBackend.open("", .{});
        defer db2.close();
        {
            var b = try db2.writeBatch();
            _ = try audit_store.AuditStore(MemoryBackend).startupIn(&b, RET_BASE_WALL, 0);
            try b.commit();
        }
        try retSeedRecords(MemoryBackend, &db2, &.{
            .{ .seq = 1, .wall_sec = W_old, .guard_sec = W_old, .parts = 7, .big = true },
            .{ .seq = 2, .wall_sec = W_old, .guard_sec = W_old, .parts = 7, .big = true },
            .{ .seq = 3, .wall_sec = W_old, .guard_sec = W_old, .parts = 7, .big = true },
            .{ .seq = 4, .wall_sec = W_old, .guard_sec = W_old, .parts = 7, .big = true },
            .{ .seq = 5, .wall_sec = W_old, .guard_sec = W_old, .parts = 7, .big = true },
            .{ .seq = 6, .wall_sec = W_old, .guard_sec = W_old, .parts = 7, .big = true },
            .{ .seq = 7, .wall_sec = W_old, .guard_sec = W_old, .parts = 7, .big = true },
            .{ .seq = 8, .wall_sec = W_old, .guard_sec = W_old, .parts = 7, .big = true },
            .{ .seq = 9, .wall_sec = W_old, .guard_sec = W_old, .parts = 7, .big = true },
        }, 10);
        var w2: Writer(MemoryBackend) = undefined;
        try w2.init(testing.allocator, &db2, testCredentialRing(), .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w2.deinit();
        try retRunUntilRecordTxns(&w2, 1, 20);
        try testing.expectEqual(@as(u8, 1), (try retLoadPrune(MemoryBackend, &db2)).ranges_len);
        try retRunUntilRecordTxns(&w2, 3, 20);
        const mp = try retLoadPrune(MemoryBackend, &db2);
        try testing.expectEqual(@as(u8, 1), mp.ranges_len);
        try testing.expectEqual(@as(u64, 0), mp.ranges_evicted);
        try testing.expectEqual(@as(u64, 1), mp.ranges[0].first_seq);
        try testing.expectEqual(@as(u64, 9), mp.ranges[0].last_seq);
    }
    const st = try testReadAuditState(MemoryBackend, &db);
    try testing.expectEqual(@as(u64, 481), st.next_seq);
    // record_count = next_seq - 1 - removed_records matches actual present logical records.
    try testing.expectEqual(st.next_seq - 1 - p2.removed_records, 0);
    try testing.expectEqual(st.next_seq - 1 - p2.removed_records, try testCountAudit(MemoryBackend, &db));
}

test "partial closed-block removal marks dirty and rebuilds after 24 guard hours then deletes empty block meta" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    {
        var b = try db.writeBatch();
        _ = try audit_store.AuditStore(MemoryBackend).startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    const W_old = RET_BASE_WALL - 10 * 86_400;
    // Guard non-decreasing in sequence order: aged seqs 1 and 2 removed first,
    // then guard-young seqs 100, 2000, 4096 keep the closed block partially full.
    try retSeedRecords(MemoryBackend, &db, &.{
        .{ .seq = 1, .wall_sec = W_old, .guard_sec = W_old },
        .{ .seq = 2, .wall_sec = W_old + 50, .guard_sec = W_old + 50 },
        .{ .seq = 100, .wall_sec = RET_BASE_WALL, .guard_sec = RET_BASE_WALL },
        .{ .seq = 2000, .wall_sec = RET_BASE_WALL, .guard_sec = RET_BASE_WALL },
        .{ .seq = 4096, .wall_sec = RET_BASE_WALL, .guard_sec = RET_BASE_WALL },
        .{ .seq = 4097, .wall_sec = RET_BASE_WALL + 25 * 3600, .guard_sec = RET_BASE_WALL + 25 * 3600 },
    }, 4098);

    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var w: Writer(MemoryBackend) = undefined;
    try w.init(testing.allocator, &db, testCredentialRing(), .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();

    var fkb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
    var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
    const fkey = audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, 0);
    const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, 0);

    try retRunUntilRecordTxns(&w, 1, 20);
    try testing.expect(!(try retHasSeq(MemoryBackend, &db, 1)));
    try testing.expect(!(try retHasSeq(MemoryBackend, &db, 2)));
    try testing.expect(try retHasSeq(MemoryBackend, &db, 100));
    {
        var txn = try db.readTxn();
        defer txn.abort();
        const bs = try audit_store.decodeBlockState((try txn.get(audit_store.NS_AUDIT_META, skey)).?);
        try testing.expect(bs.dirty);
        try testing.expectEqual(RET_BASE_WALL, bs.last_rebuild_sec);
        try testing.expectEqual(W_old, bs.min_wall_sec); // original min preserved
        try testing.expectEqual(RET_BASE_WALL, bs.max_wall_sec);
        const f = (try txn.get(audit_store.NS_AUDIT_META, fkey)).?;
        try testing.expectEqual(@as(usize, audit_store.BLOOM_BYTES), f.len);
    }

    // At +23h the dirty block is not due for rebuild yet (and remaining seqs not yet old).
    clk.set(RET_BASE_WALL + 23 * 3600, 0, 10 * std.time.ns_per_s + 23 * 3600 * std.time.ns_per_s);
    _ = try retRunPassUntilIdle(&w, &clk, 50);
    try testing.expectEqual(@as(u64, 0), w.stats_filter_rebuilds.load(.monotonic));
    {
        var txn = try db.readTxn();
        defer txn.abort();
        const bs = try audit_store.decodeBlockState((try txn.get(audit_store.NS_AUDIT_META, skey)).?);
        try testing.expect(bs.dirty);
    }

    // At +25h rebuild is due: runs in one transaction before record deletion, clears
    // dirty, rebuilds exact filter and remaining min/max and sets last_rebuild = guard.
    clk.set(RET_BASE_WALL + 25 * 3600, 0, 10 * std.time.ns_per_s + 25 * 3600 * std.time.ns_per_s);
    {
        var rebuild_steps: usize = 0;
        while (w.stats_filter_rebuilds.load(.monotonic) < 1) : (rebuild_steps += 1) {
            try testing.expect(rebuild_steps < 20);
            retRunStepAndSyncGuard(&w, &clk);
        }
    }
    try testing.expectEqual(@as(u64, 1), w.stats_filter_rebuilds.load(.monotonic));
    try testing.expect(w.stats_filter_rebuild_ns_max.load(.monotonic) >=
        w.stats_filter_rebuild_ns_total.load(.monotonic) / 2);
    {
        // Compute expected filter from the 3 remaining records still present.
        var expected_filter: [audit_store.BLOOM_BYTES]u8 = undefined;
        audit_store.bloomClear(&expected_filter);
        for ([_]u64{ 100, 2000, 4096 }) |s| {
            var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            const raw = (try db.get(testing.allocator, audit_store.NS_AUDIT, audit_store.recordKey(&kb, s, 0))).?;
            defer testing.allocator.free(raw);
            try audit_store.addRecordIdsToFilter(raw, &expected_filter);
        }
        var txn = try db.readTxn();
        defer txn.abort();
        const bs = try audit_store.decodeBlockState((try txn.get(audit_store.NS_AUDIT_META, skey)).?);
        try testing.expect(!bs.dirty);
        try testing.expectEqual(w.audit_guard_sec, bs.last_rebuild_sec);
        try testing.expectEqual(RET_BASE_WALL, bs.min_wall_sec);
        try testing.expectEqual(RET_BASE_WALL, bs.max_wall_sec);
        const f = (try txn.get(audit_store.NS_AUDIT_META, fkey)).?;
        try testing.expect(std.mem.eql(u8, f, &expected_filter));
    }

    // Later steps before 24h more must not rebuild again even after remaining records go.
    _ = try retRunPassUntilIdle(&w, &clk, 50); // removes now-old remaining records
    try testing.expectEqual(@as(u64, 1), w.stats_filter_rebuilds.load(.monotonic));
    try testing.expectEqual(@as(u64, 5), (try retLoadPrune(MemoryBackend, &db)).removed_records);
    {
        var txn = try db.readTxn();
        defer txn.abort();
        try testing.expect((try txn.get(audit_store.NS_AUDIT_META, fkey)) == null);
        try testing.expect((try txn.get(audit_store.NS_AUDIT_META, skey)) == null);
    }
    // Block 0 stays gone from status meta and remaining open record seq 4097 survives.
    try testing.expect(try retHasSeq(MemoryBackend, &db, 4097));
}

test "cleanup from open block rebuilds open filter count and min max" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    {
        var b = try db.writeBatch();
        _ = try audit_store.AuditStore(MemoryBackend).startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    const W_old = RET_BASE_WALL - 10 * 86_400;
    var specs: [10]RetSeedRec = undefined;
    // First five sequences aged with old guard, last five with newer guard so
    // guard time is non-decreasing and sweep stops at the first fresh record.
    for (0..10) |i| {
        const s: u64 = @intCast(i + 1);
        const aged = (i < 5);
        specs[i] = .{
            .seq = s,
            .wall_sec = if (aged) W_old else RET_BASE_WALL,
            .guard_sec = if (aged) W_old else RET_BASE_WALL,
        };
    }
    try retSeedRecords(MemoryBackend, &db, &specs, 11);

    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var w: Writer(MemoryBackend) = undefined;
    try w.init(testing.allocator, &db, testCredentialRing(), .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();
    try testing.expectEqual(@as(u32, 10), w.audit_open_count);

    _ = try retRunPassUntilIdle(&w, &clk, 50);
    try testing.expectEqual(@as(u32, 5), w.audit_open_count);
    try testing.expectEqual(RET_BASE_WALL, w.audit_open_min_sec);
    try testing.expectEqual(RET_BASE_WALL, w.audit_open_max_sec);

    var expected_filter: [audit_store.BLOOM_BYTES]u8 = undefined;
    audit_store.bloomClear(&expected_filter);
    for ([_]u64{ 6, 7, 8, 9, 10 }) |s| {
        var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
        const raw = (try db.get(testing.allocator, audit_store.NS_AUDIT, audit_store.recordKey(&kb, s, 0))).?;
        defer testing.allocator.free(raw);
        try audit_store.addRecordIdsToFilter(raw, &expected_filter);
    }
    try testing.expectEqualSlices(u8, &expected_filter, &w.audit_open_filter);
}

test "retention shorten lengthen forever and back between restarts" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    {
        var b = try db.writeBatch();
        _ = try audit_store.AuditStore(MemoryBackend).startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    const W_40d = RET_BASE_WALL - 40 * 86_400;
    var first: [10]RetSeedRec = undefined;
    for (0..10) |i| first[i] = .{ .seq = @intCast(i + 1), .wall_sec = W_40d, .guard_sec = W_40d };
    try retSeedRecords(MemoryBackend, &db, &first, 11);

    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);

    // Keep 60 days: 40-day-old records stay.
    {
        var w: Writer(MemoryBackend) = undefined;
        try w.init(testing.allocator, &db, testCredentialRing(), .{
            .retention_days = 60,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();
        _ = try retRunPassUntilIdle(&w, &clk, 20);
        try testing.expectEqual(@as(u64, 0), (try retLoadPrune(MemoryBackend, &db)).removed_records);
    }
    // Shorten 60 -> 30 days: removed on next startup pass.
    {
        var w: Writer(MemoryBackend) = undefined;
        try w.init(testing.allocator, &db, testCredentialRing(), .{
            .retention_days = 30,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();
        _ = try retRunPassUntilIdle(&w, &clk, 20);
        try testing.expectEqual(@as(u64, 10), (try retLoadPrune(MemoryBackend, &db)).removed_records);
    }

    var second: [10]RetSeedRec = undefined;
    for (0..10) |i| second[i] = .{ .seq = @intCast(i + 11), .wall_sec = W_40d, .guard_sec = W_40d };
    try retSeedRecords(MemoryBackend, &db, &second, 21);

    // Lengthen 30 -> 90 days: new 40-day-old batch is kept.
    {
        var w: Writer(MemoryBackend) = undefined;
        try w.init(testing.allocator, &db, testCredentialRing(), .{
            .retention_days = 90,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();
        _ = try retRunPassUntilIdle(&w, &clk, 20);
        try testing.expectEqual(@as(u64, 10), (try retLoadPrune(MemoryBackend, &db)).removed_records);
    }
    // `forever` keeps very old records even after clock advances 10 years.
    {
        clk.set(RET_BASE_WALL + 3650 * 86_400, 0, 10 * std.time.ns_per_s + 3650 * 86_400 * std.time.ns_per_s);
        var w: Writer(MemoryBackend) = undefined;
        try w.init(testing.allocator, &db, testCredentialRing(), .{
            .retention_days = null,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();
        _ = try retRunBlockUntilOwnIdle(&w, 20);
        try testing.expectEqual(@as(u64, 10), (try retLoadPrune(MemoryBackend, &db)).removed_records);
        for (11..21) |s| try testing.expect(try retHasSeq(MemoryBackend, &db, s));
    }
    // Shorten from forever to 30 days: records now removed.
    {
        clk.set(RET_BASE_WALL + 3650 * 86_400, 0, 10 * std.time.ns_per_s + 3650 * 86_400 * std.time.ns_per_s);
        var w: Writer(MemoryBackend) = undefined;
        try w.init(testing.allocator, &db, testCredentialRing(), .{
            .retention_days = 30,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();
        _ = try retRunPassUntilIdle(&w, &clk, 20);
        try testing.expectEqual(@as(u64, 20), (try retLoadPrune(MemoryBackend, &db)).removed_records);
    }
}

test "cleanup failed commit or map full leaves records filters and totals unchanged" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    {
        var b = try db.writeBatch();
        _ = try audit_store.AuditStore(MemoryBackend).startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    const W_old = RET_BASE_WALL - 10 * 86_400;
    try retSeedRecords(MemoryBackend, &db, &.{
        .{ .seq = 1, .wall_sec = W_old, .guard_sec = W_old },
        .{ .seq = 2, .wall_sec = W_old, .guard_sec = W_old },
        .{ .seq = 3, .wall_sec = W_old, .guard_sec = W_old },
        .{ .seq = 4097, .wall_sec = RET_BASE_WALL, .guard_sec = RET_BASE_WALL },
    }, 4098);

    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var w: Writer(MemoryBackend) = undefined;
    try w.init(testing.allocator, &db, testCredentialRing(), .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();

    var fkb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
    var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
    const fkey = audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, 0);
    const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, 0);
    const snap_filter = (try db.get(testing.allocator, audit_store.NS_AUDIT_META, fkey)).?;
    defer testing.allocator.free(snap_filter);
    const snap_state = (try db.get(testing.allocator, audit_store.NS_AUDIT_META, skey)).?;
    defer testing.allocator.free(snap_state);
    const open_count_before = w.audit_open_count;

    // 1. Commit failure inside cleanup transaction.
    db.fail_commit.store(1, .monotonic);
    const now1 = w.nowMonoNs();
    _ = w.advanceGuard(RET_BASE_WALL, 0);
    _ = try retRunRecordUntilOwnIdle(&w, 50);
    try testing.expectEqual(@as(u64, 1), w.stats_cleanup_failures.load(.monotonic));
    try testing.expectEqual(@as(u64, 0), w.stats_cleanup_txns.load(.monotonic));
    try testing.expectEqual(now1 + audit_retention.IDLE_CHECK_INTERVAL_NS, w.next_record_cleanup_mono_ns);
    try testing.expectEqual(@as(u64, 0), (try retLoadPrune(MemoryBackend, &db)).removed_records);

    // 2. MapFull during cleanup batch put on next record schedule after idle.
    clk.set(RET_BASE_WALL + 60, 0, now1 + audit_retention.IDLE_CHECK_INTERVAL_NS);
    db.fail_map_full.store(1, .monotonic);
    _ = try retRunRecordUntilOwnIdle(&w, 50);
    try testing.expectEqual(@as(u64, 2), w.stats_cleanup_failures.load(.monotonic));
    try testing.expectEqual(@as(u64, 0), w.stats_cleanup_txns.load(.monotonic));
    try testing.expectEqual(@as(u64, 0), (try retLoadPrune(MemoryBackend, &db)).removed_records);

    for ([_]u64{ 1, 2, 3, 4097 }) |s| try testing.expect(try retHasSeq(MemoryBackend, &db, s));
    {
        var txn = try db.readTxn();
        defer txn.abort();
        const f = (try txn.get(audit_store.NS_AUDIT_META, fkey)).?;
        const s = (try txn.get(audit_store.NS_AUDIT_META, skey)).?;
        try testing.expectEqualSlices(u8, snap_filter, f);
        try testing.expectEqualSlices(u8, snap_state, s);
        const bs = audit_store.decodeBlockState(s) catch unreachable;
        try testing.expect(!bs.dirty);
    }
    try testing.expectEqual(open_count_before, w.audit_open_count);

    // Recovery: after 60s pass runs and commits cleanly.
    clk.set(RET_BASE_WALL + 61, 0, 10 * std.time.ns_per_s + 61 * std.time.ns_per_s);
    _ = try retRunPassUntilIdle(&w, &clk, 20);
    try testing.expectEqual(@as(u64, 3), (try retLoadPrune(MemoryBackend, &db)).removed_records);
    try testing.expectEqual(@as(u64, 0), try testCountAudit(MemoryBackend, &db) - 1); // seq 4097 open remains
}

const RetOrderState = struct {
    mutex: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    txns_before: u32 = 0,
    release_second: bool = false,
    timed_out: bool = false,
    order_violated: bool = false,
};

fn retOrderBeforeHook(ctx: ?*anyopaque, w: *Writer(MemoryBackend)) void {
    const st: *RetOrderState = @ptrCast(@alignCast(ctx.?));
    st.mutex.lock();
    defer st.mutex.unlock();
    st.txns_before += 1;
    const my_idx = st.txns_before;
    if (my_idx == 2) {
        st.cond.signal();
        while (!st.release_second) {
            st.cond.timedWait(&st.mutex, 10 * std.time.ns_per_s) catch {
                st.timed_out = true;
                break;
            };
        }
    } else if (my_idx >= 3) {
        var txn = w.db.readTxn() catch {
            st.order_violated = true;
            st.cond.broadcast();
            return;
        };
        defer txn.abort();
        const loaded = audit_store.AuditStore(MemoryBackend).loadStateIn(&txn) catch {
            st.order_violated = true;
            st.cond.broadcast();
            return;
        };
        const nseq = if (loaded) |s| s.next_seq else 0;
        if (nseq != 1102) st.order_violated = true;
    }
    st.cond.broadcast();
}

fn retOrderAfterHook(ctx: ?*anyopaque, _: *Writer(MemoryBackend)) void {
    const st: *RetOrderState = @ptrCast(@alignCast(ctx.?));
    st.mutex.lock();
    st.cond.broadcast();
    st.mutex.unlock();
}

test "startup pass runs immediately and queued write is served before next cleanup transaction" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    {
        var b = try db.writeBatch();
        _ = try audit_store.AuditStore(MemoryBackend).startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    var specs: [1100]RetSeedRec = undefined;
    for (0..1100) |i| {
        specs[i] = .{
            .seq = @intCast(i + 1),
            .wall_sec = RET_BASE_WALL - 10 * 86_400,
            .guard_sec = RET_BASE_WALL - 10 * 86_400,
        };
    }
    try retSeedRecords(MemoryBackend, &db, &specs, 1101);

    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();

    var st: RetOrderState = .{};
    h.w.test_before_cleanup_txn = retOrderBeforeHook;
    h.w.test_before_cleanup_txn_ctx = &st;
    h.w.test_after_cleanup_txn = retOrderAfterHook;
    h.w.test_after_cleanup_txn_ctx = &st;

    try h.w.start();
    {
        st.mutex.lock();
        defer st.mutex.unlock();
        const deadline_ns = std.time.nanoTimestamp() + 10 * std.time.ns_per_s;
        while (st.txns_before < 2 and !st.timed_out) {
            const remaining_ns = deadline_ns - std.time.nanoTimestamp();
            if (remaining_ns <= 0) {
                st.timed_out = true;
                break;
            }
            st.cond.timedWait(&st.mutex, @intCast(@min(remaining_ns, 1 * std.time.ns_per_s))) catch |err| {
                if (err == error.Timeout and std.time.nanoTimestamp() >= deadline_ns) {
                    st.timed_out = true;
                    break;
                }
            };
        }
    }
    try testing.expect(!st.timed_out);
    // Write arrives during the pass, between cleanup transaction 1 and 2.
    try h.submit(0, .{ .add_edge = .{ .from = "u:order-from", .edge_type = "t", .to = "u:order-to" } });
    {
        st.mutex.lock();
        st.release_second = true;
        st.cond.signal();
        st.mutex.unlock();
    }
    var one: [1]Result = undefined;
    try h.collect(&one);
    try testing.expect(one[0] == .ok);

    // Wait until all 1100 aged records are removed (4-5 cleanup transactions).
    {
        st.mutex.lock();
        defer st.mutex.unlock();
        const deadline_ns = std.time.nanoTimestamp() + 15 * std.time.ns_per_s;
        while (h.w.stats_cleanup_records.load(.monotonic) < 1100 and !st.timed_out) {
            const remaining_ns = deadline_ns - std.time.nanoTimestamp();
            if (remaining_ns <= 0) {
                st.timed_out = true;
                break;
            }
            st.cond.timedWait(&st.mutex, @intCast(@min(remaining_ns, 1 * std.time.ns_per_s))) catch |err| {
                if (err == error.Timeout and std.time.nanoTimestamp() >= deadline_ns) {
                    st.timed_out = true;
                    break;
                }
            };
        }
    }
    h.w.stop();
    try testing.expect(!st.timed_out);
    try testing.expect(!st.order_violated);
    try testing.expect(st.txns_before >= 3);
    try testing.expectEqual(@as(u64, 1100), (try retLoadPrune(MemoryBackend, &db)).removed_records);
    try testing.expect(try retHasSeq(MemoryBackend, &db, 1101)); // fresh write's audit record survives
}

test "next_seq survives removing every record and restart and prune persisted at shutdown" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    {
        var b = try db.writeBatch();
        _ = try audit_store.AuditStore(MemoryBackend).startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    const W_old = RET_BASE_WALL - 10 * 86_400;
    var specs: [10]RetSeedRec = undefined;
    for (0..10) |i| specs[i] = .{ .seq = @intCast(i + 1), .wall_sec = W_old, .guard_sec = W_old };
    try retSeedRecords(MemoryBackend, &db, &specs, 11);
    const anchor = [_]u8{0x5C} ** 32;
    try retSetPruneGuard(MemoryBackend, &db, RET_BASE_WALL, anchor);

    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    {
        var w: Writer(MemoryBackend) = undefined;
        try w.init(testing.allocator, &db, testCredentialRing(), .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        _ = try retRunPassUntilIdle(&w, &clk, 20);
        try testing.expectEqual(@as(u64, 10), w.audit_prune.removed_records);
        try testing.expect(w.audit_prune.guard_sec != 0);
        // Clean shutdown (or explicit persist) writes cursor/totals/ranges with guard.
        w.persistShutdownState();
        w.deinit();
    }
    const persisted = try retLoadPrune(MemoryBackend, &db);
    try testing.expectEqual(@as(u64, 10), persisted.removed_records);
    try testing.expectEqual(anchor, persisted.chain_anchor);
    try testing.expectEqual(@as(u64, 11), (try testReadAuditState(MemoryBackend, &db)).next_seq);
    try testing.expectEqual(@as(u64, 0), try testCountAudit(MemoryBackend, &db));

    // Restart on a fresh harness and write a new edge: gets seq 11, record_count formula holds.
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();
    try testing.expectEqual(@as(u64, 11), h.w.audit_state.next_seq);
    try testing.expectEqual(@as(u64, 10), h.w.audit_prune.removed_records);
    try h.w.start();
    try h.submit(0, .{ .add_edge = .{ .from = "u:new-a", .edge_type = "t", .to = "u:new-b" } });
    var one: [1]Result = undefined;
    try h.collect(&one);
    try testing.expect(one[0] == .ok);
    try testing.expect(try retHasSeq(MemoryBackend, &db, 11));
    const st = try testReadAuditState(MemoryBackend, &db);
    const p = try retLoadPrune(MemoryBackend, &db);
    try testing.expectEqual(@as(u64, 12), st.next_seq);
    try testing.expectEqual(st.next_seq - 1 - p.removed_records, try testCountAudit(MemoryBackend, &db));
}

test "writer publishes statvfs disk stats on init and refresh when db_dir set" {
    var t: TestLmdb = undefined;
    try t.init(64 << 20);
    defer t.deinit();
    var pbuf: [128]u8 = undefined;
    const db_dir = try backend_mod.testTmpPath(&t.tmp, &pbuf, "db");
    try initTestAuditState(&t.db);
    var w: Writer(LmdbBackend) = undefined;
    try w.init(testing.allocator, &t.db, testCredentialRing(), .{ .db_dir = db_dir });
    defer w.deinit();
    const snap = w.published_disk.load();
    try testing.expect(snap.valid);
    try testing.expect(snap.file_size_bytes > 0);
    try testing.expectEqual(audit_retention.warningThreshold(snap.file_size_bytes), snap.warning_threshold_bytes);
    try testing.expect(snap.fs_total_bytes >= snap.fs_free_bytes);
    try testing.expect(snap.fs_available_bytes <= snap.fs_free_bytes);
}

test "real monotonic clock keeps sub-second nanosecond resolution" {
    var saw_fractional = false;
    var prev: u64 = 0;
    for (0..16) |_| {
        const v = Writer(MemoryBackend).monotonicNowNs();
        if (v % std.time.ns_per_s != 0) saw_fractional = true;
        try testing.expect(v >= prev);
        prev = v;
    }
    try testing.expect(saw_fractional);
}

fn retSetPruneCursor(comptime Backend: type, db: *Backend, cursor_seq: u64) !void {
    const Store = audit_store.AuditStore(Backend);
    var batch = try db.writeBatch();
    var done = false;
    defer if (!done) batch.abort();
    var prune = (try Store.loadPruneIn(&batch)).?;
    prune.cursor_seq = cursor_seq;
    prune.cursor_part = 0;
    try Store.putPrune(&batch, &prune);
    done = true;
    try batch.commit();
}

fn retPutRecordAt(
    comptime Backend: type,
    db: *Backend,
    seq: u64,
    wall_sec: u64,
    guard_sec: u64,
) !void {
    const Store = audit_store.AuditStore(Backend);
    var batch = try db.writeBatch();
    var done = false;
    defer if (!done) batch.abort();
    var st = (try Store.loadStateIn(&batch)).?;
    if (st.next_seq <= seq) st.next_seq = seq + 1;
    var sb: [audit_store.MAX_STATE_BYTES]u8 = undefined;
    try batch.put(
        audit_store.NS_AUDIT_META,
        audit_store.KEY_STATE,
        try audit_store.encodeState(&sb, &st),
    );
    var id_buf: [40]u8 = undefined;
    const id = try std.fmt.bufPrint(&id_buf, "u:blk-{d}", .{seq});
    var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
    const val = try audit_store.encodeRecord(&vb, &.{
        .op = .create_identity,
        .wall_sec = wall_sec,
        .wall_nsec = 0,
        .guard_sec = guard_sec,
        .guard_nsec = 0,
        .log_id = st.log_id,
        .client = "test",
        .transport = @intFromEnum(audit_store.Transport.unix),
        .peer_uid = 1,
        .id = id,
        .kind_type = 1,
    });
    var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
    try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, seq, 0), val);
    done = true;
    try batch.commit();
}

fn retDriveUntilRemoved(
    w: anytype,
    clk: *RetentionClock,
    mono0: u64,
    target_removed: u64,
    max_steps: usize,
) !u64 {
    var steps: usize = 0;
    while (w.audit_prune.removed_records < target_removed) : (steps += 1) {
        try testing.expect(steps < max_steps);
        const at = w.next_cleanup_mono_ns;
        try testing.expect(at >= clk.mono_ns.load(.monotonic));
        clk.set(RET_BASE_WALL + (at - mono0) / std.time.ns_per_s, 0, at);
        retRunStepAndSyncGuard(w, clk);
    }
    return (clk.mono_ns.load(.monotonic) - mono0) / std.time.ns_per_s;
}

test "retention lateness does not depend on the number of retained records" {
    // Ten oldest records become eligible 600 s after start; every later record
    // stays young. The clock always jumps to the writer's own next deadline.
    for ([_]usize{ 1_000, 5_000, 20_000, 40_000 }) |total| {
        var env: TestLmdb = undefined;
        try env.init(1 << 30);
        defer env.deinit();
        const db = &env.db;
        {
            var b = try db.writeBatch();
            _ = try audit_store.AuditStore(LmdbBackend).startupIn(&b, RET_BASE_WALL, 0);
            try b.commit();
        }
        const specs = try testing.allocator.alloc(RetSeedRec, total);
        defer testing.allocator.free(specs);
        for (specs, 0..) |*s, i| {
            const t = if (i < 10) RET_BASE_WALL - 86_400 + 600 else RET_BASE_WALL - 3_600;
            s.* = .{ .seq = @intCast(i + 1), .wall_sec = t, .guard_sec = t };
        }
        try retSeedRecords(LmdbBackend, db, specs, @as(u64, total) + 1);

        const mono0: u64 = 10 * std.time.ns_per_s;
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, mono0);
        var w: Writer(LmdbBackend) = undefined;
        try w.init(testing.allocator, db, testCredentialRing(), .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();
        w.next_cleanup_mono_ns = mono0;

        var steps: usize = 0;
        while (w.audit_prune.removed_records == 0) : (steps += 1) {
            try testing.expect(steps < 2_000);
            const at = w.next_cleanup_mono_ns;
            clk.set(RET_BASE_WALL + (at - mono0) / std.time.ns_per_s, 0, at);
            retRunStepAndSyncGuard(&w, &clk);
        }
        const removed_at = (clk.mono_ns.load(.monotonic) - mono0) / std.time.ns_per_s;
        try testing.expect(removed_at >= 600);
        try testing.expect(removed_at - 600 <= 60);
    }
}

test "20,000 and 80,000 future wall records before eligible ones never add 60s per window" {
    const W_old = RET_BASE_WALL - 10 * 86_400;
    // Case 1: 25,000 skipped records fit inside one pass examine budget -> 0 s.
    {
        const skipped_n: usize = 25_000;
        const eligible_n: usize = 300;
        const total: usize = skipped_n + eligible_n + 1;
        const specs = try testing.allocator.alloc(RetSeedRec, total);
        defer testing.allocator.free(specs);
        for (specs, 0..) |*s, i| {
            const seq: u64 = @intCast(i + 1);
            if (i < skipped_n) {
                s.* = .{ .seq = seq, .wall_sec = RET_BASE_WALL + 2 * 86_400, .guard_sec = W_old };
            } else if (i < skipped_n + eligible_n) {
                s.* = .{ .seq = seq, .wall_sec = W_old, .guard_sec = W_old };
            } else {
                s.* = .{ .seq = seq, .wall_sec = RET_BASE_WALL - 3_600, .guard_sec = RET_BASE_WALL - 3_600 };
            }
        }
        var env: TestLmdb = undefined;
        try env.init(1 << 30);
        defer env.deinit();
        const db = &env.db;
        {
            var b = try db.writeBatch();
            _ = try audit_store.AuditStore(LmdbBackend).startupIn(&b, RET_BASE_WALL, 0);
            try b.commit();
        }
        try retSeedRecords(LmdbBackend, db, specs, @intCast(total + 1));
        const mono0: u64 = 10 * std.time.ns_per_s;
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, mono0);
        var w: Writer(LmdbBackend) = undefined;
        try w.init(testing.allocator, db, testCredentialRing(), .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();
        w.next_cleanup_mono_ns = mono0;
        const removed_at = try retDriveUntilRemoved(&w, &clk, mono0, eligible_n, 100);
        try testing.expectEqual(@as(u64, 0), removed_at);
        try testing.expectEqual(@as(u64, skipped_n + 1), try testCountAudit(LmdbBackend, db));
    }

    // Case 2: 80,000 skipped records exceed pass examine budget -> continuation
    // after 1 s busy timer (never 60 s per 1,024 skipped records).
    {
        const skipped_n: usize = 80_000;
        const eligible_n: usize = 10;
        const total: usize = skipped_n + eligible_n;
        const specs = try testing.allocator.alloc(RetSeedRec, total);
        defer testing.allocator.free(specs);
        for (specs, 0..) |*s, i| {
            const seq: u64 = @intCast(i + 1);
            if (i < skipped_n) {
                s.* = .{ .seq = seq, .wall_sec = RET_BASE_WALL + 2 * 86_400, .guard_sec = W_old };
            } else {
                s.* = .{ .seq = seq, .wall_sec = W_old, .guard_sec = W_old };
            }
        }
        var env: TestLmdb = undefined;
        try env.init(1 << 30);
        defer env.deinit();
        const db = &env.db;
        {
            var b = try db.writeBatch();
            _ = try audit_store.AuditStore(LmdbBackend).startupIn(&b, RET_BASE_WALL, 0);
            try b.commit();
        }
        try retSeedRecords(LmdbBackend, db, specs, @intCast(total + 1));
        const mono0: u64 = 10 * std.time.ns_per_s;
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, mono0);
        var w: Writer(LmdbBackend) = undefined;
        try w.init(testing.allocator, db, testCredentialRing(), .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();
        w.next_cleanup_mono_ns = mono0;
        const removed_at = try retDriveUntilRemoved(&w, &clk, mono0, eligible_n, 200);
        // 80,000 skipped > 65,536 per-pass examine budget -> at least one 1 s
        // busy continuation, and far less than one 60 s interval.
        try testing.expect(removed_at >= 1 and removed_at <= 10);
        try testing.expectEqual(@as(u64, skipped_n), try testCountAudit(LmdbBackend, db));
    }
}

test "restart with stored cursor in the middle of the log starts at oldest present" {
    const W_old = RET_BASE_WALL - 10 * 86_400;
    var env: TestLmdb = undefined;
    try env.init(1 << 30);
    defer env.deinit();
    const db = &env.db;
    {
        var b = try db.writeBatch();
        _ = try audit_store.AuditStore(LmdbBackend).startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    var specs: [30_000]RetSeedRec = undefined;
    for (0..30_000) |i| {
        const seq: u64 = @intCast(i + 1);
        const t = if (i < 10) W_old else RET_BASE_WALL - 3_600;
        specs[i] = .{ .seq = seq, .wall_sec = t, .guard_sec = t };
    }
    try retSeedRecords(LmdbBackend, db, &specs, 30_001);
    try retSetPruneCursor(LmdbBackend, db, 15_000); // stored cursor in middle of log

    const mono0: u64 = 10 * std.time.ns_per_s;
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, mono0);
    var w: Writer(LmdbBackend) = undefined;
    try w.init(testing.allocator, db, testCredentialRing(), .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();
    // Startup clears in-memory sweep cursor to 0 for a fresh idle check.
    try testing.expectEqual(@as(u64, 0), w.audit_prune.cursor_seq);
    try retRunUntilRecordTxns(&w, 1, 20);
    try testing.expectEqual(@as(u64, 10), (try retLoadPrune(LmdbBackend, db)).removed_records);
    try testing.expectEqual(@as(u64, 29_990), try testCountAudit(LmdbBackend, db));
    try testing.expectEqual(@as(u64, 0), (try retLoadPrune(LmdbBackend, db)).cursor_seq);

    // Persisted cursor is also maintained for a pass stopped at its 16-txn budget.
    {
        var env2: TestLmdb = undefined;
        try env2.init(1 << 30);
        defer env2.deinit();
        const db2 = &env2.db;
        {
            var b = try db2.writeBatch();
            _ = try audit_store.AuditStore(LmdbBackend).startupIn(&b, RET_BASE_WALL, 0);
            try b.commit();
        }
        const n = 5_000;
        var sp: [n]RetSeedRec = undefined;
        for (&sp, 0..) |*s, i| s.* = .{ .seq = @intCast(i + 1), .wall_sec = W_old, .guard_sec = W_old };
        try retSeedRecords(LmdbBackend, db2, &sp, n + 1);
        var w2: Writer(LmdbBackend) = undefined;
        try w2.init(testing.allocator, db2, testCredentialRing(), .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w2.deinit();
        while (w2.stats_cleanup_txns.load(.monotonic) < 16) retRunStepAndSyncGuard(&w2, &clk);
        const mid_prune = try retLoadPrune(LmdbBackend, db2);
        try testing.expect(mid_prune.cursor_seq > 0);
        try testing.expect(w2.next_record_cleanup_mono_ns == w2.nowMonoNs() +
            audit_retention.BUSY_CHECK_INTERVAL_NS);
        _ = try retRunPassUntilIdle(&w2, &clk, 200);
        try testing.expectEqual(@as(u64, 5_000), (try retLoadPrune(LmdbBackend, db2)).removed_records);
    }
}

test "unclean guard regression step delays but never removes early" {
    const ret_sec: u64 = 86_400;
    // Test both normal ~60 s lag and worst-case bounded lag (24*60 = 1,440 s).
    for ([_]u64{ 60, audit_retention.MAX_UNCLEAN_GUARD_LAG_SEC }) |step| {
        const G_p: u64 = 1_000_000;
        var db = try MemoryBackend.open("", .{});
        defer db.close();
        {
            var b = try db.writeBatch();
            _ = try audit_store.AuditStore(MemoryBackend).startupIn(&b, G_p, 0);
            try b.commit();
        }
        var specs: [15]RetSeedRec = undefined;
        // Pre-crash records 1..5 have guard G_p + step; post-restart records
        // 6..10 have guard G_p (regression by exactly step at unclean boundary);
        // later records 11..15 have guard G_p + 2*step.
        for (0..15) |i| {
            const g = if (i < 5) G_p + step else if (i < 10) G_p else G_p + 2 * step;
            specs[i] = .{ .seq = @intCast(i + 1), .wall_sec = g, .guard_sec = g };
        }
        try retSeedRecords(MemoryBackend, &db, &specs, 16);

        var clk = RetentionClock{};
        clk.set(G_p, 0, 10 * std.time.ns_per_s);
        var w: Writer(MemoryBackend) = undefined;
        try w.init(testing.allocator, &db, testCredentialRing(), .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();

        const e_pre = G_p + step + ret_sec; // guard eligibility of seqs 1..5
        const e_post = G_p + ret_sec; // own guard eligibility of seqs 6..10

        // At e_pre - step/2 records 6..10 are already old by their own guard and
        // wall, but records 1..5 ahead of them are still guard-young: the sweep
        // stops at seq 1 so 6..10 are delayed, never removed early.
        w.audit_guard_sec = e_pre - step / 2;
        w.audit_guard_nsec = 0;
        w.runOneCleanupStep(w.nowMonoNs());
        try testing.expectEqual(@as(u64, 0), w.audit_prune.removed_records);
        for (6..11) |s| try testing.expect(try retHasSeq(MemoryBackend, &db, s));

        // Once guard reaches e_pre, records 1..10 are all eligible and removed;
        // records 6..10 waited e1 - e_post = step seconds past own eligibility.
        w.audit_guard_sec = e_pre;
        w.runOneCleanupStep(w.nowMonoNs());
        try testing.expectEqual(@as(u64, 10), w.audit_prune.removed_records);
        try testing.expectEqual(e_pre - e_post, step);
        for (1..11) |s| try testing.expect(!(try retHasSeq(MemoryBackend, &db, s)));
        // Records 11..15 become eligible only at e_pre + step -> not removed yet.
        for (11..16) |s| try testing.expect(try retHasSeq(MemoryBackend, &db, s));
    }
}

fn retSubmitOneSync(h: *Harness(MemoryBackend), fields: Fields) !void {
    try h.submit(0, fields);
    const w = &h.w;
    w.mutex.lock();
    const n = w.drainQueueLocked();
    w.mutex.unlock();
    try testing.expectEqual(@as(usize, 1), n);
    w.processTaken(w.taken[0..n]);
    var one: [1]Result = undefined;
    try h.collect(&one);
    try testing.expect(one[0] == .ok);
}

test "steady trickle becomes eligible one after another over a simulated day" {
    // Simulated day at 15 s resolution: one new write every minute, writer
    // maintenance timer checked on its real deadlines. Every record removed is
    // checked against its exact stored eligibility threshold (max(wall,guard)+ret)
    // so removal never happens early and happens at most 60 guard seconds after
    // eligibility for this tiny trickle.
    const day_sec: u64 = 86_400;
    const step_sec: u64 = 15;
    const write_steps: usize = day_sec / step_sec; // writes during day 1 only
    // Run two days plus one 60 s check interval so records eligible on the
    // exact last boundary also meet their next check inside the loop.
    const steps_n: usize = 2 * write_steps + 4;
    var elig_at_seq: [2_000]u64 = undefined; // index 0 unused; up to 1,440 records
    const mono0: u64 = 10 * std.time.ns_per_s;

    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, mono0);
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();
    const w = &h.w;
    var written_seqs: u64 = 0;
    var removed_so_far: u64 = 0;
    var max_lateness_sec: u64 = 0;

    for (1..steps_n + 1) |s| {
        const elapsed_ns = s * step_sec * std.time.ns_per_s;
        const now_mono = mono0 + elapsed_ns;
        const wall_now = RET_BASE_WALL + s * step_sec;
        clk.set(wall_now, 0, now_mono);
        _ = w.advanceGuard(wall_now, 0);

        // During day 1, every 4 steps (60 simulated seconds) submit one edge add.
        if (s <= write_steps and s % 4 == 0) {
            var to_buf: [32]u8 = undefined;
            const to = try std.fmt.bufPrint(&to_buf, "trickle-{d}", .{s});
            try retSubmitOneSync(&h, .{ .add_edge = .{
                .from = "trickle-src",
                .edge_type = "t",
                .to = to,
            } });
            written_seqs += 1;
            const seq = (try testReadAuditState(MemoryBackend, &db)).next_seq - 1;
            try testing.expectEqual(written_seqs, seq);
            // Read exact stored guard/wall of the record to compute fixed threshold.
            const raw = (try testReadAuditValue(MemoryBackend, &db, seq, 0)).?;
            defer testing.allocator.free(raw);
            const d = try audit_store.decodeRecord(raw);
            const max_tw = @max(d.wall_sec, d.guard_sec);
            elig_at_seq[seq] = max_tw + day_sec;
        }

        // Run due maintenance on writer deadlines at current fake clock.
        var turns: usize = 0;
        while (w.maintenanceDueNowLocked()) {
            try testing.expect(turns < 64);
            w.runDueMaintenanceStep();
            turns += 1;
        }

        const stored = try retLoadPrune(MemoryBackend, &db);
        if (stored.removed_records > removed_so_far) {
            const g_rem = stored.guard_sec; // cleanup txn persisted current guard
            for ((removed_so_far + 1)..(stored.removed_records + 1)) |seq| {
                const elig_t = elig_at_seq[seq];
                try testing.expect(g_rem >= elig_t); // never early
                const late = g_rem - elig_t;
                try testing.expect(late <= 60); // within one 60 s check interval
                max_lateness_sec = @max(max_lateness_sec, late);
            }
            removed_so_far = stored.removed_records;
        }
    }
    try testing.expect(written_seqs >= 1_400);
    try testing.expectEqual(written_seqs, removed_so_far);
    try testing.expect(max_lateness_sec <= 60);
}

test "forever retention runs no record sweep while due filter rebuilds still run" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    {
        var b = try db.writeBatch();
        _ = try audit_store.AuditStore(MemoryBackend).startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    const W_old = RET_BASE_WALL - 10 * 86_400;
    var specs: [4_100]RetSeedRec = undefined;
    for (&specs, 0..) |*s, i| s.* = .{ .seq = @intCast(i + 1), .wall_sec = W_old, .guard_sec = W_old };
    try retSeedRecords(MemoryBackend, &db, &specs, 4_101);
    // Mark closed block 0 dirty and due for rebuild.
    {
        var batch = try db.writeBatch();
        var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, 0);
        var bs = audit_store.decodeBlockState((try batch.get(audit_store.NS_AUDIT_META, skey)).?) catch
            return error.TestUnexpectedResult;
        bs.dirty = true;
        bs.last_rebuild_sec = RET_BASE_WALL - 25 * 3_600;
        var bb: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
        try batch.put(audit_store.NS_AUDIT_META, skey, try audit_store.encodeBlockState(&bb, &bs));
        try batch.commit();
    }

    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var w: Writer(MemoryBackend) = undefined;
    try w.init(testing.allocator, &db, testCredentialRing(), .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();

    // Due dirty block rebuild runs in bounded chunks until scan pass idle.
    _ = try retRunBlockUntilOwnIdle(&w, 20);
    try testing.expectEqual(@as(u64, 1), w.stats_filter_rebuilds.load(.monotonic));
    try testing.expectEqual(@as(u64, 0), w.stats_cleanup_scans.load(.monotonic));
    w.runOneCleanupStep(w.nowMonoNs()); // record maintenance step under forever
    try testing.expectEqual(@as(u64, 0), w.stats_cleanup_scans.load(.monotonic));
    try testing.expectEqual(@as(u64, 0), w.stats_cleanup_txns.load(.monotonic));
    try testing.expectEqual(@as(u64, 0), w.audit_prune.removed_records);
    try testing.expectEqual(@as(u64, 4_100), try testCountAudit(MemoryBackend, &db));
    try testing.expectEqual(w.nowMonoNs() + audit_retention.IDLE_CHECK_INTERVAL_NS, w.next_block_scan_mono_ns);
    try testing.expectEqual(std.math.maxInt(u64), w.next_record_cleanup_mono_ns);
}

test "dirty block scan iterates existing block states and skips removed numbers for free" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    {
        var b = try db.writeBatch();
        _ = try audit_store.AuditStore(MemoryBackend).startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    // Only three records in closed block 50; blocks 0..49 have no states at all.
    const b50_first = audit_store.blockFirstSeq(50);
    try retPutRecordAt(MemoryBackend, &db, b50_first, 100, 100);
    try retPutRecordAt(MemoryBackend, &db, b50_first + 1, 120, 120);
    try retPutRecordAt(MemoryBackend, &db, b50_first + 2, 130, 130);
    {
        var batch = try db.writeBatch();
        var st = (try audit_store.AuditStore(MemoryBackend).loadStateIn(&batch)).?;
        st.next_seq = audit_store.blockFirstSeq(51); // closes block 50
        var sb: [audit_store.MAX_STATE_BYTES]u8 = undefined;
        try batch.put(audit_store.NS_AUDIT_META, audit_store.KEY_STATE, try audit_store.encodeState(&sb, &st));
        var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, 50);
        const bs = audit_store.BlockState{
            .min_wall_sec = 100,
            .max_wall_sec = 130,
            .last_rebuild_sec = RET_BASE_WALL - 25 * 3_600, // due
            .dirty = true,
        };
        var bb: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
        try batch.put(audit_store.NS_AUDIT_META, skey, try audit_store.encodeBlockState(&bb, &bs));
        try batch.commit();
    }

    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var w: Writer(MemoryBackend) = undefined;
    try w.init(testing.allocator, &db, testCredentialRing(), .{
        .retention_days = null, // isolate dirty selection from record sweep
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();
    const scan_res = w.selectDueDirtyBlock();
    try testing.expectEqual(@as(u64, 50), scan_res.due_block.?);
    try testing.expect(!scan_res.complete);
    try testing.expectEqual(@as(u64, 51), w.dirty_scan_block);
}

test "malformed block state logs and counts failure while record cleanup still runs" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    {
        var b = try db.writeBatch();
        _ = try audit_store.AuditStore(MemoryBackend).startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    const W_old = RET_BASE_WALL - 10 * 86_400;
    // Aged records in open block 1 (seqs 4097..4106); malformed 0x11 state on
    // empty closed block 0. Guard of records all W_old (non-decreasing).
    var specs: [10]RetSeedRec = undefined;
    for (&specs, 0..) |*s, i| {
        const seq = audit_store.blockFirstSeq(1) + @as(u64, @intCast(i));
        s.* = .{ .seq = seq, .wall_sec = W_old, .guard_sec = W_old };
    }
    try retSeedRecords(MemoryBackend, &db, &specs, 4_107);
    {
        var batch = try db.writeBatch();
        var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, 0);
        try batch.put(audit_store.NS_AUDIT_META, skey, "corrupt-block-state-cbor");
        try batch.commit();
    }

    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var w: Writer(MemoryBackend) = undefined;
    try w.init(testing.allocator, &db, testCredentialRing(), .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();

    try testing.expectEqual(@as(u64, 0), w.stats_cleanup_failures.load(.monotonic));
    _ = try retRunBothUntilOwnIdle(&w, &clk, 50);
    // Undecodable state counted once for the whole check while record cleanup
    // ran in the same check and removed all 10 aged records.
    try testing.expectEqual(@as(u64, 1), w.stats_cleanup_failures.load(.monotonic));
    try testing.expectEqual(@as(u64, 10), w.audit_prune.removed_records);
    try testing.expectEqual(@as(u64, 0), try testCountAudit(MemoryBackend, &db));
}

test "due dirty block is found independent of the number of closed blocks" {
    // One due dirty block sits behind many clean closed blocks. The clock
    // always jumps to the writer's own next deadline.
    for ([_]u64{ 100, 1_000, 5_000, 20_000 }) |blocks| {
        var db = try MemoryBackend.open("", .{});
        defer db.close();
        const Store = audit_store.AuditStore(MemoryBackend);
        {
            var b = try db.writeBatch();
            _ = try Store.startupIn(&b, RET_BASE_WALL, 0);
            try b.commit();
        }
        const first = audit_store.blockFirstSeq(blocks - 1);
        try retPutRecordAt(MemoryBackend, &db, first, RET_BASE_WALL, RET_BASE_WALL);
        {
            var batch = try db.writeBatch();
            var st = (try Store.loadStateIn(&batch)).?;
            st.next_seq = audit_store.blockFirstSeq(blocks);
            var sb: [audit_store.MAX_STATE_BYTES]u8 = undefined;
            const state_raw = try audit_store.encodeState(&sb, &st);
            try batch.put(audit_store.NS_AUDIT_META, audit_store.KEY_STATE, state_raw);
            var block: u64 = 0;
            while (block < blocks) : (block += 1) {
                var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
                const prefix = audit_store.BLOCK_STATE_PREFIX;
                const skey = audit_store.blockKey(&skb, prefix, block);
                const bs = audit_store.BlockState{
                    .min_wall_sec = RET_BASE_WALL,
                    .max_wall_sec = RET_BASE_WALL,
                    .last_rebuild_sec = RET_BASE_WALL - 25 * 3_600,
                    .dirty = block == blocks - 1,
                };
                var bb: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
                const raw = try audit_store.encodeBlockState(&bb, &bs);
                try batch.put(audit_store.NS_AUDIT_META, skey, raw);
            }
            try batch.commit();
        }

        const mono0: u64 = 10 * std.time.ns_per_s;
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, mono0);
        var w: Writer(MemoryBackend) = undefined;
        try w.init(testing.allocator, &db, testCredentialRing(), .{
            .retention_days = 365,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();
        w.next_cleanup_mono_ns = mono0;

        var steps: usize = 0;
        while (true) : (steps += 1) {
            try testing.expect(steps < 2_000);
            const at = w.next_cleanup_mono_ns;
            clk.set(RET_BASE_WALL + (at - mono0) / std.time.ns_per_s, 0, at);
            retRunStepAndSyncGuard(&w, &clk);
            var txn = try db.readTxn();
            defer txn.abort();
            var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, blocks - 1);
            const raw = (try txn.get(audit_store.NS_AUDIT_META, skey)).?;
            if (!(try audit_store.decodeBlockState(raw)).dirty) break;
        }
        const late = (clk.mono_ns.load(.monotonic) - mono0) / std.time.ns_per_s;
        try testing.expect(late <= 60);
    }
}

test "bad block states in the middle never stop or restart scan and due blocks behind rebuild once per check" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = audit_store.AuditStore(MemoryBackend);
    {
        var b = try db.writeBatch();
        _ = try Store.startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }

    // 1,200 clean block states with two due dirty blocks behind malformed
    // entries: undecodable state at block 300, a short bad-length key between
    // keys and a long bad-length key right after block 700's valid key.
    const blocks: u64 = 1_200;
    try retPutRecordAt(MemoryBackend, &db, audit_store.blockFirstSeq(blocks - 2), RET_BASE_WALL, RET_BASE_WALL);
    try retPutRecordAt(MemoryBackend, &db, audit_store.blockFirstSeq(blocks - 1), RET_BASE_WALL, RET_BASE_WALL);
    {
        var batch = try db.writeBatch();
        var st = (try Store.loadStateIn(&batch)).?;
        st.next_seq = audit_store.blockFirstSeq(blocks);
        var sb: [audit_store.MAX_STATE_BYTES]u8 = undefined;
        try batch.put(audit_store.NS_AUDIT_META, audit_store.KEY_STATE, try audit_store.encodeState(&sb, &st));
        var block: u64 = 0;
        while (block < blocks) : (block += 1) {
            var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, block);
            const is_due = block == blocks - 2 or block == blocks - 1;
            const bs = audit_store.BlockState{
                .min_wall_sec = RET_BASE_WALL,
                .max_wall_sec = RET_BASE_WALL,
                .last_rebuild_sec = if (is_due) RET_BASE_WALL - 25 * 3_600 else RET_BASE_WALL,
                .dirty = is_due,
            };
            var bb: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
            if (block == 300) {
                try batch.put(audit_store.NS_AUDIT_META, skey, "undecodable-block-state");
            } else {
                try batch.put(audit_store.NS_AUDIT_META, skey, try audit_store.encodeBlockState(&bb, &bs));
            }
        }
        // Two bad-length keys under prefix 0x11 (length 3 and length 11).
        try batch.put(audit_store.NS_AUDIT_META, "\x11zz", "short-key-bad-len");
        var long_key: [11]u8 = undefined;
        var kb700: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        @memcpy(long_key[0..9], audit_store.blockKey(&kb700, audit_store.BLOCK_STATE_PREFIX, 700));
        long_key[9] = 'x';
        long_key[10] = 'x';
        try batch.put(audit_store.NS_AUDIT_META, &long_key, "long-key-bad-len-value");
        try batch.commit();
    }

    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var w: Writer(MemoryBackend) = undefined;
    try w.init(testing.allocator, &db, testCredentialRing(), .{
        .retention_days = 365, // records are guard-young: record sweep ends at once
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();

    const steps = try retRunBlockUntilOwnIdle(&w, 200);
    try testing.expect(steps < 50);
    // Three bad entries counted exactly once each for the whole check.
    try testing.expectEqual(@as(u64, 3), w.stats_cleanup_failures.load(.monotonic));
    try testing.expectEqual(@as(u64, 2), w.stats_filter_rebuilds.load(.monotonic));

    for ([_]u64{ blocks - 2, blocks - 1 }) |b| {
        var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, b);
        var txn = try db.readTxn();
        defer txn.abort();
        const raw = (try txn.get(audit_store.NS_AUDIT_META, skey)).?;
        const bs = try audit_store.decodeBlockState(raw);
        try testing.expect(!bs.dirty);
        try testing.expectEqual(RET_BASE_WALL, bs.last_rebuild_sec);
    }
}

test "due block behind 20,000 clean blocks is rebuilt while large record backlog still drains" {
    const W_old = RET_BASE_WALL - 10 * 86_400;
    var env: TestLmdb = undefined;
    try env.init(1 << 30);
    defer env.deinit();
    const db = &env.db;
    const Store = audit_store.AuditStore(LmdbBackend);
    {
        var b = try db.writeBatch();
        _ = try Store.startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    // Large aged record backlog (4,096 eligible records = one full 16-txn pass)
    // at front of log.
    const backlog_n: usize = 4_096;
    const specs = try testing.allocator.alloc(RetSeedRec, backlog_n);
    defer testing.allocator.free(specs);
    for (specs, 0..) |*s, i| {
        s.* = .{ .seq = @intCast(i + 1), .wall_sec = W_old, .guard_sec = W_old };
    }
    try retSeedRecords(LmdbBackend, db, specs, backlog_n + 1);

    // Fill clean non-due 0x11 states up to block 20,100 and put one due block
    // at block 20,100 holding a young remaining record.
    const due_block: u64 = 20_100;
    const young_wall = RET_BASE_WALL - 3_600; // newer guard than aged backlog
    try retPutRecordAt(LmdbBackend, db, audit_store.blockFirstSeq(due_block), young_wall, young_wall);
    {
        var batch = try db.writeBatch();
        var st = (try Store.loadStateIn(&batch)).?;
        st.next_seq = audit_store.blockFirstSeq(due_block + 1);
        var sb: [audit_store.MAX_STATE_BYTES]u8 = undefined;
        try batch.put(audit_store.NS_AUDIT_META, audit_store.KEY_STATE, try audit_store.encodeState(&sb, &st));
        var block: u64 = 0;
        while (block <= due_block) : (block += 1) {
            var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, block);
            const is_due = block == due_block;
            const bs = audit_store.BlockState{
                .min_wall_sec = if (is_due) young_wall else W_old,
                .max_wall_sec = if (is_due) young_wall else W_old,
                .last_rebuild_sec = if (is_due) RET_BASE_WALL - 25 * 3_600 else RET_BASE_WALL,
                .dirty = is_due,
            };
            var bb: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT_META, skey, try audit_store.encodeBlockState(&bb, &bs));
        }
        try batch.commit();
    }

    const mono0: u64 = 10 * std.time.ns_per_s;
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, mono0);
    var w: Writer(LmdbBackend) = undefined;
    try w.init(testing.allocator, db, testCredentialRing(), .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();
    w.next_cleanup_mono_ns = mono0;

    const dirty_steps_start = w.dirty_steps_completed;
    var record_progress_before_scan_done = false;
    var steps: usize = 0;
    while (true) : (steps += 1) {
        try testing.expect(steps < 2_000);
        const at = w.next_cleanup_mono_ns;
        try testing.expect(at >= mono0);
        clk.set(RET_BASE_WALL + (at - mono0) / std.time.ns_per_s, 0, at);
        retRunStepAndSyncGuard(&w, &clk);
        if (w.audit_prune.removed_records > 0 and w.block_idle_cycles == 0) {
            record_progress_before_scan_done = true;
        }
        const still_dirty = blk: {
            var txn = try db.readTxn();
            defer txn.abort();
            var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, due_block);
            const raw = (try txn.get(audit_store.NS_AUDIT_META, skey)).?;
            break :blk (try audit_store.decodeBlockState(raw)).dirty;
        };
        if (!still_dirty) break;
    }

    const late_s = (clk.mono_ns.load(.monotonic) - mono0) / std.time.ns_per_s;
    // Due block rebuilt within at most 60 s despite 20,000 clean states ahead
    // and an active record pass backlog behind/around them.
    try testing.expect(late_s <= 60);
    // Record half made progress while block scan was still running.
    try testing.expect(record_progress_before_scan_done);
    try testing.expect(w.dirty_steps_completed - dirty_steps_start < 500);

    // Whole check finishes cleanly and drains the eligible record backlog too.
    _ = try retRunPassUntilIdle(&w, &clk, 1_000);
    try testing.expectEqual(@as(u64, backlog_n), (try retLoadPrune(LmdbBackend, db)).removed_records);
    try testing.expectEqual(@as(u64, 0), w.audit_prune.cursor_seq);
}

fn countWitnessEdgesStored(comptime Backend: type, w: *Writer(Backend), froms: [3][]const u8) !u8 {
    var edges = edge_store_mod.EdgeStore(Backend).init(w.db);
    var n: u8 = 0;
    for (froms) |from| {
        if (try edges.hasEdge(testing.allocator, from, "member_of", "u:order-target")) n += 1;
    }
    return n;
}

const QueuedWriteGateState = struct {
    mutex: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    from_slices: [3][]const u8 = undefined,
    paused_once: bool = false,
    release: bool = false,
    timed_out: bool = false,
    checked_maint: bool = false,
    stored_count: u8 = 0,
    db_read_failed: bool = false,
};

fn queuedWritePreDrainHook(ctx: ?*anyopaque, w: *Writer(MemoryBackend), dirty_steps: u64) void {
    _ = w;
    const s: *QueuedWriteGateState = @ptrCast(@alignCast(ctx.?));
    s.mutex.lock();
    defer s.mutex.unlock();
    if (!s.paused_once and dirty_steps >= 3) {
        s.paused_once = true;
        s.cond.broadcast();
        const deadline = std.time.nanoTimestamp() + 30 * std.time.ns_per_s;
        while (!s.release and !s.timed_out) {
            const rem = deadline - std.time.nanoTimestamp();
            if (rem <= 0) {
                s.timed_out = true;
                break;
            }
            s.cond.timedWait(&s.mutex, @intCast(@min(rem, std.time.ns_per_s))) catch |err| {
                if (err == error.Timeout and std.time.nanoTimestamp() >= deadline) s.timed_out = true;
            };
        }
    }
}

fn queuedWriteOrderHook(ctx: ?*anyopaque, w: *Writer(MemoryBackend)) void {
    const s: *QueuedWriteGateState = @ptrCast(@alignCast(ctx.?));
    s.mutex.lock();
    const do_check = s.release and !s.checked_maint;
    s.mutex.unlock();
    if (!do_check) return;
    const cnt = countWitnessEdgesStored(MemoryBackend, w, s.from_slices) catch {
        s.db_read_failed = true;
        return;
    };
    s.mutex.lock();
    s.checked_maint = true;
    s.stored_count = cnt;
    s.mutex.unlock();
}

test "queued writes are served between dirty scan steps before next scan unit" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = audit_store.AuditStore(MemoryBackend);
    {
        var b = try db.writeBatch();
        _ = try Store.startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    // 8,000 clean block states (~32 dirty scan steps at 256 per step) and one
    // young record so the record sweep ends early and scan steps run to wrap.
    const blocks: u64 = 8_000;
    try retPutRecordAt(MemoryBackend, &db, audit_store.blockFirstSeq(blocks - 1), RET_BASE_WALL, RET_BASE_WALL);
    {
        var batch = try db.writeBatch();
        var st = (try Store.loadStateIn(&batch)).?;
        st.next_seq = audit_store.blockFirstSeq(blocks);
        var sb: [audit_store.MAX_STATE_BYTES]u8 = undefined;
        try batch.put(audit_store.NS_AUDIT_META, audit_store.KEY_STATE, try audit_store.encodeState(&sb, &st));
        var block: u64 = 0;
        while (block < blocks) : (block += 1) {
            var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, block);
            const bs = audit_store.BlockState{
                .min_wall_sec = RET_BASE_WALL,
                .max_wall_sec = RET_BASE_WALL,
                .last_rebuild_sec = RET_BASE_WALL,
                .dirty = false,
            };
            var bb: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT_META, skey, try audit_store.encodeBlockState(&bb, &bs));
        }
        try batch.commit();
    }

    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();

    var from_bufs: [3][32]u8 = undefined;
    var st: QueuedWriteGateState = .{};
    for (0..3) |i| st.from_slices[i] = std.fmt.bufPrint(&from_bufs[i], "u:qord-{d}", .{i}) catch unreachable;
    h.w.test_loop_pre_drain = queuedWritePreDrainHook;
    h.w.test_loop_pre_drain_ctx = &st;
    h.w.test_pre_maintenance = queuedWriteOrderHook;
    h.w.test_pre_maintenance_ctx = &st;

    try h.w.start();
    {
        st.mutex.lock();
        defer st.mutex.unlock();
        const deadline = std.time.nanoTimestamp() + 30 * std.time.ns_per_s;
        while (!st.paused_once and !st.timed_out) {
            const rem = deadline - std.time.nanoTimestamp();
            if (rem <= 0) {
                st.timed_out = true;
                break;
            }
            st.cond.timedWait(&st.mutex, @intCast(@min(rem, std.time.ns_per_s))) catch |err| {
                if (err == error.Timeout and std.time.nanoTimestamp() >= deadline) st.timed_out = true;
            };
        }
        try testing.expect(st.paused_once);
        try testing.expect(!st.timed_out);

        // Queue three writes while writer is paused before draining and before
        // any further maintenance unit; release writer afterwards.
        for (0..3) |i| {
            try h.submit(@intCast(i), .{ .add_edge = .{ .from = st.from_slices[i], .edge_type = "member_of", .to = "u:order-target" } });
        }
        st.release = true;
        st.cond.signal();
    }

    var results: [3]Result = undefined;
    try h.collect(&results);
    h.w.stop();

    // Order witness recorded inside the writer thread before the first
    // maintenance unit after release: all three writes must already be stored.
    for (results) |r| try testing.expect(r == .ok);
    try testing.expect(!st.db_read_failed);
    try testing.expect(st.checked_maint);
    try testing.expectEqual(@as(u8, 3), st.stored_count);
}

test "each schedule sets its own 60s idle timer at its own end without waiting for the other" {
    var env: TestLmdb = undefined;
    try env.init(1 << 30);
    defer env.deinit();
    const db = &env.db;
    const Store = audit_store.AuditStore(LmdbBackend);
    {
        var b = try db.writeBatch();
        _ = try Store.startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    // 600 clean block states (3 scan steps at 256 per step); nothing due.
    const blocks: u64 = 600;
    try retPutRecordAt(LmdbBackend, db, audit_store.blockFirstSeq(1), RET_BASE_WALL, RET_BASE_WALL);
    {
        var batch = try db.writeBatch();
        var st = (try Store.loadStateIn(&batch)).?;
        st.next_seq = audit_store.blockFirstSeq(blocks);
        var sb: [audit_store.MAX_STATE_BYTES]u8 = undefined;
        try batch.put(audit_store.NS_AUDIT_META, audit_store.KEY_STATE, try audit_store.encodeState(&sb, &st));
        var block: u64 = 0;
        while (block < blocks) : (block += 1) {
            var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, block);
            const bs = audit_store.BlockState{
                .min_wall_sec = RET_BASE_WALL,
                .max_wall_sec = RET_BASE_WALL,
                .last_rebuild_sec = RET_BASE_WALL,
                .dirty = false,
            };
            var bb: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT_META, skey, try audit_store.encodeBlockState(&bb, &bs));
        }
        try batch.commit();
    }

    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var w: Writer(LmdbBackend) = undefined;
    try w.init(testing.allocator, db, testCredentialRing(), .{
        .retention_days = 365,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();
    const now = w.nowMonoNs();

    // Record sweep ends first and gets its own 60 s timer while block scan
    // still has work; next_cleanup_mono_ns is the earlier block due time.
    _ = try retRunRecordUntilOwnIdle(&w, 10);
    try testing.expectEqual(@as(u64, 1), w.record_idle_cycles);
    try testing.expectEqual(@as(u64, 0), w.block_idle_cycles);
    try testing.expectEqual(now + audit_retention.IDLE_CHECK_INTERVAL_NS, w.next_record_cleanup_mono_ns);
    try testing.expectEqual(now, w.next_block_scan_mono_ns);
    try testing.expectEqual(now, w.next_cleanup_mono_ns);

    // While record half waits on its 60 s timer, it never runs again even as
    // block scan finishes on subsequent loop turns at the same clock time.
    const record_scans = w.stats_cleanup_scans.load(.monotonic);
    _ = try retRunBlockUntilOwnIdle(&w, 10);
    try testing.expectEqual(record_scans, w.stats_cleanup_scans.load(.monotonic));
    try testing.expectEqual(@as(u64, 1), w.block_idle_cycles);
    try testing.expectEqual(now + audit_retention.IDLE_CHECK_INTERVAL_NS, w.next_block_scan_mono_ns);
    try testing.expectEqual(now + audit_retention.IDLE_CHECK_INTERVAL_NS, w.next_cleanup_mono_ns);

    // Reverse case: block scan finishes quickly and stays on its 60 s timer
    // while a long record backlog continues past several 1 s record pauses.
    var env2: TestLmdb = undefined;
    try env2.init(1 << 30);
    defer env2.deinit();
    const db2 = &env2.db;
    {
        var b = try db2.writeBatch();
        _ = try Store.startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    const aged: usize = 4_096; // 16 record txns -> 1 s pause, more than one pass
    const specs = try testing.allocator.alloc(RetSeedRec, aged + 1);
    defer testing.allocator.free(specs);
    for (specs[0..aged], 0..) |*s, i| s.* = .{ .seq = @intCast(i + 1), .wall_sec = retOldBaseWall(), .guard_sec = retOldBaseWall() };
    specs[aged] = .{ .seq = @intCast(aged + 1), .wall_sec = RET_BASE_WALL, .guard_sec = RET_BASE_WALL };
    try retSeedRecords(LmdbBackend, db2, specs, @intCast(aged + 2));
    var clk2 = RetentionClock{};
    clk2.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var w2: Writer(LmdbBackend) = undefined;
    try w2.init(testing.allocator, db2, testCredentialRing(), .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk2,
    });
    defer w2.deinit();
    const b0_cycles = w2.block_idle_cycles;
    _ = try retRunBlockUntilOwnIdle(&w2, 20);
    const steps_at_block_idle = w2.dirty_steps_completed;
    // Advance simulated time by 5 s (well under block's 60 s timer) with record
    // work still running: block scan steps must not advance at all.
    const target_mono = clk2.mono_ns.load(.monotonic) + 5 * std.time.ns_per_s;
    while (clk2.mono_ns.load(.monotonic) < target_mono and w2.record_idle_cycles == 0) {
        retStepAtNextDeadline(&w2, &clk2);
    }
    try testing.expect(w2.block_idle_cycles > b0_cycles);
    try testing.expectEqual(steps_at_block_idle, w2.dirty_steps_completed);

    // `forever` runs only block scan schedule: rebuilds due block, sets its own
    // 60 s timer and never schedules record cleanup.
    {
        var batch = try db.writeBatch();
        var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, blocks - 1);
        const bs = audit_store.BlockState{
            .min_wall_sec = RET_BASE_WALL,
            .max_wall_sec = RET_BASE_WALL,
            .last_rebuild_sec = RET_BASE_WALL - 25 * 3_600,
            .dirty = true,
        };
        var bb: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
        try batch.put(audit_store.NS_AUDIT_META, skey, try audit_store.encodeBlockState(&bb, &bs));
        try batch.commit();
    }
    var w_for: Writer(LmdbBackend) = undefined;
    try w_for.init(testing.allocator, db, testCredentialRing(), .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w_for.deinit();
    const n_before = try retRunBlockUntilOwnIdle(&w_for, 20);
    try testing.expect(n_before >= 1);
    try testing.expectEqual(@as(u64, 1), w_for.stats_filter_rebuilds.load(.monotonic));
    try testing.expectEqual(@as(u64, 0), w_for.stats_cleanup_scans.load(.monotonic));
    try testing.expectEqual(std.math.maxInt(u64), w_for.next_record_cleanup_mono_ns);
}

fn retOldBaseWall() u64 {
    return RET_BASE_WALL - 10 * 86_400;
}

const PassSummaryCapture = struct {
    count: usize = 0,
    first_recorded: bool = false,
    last_removed: u64 = 0,
    last_bytes: u64 = 0,
    last_txns: u16 = 0,
    line_buf: [512]u8 = undefined,
    line_len: usize = 0,

    fn hook(ctx: ?*anyopaque, w: *Writer(MemoryBackend), line: []const u8) void {
        const s: *PassSummaryCapture = @ptrCast(@alignCast(ctx.?));
        s.count += 1;
        if (s.first_recorded) return;
        s.first_recorded = true;
        s.last_removed = w.pass_removed_records;
        s.last_bytes = w.pass_removed_bytes;
        s.last_txns = w.cleanup_pass_txns;
        const n = @min(line.len, s.line_buf.len);
        @memcpy(s.line_buf[0..n], line[0..n]);
        s.line_len = n;
    }

    fn text(self: *const PassSummaryCapture) []const u8 {
        return self.line_buf[0..self.line_len];
    }
};

const PassSummaryCaptureLmdb = struct {
    count: usize = 0,
    first_recorded: bool = false,
    last_removed: u64 = 0,
    last_bytes: u64 = 0,
    last_txns: u16 = 0,
    line_buf: [512]u8 = undefined,
    line_len: usize = 0,

    fn hook(ctx: ?*anyopaque, w: *Writer(LmdbBackend), line: []const u8) void {
        const s: *PassSummaryCaptureLmdb = @ptrCast(@alignCast(ctx.?));
        s.count += 1;
        if (s.first_recorded) return;
        s.first_recorded = true;
        s.last_removed = w.pass_removed_records;
        s.last_bytes = w.pass_removed_bytes;
        s.last_txns = w.cleanup_pass_txns;
        const n = @min(line.len, s.line_buf.len);
        @memcpy(s.line_buf[0..n], line[0..n]);
        s.line_len = n;
    }

    fn text(self: *const PassSummaryCaptureLmdb) []const u8 {
        return self.line_buf[0..self.line_len];
    }
};

test "rebuilds never reset or log open record pass totals on lmdb" {
    const W_old = RET_BASE_WALL - 10 * 86_400;

    // Rebuilds never reset or log record pass totals; record summary logs
    // at record sweep end with all record removals accumulated.
    {
        var env: TestLmdb = undefined;
        try env.init(1 << 30);
        defer env.deinit();
        const db = &env.db;
        const Store = audit_store.AuditStore(LmdbBackend);
        {
            var b = try db.writeBatch();
            _ = try Store.startupIn(&b, RET_BASE_WALL, 0);
            try b.commit();
        }
        const aged_n: usize = 10_000;
        const specs = try testing.allocator.alloc(RetSeedRec, aged_n + 16);
        defer testing.allocator.free(specs);
        for (specs[0..aged_n], 0..) |*s, i| {
            s.* = .{ .seq = @intCast(i + 1), .wall_sec = W_old, .guard_sec = W_old };
        }
        for (0..16) |j| {
            const seq = audit_store.blockFirstSeq(10 + @as(u64, @intCast(j)));
            specs[aged_n + j] = .{ .seq = seq, .wall_sec = RET_BASE_WALL, .guard_sec = RET_BASE_WALL };
        }
        try retSeedRecords(LmdbBackend, db, specs, audit_store.blockFirstSeq(26));
        {
            var batch = try db.writeBatch();
            for (0..16) |j| {
                const blk = 10 + @as(u64, @intCast(j));
                var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
                const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, blk);
                var bs = try audit_store.decodeBlockState((try batch.get(audit_store.NS_AUDIT_META, skey)).?);
                bs.dirty = true;
                bs.last_rebuild_sec = RET_BASE_WALL - 25 * 3_600;
                var bb: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
                try batch.put(audit_store.NS_AUDIT_META, skey, try audit_store.encodeBlockState(&bb, &bs));
            }
            try batch.commit();
        }

        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var w: Writer(LmdbBackend) = undefined;
        try w.init(testing.allocator, db, testCredentialRing(), .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();
        var cap: PassSummaryCaptureLmdb = .{};
        w.test_pass_summary = PassSummaryCaptureLmdb.hook;
        w.test_pass_summary_ctx = &cap;

        // One record batch removes 256 and leaves record pass open.
        w.next_record_turn = true;
        try retRunUntilRecordTxns(&w, 1, 20);
        try testing.expectEqual(@as(u64, 256), w.pass_removed_records);
        try testing.expectEqual(@as(usize, 0), cap.count);

        // Run 16 block rebuild attempts (own budget) and verify record totals
        // are untouched and unlogged by rebuilds, and block half paused 1 s.
        var rsteps: usize = 0;
        while (w.stats_filter_rebuilds.load(.monotonic) < 16) : (rsteps += 1) {
            try testing.expect(rsteps < 40);
            // Force block half turns directly to isolate its budget behavior.
            w.runDirtyStep(w.nowMonoNs());
        }
        try testing.expectEqual(@as(u16, 0), w.rebuild_pass_txns); // reset after pause set
        try testing.expectEqual(@as(u64, 256), w.pass_removed_records);
        try testing.expectEqual(@as(u16, 1), w.cleanup_pass_txns);
        try testing.expectEqual(@as(usize, 0), cap.count);
        try testing.expectEqual(w.nowMonoNs() + audit_retention.BUSY_CHECK_INTERVAL_NS, w.next_block_scan_mono_ns);
        try testing.expectEqual(w.nowMonoNs(), w.next_record_cleanup_mono_ns);

        // Complete the record sweep: record summary emitted before its reset.
        _ = try retRunRecordUntilIdleAdvancing(&w, &clk, 1_000);
        try testing.expect(cap.count >= 1);
        try testing.expectEqual(@as(u64, aged_n), (try retLoadPrune(LmdbBackend, db)).removed_records);
        try testing.expectEqual(@as(u64, 0), w.pass_removed_records);
        try testing.expect(std.mem.indexOf(u8, cap.text(), "removed=") != null);
    }
}

test "record pass summary totals belong only to record half and log before its resets" {
    const W_old = RET_BASE_WALL - 10 * 86_400;

    // 2. Cleanup transaction fails after an earlier one removed 256 records.
    {
        var db = try MemoryBackend.open("", .{});
        defer db.close();
        const Store = audit_store.AuditStore(MemoryBackend);
        {
            var b = try db.writeBatch();
            _ = try Store.startupIn(&b, RET_BASE_WALL, 0);
            try b.commit();
        }
        var specs: [400]RetSeedRec = undefined;
        for (&specs, 0..) |*s, i| {
            s.* = .{ .seq = @intCast(i + 1), .wall_sec = W_old, .guard_sec = W_old };
        }
        try retSeedRecords(MemoryBackend, &db, &specs, 4_097);

        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var w: Writer(MemoryBackend) = undefined;
        try w.init(testing.allocator, &db, testCredentialRing(), .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();
        var cap: PassSummaryCapture = .{};
        w.test_pass_summary = PassSummaryCapture.hook;
        w.test_pass_summary_ctx = &cap;
        w.next_record_turn = true;

        // Remove first batch (256 records), then fail the next commit.
        try retRunUntilRecordTxns(&w, 1, 20);
        try testing.expectEqual(@as(u64, 256), w.pass_removed_records);
        try testing.expectEqual(@as(usize, 0), cap.count); // pass still open
        db.fail_commit.store(1, .monotonic);

        var fsteps: usize = 0;
        while (w.stats_cleanup_failures.load(.monotonic) == 0) : (fsteps += 1) {
            try testing.expect(fsteps < 20);
            w.runOneCleanupStep(w.nowMonoNs());
        }
        try testing.expectEqual(@as(usize, 1), cap.count);
        try testing.expectEqual(@as(u64, 256), cap.last_removed);
        try testing.expectEqual(@as(u16, 1), cap.last_txns);
        try testing.expect(std.mem.indexOf(u8, cap.text(), "removed=256") != null);
        try testing.expectEqual(@as(u16, 0), w.cleanup_pass_txns);
        try testing.expectEqual(@as(u64, 0), w.pass_removed_records);
        try testing.expectEqual(@as(u64, 256), (try retLoadPrune(MemoryBackend, &db)).removed_records);
        try testing.expectEqual(@as(u64, 144), try testCountAudit(MemoryBackend, &db));
    }

    // 3. Filter rebuild transaction fails after an earlier cleanup succeeded.
    {
        var db = try MemoryBackend.open("", .{});
        defer db.close();
        const Store = audit_store.AuditStore(MemoryBackend);
        {
            var b = try db.writeBatch();
            _ = try Store.startupIn(&b, RET_BASE_WALL, 0);
            try b.commit();
        }
        // 400 aged records keep the pass open after the first 256 batch, plus
        // one due dirty block at block 10 whose rebuild will fail.
        var aged: [400]RetSeedRec = undefined;
        for (&aged, 0..) |*s, i| {
            s.* = .{ .seq = @intCast(i + 1), .wall_sec = W_old, .guard_sec = W_old };
        }
        try retSeedRecords(MemoryBackend, &db, &aged, 4_097);
        const due_seq = audit_store.blockFirstSeq(10);
        try retPutRecordAt(MemoryBackend, &db, due_seq, RET_BASE_WALL, RET_BASE_WALL);
        {
            var batch = try db.writeBatch();
            var st = (try Store.loadStateIn(&batch)).?;
            st.next_seq = audit_store.blockFirstSeq(11);
            var sb: [audit_store.MAX_STATE_BYTES]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT_META, audit_store.KEY_STATE, try audit_store.encodeState(&sb, &st));
            var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, 10);
            var bs = audit_store.BlockState{
                .min_wall_sec = RET_BASE_WALL,
                .max_wall_sec = RET_BASE_WALL,
                .last_rebuild_sec = RET_BASE_WALL - 25 * 3_600,
                .dirty = true,
            };
            var bb: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT_META, skey, try audit_store.encodeBlockState(&bb, &bs));
            try batch.commit();
        }

        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var w: Writer(MemoryBackend) = undefined;
        try w.init(testing.allocator, &db, testCredentialRing(), .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();
        var cap: PassSummaryCapture = .{};
        w.test_pass_summary = PassSummaryCapture.hook;
        w.test_pass_summary_ctx = &cap;
        w.next_record_turn = true;

        try retRunUntilRecordTxns(&w, 1, 20);
        try testing.expectEqual(@as(u64, 256), w.pass_removed_records);
        w.next_record_turn = false; // run the dirty rebuild on the next due turn
        db.fail_commit.store(1, .monotonic);

        // Rebuild failure must not log or reset record pass totals.
        w.runDirtyStep(w.nowMonoNs());
        try testing.expectEqual(@as(u64, 1), w.stats_cleanup_failures.load(.monotonic));
        try testing.expectEqual(@as(usize, 0), cap.count);
        try testing.expectEqual(@as(u64, 256), w.pass_removed_records);
    }
}

const RebuildWarnCapture = struct {
    lines: usize = 0,
    failures_sum: u64 = 0,
    attempts_sum: u64 = 0,
    next_block: u64 = 0,
    all_values_ok: bool = true,

    fn hook(ctx: ?*anyopaque, line: []const u8, attempts: u64, failures: u32) void {
        const s: *RebuildWarnCapture = @ptrCast(@alignCast(ctx.?));
        s.lines += 1;
        s.failures_sum += failures;
        s.attempts_sum += attempts;
        const expected_last = s.next_block + attempts - 1;
        s.next_block += attempts;
        var tok_buf: [96]u8 = undefined;
        const tok = std.fmt.bufPrint(&tok_buf, "last_block={d} last_error=CommitFailed", .{expected_last}) catch {
            s.all_values_ok = false;
            return;
        };
        std.debug.assert(attempts <= audit_retention.CLEANUP_TXNS_PER_PASS_MAX);
        std.debug.assert(failures <= attempts);
        if (attempts == 0 or failures == 0 or failures > attempts or
            std.mem.indexOf(u8, line, "last_block=") == null or
            std.mem.indexOf(u8, line, "last_error=") == null or
            std.mem.indexOf(u8, line, tok) == null)
        {
            s.all_values_ok = false;
        }
    }
};

test "rebuild failure warnings are rate limited per 16 attempts while counter counts all" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = audit_store.AuditStore(MemoryBackend);
    {
        var b = try db.writeBatch();
        _ = try Store.startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    const blocks: u64 = 200;
    for (0..blocks) |block| {
        const seq = audit_store.blockFirstSeq(block);
        try retPutRecordAt(MemoryBackend, &db, seq, RET_BASE_WALL, RET_BASE_WALL);
    }
    {
        var batch = try db.writeBatch();
        for (0..blocks) |block| {
            const last = RET_BASE_WALL - 25 * 3_600;
            var kb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const key = audit_store.blockKey(&kb, audit_store.BLOCK_STATE_PREFIX, block);
            const bs = audit_store.BlockState{
                .min_wall_sec = RET_BASE_WALL,
                .max_wall_sec = RET_BASE_WALL,
                .last_rebuild_sec = last,
                .dirty = true,
            };
            var bb: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT_META, key, try audit_store.encodeBlockState(&bb, &bs));
        }
        try batch.commit();
    }
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var w: Writer(MemoryBackend) = undefined;
    try w.init(testing.allocator, &db, testCredentialRing(), .{
        .retention_days = 365,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();
    var cap: RebuildWarnCapture = .{};
    w.test_rebuild_warn = RebuildWarnCapture.hook;
    w.test_rebuild_warn_ctx = &cap;
    db.fail_commit.store(100_000, .monotonic);
    const f0 = w.stats_cleanup_failures.load(.monotonic);
    const b0 = w.block_idle_cycles;

    var steps: usize = 0;
    while (w.block_idle_cycles == b0) : (steps += 1) {
        try testing.expect(steps < 2_000);
        retStepAtNextDeadline(&w, &clk);
    }
    const fails = w.stats_cleanup_failures.load(.monotonic) - f0;
    // All 200 failing blocks visited (scan continued behind failures to wrap).
    try testing.expectEqual(@as(u64, blocks), fails);
    // Every failure reported in at most ceil(200/16) summary lines, each with
    // the block number and error name of the last failure in its window.
    try testing.expectEqual(fails, cap.failures_sum);
    try testing.expectEqual(@as(u64, blocks), cap.attempts_sum);
    try testing.expectEqual(@as(u64, blocks), cap.next_block);
    try testing.expect(cap.all_values_ok);
    try testing.expect(cap.lines <= (fails + 15) / 16);
}

/// Writes one closed-block state for the maintenance pacing tests.
fn pacingPutBlockState(
    comptime Backend: type,
    batch: anytype,
    block: u64,
    last_rebuild_sec: u64,
    dirty: bool,
) !void {
    _ = Backend;
    var key_buf: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
    const key = audit_store.blockKey(&key_buf, audit_store.BLOCK_STATE_PREFIX, block);
    const state = audit_store.BlockState{
        .min_wall_sec = RET_BASE_WALL,
        .max_wall_sec = RET_BASE_WALL,
        .last_rebuild_sec = last_rebuild_sec,
        .dirty = dirty,
    };
    var raw_buf: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
    const raw = try audit_store.encodeBlockState(&raw_buf, &state);
    try batch.put(audit_store.NS_AUDIT_META, key, raw);
}

fn pacingBlockDirty(comptime Backend: type, db: *Backend, block: u64) !bool {
    var txn = try db.readTxn();
    defer txn.abort();
    var key_buf: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
    const key = audit_store.blockKey(&key_buf, audit_store.BLOCK_STATE_PREFIX, block);
    const raw = (try txn.get(audit_store.NS_AUDIT_META, key)) orelse return false;
    return (try audit_store.decodeBlockState(raw)).dirty;
}

test "pacing: record cleanup keeps its 1 s pause while a block scan is pending" {
    // The clock always jumps to the writer's own next deadline, so all work
    // done at one clock value ran without a pause.
    var env: TestLmdb = undefined;
    try env.init(1 << 30);
    defer env.deinit();
    const db = &env.db;
    const Store = audit_store.AuditStore(LmdbBackend);
    {
        var b = try db.writeBatch();
        _ = try Store.startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    const old = RET_BASE_WALL - 10 * 86_400;
    const records: usize = 40 * 256;
    const specs = try testing.allocator.alloc(RetSeedRec, records);
    defer testing.allocator.free(specs);
    for (specs, 0..) |*s, i| {
        s.* = .{ .seq = @intCast(i + 1), .wall_sec = old, .guard_sec = old };
    }
    const blocks: u64 = 20_000;
    try retSeedRecords(LmdbBackend, db, specs, records + 1);
    try retPutRecordAt(
        LmdbBackend,
        db,
        audit_store.blockFirstSeq(blocks),
        RET_BASE_WALL,
        RET_BASE_WALL,
    );
    {
        var batch = try db.writeBatch();
        for (2..blocks) |block| {
            try pacingPutBlockState(LmdbBackend, &batch, block, RET_BASE_WALL, false);
        }
        try batch.commit();
    }

    const mono0: u64 = 10 * std.time.ns_per_s;
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, mono0);
    var w: Writer(LmdbBackend) = undefined;
    try w.init(testing.allocator, db, testCredentialRing(), .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();
    w.next_cleanup_mono_ns = mono0;

    var burst_start_txns: u64 = 0;
    var burst_max: u64 = 0;
    var steps: usize = 0;
    while (w.audit_prune.removed_records < records) : (steps += 1) {
        try testing.expect(steps < 2_000);
        const at = w.next_cleanup_mono_ns;
        if (at > clk.mono_ns.load(.monotonic)) {
            burst_start_txns = w.stats_cleanup_txns.load(.monotonic);
        }
        clk.set(RET_BASE_WALL + (at - mono0) / std.time.ns_per_s, 0, at);
        retRunStepAndSyncGuard(&w, &clk);
        burst_max = @max(burst_max, w.stats_cleanup_txns.load(.monotonic) - burst_start_txns);
    }
    try testing.expect(burst_max <= audit_retention.CLEANUP_TXNS_PER_PASS_MAX);
}

test "pacing: failing filter rebuilds are bounded per pass" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = audit_store.AuditStore(MemoryBackend);
    {
        var b = try db.writeBatch();
        _ = try Store.startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    const blocks: u64 = 200;
    for (0..blocks) |block| {
        const seq = audit_store.blockFirstSeq(block);
        try retPutRecordAt(MemoryBackend, &db, seq, RET_BASE_WALL, RET_BASE_WALL);
    }
    try retPutRecordAt(
        MemoryBackend,
        &db,
        audit_store.blockFirstSeq(blocks),
        RET_BASE_WALL,
        RET_BASE_WALL,
    );
    {
        var batch = try db.writeBatch();
        for (0..blocks) |block| {
            const last = RET_BASE_WALL - 25 * 3_600;
            try pacingPutBlockState(MemoryBackend, &batch, block, last, true);
        }
        try batch.commit();
    }

    const mono0: u64 = 10 * std.time.ns_per_s;
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, mono0);
    var w: Writer(MemoryBackend) = undefined;
    try w.init(testing.allocator, &db, testCredentialRing(), .{
        .retention_days = 365,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();
    w.next_cleanup_mono_ns = mono0;
    db.fail_commit.store(1_000_000, .monotonic);

    var steps: usize = 0;
    while (w.next_cleanup_mono_ns == mono0) : (steps += 1) {
        try testing.expect(steps < 2_000);
        retRunStepAndSyncGuard(&w, &clk);
    }
    db.fail_commit.store(0, .monotonic);
    const failures = w.stats_cleanup_failures.load(.monotonic);
    try testing.expect(failures <= audit_retention.CLEANUP_TXNS_PER_PASS_MAX);
}

test "pacing: a rebuild backlog does not delay a record that becomes eligible" {
    var env: TestLmdb = undefined;
    try env.init(1 << 30);
    defer env.deinit();
    const db = &env.db;
    const Store = audit_store.AuditStore(LmdbBackend);
    {
        var b = try db.writeBatch();
        _ = try Store.startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    const eligible_after_s: u64 = 10;
    const guard = RET_BASE_WALL - 86_400 + eligible_after_s;
    const blocks: u64 = 3_000;
    try retPutRecordAt(LmdbBackend, db, 1, guard, guard);
    for (1..blocks + 1) |block| {
        const seq = audit_store.blockFirstSeq(block);
        try retPutRecordAt(LmdbBackend, db, seq, RET_BASE_WALL, RET_BASE_WALL);
    }
    {
        var batch = try db.writeBatch();
        for (0..blocks) |block| {
            const last = RET_BASE_WALL - 25 * 3_600;
            try pacingPutBlockState(LmdbBackend, &batch, block, last, block != 0);
        }
        try batch.commit();
    }

    const mono0: u64 = 10 * std.time.ns_per_s;
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, mono0);
    var w: Writer(LmdbBackend) = undefined;
    try w.init(testing.allocator, db, testCredentialRing(), .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();
    w.next_cleanup_mono_ns = mono0;

    var steps: usize = 0;
    while (w.audit_prune.removed_records == 0) : (steps += 1) {
        try testing.expect(steps < 20_000);
        const at = w.next_cleanup_mono_ns;
        clk.set(RET_BASE_WALL + (at - mono0) / std.time.ns_per_s, 0, at);
        retRunStepAndSyncGuard(&w, &clk);
    }
    const elapsed_s = (clk.mono_ns.load(.monotonic) - mono0) / std.time.ns_per_s;
    try testing.expect(elapsed_s - eligible_after_s <= 60);
}

test "pacing: a record backlog does not delay a block that becomes due" {
    // Every backlog record is larger than 64 KiB, so each one takes a whole
    // transaction and 1,600 records keep the record sweep busy for 100 s.
    var env: TestLmdb = undefined;
    try env.init(1 << 30);
    defer env.deinit();
    const db = &env.db;
    const Store = audit_store.AuditStore(LmdbBackend);
    {
        var b = try db.writeBatch();
        _ = try Store.startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    const old = RET_BASE_WALL - 10 * 86_400;
    const records: usize = 1_600;
    const specs = try testing.allocator.alloc(RetSeedRec, records);
    defer testing.allocator.free(specs);
    for (specs, 0..) |*s, i| {
        s.* = .{
            .seq = @intCast(i + 1),
            .wall_sec = old,
            .guard_sec = old,
            .parts = 24,
            .big = true,
        };
    }
    try retSeedRecords(LmdbBackend, db, specs, records + 1);
    for (1..3) |block| {
        const seq = audit_store.blockFirstSeq(block);
        try retPutRecordAt(LmdbBackend, db, seq, RET_BASE_WALL, RET_BASE_WALL);
    }
    const due_after_s: u64 = 10;
    {
        var batch = try db.writeBatch();
        try pacingPutBlockState(LmdbBackend, &batch, 0, RET_BASE_WALL, false);
        const last = RET_BASE_WALL - 86_400 + due_after_s;
        try pacingPutBlockState(LmdbBackend, &batch, 1, last, true);
        try batch.commit();
    }

    const mono0: u64 = 10 * std.time.ns_per_s;
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, mono0);
    var w: Writer(LmdbBackend) = undefined;
    try w.init(testing.allocator, db, testCredentialRing(), .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();
    w.next_cleanup_mono_ns = mono0;

    var steps: usize = 0;
    while (try pacingBlockDirty(LmdbBackend, db, 1)) : (steps += 1) {
        try testing.expect(steps < 20_000);
        const at = w.next_cleanup_mono_ns;
        clk.set(RET_BASE_WALL + (at - mono0) / std.time.ns_per_s, 0, at);
        retRunStepAndSyncGuard(&w, &clk);
    }
    const elapsed_s = (clk.mono_ns.load(.monotonic) - mono0) / std.time.ns_per_s;
    try testing.expect(elapsed_s - due_after_s <= 60);
}

const BothBacklogGateState = struct {
    mutex: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    total_records: u64 = 0,
    from_slices: [3][]const u8 = undefined,
    paused_once: bool = false,
    release: bool = false,
    timed_out: bool = false,
    removed_at_pause: u64 = 0,
    checked_maint: bool = false,
    stored_count: u8 = 0,
    db_read_failed: bool = false,
};

fn bothBacklogPreDrainHook(ctx: ?*anyopaque, w: *Writer(MemoryBackend), dirty_steps: u64) void {
    const s: *BothBacklogGateState = @ptrCast(@alignCast(ctx.?));
    s.mutex.lock();
    defer s.mutex.unlock();
    if (!s.paused_once and dirty_steps >= 2 and w.audit_prune.removed_records > 0 and
        w.audit_prune.removed_records < s.total_records)
    {
        s.paused_once = true;
        s.removed_at_pause = w.audit_prune.removed_records;
        s.cond.broadcast();
        const deadline = std.time.nanoTimestamp() + 30 * std.time.ns_per_s;
        while (!s.release and !s.timed_out) {
            const rem = deadline - std.time.nanoTimestamp();
            if (rem <= 0) {
                s.timed_out = true;
                break;
            }
            s.cond.timedWait(&s.mutex, @intCast(@min(rem, std.time.ns_per_s))) catch |err| {
                if (err == error.Timeout and std.time.nanoTimestamp() >= deadline) s.timed_out = true;
            };
        }
    }
}

fn bothBacklogOrderHook(ctx: ?*anyopaque, w: *Writer(MemoryBackend)) void {
    const s: *BothBacklogGateState = @ptrCast(@alignCast(ctx.?));
    s.mutex.lock();
    const do_check = s.release and !s.checked_maint;
    s.mutex.unlock();
    if (!do_check) return;
    const cnt = countWitnessEdgesStored(MemoryBackend, w, s.from_slices) catch {
        s.db_read_failed = true;
        return;
    };
    s.mutex.lock();
    s.checked_maint = true;
    s.stored_count = cnt;
    s.mutex.unlock();
}

test "a write queued while both halves have a backlog is served before the next unit" {
    const W_old = RET_BASE_WALL - 10 * 86_400;
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const Store = audit_store.AuditStore(MemoryBackend);
    {
        var b = try db.writeBatch();
        _ = try Store.startupIn(&b, RET_BASE_WALL, 0);
        try b.commit();
    }
    // Both backlogs: 2,048 aged eligible records (8 batches) and 2,048 clean
    // block states (8 scan steps at 256 per step). Round-robin interleaving
    // reaches dirty_steps >= 2 after ~2 record batches, leaving both backlogs.
    const records: usize = 2_048;
    const specs = try testing.allocator.alloc(RetSeedRec, records);
    defer testing.allocator.free(specs);
    for (specs, 0..) |*s, i| s.* = .{ .seq = @intCast(i + 1), .wall_sec = W_old, .guard_sec = W_old };
    try retSeedRecords(MemoryBackend, &db, specs, records + 1);
    const blocks: u64 = 2_048;
    // Leave next_seq at records + 1 (records sit in open block 0 for record
    // cleanup); clean block states live at blocks 10..2048 and are only read
    // by the block scan schedule.
    {
        var batch = try db.writeBatch();
        for (10..blocks) |block| {
            try pacingPutBlockState(MemoryBackend, &batch, block, RET_BASE_WALL, false);
        }
        try batch.commit();
    }

    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();
    var from_bufs: [3][32]u8 = undefined;
    var st: BothBacklogGateState = .{ .total_records = records };
    for (0..3) |i| st.from_slices[i] = std.fmt.bufPrint(&from_bufs[i], "u:bothord-{d}", .{i}) catch unreachable;
    h.w.test_loop_pre_drain = bothBacklogPreDrainHook;
    h.w.test_loop_pre_drain_ctx = &st;
    h.w.test_pre_maintenance = bothBacklogOrderHook;
    h.w.test_pre_maintenance_ctx = &st;

    try h.w.start();
    {
        st.mutex.lock();
        defer st.mutex.unlock();
        const deadline = std.time.nanoTimestamp() + 30 * std.time.ns_per_s;
        while (!st.paused_once and !st.timed_out) {
            const rem = deadline - std.time.nanoTimestamp();
            if (rem <= 0) {
                st.timed_out = true;
                break;
            }
            st.cond.timedWait(&st.mutex, @intCast(@min(rem, std.time.ns_per_s))) catch |err| {
                if (err == error.Timeout and std.time.nanoTimestamp() >= deadline) st.timed_out = true;
            };
        }
        try testing.expect(st.paused_once);
        try testing.expect(!st.timed_out);

        for (0..3) |i| {
            try h.submit(@intCast(i), .{ .add_edge = .{ .from = st.from_slices[i], .edge_type = "member_of", .to = "u:order-target" } });
        }
        st.release = true;
        st.cond.signal();
    }
    var results: [3]Result = undefined;
    try h.collect(&results);
    h.w.stop();

    // Recorded inside writer thread before first maintenance after release:
    // all three writes are already stored, with both backlogs still present.
    for (results) |r| try testing.expect(r == .ok);
    try testing.expect(!st.db_read_failed);
    try testing.expect(st.checked_maint);
    try testing.expectEqual(@as(u8, 3), st.stored_count);
}

// ============================================================================
// Expunge tests (step 4)
// ============================================================================

const ExpTestSeed = struct {
    seq: u64,
    part: u16 = 0,
    fields: audit_store.RecordFields,
};

fn expTestCtx() ClientContext {
    var ctx: ClientContext = undefined;
    ctx.setName("exp-client");
    ctx.setUnix(4242);
    return ctx;
}

fn expTestDrainOneSync(w: anytype) void {
    w.mutex.lock();
    const n = w.drainQueueLocked();
    w.mutex.unlock();
    std.debug.assert(n >= 1);
    w.processTaken(w.taken[0..n]);
}

fn expTestSubmitOne(
    comptime Backend: type,
    h: *Harness(Backend),
    ctx: ClientContext,
    fields: Fields,
) !Result {
    const route = Route{
        .loop = h.loop,
        .slot = 0,
        .generation = 0,
        .request_id = 1,
        .context = ctx,
    };
    const op = try Op.create(testing.allocator, route, fields);
    try h.w.submit(op);
    expTestDrainOneSync(&h.w);
    var popped: [8]*Op = undefined;
    var got: usize = 0;
    while (got < 1) {
        got += h.w.popCompletions(h.loop, &popped);
    }
    try testing.expectEqual(@as(usize, 1), got);
    try testing.expect(popped[0] == op);
    const res = op.result;
    op.destroy(testing.allocator);
    return res;
}

fn expTestJobCreate(
    comptime Backend: type,
    h: *Harness(Backend),
    target: []const u8,
) !struct { res: Result, job: ?audit_store.ExpungeJob } {
    const route = Route{
        .loop = h.loop,
        .slot = 0,
        .generation = 0,
        .request_id = 77,
        .context = expTestCtx(),
    };
    const op = try Op.create(
        testing.allocator,
        route,
        .{ .audit_expunge = .{ .target = target } },
    );
    try h.w.submit(op);
    expTestDrainOneSync(&h.w);
    var popped: [8]*Op = undefined;
    var got: usize = 0;
    while (got < 1) got += h.w.popCompletions(h.loop, &popped);
    const res = op.result;
    const job = op.fields.audit_expunge.job;
    op.destroy(testing.allocator);
    return .{ .res = res, .job = job };
}

fn expTestSeedRecords(
    comptime Backend: type,
    db: *Backend,
    items: []const ExpTestSeed,
    wall_sec: u64,
) !void {
    const Store = audit_store.AuditStore(Backend);
    {
        var batch = try db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        var st = (try Store.loadStateIn(&batch)).?;
        var max_next = st.next_seq;
        for (items) |it| {
            var f = it.fields;
            f.log_id = st.log_id;
            if (f.wall_sec == 0) f.wall_sec = wall_sec;
            if (f.guard_sec == 0) f.guard_sec = wall_sec;
            var vbuf: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
            const val = try audit_store.encodeRecord(&vbuf, &f);
            var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            try batch.put(
                audit_store.NS_AUDIT,
                audit_store.recordKey(&kb, it.seq, it.part),
                val,
            );
            if (it.seq + 1 > max_next) max_next = it.seq + 1;
        }
        st.next_seq = max_next;
        try Store.putState(&batch, &st);
        done = true;
        try batch.commit();
    }
    try expTestRebuildClosedMeta(Backend, db, wall_sec);
}

fn expTestRebuildClosedMeta(
    comptime Backend: type,
    db: *Backend,
    last_rebuild_sec: u64,
) !void {
    var batch = try db.writeBatch();
    var done = false;
    defer if (!done) batch.abort();
    var st: audit_store.State = .{};
    {
        var rtxn = try db.readTxn();
        defer rtxn.abort();
        st = (try audit_store.AuditStore(Backend).loadStateIn(&rtxn)).?;
    }
    var b: u64 = 0;
    while (audit_store.blockLastSeq(b) < st.next_seq) : (b += 1) {
        var filter: [audit_store.BLOOM_BYTES]u8 = undefined;
        audit_store.bloomClear(&filter);
        var has_any = false;
        var min_s: u64 = 0;
        var min_n: u32 = 0;
        var max_s: u64 = 0;
        var max_n: u32 = 0;
        {
            var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            const sk = audit_store.recordKey(&kb, audit_store.blockFirstSeq(b), 0);
            var it = try batch.iteratorFrom(
                audit_store.NS_AUDIT,
                &[_]u8{audit_store.RECORD_PREFIX},
                sk,
            );
            defer it.deinit();
            while (try it.next()) |entry| {
                const seq = audit_store.keySeq(entry.key) orelse return error.BadKey;
                if (seq > audit_store.blockLastSeq(b) or seq >= st.next_seq) break;
                const d = try audit_store.decodeRecord(entry.value);
                audit_store.addDecodedIdsToFilter(&d, &filter);
                if (!has_any) {
                    has_any = true;
                    min_s = d.wall_sec;
                    min_n = d.wall_nsec;
                    max_s = d.wall_sec;
                    max_n = d.wall_nsec;
                } else {
                    const mn = audit_store.timeMin(min_s, min_n, d.wall_sec, d.wall_nsec);
                    min_s = mn.sec;
                    min_n = mn.nsec;
                    const mx = audit_store.timeMax(max_s, max_n, d.wall_sec, d.wall_nsec);
                    max_s = mx.sec;
                    max_n = mx.nsec;
                }
            }
        }
        var fkb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        const fk = audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, b);
        var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, b);
        if (!has_any) {
            try batch.delete(audit_store.NS_AUDIT_META, fk);
            try batch.delete(audit_store.NS_AUDIT_META, skey);
        } else {
            try batch.put(audit_store.NS_AUDIT_META, fk, &filter);
            const bs = audit_store.BlockState{
                .min_wall_sec = min_s,
                .min_wall_nsec = min_n,
                .max_wall_sec = max_s,
                .max_wall_nsec = max_n,
                .last_rebuild_sec = last_rebuild_sec,
                .last_rebuild_nsec = 0,
                .dirty = false,
            };
            var bb: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
            try batch.put(
                audit_store.NS_AUDIT_META,
                skey,
                try audit_store.encodeBlockState(&bb, &bs),
            );
        }
    }
    done = true;
    try batch.commit();
}

fn expTestDrivePure(w: anytype, clk: *RetentionClock, max_steps: usize) !u64 {
    var steps: u64 = 0;
    while (w.expunge_job != null and steps < max_steps) {
        const due = w.next_expunge_mono_ns;
        const cur = clk.mono_ns.load(.monotonic);
        if (due > cur) clk.mono_ns.store(due, .monotonic);
        w.runExpungeStep(clk.mono_ns.load(.monotonic));
        steps += 1;
    }
    if (w.expunge_job != null) return error.ExpungeDidNotFinish;
    return steps;
}

fn expTestNoIdBytes(comptime Backend: type, db: *Backend, target: []const u8) !void {
    var txn = try db.readTxn();
    defer txn.abort();
    for ([_][]const u8{ audit_store.NS_AUDIT, audit_store.NS_AUDIT_META }) |ns| {
        var it = try txn.iterator(ns, "");
        defer it.deinit();
        while (try it.next()) |entry| {
            try testing.expect(std.mem.indexOf(u8, entry.key, target) == null);
            try testing.expect(std.mem.indexOf(u8, entry.value, target) == null);
        }
    }
}

fn expTestCheckClosedFilters(comptime Backend: type, db: *Backend, target: []const u8) !void {
    var txn = try db.readTxn();
    defer txn.abort();
    const st = (try audit_store.AuditStore(Backend).loadStateIn(&txn)).?;
    var target_filter: [audit_store.BLOOM_BYTES]u8 = undefined;
    audit_store.bloomClear(&target_filter);
    audit_store.bloomAdd(&target_filter, target);

    var b: u64 = 0;
    while (audit_store.blockLastSeq(b) < st.next_seq) : (b += 1) {
        var expected: [audit_store.BLOOM_BYTES]u8 = undefined;
        audit_store.bloomClear(&expected);
        var parts: u64 = 0;
        {
            var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            const sk = audit_store.recordKey(&kb, audit_store.blockFirstSeq(b), 0);
            var it = try txn.iteratorFrom(
                audit_store.NS_AUDIT,
                &[_]u8{audit_store.RECORD_PREFIX},
                sk,
            );
            defer it.deinit();
            while (try it.next()) |entry| {
                const seq = audit_store.keySeq(entry.key) orelse return error.BadKey;
                if (seq >= st.next_seq or seq > audit_store.blockLastSeq(b)) break;
                try audit_store.addRecordIdsToFilter(entry.value, &expected);
                parts += 1;
            }
        }
        var fkb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        const fk = audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, b);
        var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, b);
        const stored = try txn.get(audit_store.NS_AUDIT_META, fk);
        const sraw = try txn.get(audit_store.NS_AUDIT_META, skey);
        if (parts == 0) {
            try testing.expect(stored == null and sraw == null);
            continue;
        }
        try testing.expect(stored != null and sraw != null);
        try testing.expectEqual(@as(usize, audit_store.BLOOM_BYTES), stored.?.len);
        const bs = try audit_store.decodeBlockState(sraw.?);
        if (!bs.dirty) {
            try testing.expectEqualSlices(u8, &expected, stored.?);
        }
        for (0..audit_store.BLOOM_BYTES) |i| {
            const leaked = stored.?[i] & target_filter[i];
            try testing.expectEqual(@as(u8, 0), leaked & ~expected[i]);
        }
    }
}

const ExpMarkerStats = struct { markers: u64, proof_markers: u64, summaries: u64, proofs: u64 };

/// Checks marker uniqueness and proof digest consistency. When `finished` is
/// true also requires target absent from every non-marker record and every
/// present redacted record covered by at least one current-body proof.
fn expTestCheckMarkers(
    comptime Backend: type,
    db: *Backend,
    target: []const u8,
    finished: bool,
) !ExpMarkerStats {
    const alloc = testing.allocator;
    var redacted_digests = std.AutoHashMap(u128, [32]u8).init(alloc);
    defer redacted_digests.deinit();
    var covered = std.AutoHashMap(u128, void).init(alloc);
    defer covered.deinit();
    var marker_ids = std.AutoHashMap(u128, void).init(alloc);
    defer marker_ids.deinit();

    var out: ExpMarkerStats = .{ .markers = 0, .proof_markers = 0, .summaries = 0, .proofs = 0 };
    var txn = try db.readTxn();
    defer txn.abort();
    var it = try txn.iterator(audit_store.NS_AUDIT, "");
    defer it.deinit();
    while (try it.next()) |entry| {
        const seq = audit_store.keySeq(entry.key) orelse return error.BadKey;
        const part = audit_store.keyPart(entry.key) orelse return error.BadKey;
        const d = try audit_store.decodeRecord(entry.value);
        if (d.op != .expunge_marker) {
            if (finished) try testing.expect(!audit_store.recordHasId(&d, target));
            if (d.redaction_count != null) {
                var dg: [32]u8 = undefined;
                std.crypto.hash.sha2.Sha256.hash(entry.value, &dg, .{});
                try redacted_digests.put((@as(u128, seq) << 16) | part, dg);
            }
            continue;
        }
        out.markers += 1;
        const mid_u = std.mem.readInt(u128, &d.marker_id.?, .big);
        try testing.expect(!marker_ids.contains(mid_u));
        try marker_ids.put(mid_u, {});
        if (d.proof_count > 0) {
            out.proof_markers += 1;
        } else {
            out.summaries += 1;
        }
        for (d.proofs[0..d.proof_count]) |proof| {
            out.proofs += 1;
            var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            const pk = audit_store.recordKey(&kb, proof.seq, proof.part);
            const raw_opt = try txn.get(audit_store.NS_AUDIT, pk);
            if (raw_opt == null) {
                if (finished) return error.MissingProvenRecord;
                continue;
            }
            const raw = raw_opt.?;
            const pd = try audit_store.decodeRecord(raw);
            try testing.expect(pd.redaction_count != null);
            var dg: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(raw, &dg, .{});
            if (std.mem.eql(u8, &dg, &proof.digest)) {
                try covered.put((@as(u128, proof.seq) << 16) | proof.part, {});
            }
        }
    }
    var rit = redacted_digests.keyIterator();
    while (rit.next()) |k| {
        try testing.expect(covered.contains(k.*));
    }
    return out;
}

test "expunge refusals atomic busy on naming writes and survives restart before first request" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();

    try testing.expect((try expTestSubmitOne(MemoryBackend, &h, expTestCtx(), identityFields("u:live", null))) == .ok);
    try createIdentityWithStatus(MemoryBackend, &db, "u:tomb", .deleted);
    try testing.expect((try expTestSubmitOne(MemoryBackend, &h, expTestCtx(), .{ .create_group = .{
        .id = "g:live",
        .name = "g",
        .description = null,
        .group_type = .group,
        .created_at = 1,
        .updated_at = 1,
        .attributes = &.{},
    } })) == .ok);

    for ([_][]const u8{ "u:live", "u:tomb", "g:live" }) |id| {
        const r = try expTestJobCreate(MemoryBackend, &h, id);
        try expectFailed(error.AuditExpungeEntityPresent, r.res);
        try testing.expect(std.mem.indexOf(u8, r.res.failed.detail, id) == null);
        try testing.expect(r.job == null);
        try testing.expect(h.w.expunge_job == null);
    }

    try testing.expect((try expTestSubmitOne(MemoryBackend, &h, expTestCtx(), .{ .add_edge = .{
        .from = "u:edge-out",
        .edge_type = "member_of",
        .to = "u:peer1",
    } })) == .ok);
    try testing.expect((try expTestSubmitOne(MemoryBackend, &h, expTestCtx(), .{ .add_edge = .{
        .from = "u:peer2",
        .edge_type = "member_of",
        .to = "u:edge-in",
    } })) == .ok);
    {
        const r1 = try expTestJobCreate(MemoryBackend, &h, "u:edge-out");
        try expectFailed(error.AuditExpungeHasEdges, r1.res);
        try testing.expect(std.mem.indexOf(u8, r1.res.failed.detail, "u:edge-out") == null);
        const r2 = try expTestJobCreate(MemoryBackend, &h, "u:edge-in");
        try expectFailed(error.AuditExpungeHasEdges, r2.res);
    }

    const bad_id = try expTestJobCreate(MemoryBackend, &h, "");
    try expectFailed(error.AuditExpungeInvalidTarget, bad_id.res);
    // "u:edge" is a strict prefix of edge endpoints; NUL separator avoids match.
    const prefix_job = try expTestJobCreate(MemoryBackend, &h, "u:edge");
    try testing.expect(prefix_job.res == .ok);

    const target = "u:edge";
    const audit_before = try testCountAudit(MemoryBackend, &db);
    const second = try expTestJobCreate(MemoryBackend, &h, "u:other-job-target");
    try expectFailed(error.Busy, second.res);
    try testing.expectEqualStrings("AuditExpungeBusy", second.res.failed.detail);

    const scram_buf = [_]u8{1} ** crypto.CREDENTIAL_LEN;
    const totp_buf = [_]u8{2} ** crypto.TOTP_SECRET_LEN;
    const busy_fields = [_]Fields{
        identityFields(target, null),
        .{ .create_group = .{ .id = target, .name = target, .description = null, .group_type = .group, .created_at = 1, .updated_at = 1, .attributes = &.{} } },
        .{ .delete_identity = target },
        .{ .delete_group = target },
        .{ .add_edge = .{ .from = target, .edge_type = "t", .to = "u:other" } },
        .{ .add_edge = .{ .from = "u:other", .edge_type = "t", .to = target } },
        .{ .remove_edge = .{ .from = target, .edge_type = "t", .to = "u:other" } },
        .{ .remove_edge = .{ .from = "u:other", .edge_type = "t", .to = target } },
        .{ .set_handle = .{ .id = target, .handle = "hh", .updated_at = 1 } },
        .{ .set_password = .{ .id = target, .phc = TEST_PHC, .scram = null } },
        .{ .upgrade_scram = .{ .id = target, .phc = TEST_PHC, .scram = &scram_buf } },
        .{ .set_totp = .{ .id = target, .secret = &totp_buf } },
        .{ .verify_totp = .{ .id = target, .code = 123456, .now = 1 } },
        .{ .remove_credential = .{ .id = target, .kind = .password } },
    };
    for (busy_fields) |f| {
        const res = try expTestSubmitOne(MemoryBackend, &h, expTestCtx(), f);
        try expectFailed(error.Busy, res);
        try testing.expect(std.mem.indexOf(u8, res.failed.detail, target) == null);
    }
    try testing.expectEqual(audit_before, try testCountAudit(MemoryBackend, &db));

    const ok_edge = try expTestSubmitOne(MemoryBackend, &h, expTestCtx(), .{ .add_edge = .{
        .from = "u:ok1",
        .edge_type = "t",
        .to = "u:ok2",
    } });
    try testing.expect(ok_edge == .ok);

    // Fresh writer instance on same DB simulates restart; init loads job
    // before any step or request is served, and naming writes still get busy.
    var ep2 = try born.EvPort.init(testing.allocator);
    defer ep2.deinit();
    var w2: Writer(MemoryBackend) = undefined;
    try w2.init(testing.allocator, &db, testCredentialRing(), .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w2.deinit();
    const loop2 = try w2.registerLoop(&ep2);
    try testing.expect(w2.expunge_job != null);
    try testing.expectEqualStrings(target, w2.expunge_job.?.target());
    const route = Route{
        .loop = loop2,
        .slot = 0,
        .generation = 0,
        .request_id = 5,
        .context = expTestCtx(),
    };
    const op = try Op.create(testing.allocator, route, .{ .set_password = .{
        .id = target,
        .phc = TEST_PHC,
        .scram = null,
    } });
    try w2.submit(op);
    expTestDrainOneSync(&w2);
    var popped: [8]*Op = undefined;
    while (w2.popCompletions(loop2, &popped) != 1) {}
    try expectFailed(error.Busy, op.result);
    op.destroy(testing.allocator);
}

fn expBaseSeedFields(op: audit_store.OpCode, id: ?[]const u8) audit_store.RecordFields {
    return .{
        .op = op,
        .wall_sec = RET_BASE_WALL,
        .wall_nsec = 0,
        .guard_sec = RET_BASE_WALL,
        .guard_nsec = 0,
        .log_id = [_]u8{0} ** 16,
        .client = "orig-client",
        .transport = @intFromEnum(audit_store.Transport.unix),
        .peer_uid = 1001,
        .id = id,
    };
}

test "expunge redacts all positions preserves other fields emits digests and summary receipt" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL + 10_000, 0, 10 * std.time.ns_per_s);
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();

    const target = "u:person-multi-delete-xyz";
    const e_p0 = [_]audit_store.EdgeTriple{
        .{ .from = target, .edge_type = "member_of", .to = "u:keep1" },
        .{ .from = "u:keep2", .edge_type = "member_of", .to = "u:keep3" },
    };
    const e_p1 = [_]audit_store.EdgeTriple{
        .{ .from = target, .edge_type = "member_of", .to = "u:keep4" },
        .{ .from = target, .edge_type = "member_of", .to = target },
    };
    const e_p2 = [_]audit_store.EdgeTriple{
        .{ .from = "u:keep5", .edge_type = "member_of", .to = "u:keep6" },
    };
    const e_8p0 = [_]audit_store.EdgeTriple{
        .{ .from = "u:keep7", .edge_type = "member_of", .to = target },
    };

    var f5p0 = expBaseSeedFields(.delete_identity, "u:deleted-other");
    f5p0.credential_types = 3;
    f5p0.edges = &e_p0;
    f5p0.part = 0;
    f5p0.more = true;
    var f5p1 = expBaseSeedFields(.delete_identity, "u:deleted-other");
    f5p1.credential_types = 3;
    f5p1.edges = &e_p1;
    f5p1.part = 1;
    f5p1.more = true;
    var f5p2 = expBaseSeedFields(.delete_identity, "u:deleted-other");
    f5p2.credential_types = 3;
    f5p2.edges = &e_p2;
    f5p2.part = 2;
    f5p2.more = false;
    var f8p0 = expBaseSeedFields(.delete_identity, target);
    f8p0.credential_types = 5;
    f8p0.edges = &e_8p0;
    f8p0.part = 0;
    f8p0.more = true;
    var f8p1 = expBaseSeedFields(.delete_identity, target);
    f8p1.credential_types = 5;
    f8p1.edges = &.{};
    f8p1.part = 1;
    f8p1.more = false;

    const seeds = [_]ExpTestSeed{
        .{ .seq = 1, .fields = expBaseSeedFields(.set_password, target) },
        .{ .seq = 2, .fields = .{
            .op = .add_edge,
            .wall_sec = RET_BASE_WALL,
            .guard_sec = RET_BASE_WALL,
            .client = "orig-client",
            .transport = @intFromEnum(audit_store.Transport.unix),
            .peer_uid = 1001,
            .from = target,
            .edge_type = "member_of",
            .to = "u:other",
        } },
        .{ .seq = 3, .fields = .{
            .op = .remove_edge,
            .wall_sec = RET_BASE_WALL,
            .guard_sec = RET_BASE_WALL,
            .client = "orig-client",
            .transport = @intFromEnum(audit_store.Transport.unix),
            .peer_uid = 1001,
            .from = "u:other",
            .edge_type = "member_of",
            .to = target,
        } },
        .{ .seq = 4, .fields = .{
            .op = .add_edge,
            .wall_sec = RET_BASE_WALL,
            .guard_sec = RET_BASE_WALL,
            .client = "orig-client",
            .transport = @intFromEnum(audit_store.Transport.unix),
            .peer_uid = 1001,
            .from = target,
            .edge_type = "same",
            .to = target,
        } },
        .{ .seq = 5, .part = 0, .fields = f5p0 },
        .{ .seq = 5, .part = 1, .fields = f5p1 },
        .{ .seq = 5, .part = 2, .fields = f5p2 },
        .{ .seq = 8, .part = 0, .fields = f8p0 },
        .{ .seq = 8, .part = 1, .fields = f8p1 },
        .{ .seq = 10, .fields = expBaseSeedFields(.set_password, "u:keep-me") },
        // Mixed A+B record redacted in two successive jobs below.
        .{ .seq = 12, .fields = .{
            .op = .add_edge,
            .wall_sec = RET_BASE_WALL,
            .guard_sec = RET_BASE_WALL,
            .client = "orig-client",
            .transport = @intFromEnum(audit_store.Transport.unix),
            .peer_uid = 1001,
            .from = "u:second-target",
            .edge_type = "rel",
            .to = target,
        } },
    };
    // Include seq 12 in job 1: redacts only its `to` (target); fields +1, records +1.
    try expTestSeedRecords(MemoryBackend, &db, &seeds, RET_BASE_WALL);
    try h.w.initAuditState();

    // Record exact pre-job bytes of untouched part 2 of seq 5 and seq 10.
    var part2_before: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
    var part2_len: usize = 0;
    {
        var txn = try db.readTxn();
        defer txn.abort();
        var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
        const raw = (try txn.get(audit_store.NS_AUDIT, audit_store.recordKey(&kb, 5, 2))).?;
        part2_len = raw.len;
        @memcpy(part2_before[0..raw.len], raw);
    }

    const created = try expTestJobCreate(MemoryBackend, &h, target);
    try testing.expect(created.res == .ok and created.job != null);
    _ = try expTestDrivePure(&h.w, &clk, 200);
    try testing.expect(h.w.expunge_job == null);

    // Byte search over all audit and audit_meta values and keys finds nothing.
    try expTestNoIdBytes(MemoryBackend, &db, target);
    try expTestCheckClosedFilters(MemoryBackend, &db, target);
    try testing.expect(!audit_store.bloomHas(&h.w.audit_open_filter, target));

    // Exact totals: seqs 1,2,3,4 (4 parts, fields 1+1+1+2=5) + seq5 p0,p1
    // (2 parts, fields 1+3=4) + seq8 p0,p1 (2 parts, fields 2+1=3) + seq12
    // (1 part, 1 field) = 9 parts, 13 fields across 1 proof marker of 9 proofs.
    const ms = try expTestCheckMarkers(MemoryBackend, &db, target, true);
    try testing.expectEqual(@as(u64, 1), ms.summaries);
    try testing.expectEqual(@as(u64, 1), ms.proof_markers);
    try testing.expectEqual(@as(u64, 2), ms.markers);
    try testing.expectEqual(@as(u64, 9), ms.proofs);

    {
        var txn = try db.readTxn();
        defer txn.abort();
        var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
        // Part 2 untouched byte-for-byte.
        const part2_after = (try txn.get(audit_store.NS_AUDIT, audit_store.recordKey(&kb, 5, 2))).?;
        try testing.expectEqualSlices(u8, part2_before[0..part2_len], part2_after);

        // Redacted fields, metadata preserved.
        var r2b: [11]u8 = undefined;
        const r2 = try audit_store.decodeRecord((try txn.get(audit_store.NS_AUDIT, audit_store.recordKey(&r2b, 2, 0))).?);
        try testing.expectEqualStrings("", r2.from.?);
        try testing.expectEqualStrings("u:other", r2.to.?);
        try testing.expectEqualStrings("member_of", r2.edge_type.?);
        try testing.expectEqualStrings("orig-client", r2.client);
        try testing.expectEqual(@as(u64, 1001), r2.peer_uint.?);
        try testing.expectEqual(RET_BASE_WALL, r2.wall_sec);
        try testing.expectEqual(@as(u64, 1), r2.redaction_count.?);

        const r4 = try audit_store.decodeRecord((try txn.get(audit_store.NS_AUDIT, audit_store.recordKey(&r2b, 4, 0))).?);
        try testing.expectEqualStrings("same", r4.edge_type.?);
        try testing.expectEqualStrings("", r4.from.?);
        try testing.expectEqualStrings("", r4.to.?);
        try testing.expectEqual(@as(u64, 2), r4.redaction_count.?);

        // Marker carries job client, transport, peer and summary matches last.
        var markers_seen: u64 = 0;
        var it = try txn.iterator(audit_store.NS_AUDIT, "");
        defer it.deinit();
        while (try it.next()) |entry| {
            const d = try audit_store.decodeRecord(entry.value);
            if (d.op != .expunge_marker) continue;
            markers_seen += 1;
            try testing.expectEqualStrings("exp-client", d.client);
            try testing.expectEqual(@as(u64, 4242), d.peer_uint.?);
        }
        try testing.expectEqual(@as(u64, 2), markers_seen);

        const last_raw = (try txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE_LAST)).?;
        const last = try audit_store.decodeExpungeLast(last_raw);
        try testing.expectEqual(created.job.?.receipt_id, last.receipt_id);
        try testing.expectEqual(@as(u64, 9), last.records_changed);
        try testing.expectEqual(@as(u64, 13), last.fields_redacted);
        try testing.expect(last.summary_seq > 0);
        try testing.expect((try txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE)) == null);
    }
    try testing.expectEqual(@as(u64, 0), h.w.published_expunge.running.load(.acquire));

    // Second job redacts the other party on the same record: redaction_count 2,
    // old proof digest stale but new proof digest matches current bytes.
    const target2 = "u:second-target";
    const created2 = try expTestJobCreate(MemoryBackend, &h, target2);
    try testing.expect(created2.res == .ok);
    _ = try expTestDrivePure(&h.w, &clk, 200);
    try expTestNoIdBytes(MemoryBackend, &db, target2);
    try expTestNoIdBytes(MemoryBackend, &db, target);
    _ = try expTestCheckMarkers(MemoryBackend, &db, target2, true);
    {
        var txn = try db.readTxn();
        defer txn.abort();
        var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
        const r12 = try audit_store.decodeRecord((try txn.get(audit_store.NS_AUDIT, audit_store.recordKey(&kb, 12, 0))).?);
        try std.testing.expectEqual(@as(u64, 2), r12.redaction_count.?);
        try std.testing.expectEqualStrings("", r12.from.?);
        try std.testing.expectEqualStrings("", r12.to.?);
    }
}

test "expunge prefix suffix ids untouched and negative filter skip with 16 probes and read-only steps" {
    // Prefix/suffix dataset uses exact field equality (other ids contain target
    // bytes as substring, so byte search is not used on this dataset).
    {
        var db = try MemoryBackend.open("", .{});
        defer db.close();
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var h: Harness(MemoryBackend) = undefined;
        try h.init(&db, .{
            .retention_days = null,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer h.deinit();
        const target = "abc-person";
        const other_long = "abc-person-2";
        const other_pref = "x-abc-person";
        const seeds = [_]ExpTestSeed{
            .{ .seq = 1, .fields = expBaseSeedFields(.set_password, target) },
            .{ .seq = 2, .fields = expBaseSeedFields(.set_password, other_long) },
            .{ .seq = 3, .fields = expBaseSeedFields(.set_password, other_pref) },
            .{ .seq = 4, .fields = expBaseSeedFields(.set_password, target) },
        };
        try expTestSeedRecords(MemoryBackend, &db, &seeds, RET_BASE_WALL);
        try h.w.initAuditState();
        const other2 = try expTestJobCreate(MemoryBackend, &h, target);
        try testing.expect(other2.res == .ok);
        _ = try expTestDrivePure(&h.w, &clk, 100);
        {
            var txn = try db.readTxn();
            defer txn.abort();
            var kb: [11]u8 = undefined;
            const d2 = try audit_store.decodeRecord((try txn.get(audit_store.NS_AUDIT, audit_store.recordKey(&kb, 2, 0))).?);
            const d3 = try audit_store.decodeRecord((try txn.get(audit_store.NS_AUDIT, audit_store.recordKey(&kb, 3, 0))).?);
            const d1 = try audit_store.decodeRecord((try txn.get(audit_store.NS_AUDIT, audit_store.recordKey(&kb, 1, 0))).?);
            try std.testing.expectEqualStrings(other_long, d2.id.?);
            try std.testing.expectEqualStrings(other_pref, d3.id.?);

            try std.testing.expect(d2.redaction_count == null and d3.redaction_count == null);
            try std.testing.expect(d1.redaction_count != null and d1.id.?.len == 0);
            // Other ids still findable by exact match.
            try testing.expect(audit_store.recordHasId(&d2, other_long));
            try testing.expect(audit_store.recordHasId(&d3, other_pref));
            try testing.expect(!audit_store.recordHasId(&d1, target));
        }
        try testing.expect(audit_store.bloomHas(&h.w.audit_open_filter, other_long));
        try testing.expect(!audit_store.bloomHas(&h.w.audit_open_filter, target));
    }

    // 40 closed negative-filter blocks plus open block with target records.
    var env: TestLmdb = undefined;
    try env.init(1 << 30);
    defer env.deinit();
    const db = &env.db;
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var h: Harness(LmdbBackend) = undefined;
    try h.init(db, .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();

    const target = "u:open-block-target-only";
    const Store = audit_store.AuditStore(LmdbBackend);
    {
        var batch = try db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        var st = (try Store.loadStateIn(&batch)).?;
        var b: u64 = 0;
        while (b < 40) : (b += 1) {
            const seq = audit_store.blockFirstSeq(b);
            const id = try std.fmt.allocPrint(testing.allocator, "u:filler-{d}", .{b});
            defer testing.allocator.free(id);
            var f = expBaseSeedFields(.set_password, id);
            f.log_id = st.log_id;
            var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
            const val = try audit_store.encodeRecord(&vb, &f);
            var kb: [11]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, seq, 0), val);
            var filter: [audit_store.BLOOM_BYTES]u8 = undefined;
            audit_store.bloomClear(&filter);
            audit_store.bloomAdd(&filter, id);
            var tbuf: [audit_store.BLOOM_BYTES]u8 = undefined;
            audit_store.bloomClear(&tbuf);
            audit_store.bloomAdd(&tbuf, target);
            // Sanity: stored filter is negative for target.
            try testing.expect(!audit_store.bloomHas(&filter, target));
            var fkb: [9]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT_META, audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, b), &filter);
            const bs = audit_store.BlockState{
                .min_wall_sec = RET_BASE_WALL,
                .max_wall_sec = RET_BASE_WALL,
                .last_rebuild_sec = RET_BASE_WALL,
            };
            var bb: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
            var skb: [9]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT_META, audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, b), try audit_store.encodeBlockState(&bb, &bs));
        }
        const open_first = audit_store.blockFirstSeq(40);
        for (0..5) |j| {
            const seq = open_first + j;
            var f = expBaseSeedFields(.set_password, if (j % 2 == 0) target else "u:open-other");
            f.log_id = st.log_id;
            var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
            const val = try audit_store.encodeRecord(&vb, &f);
            var kb: [11]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, seq, 0), val);
        }
        st.next_seq = open_first + 5;
        try Store.putState(&batch, &st);
        done = true;
        try batch.commit();
    }
    try h.w.initAuditState();

    const created = try expTestJobCreate(LmdbBackend, &h, target);
    try testing.expect(created.res == .ok);

    var job_key_before: [audit_store.MAX_EXPUNGE_JOB_BYTES]u8 = undefined;
    var job_key_before_len: usize = 0;
    {
        var txn = try db.readTxn();
        defer txn.abort();
        const raw = (try txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE)).?;
        job_key_before_len = raw.len;
        @memcpy(job_key_before[0..raw.len], raw);
    }

    // Step 1 probes exactly 16 negative closed filters and scans no records.
    const mono = clk.mono_ns.load(.monotonic);
    h.w.runExpungeStep(mono);
    try testing.expect(h.w.expunge_job != null);
    try testing.expectEqual(@as(u64, 16), h.w.expunge_job.?.filters_probed);
    try testing.expectEqual(@as(u64, 0), h.w.expunge_job.?.examined);
    try testing.expectEqual(@as(u64, 0), h.w.expunge_job.?.write_txns);
    {
        var txn = try db.readTxn();
        defer txn.abort();
        const raw = (try txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE)).?;
        // Pure read-only step performed zero DB writes (job key byte-identical).
        try testing.expectEqualSlices(u8, job_key_before[0..job_key_before_len], raw);
    }
    // Steps 2 and 3 probe remaining 24 negative filters (16 then 8), then open
    // block with target rewrites once.
    h.w.runExpungeStep(mono);
    try testing.expectEqual(@as(u64, 32), h.w.expunge_job.?.filters_probed);
    _ = try expTestDrivePure(&h.w, &clk, 50);
    try testing.expect(h.w.expunge_job == null);
    // Use last summary fields to check probe total persisted.
    {
        var txn = try db.readTxn();
        defer txn.abort();
        const last = try audit_store.decodeExpungeLast((try txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE_LAST)).?);
        try testing.expectEqual(@as(u64, 40), last.filters_probed);
        try testing.expectEqual(@as(u64, 40), last.blocks_skipped);
        try testing.expectEqual(@as(u64, 3), last.records_changed);
    }
    try expTestNoIdBytes(LmdbBackend, db, target);
    try expTestCheckClosedFilters(LmdbBackend, db, target);
}

fn expTestRunFieldsBatch(
    comptime Backend: type,
    h: *Harness(Backend),
    fields: []const Fields,
) !void {
    var i: usize = 0;
    while (i < fields.len) {
        const end = @min(i + 32, fields.len);
        for (fields[i..end], 0..) |f, j| {
            const route = Route{
                .loop = h.loop,
                .slot = 0,
                .generation = 0,
                .request_id = @intCast(j),
                .context = expTestCtx(),
            };
            const op = try Op.create(testing.allocator, route, f);
            try h.w.submit(op);
        }
        while (true) {
            h.w.mutex.lock();
            const n = h.w.drainQueueLocked();
            h.w.mutex.unlock();
            if (n == 0) break;
            h.w.processTaken(h.w.taken[0..n]);
        }
        // Pop and destroy this chunk's completions from the loop ring.
        var remaining = end - i;
        var guard: usize = 0;
        while (remaining > 0) : (guard += 1) {
            if (guard > 100_000) return error.TestTimeout;
            if (h.w.quiesceRequested()) h.w.quiesceAck(h.loop);
            var pops: [16]*Op = undefined;
            const np = h.w.popCompletions(h.loop, &pops);
            for (pops[0..np]) |op| {
                try testing.expect(op.result == .ok);
                op.destroy(testing.allocator);
                remaining -= 1;
            }
        }
        i = end;
    }
}

test "expunge step budgets cap examined at 1024 rewritten at 256 and bytes at 64KiB" {
    const target = "u:budget-target-id";
    // A. Examined cap: 2,000 non-target records in open block.
    {
        var env: TestLmdb = undefined;
        try env.init(1 << 30);
        defer env.deinit();
        const db = &env.db;
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var h: Harness(LmdbBackend) = undefined;
        try h.init(db, .{
            .retention_days = null,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer h.deinit();

        {
            var batch = try db.writeBatch();
            var done = false;
            defer if (!done) batch.abort();
            const Store = audit_store.AuditStore(LmdbBackend);
            var st = (try Store.loadStateIn(&batch)).?;
            for (0..2000) |i| {
                var idb: [32]u8 = undefined;
                const id = try std.fmt.bufPrint(&idb, "u:fp-{d}", .{i});
                var f = expBaseSeedFields(.set_password, id);
                f.log_id = st.log_id;
                var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                const val = try audit_store.encodeRecord(&vb, &f);
                var kb: [11]u8 = undefined;
                try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, i + 1, 0), val);
            }
            st.next_seq = 2001;
            try Store.putState(&batch, &st);
            done = true;
            try batch.commit();
        }
        try h.w.initAuditState();
        const c = try expTestJobCreate(LmdbBackend, &h, target);
        try testing.expect(c.res == .ok);
        h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
        try testing.expect(h.w.expunge_job != null);
        try testing.expectEqual(@as(u64, 1024), h.w.expunge_job.?.examined);
        try testing.expectEqual(@as(u64, 0), h.w.expunge_job.?.records_changed);
        try testing.expectEqual(@as(u64, 0), h.w.expunge_job.?.write_txns);
        _ = try expTestDrivePure(&h.w, &clk, 10);
        var rtxn = try db.readTxn();
        defer rtxn.abort();
        const last = try audit_store.decodeExpungeLast((try rtxn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE_LAST)).?);
        try testing.expectEqual(@as(u64, 2000), last.examined);
        try testing.expectEqual(@as(u64, 0), last.records_changed);
    }

    // B. Rewrite count cap 256: 600 target records in open block.
    {
        var env: TestLmdb = undefined;
        try env.init(1 << 30);
        defer env.deinit();
        const db = &env.db;
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var h: Harness(LmdbBackend) = undefined;
        try h.init(db, .{
            .retention_days = null,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer h.deinit();
        {
            var batch = try db.writeBatch();
            var done = false;
            defer if (!done) batch.abort();
            const Store = audit_store.AuditStore(LmdbBackend);
            var st = (try Store.loadStateIn(&batch)).?;
            for (0..600) |i| {
                var f = expBaseSeedFields(.set_password, target);
                f.log_id = st.log_id;
                var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                const val = try audit_store.encodeRecord(&vb, &f);
                var kb: [11]u8 = undefined;
                try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, i + 1, 0), val);
            }
            st.next_seq = 601;
            try Store.putState(&batch, &st);
            done = true;
            try batch.commit();
        }
        try h.w.initAuditState();
        const c = try expTestJobCreate(LmdbBackend, &h, target);
        try testing.expect(c.res == .ok);
        const mono = clk.mono_ns.load(.monotonic);
        h.w.runExpungeStep(mono);
        try testing.expect(h.w.expunge_job != null);
        try testing.expectEqual(@as(u64, 256), h.w.expunge_job.?.records_changed);
        try testing.expectEqual(@as(u64, 256), h.w.expunge_job.?.fields_redacted);
        try testing.expectEqual(@as(u64, 8), h.w.expunge_job.?.markers_written);
        try testing.expectEqual(@as(u64, 1), h.w.expunge_job.?.write_txns);
        _ = try expTestDrivePure(&h.w, &clk, 100);
        const ms = try expTestCheckMarkers(LmdbBackend, db, target, true);
        try testing.expectEqual(@as(u64, 19), ms.proof_markers); // 18*32 + 24
        try testing.expectEqual(@as(u64, 1), ms.summaries);
        try testing.expectEqual(@as(u64, 600), ms.proofs);
        try expTestNoIdBytes(LmdbBackend, db, target);
    }

    // C. Byte cap 64 KiB: large cascade parts with id = target.
    {
        var env: TestLmdb = undefined;
        try env.init(1 << 30);
        defer env.deinit();
        const db = &env.db;
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var h: Harness(LmdbBackend) = undefined;
        try h.init(db, .{
            .retention_days = null,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer h.deinit();
        const big_id: []const u8 = &([_]u8{'x'} ** 200);
        const big_type: []const u8 = &([_]u8{'y'} ** 64);
        const big_edges = [_]audit_store.EdgeTriple{
            .{ .from = big_id, .edge_type = big_type, .to = big_id },
            .{ .from = big_id, .edge_type = big_type, .to = big_id },
            .{ .from = big_id, .edge_type = big_type, .to = big_id },
            .{ .from = big_id, .edge_type = big_type, .to = big_id },
            .{ .from = big_id, .edge_type = big_type, .to = big_id },
            .{ .from = big_id, .edge_type = big_type, .to = big_id },
            .{ .from = big_id, .edge_type = big_type, .to = big_id },
        };
        {
            var batch = try db.writeBatch();
            var done = false;
            defer if (!done) batch.abort();
            const Store = audit_store.AuditStore(LmdbBackend);
            var st = (try Store.loadStateIn(&batch)).?;
            for (0..60) |i| {
                var f = expBaseSeedFields(.delete_identity, target);
                f.credential_types = 1;
                f.edges = &big_edges;
                f.part = 0;
                f.more = false;
                f.log_id = st.log_id;
                var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                const val = try audit_store.encodeRecord(&vb, &f);
                var kb: [11]u8 = undefined;
                try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, i + 1, 0), val);
            }
            st.next_seq = 61;
            try Store.putState(&batch, &st);
            done = true;
            try batch.commit();
        }
        try h.w.initAuditState();
        const c = try expTestJobCreate(LmdbBackend, &h, target);
        try testing.expect(c.res == .ok);
        h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
        try testing.expect(h.w.expunge_job != null);
        const n_rewritten = h.w.expunge_job.?.records_changed;
        try testing.expect(n_rewritten > 0 and n_rewritten < 60);
        try testing.expect(n_rewritten < 256);
        // Measure key+value bytes of proven records from markers appended so far.
        var sum_bytes: u64 = 0;
        var proofs_seen: u64 = 0;
        {
            var rtxn = try db.readTxn();
            defer rtxn.abort();
            var it = try rtxn.iterator(audit_store.NS_AUDIT, "");
            defer it.deinit();
            while (try it.next()) |entry| {
                const d = try audit_store.decodeRecord(entry.value);
                if (d.op != .expunge_marker or !d.has_proofs_field) continue;
                for (d.proofs[0..d.proof_count]) |p| {
                    var kb: [11]u8 = undefined;
                    const v = (try rtxn.get(audit_store.NS_AUDIT, audit_store.recordKey(&kb, p.seq, p.part))).?;
                    sum_bytes += v.len + 11;
                    proofs_seen += 1;
                }
            }
        }
        try testing.expectEqual(n_rewritten, proofs_seen);
        try testing.expect(sum_bytes <= 64 * 1024);
        // Stopped on the conservative byte pre-check (max record + key reserve).
        try testing.expect(sum_bytes + audit_store.RECORD_MAX_BYTES + audit_store.RECORD_KEY_LEN > 64 * 1024);
        _ = try expTestDrivePure(&h.w, &clk, 200);
        try expTestNoIdBytes(LmdbBackend, db, target);
    }
}

test "expunge multi-step block keeps filter until finish rebuilds ignoring 24h and closes safely" {
    const target = "u:multi-step-block-person";
    // Part 1: one closed block spanning many steps.
    {
        var env: TestLmdb = undefined;
        try env.init(1 << 30);
        defer env.deinit();
        const db = &env.db;
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var h: Harness(LmdbBackend) = undefined;
        try h.init(db, .{
            .retention_days = null,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer h.deinit();
        {
            var batch = try db.writeBatch();
            var done = false;
            defer if (!done) batch.abort();
            const Store = audit_store.AuditStore(LmdbBackend);
            var st = (try Store.loadStateIn(&batch)).?;
            for (1..4097) |seq| {
                var idb: [32]u8 = undefined;
                const id: []const u8 = if (seq % 3 == 1)
                    target
                else
                    std.fmt.bufPrint(&idb, "u:filler-{d}", .{seq}) catch unreachable;
                var f = expBaseSeedFields(.set_password, id);
                f.log_id = st.log_id;
                var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                const val = try audit_store.encodeRecord(&vb, &f);
                var kb: [11]u8 = undefined;
                try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, seq, 0), val);
            }
            // One record in block 1 so block 0 is closed.
            var f1 = expBaseSeedFields(.set_password, "u:open-filler");
            f1.log_id = st.log_id;
            var vb1: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
            const val1 = try audit_store.encodeRecord(&vb1, &f1);
            var kb1: [11]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb1, 4097, 0), val1);
            st.next_seq = 4098;
            try Store.putState(&batch, &st);
            done = true;
            try batch.commit();
        }
        // Last rebuild only 1 guard hour ago (24 h cleanup rule would not rebuild).
        try expTestRebuildClosedMeta(LmdbBackend, db, RET_BASE_WALL - 3600);
        try h.w.initAuditState();

        var initial_filter: [audit_store.BLOOM_BYTES]u8 = undefined;
        {
            var rtxn = try db.readTxn();
            defer rtxn.abort();
            var fkb: [9]u8 = undefined;
            const raw = (try rtxn.get(audit_store.NS_AUDIT_META, audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, 0))).?;
            @memcpy(&initial_filter, raw);
            try testing.expect(audit_store.bloomHas(&initial_filter, target));
        }

        const c = try expTestJobCreate(LmdbBackend, &h, target);
        try testing.expect(c.res == .ok);
        h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
        try testing.expect(h.w.expunge_job != null);
        try testing.expect(h.w.expunge_job.?.block_changed);
        try testing.expect(h.w.expunge_job.?.pos_seq < 4096);

        // Intermediate steps: filter bytes untouched and keeps id; dirty set so
        // backup validator superset check holds mid-block.
        h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
        {
            var rtxn = try db.readTxn();
            defer rtxn.abort();
            var fkb: [9]u8 = undefined;
            const raw = (try rtxn.get(audit_store.NS_AUDIT_META, audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, 0))).?;
            try testing.expectEqualSlices(u8, &initial_filter, raw);
            var skb: [9]u8 = undefined;
            const bs = try audit_store.decodeBlockState((try rtxn.get(audit_store.NS_AUDIT_META, audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, 0))).?);
            try testing.expect(bs.dirty);
            const pj_raw = (try rtxn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE)).?;
            const pj = try audit_store.decodeExpungeJob(pj_raw);
            try testing.expect(pj.block_changed and pj.block_started);
        }
        // Backup-time filter check mid-block passes (target bits proven or absent).
        try expTestCheckClosedFilters(LmdbBackend, db, target);

        // Drive until cursor leaves block 0.
        var guard: usize = 0;
        while (h.w.expunge_job != null and h.w.expunge_job.?.pos_seq <= audit_store.blockLastSeq(0)) : (guard += 1) {
            try testing.expect(guard < 200);
            const due = h.w.next_expunge_mono_ns;
            const cur = clk.mono_ns.load(.monotonic);
            if (due > cur) clk.mono_ns.store(due, .monotonic);
            h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
        }
        try expTestCheckClosedFilters(LmdbBackend, db, target);
        _ = try expTestDrivePure(&h.w, &clk, 100);
        try expTestNoIdBytes(LmdbBackend, db, target);
    }

    // Part 2: open block partially redacted, then normal appends close the block.
    {
        var env: TestLmdb = undefined;
        try env.init(1 << 30);
        defer env.deinit();
        const db = &env.db;
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var h: Harness(LmdbBackend) = undefined;
        try h.init(db, .{
            .retention_days = null,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
            .batch_max = 64,
        });
        defer h.deinit();
        {
            var batch = try db.writeBatch();
            var done = false;
            defer if (!done) batch.abort();
            const Store = audit_store.AuditStore(LmdbBackend);
            var st = (try Store.loadStateIn(&batch)).?;
            for (1..301) |seq| {
                var f = expBaseSeedFields(.set_password, target);
                f.log_id = st.log_id;
                var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                const val = try audit_store.encodeRecord(&vb, &f);
                var kb: [11]u8 = undefined;
                try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, seq, 0), val);
            }
            st.next_seq = 301;
            try Store.putState(&batch, &st);
            done = true;
            try batch.commit();
        }
        try h.w.initAuditState();
        const c = try expTestJobCreate(LmdbBackend, &h, target);
        try testing.expect(c.res == .ok);
        // Step 1 rewrites 256 open-block records and stops inside open block.
        h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
        try testing.expect(h.w.expunge_job != null);
        try testing.expectEqual(@as(u64, 256), h.w.expunge_job.?.records_changed);
        try testing.expect(h.w.expunge_job.?.pos_seq < 300);

        // Normal writer group appends close block 0 while job is active. Use
        // non-recorded set_handle? set_handle needs identity; create_identity.
        const count_new = 4400;
        const alloc = std.heap.page_allocator;
        const flist = try alloc.alloc(Fields, count_new);
        defer alloc.free(flist);
        const id_bufs = try alloc.alloc([40]u8, count_new);
        defer alloc.free(id_bufs);
        for (flist, 0..) |*fp, i| {
            const id = try std.fmt.bufPrint(&id_bufs[i], "u:new-close-{d}", .{i});
            fp.* = identityFields(id, null);
        }
        try expTestRunFieldsBatch(LmdbBackend, &h, flist);
        // Block 0 is now closed and carries a stored filter written by close.
        {
            var rtxn = try db.readTxn();
            defer rtxn.abort();
            var fkb: [9]u8 = undefined;
            try testing.expect((try rtxn.get(audit_store.NS_AUDIT_META, audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, 0))) != null);
        }
        _ = try expTestDrivePure(&h.w, &clk, 500);
        try expTestNoIdBytes(LmdbBackend, db, target);
        try expTestCheckClosedFilters(LmdbBackend, db, target);
        var rtxn = try db.readTxn();
        defer rtxn.abort();
        const last = try audit_store.decodeExpungeLast((try rtxn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE_LAST)).?);
        try testing.expect(last.examined >= 4096);
    }
}

test "expunge job examines cascade deletion records appended during job and finishes at next_seq" {
    var env: TestLmdb = undefined;
    try env.init(1 << 30);
    defer env.deinit();
    const db = &env.db;
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var h: Harness(LmdbBackend) = undefined;
    try h.init(db, .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();

    const target = "cascade-target-person-77";
    // 1,100 records (over the 1,024 examine cap) with target in early records.
    {
        var batch = try db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        const Store = audit_store.AuditStore(LmdbBackend);
        var st = (try Store.loadStateIn(&batch)).?;
        for (1..1101) |seq| {
            const id: []const u8 = if (seq <= 300) target else "u:filler-before-cascade";
            var f = expBaseSeedFields(.set_password, id);
            f.log_id = st.log_id;
            var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
            const val = try audit_store.encodeRecord(&vb, &f);
            var kb: [11]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, seq, 0), val);
        }
        st.next_seq = 1101;
        try Store.putState(&batch, &st);
        done = true;
        try batch.commit();
    }
    try h.w.initAuditState();
    const c = try expTestJobCreate(LmdbBackend, &h, target);
    try testing.expect(c.res == .ok);

    // Step 1 stops at the 1,024 examined budget before reaching end of log.
    h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
    try testing.expect(h.w.expunge_job != null);
    try testing.expect(h.w.expunge_job.?.pos_seq <= 1101);

    // Append a deletion cascade record naming target in cascade edges while
    // job is still running (edges/ops naming target directly are refused by
    // decisions 2 and 4, so write the cascade record body at next_seq).
    var cascade_seq: u64 = 0;
    {
        var batch = try db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        const Store = audit_store.AuditStore(LmdbBackend);
        var st = (try Store.loadStateIn(&batch)).?;
        cascade_seq = st.next_seq;
        const triples = [_]audit_store.EdgeTriple{
            .{ .from = target, .edge_type = "member_of", .to = "u:cascade-owner" },
            .{ .from = "u:other-edge", .edge_type = "member_of", .to = "u:cascade-owner" },
        };
        var f = expBaseSeedFields(.delete_identity, "u:cascade-owner");
        f.credential_types = 0;
        f.edges = &triples;
        f.part = 0;
        f.more = false;
        f.log_id = st.log_id;
        var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
        const val = try audit_store.encodeRecord(&vb, &f);
        var kb: [11]u8 = undefined;
        try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, cascade_seq, 0), val);
        st.next_seq = cascade_seq + 1;
        try Store.putState(&batch, &st);
        done = true;
        try batch.commit();
    }
    // Refresh writer view of externally appended sequences (as group appends do).
    const persisted_job = h.w.expunge_job.?;
    try h.w.initAuditState();
    try testing.expect(h.w.expunge_job != null);
    try testing.expectEqual(persisted_job.pos_seq, h.w.expunge_job.?.pos_seq);

    _ = try expTestDrivePure(&h.w, &clk, 100);
    try expTestNoIdBytes(LmdbBackend, db, target);
    _ = try expTestCheckMarkers(LmdbBackend, db, target, true);

    var found_cascade = false;
    var txn = try db.readTxn();
    defer txn.abort();
    const st = (try audit_store.AuditStore(LmdbBackend).loadStateIn(&txn)).?;
    try testing.expect(st.next_seq > cascade_seq + 1);
    const last = try audit_store.decodeExpungeLast((try txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE_LAST)).?);
    try testing.expect(last.summary_seq > cascade_seq);

    var kb: [11]u8 = undefined;
    const d = try audit_store.decodeRecord((try txn.get(audit_store.NS_AUDIT, audit_store.recordKey(&kb, cascade_seq, 0))).?);
    try testing.expect(d.op == .delete_identity);
    found_cascade = true;
    try testing.expect(d.redaction_count != null);
    try testing.expectEqual(@as(u64, 1), d.redaction_count.?);
    try testing.expectEqualStrings("", d.edges[0].from);
    try testing.expectEqualStrings("u:cascade-owner", d.edges[0].to);
    try testing.expectEqualStrings("u:other-edge", d.edges[1].from);
    try testing.expectEqualStrings("member_of", d.edges[0].edge_type);
    try testing.expect(found_cascade);
}

fn expTestRawSetPassword(
    id: []const u8,
    wall_sec: u64,
    guard_sec: u64,
) audit_store.RecordFields {
    return .{
        .op = .set_password,
        .wall_sec = wall_sec,
        .wall_nsec = 0,
        .guard_sec = guard_sec,
        .guard_nsec = 0,
        .client = "orig-client",
        .transport = @intFromEnum(audit_store.Transport.unix),
        .peer_uid = 1001,
        .id = id,
    };
}

test "cleanup keeps marker while any proven record remains and sweep continues behind it" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    const t0 = RET_BASE_WALL;
    var clk = RetentionClock{};
    clk.set(t0, 0, 10 * std.time.ns_per_s);
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();

    const target = "u:marker-retention-person";
    const future_wall = t0 + 5 * 86_400;
    const old_g = t0 - 100_000;
    const seeds = [_]ExpTestSeed{
        .{ .seq = 1, .fields = expTestRawSetPassword(target, future_wall, old_g) },
        .{ .seq = 2, .fields = expTestRawSetPassword(target, future_wall, old_g) },
    };
    try expTestSeedRecords(MemoryBackend, &db, &seeds, t0);
    try h.w.initAuditState();
    const c = try expTestJobCreate(MemoryBackend, &h, target);
    try testing.expect(c.res == .ok);
    _ = try expTestDrivePure(&h.w, &clk, 20);
    // Proven seqs 1,2 remain (wall future); proof marker seq 3, summary seq 4.
    {
        var rtxn = try db.readTxn();
        defer rtxn.abort();
        var k3: [11]u8 = undefined;
        const m3 = try audit_store.decodeRecord((try rtxn.get(audit_store.NS_AUDIT, audit_store.recordKey(&k3, 3, 0))).?);
        try testing.expectEqual(audit_store.OpCode.expunge_marker, m3.op);
        try testing.expectEqual(@as(u8, 2), m3.proof_count);
        var k4: [11]u8 = undefined;
        const s4 = try audit_store.decodeRecord((try rtxn.get(audit_store.NS_AUDIT, audit_store.recordKey(&k4, 4, 0))).?);
        try testing.expectEqual(audit_store.OpCode.expunge_marker, s4.op);
        try testing.expectEqual(@as(u8, 0), s4.proof_count);
    }
    // Append aged ordinary record at seq 5 (behind marker and summary).
    try expTestSeedRecords(MemoryBackend, &db, &[_]ExpTestSeed{
        .{ .seq = 5, .fields = expTestRawSetPassword("u:aged-behind-marker", old_g, old_g) },
    }, t0);
    try h.w.initAuditState();
    try testing.expect(h.w.expunge_job == null);

    // Guard time makes marker and summary retention-eligible; proven records
    // still skipped by future wall so they remain present and prove marker.
    h.w.audit_guard_sec = t0 + 2 * 86_400;
    h.w.audit_guard_nsec = 0;
    h.w.next_record_cleanup_mono_ns = clk.mono_ns.load(.monotonic);
    h.w.runRecordCleanupStep(clk.mono_ns.load(.monotonic));

    {
        var rtxn = try db.readTxn();
        defer rtxn.abort();
        var k: [11]u8 = undefined;
        try testing.expect((try rtxn.get(audit_store.NS_AUDIT, audit_store.recordKey(&k, 1, 0))) != null);
        try testing.expect((try rtxn.get(audit_store.NS_AUDIT, audit_store.recordKey(&k, 2, 0))) != null);
        // Kept marker at seq 3 is still present and outside prune ranges.
        try testing.expect((try rtxn.get(audit_store.NS_AUDIT, audit_store.recordKey(&k, 3, 0))) != null);
        // Summary marker (no proofs) pruned by normal retention at seq 4, and
        // aged record behind kept marker at seq 5 pruned (sweep not stopped).
        try testing.expect((try rtxn.get(audit_store.NS_AUDIT, audit_store.recordKey(&k, 4, 0))) == null);
        try testing.expect((try rtxn.get(audit_store.NS_AUDIT, audit_store.recordKey(&k, 5, 0))) == null);
        try testing.expect(!audit_retention.seqInListedRange(&h.w.audit_prune, 3));
        try testing.expect(audit_retention.seqInListedRange(&h.w.audit_prune, 4));
        try testing.expect(audit_retention.seqInListedRange(&h.w.audit_prune, 5));
        try testing.expectEqual(@as(u64, 2), h.w.audit_prune.removed_records);
        const last = try audit_store.decodeExpungeLast((try rtxn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE_LAST)).?);
        try testing.expect(audit_retention.seqInListedRange(&h.w.audit_prune, last.summary_seq));
    }

    // Once proven records become old and are removed, next pass removes marker.
    h.w.audit_guard_sec = t0 + 10 * 86_400;
    h.w.audit_guard_nsec = 0;
    var pass: usize = 0;
    while (pass < 5) : (pass += 1) {
        h.w.next_record_cleanup_mono_ns = clk.mono_ns.load(.monotonic);
        h.w.runRecordCleanupStep(clk.mono_ns.load(.monotonic));
        var rtxn = try db.readTxn();
        var k: [11]u8 = undefined;
        const still = (try rtxn.get(audit_store.NS_AUDIT, audit_store.recordKey(&k, 3, 0))) != null;
        rtxn.abort();
        if (!still) break;
    }
    try testing.expectEqual(@as(u64, 5), h.w.audit_prune.removed_records);
}

test "cleanup and expunge on same block both orders and cleanup removes block under cursor" {
    const target = "u:cleanup-expunge-overlap";
    // Order A: cleanup first on aged block 0 (partial removal and full block 1
    // removal), then expunge redacts remaining target and finishes.
    {
        var env: TestLmdb = undefined;
        try env.init(1 << 30);
        defer env.deinit();
        const db = &env.db;
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var h: Harness(LmdbBackend) = undefined;
        try h.init(db, .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer h.deinit();
        {
            var batch = try db.writeBatch();
            var done = false;
            defer if (!done) batch.abort();
            const Store = audit_store.AuditStore(LmdbBackend);
            var st = (try Store.loadStateIn(&batch)).?;
            // Block 0 has 1,000 aged non-target, 200 target; block 1 100 aged target.
            var seq: u64 = 1;
            var k0: usize = 0;
            while (k0 < 1000) : (k0 += 1) {
                var idb: [32]u8 = undefined;
                const id = try std.fmt.bufPrint(&idb, "u:aged-keep-{d}", .{seq});
                var f = expTestRawSetPassword(id, RET_BASE_WALL - 10 * 86_400, RET_BASE_WALL - 10 * 86_400);
                f.log_id = st.log_id;
                var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                const val = try audit_store.encodeRecord(&vb, &f);
                var kb: [11]u8 = undefined;
                try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, seq, 0), val);
                seq += 1;
            }
            var k1: usize = 0;
            while (k1 < 200) : (k1 += 1) {
                var f = expTestRawSetPassword(target, RET_BASE_WALL - 10 * 86_400, RET_BASE_WALL - 10 * 86_400);
                f.log_id = st.log_id;
                var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                const val = try audit_store.encodeRecord(&vb, &f);
                var kb: [11]u8 = undefined;
                try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, seq, 0), val);
                seq += 1;
            }
            var k2: usize = 0;
            while (k2 < 100) : (k2 += 1) {
                var f = expTestRawSetPassword(target, RET_BASE_WALL - 10 * 86_400, RET_BASE_WALL - 10 * 86_400);
                f.log_id = st.log_id;
                var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                const val = try audit_store.encodeRecord(&vb, &f);
                var kb: [11]u8 = undefined;
                try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, seq, 0), val);
                seq += 1;
            }
            st.next_seq = seq;
            try Store.putState(&batch, &st);
            done = true;
            try batch.commit();
        }
        // Make block 0 closed by placing a marker/filler far ahead in seq 5000.
        try expTestSeedRecords(LmdbBackend, db, &[_]ExpTestSeed{
            .{ .seq = 9000, .fields = expTestRawSetPassword("u:far-open", RET_BASE_WALL, RET_BASE_WALL) },
        }, RET_BASE_WALL - 10 * 86_400);
        // Use young wall for seq 9000? Overwrite seq 9000 with young guard/wall so sweep stops there.
        try expTestSeedRecords(LmdbBackend, db, &[_]ExpTestSeed{
            .{ .seq = 9000, .fields = expTestRawSetPassword("u:far-open-young", RET_BASE_WALL, RET_BASE_WALL) },
        }, RET_BASE_WALL);
        try h.w.initAuditState();
        h.w.audit_guard_sec = RET_BASE_WALL;
        h.w.audit_guard_nsec = 0;
        h.w.next_record_cleanup_mono_ns = clk.mono_ns.load(.monotonic);
        h.w.runRecordCleanupStep(clk.mono_ns.load(.monotonic));
        try testing.expect(h.w.audit_prune.removed_records > 0);

        // Switch retention off for expunge drive and redact remaining target.
        h.w.config.retention_days = null;
        const c = try expTestJobCreate(LmdbBackend, &h, target);
        try testing.expect(c.res == .ok);
        _ = try expTestDrivePure(&h.w, &clk, 200);
        try expTestNoIdBytes(LmdbBackend, db, target);
        try expTestCheckClosedFilters(LmdbBackend, db, target);
    }

    // Order B1: expunge rewrites part of closed block, then cleanup removes
    // entire block under cursor, then expunge resumes and finishes.
    {
        var env: TestLmdb = undefined;
        try env.init(1 << 30);
        defer env.deinit();
        const db = &env.db;
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var h: Harness(LmdbBackend) = undefined;
        try h.init(db, .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer h.deinit();
        {
            var batch = try db.writeBatch();
            var done = false;
            defer if (!done) batch.abort();
            const Store = audit_store.AuditStore(LmdbBackend);
            var st = (try Store.loadStateIn(&batch)).?;
            for (1..4097) |s| {
                const id: []const u8 = if (s % 5 == 1) target else "u:block0-filler";
                var f = expTestRawSetPassword(id, RET_BASE_WALL, RET_BASE_WALL);
                f.log_id = st.log_id;
                var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                const val = try audit_store.encodeRecord(&vb, &f);
                var kb: [11]u8 = undefined;
                try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, s, 0), val);
            }
            var f2 = expTestRawSetPassword(target, RET_BASE_WALL, RET_BASE_WALL);
            f2.log_id = st.log_id;
            var vb2: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
            const val2 = try audit_store.encodeRecord(&vb2, &f2);
            var kb2: [11]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb2, 5000, 0), val2);
            st.next_seq = 5001;
            try Store.putState(&batch, &st);
            done = true;
            try batch.commit();
        }
        try expTestRebuildClosedMeta(LmdbBackend, db, RET_BASE_WALL);
        try h.w.initAuditState();
        const c = try expTestJobCreate(LmdbBackend, &h, target);
        try testing.expect(c.res == .ok);
        h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
        try testing.expect(h.w.expunge_job != null and h.w.expunge_job.?.block_changed);

        // Cleanup deletes every sequence of block 0 (1..4096) in one call.
        const seqs = try testing.allocator.alloc(u64, 4096);
        defer testing.allocator.free(seqs);
        for (seqs, 0..) |*sp, i| sp.* = i + 1;
        var new_prune = h.w.audit_prune;
        _ = try h.w.applyCleanupDelete(seqs, &new_prune);
        h.w.audit_prune = new_prune;
        try testing.expectEqual(@as(u64, 4096), h.w.audit_prune.removed_records);
        {
            var rtxn = try db.readTxn();
            defer rtxn.abort();
            var fkb: [9]u8 = undefined;
            try testing.expect((try rtxn.get(audit_store.NS_AUDIT_META, audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, 0))) == null);
        }
        _ = try expTestDrivePure(&h.w, &clk, 100);
        try expTestNoIdBytes(LmdbBackend, db, target);
        try testing.expectEqual(@as(u64, 0), h.w.published_expunge.failures.load(.acquire));
    }

    // Order B2: filter-missing removed block ahead of cursor is skipped.
    {
        var env: TestLmdb = undefined;
        try env.init(1 << 30);
        defer env.deinit();
        const db = &env.db;
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var h: Harness(LmdbBackend) = undefined;
        try h.init(db, .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer h.deinit();
        {
            var batch = try db.writeBatch();
            var done = false;
            defer if (!done) batch.abort();
            const Store = audit_store.AuditStore(LmdbBackend);
            var st = (try Store.loadStateIn(&batch)).?;
            const s0 = audit_store.blockFirstSeq(0);
            const s1 = audit_store.blockFirstSeq(1);
            const s2 = audit_store.blockFirstSeq(2);
            var fa = expTestRawSetPassword("u:other-in-b0", RET_BASE_WALL, RET_BASE_WALL);
            fa.log_id = st.log_id;
            var fb = expTestRawSetPassword(target, RET_BASE_WALL, RET_BASE_WALL);
            fb.log_id = st.log_id;
            var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
            var kb: [11]u8 = undefined;
            const va = try audit_store.encodeRecord(&vb, &fa);
            try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, s0, 0), va);
            const vb1 = try audit_store.encodeRecord(&vb, &fb);
            try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, s1, 0), vb1);
            const vb2 = try audit_store.encodeRecord(&vb, &fb);
            try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, s2, 0), vb2);
            st.next_seq = s2 + 1;
            try Store.putState(&batch, &st);
            done = true;
            try batch.commit();
        }
        try expTestRebuildClosedMeta(LmdbBackend, db, RET_BASE_WALL);
        try h.w.initAuditState();
        // Remove block 1 records and meta before expunge ever probes block 1.
        {
            var np = h.w.audit_prune;
            const one = [_]u64{audit_store.blockFirstSeq(1)};
            _ = try h.w.applyCleanupDelete(&one, &np);
            h.w.audit_prune = np;
        }
        const c = try expTestJobCreate(LmdbBackend, &h, target);
        try testing.expect(c.res == .ok);
        _ = try expTestDrivePure(&h.w, &clk, 50);
        try expTestNoIdBytes(LmdbBackend, db, target);
        try expTestCheckClosedFilters(LmdbBackend, db, target);
        try testing.expectEqual(@as(u64, 0), h.w.published_expunge.failures.load(.acquire));
    }
}

test "expunge failed step retries after 1s keeps job counts failures and rolls back commit error" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();

    const target = "u:exp-fail-step-secret-id";
    var seeds: [10]ExpTestSeed = undefined;
    for (&seeds, 0..) |*s, i| {
        s.* = .{ .seq = i + 1, .fields = expBaseSeedFields(.set_password, target) };
    }
    try expTestSeedRecords(MemoryBackend, &db, &seeds, RET_BASE_WALL);
    try h.w.initAuditState();

    const c = try expTestJobCreate(MemoryBackend, &h, target);
    try testing.expect(c.res == .ok);
    const mono0 = clk.mono_ns.load(.monotonic);

    h.w.test_expunge_fail_budget = 2;
    h.w.runExpungeStep(mono0);
    try testing.expect(h.w.expunge_job != null);
    try testing.expectEqual(@as(u64, 1), h.w.expunge_job.?.failures);
    try testing.expectEqual(@as(u64, 0), h.w.expunge_job.?.records_changed);
    try testing.expectEqual(mono0 + std.time.ns_per_s, h.w.next_expunge_mono_ns);
    try testing.expectEqual(@as(u64, 1), h.w.published_expunge.failures.load(.acquire));

    // Not due before 1 s elapsed.
    h.w.runExpungeStep(mono0 + 500 * std.time.ns_per_ms);
    try testing.expectEqual(@as(u64, 1), h.w.expunge_job.?.failures);

    const mono1 = mono0 + std.time.ns_per_s;
    clk.mono_ns.store(mono1, .monotonic);
    h.w.runExpungeStep(mono1);
    try testing.expectEqual(@as(u64, 2), h.w.expunge_job.?.failures);
    try testing.expectEqual(mono1 + std.time.ns_per_s, h.w.next_expunge_mono_ns);

    // Third attempt hits real commit failure on write batch: cursor and audit
    // state roll back, nothing partially rewritten or marked, job kept.
    const mono2 = mono1 + std.time.ns_per_s;
    clk.mono_ns.store(mono2, .monotonic);
    const seq_before = h.w.audit_state.next_seq;
    db.fail_commit.store(1, .monotonic);
    h.w.runExpungeStep(mono2);
    try testing.expect(h.w.expunge_job != null);
    try testing.expectEqual(@as(u64, 3), h.w.expunge_job.?.failures);
    try testing.expectEqual(@as(u64, 0), h.w.expunge_job.?.records_changed);
    try testing.expectEqual(@as(u64, 1), h.w.expunge_job.?.pos_seq);
    try testing.expectEqual(seq_before, h.w.audit_state.next_seq);
    try testing.expectEqual(@as(u64, 10), try testCountAudit(MemoryBackend, &db));
    {
        var rtxn = try db.readTxn();
        defer rtxn.abort();
        const st = (try audit_store.AuditStore(MemoryBackend).loadStateIn(&rtxn)).?;
        try testing.expectEqual(seq_before, st.next_seq);
        var kb: [11]u8 = undefined;
        const r1 = try audit_store.decodeRecord((try rtxn.get(audit_store.NS_AUDIT, audit_store.recordKey(&kb, 1, 0))).?);
        try testing.expectEqualStrings(target, r1.id.?);
        try testing.expect(r1.redaction_count == null);
        const pj_raw = (try rtxn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE)).?;
        try testing.expect(std.mem.indexOf(u8, pj_raw, target) != null); // job key holds it while running
        const pj = try audit_store.decodeExpungeJob(pj_raw);
        try testing.expectEqual(@as(u64, 3), pj.failures);
    }
    try testing.expectEqual(mono2 + std.time.ns_per_s, h.w.next_expunge_mono_ns);

    // Retry after next 1 s pause succeeds and job completes cleanly.
    _ = try expTestDrivePure(&h.w, &clk, 50);
    try expTestNoIdBytes(MemoryBackend, &db, target);
    _ = try expTestCheckMarkers(MemoryBackend, &db, target, true);
}

test "expunge undecodable record blocks status with sequence retries 60s and no partial commit" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();

    const target = "u:undecodable-block-target-person";
    const seeds = [_]ExpTestSeed{
        .{ .seq = 1, .fields = expBaseSeedFields(.set_password, target) },
        .{ .seq = 2, .fields = expBaseSeedFields(.set_password, target) },
        .{ .seq = 3, .fields = expBaseSeedFields(.set_password, "u:ok-3") },
        .{ .seq = 4, .fields = expBaseSeedFields(.set_password, "u:ok-4") },
        .{ .seq = 5, .fields = expBaseSeedFields(.set_password, "u:ok-5") },
    };
    try expTestSeedRecords(MemoryBackend, &db, &seeds, RET_BASE_WALL);
    try h.w.initAuditState();

    // Corrupt seq 5 after startup; seq 1 and 2 before it name target so a
    // non-atomic step would wrongly commit their rewrites without seq 5.
    {
        var batch = try db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        var kb: [11]u8 = undefined;
        try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, 5, 0), "\xff\xff\x00corrupt");
        done = true;
        try batch.commit();
    }

    const c = try expTestJobCreate(MemoryBackend, &h, target);
    try testing.expect(c.res == .ok);
    const mono0 = clk.mono_ns.load(.monotonic);
    h.w.runExpungeStep(mono0);

    try testing.expect(h.w.expunge_job != null);
    const job1 = h.w.expunge_job.?;
    try testing.expect(job1.blocked);
    try testing.expectEqual(@as(u64, 5), job1.blocked_seq);
    try testing.expectEqual(@as(u64, 1), job1.failures);
    try testing.expectEqual(@as(u64, 0), job1.records_changed);
    try testing.expectEqual(@as(u64, 1), job1.pos_seq);
    try testing.expectEqual(mono0 + 60 * std.time.ns_per_s, h.w.next_expunge_mono_ns);
    try testing.expectEqual(@as(u64, 1), h.w.published_expunge.blocked.load(.acquire));
    try testing.expectEqual(@as(u64, 5), h.w.published_expunge.blocked_seq.load(.acquire));
    try testing.expectEqual(@as(u64, 1), h.w.published_expunge.running.load(.acquire));

    // Aborted step committed no rewrite of seq 1/2 and no marker (next_seq=6).
    {
        var rtxn = try db.readTxn();
        defer rtxn.abort();
        var kb: [11]u8 = undefined;
        const r1 = try audit_store.decodeRecord((try rtxn.get(audit_store.NS_AUDIT, audit_store.recordKey(&kb, 1, 0))).?);
        try testing.expectEqualStrings(target, r1.id.?);
        try testing.expect(r1.redaction_count == null);
        try testing.expectEqual(@as(u64, 5), try testCountAudit(MemoryBackend, &db));
        const st = (try audit_store.AuditStore(MemoryBackend).loadStateIn(&rtxn)).?;
        try testing.expectEqual(@as(u64, 6), st.next_seq);
        const pj = try audit_store.decodeExpungeJob((try rtxn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE)).?);
        try testing.expect(pj.blocked and pj.blocked_seq == 5 and pj.failures == 1);
    }

    // Retry only at 60 s boundary; second failure still blocked and 60 s timer.
    h.w.runExpungeStep(mono0 + 59 * std.time.ns_per_s);
    try testing.expectEqual(@as(u64, 1), h.w.expunge_job.?.failures);
    h.w.runExpungeStep(mono0 + 60 * std.time.ns_per_s);
    try testing.expectEqual(@as(u64, 2), h.w.expunge_job.?.failures);
    try testing.expect(h.w.expunge_job.?.blocked);
    try testing.expectEqual(mono0 + 120 * std.time.ns_per_s, h.w.next_expunge_mono_ns);

    // Operator action: repair (or remove) the corrupt record; job then resumes.
    {
        var batch = try db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        var f = expBaseSeedFields(.set_password, "u:repaired-record");
        var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
        const val = try audit_store.encodeRecord(&vb, &f);
        var kb: [11]u8 = undefined;
        try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, 5, 0), val);
        done = true;
        try batch.commit();
    }
    // One step at the 60 s due time unblocks; finish rest.
    clk.mono_ns.store(mono0 + 120 * std.time.ns_per_s, .monotonic);
    h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
    if (h.w.expunge_job) |j| try testing.expect(!j.blocked);
    _ = try expTestDrivePure(&h.w, &clk, 20);
    try expTestNoIdBytes(MemoryBackend, &db, target);
    _ = try expTestCheckMarkers(MemoryBackend, &db, target, true);
    try testing.expectEqual(@as(u64, 0), h.w.published_expunge.running.load(.acquire));
}

test "expunge restart mid multi-step job reloads persisted cursor and finishes exact totals" {
    var env: TestLmdb = undefined;
    try env.init(1 << 30);
    defer env.deinit();
    const db = &env.db;
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var h: Harness(LmdbBackend) = undefined;
    try h.init(db, .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();

    const target = "u:restart-expunge-exact-totals-id";
    {
        var batch = try db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        const Store = audit_store.AuditStore(LmdbBackend);
        var st = (try Store.loadStateIn(&batch)).?;
        for (1..3001) |seq| {
            var f = expBaseSeedFields(.set_password, target);
            f.log_id = st.log_id;
            var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
            const val = try audit_store.encodeRecord(&vb, &f);
            var kb: [11]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, seq, 0), val);
        }
        st.next_seq = 3001;
        try Store.putState(&batch, &st);
        done = true;
        try batch.commit();
    }
    try h.w.initAuditState();
    const c = try expTestJobCreate(LmdbBackend, &h, target);
    try testing.expect(c.res == .ok);
    h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
    h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
    try testing.expect(h.w.expunge_job != null);

    var persisted: audit_store.ExpungeJob = undefined;
    {
        var rtxn = try db.readTxn();
        defer rtxn.abort();
        persisted = try audit_store.decodeExpungeJob((try rtxn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE)).?);
    }
    try testing.expect(persisted.records_changed > 0 and persisted.pos_seq < 3001);

    // Fresh Writer instance on same DB simulates full restart reload.
    var ep2 = try born.EvPort.init(testing.allocator);
    defer ep2.deinit();
    var w2: Writer(LmdbBackend) = undefined;
    try w2.init(testing.allocator, db, testCredentialRing(), .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w2.deinit();
    try testing.expect(w2.expunge_job != null);
    try testing.expectEqual(persisted.pos_seq, w2.expunge_job.?.pos_seq);
    try testing.expectEqual(persisted.records_changed, w2.expunge_job.?.records_changed);
    try testing.expectEqual(c.job.?.receipt_id, w2.expunge_job.?.receipt_id);

    _ = try expTestDrivePure(&w2, &clk, 200);
    try testing.expect(w2.expunge_job == null);
    try expTestNoIdBytes(LmdbBackend, db, target);
    try expTestCheckClosedFilters(LmdbBackend, db, target);
    const ms = try expTestCheckMarkers(LmdbBackend, db, target, true);
    try testing.expectEqual(@as(u64, 3000), ms.proofs);
    var rtxn = try db.readTxn();
    defer rtxn.abort();
    const last = try audit_store.decodeExpungeLast((try rtxn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE_LAST)).?);
    try testing.expectEqual(@as(u64, 3000), last.records_changed);
    try testing.expectEqual(c.job.?.receipt_id, last.receipt_id);
}

const ExpOrderState = struct {
    mutex: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    from_bufs: [3][32]u8 = undefined,
    from_slices: [3][]const u8 = undefined,
    paused_once: bool = false,
    release: bool = false,
    timed_out: bool = false,
    checked: bool = false,
    stored_count: u8 = 0,
    db_read_failed: bool = false,
};

fn expOrderPreDrainHook(ctx: ?*anyopaque, w: *Writer(MemoryBackend), dirty_steps: u64) void {
    _ = dirty_steps;
    const s: *ExpOrderState = @ptrCast(@alignCast(ctx.?));
    s.mutex.lock();
    defer s.mutex.unlock();
    if (!s.paused_once and w.expunge_job != null and w.expunge_job.?.steps >= 1) {
        s.paused_once = true;
        s.cond.broadcast();
        const deadline = std.time.nanoTimestamp() + 30 * std.time.ns_per_s;
        while (!s.release and !s.timed_out) {
            const rem = deadline - std.time.nanoTimestamp();
            if (rem <= 0) {
                s.timed_out = true;
                break;
            }
            s.cond.timedWait(&s.mutex, @intCast(@min(rem, std.time.ns_per_s))) catch |err| {
                if (err == error.Timeout and std.time.nanoTimestamp() >= deadline) s.timed_out = true;
            };
        }
    }
}

/// Runs on the writer thread at the start of each expunge step (inside
/// `runDueMaintenanceStep` -> `runExpungeStep`, i.e. after `processTaken` in
/// the correct loop order). With order reversed this hook runs before the
/// queued writes commit and observes stored_count = 0 instead of 3.
fn expOrderPreStepHook(ctx: ?*anyopaque, w: *Writer(MemoryBackend)) void {
    const s: *ExpOrderState = @ptrCast(@alignCast(ctx.?));
    s.mutex.lock();
    const do_check = s.release and !s.checked;
    s.mutex.unlock();
    if (!do_check) return;

    var cnt: u8 = 0;
    var txn = w.db.readTxn() catch {
        s.db_read_failed = true;
        return;
    };
    defer txn.abort();
    for (s.from_slices) |from| {
        var kb: [96]u8 = undefined;
        const key = std.fmt.bufPrint(&kb, "{s}\x00t\x00u:exp-ord-target", .{from}) catch continue;
        const row = txn.get(edge_store_mod.NS_EDGES, key) catch {
            s.db_read_failed = true;
            return;
        };
        if (row != null) cnt += 1;
    }
    txn.abort();

    s.mutex.lock();
    s.stored_count = cnt;
    s.checked = true;
    s.cond.broadcast();
    s.mutex.unlock();
}

test "queued writes committed before next expunge step on writer thread" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();

    var seeds: [600]ExpTestSeed = undefined;
    for (&seeds, 0..) |*sp, i| {
        sp.* = .{ .seq = i + 1, .fields = expBaseSeedFields(.set_password, "u:exp-order-target-person") };
    }
    try expTestSeedRecords(MemoryBackend, &db, &seeds, RET_BASE_WALL);
    try h.w.initAuditState();

    const c = try expTestJobCreate(MemoryBackend, &h, "u:exp-order-target-person");
    try testing.expect(c.res == .ok);

    var st: ExpOrderState = .{};
    for (0..3) |i| {
        st.from_slices[i] = std.fmt.bufPrint(&st.from_bufs[i], "u:exp-ord-{d}", .{i}) catch unreachable;
    }
    h.w.test_loop_pre_drain = expOrderPreDrainHook;
    h.w.test_loop_pre_drain_ctx = &st;
    h.w.test_pre_expunge_step = expOrderPreStepHook;
    h.w.test_pre_expunge_step_ctx = &st;

    try h.w.start();
    {
        st.mutex.lock();
        defer st.mutex.unlock();
        const deadline = std.time.nanoTimestamp() + 30 * std.time.ns_per_s;
        while (!st.paused_once and !st.timed_out) {
            const rem = deadline - std.time.nanoTimestamp();
            if (rem <= 0) {
                st.timed_out = true;
                break;
            }
            st.cond.timedWait(&st.mutex, @intCast(@min(rem, std.time.ns_per_s))) catch |err| {
                if (err == error.Timeout and std.time.nanoTimestamp() >= deadline) st.timed_out = true;
            };
        }
        try testing.expect(st.paused_once);
        try testing.expect(!st.timed_out);

        for (0..3) |i| {
            try h.submit(@intCast(i), .{ .add_edge = .{
                .from = st.from_slices[i],
                .edge_type = "t",
                .to = "u:exp-ord-target",
            } });
        }
        clk.mono_ns.store(clk.mono_ns.load(.monotonic) + 2 * std.time.ns_per_s, .monotonic);
        st.release = true;
        st.cond.broadcast();
    }
    h.w.signalMaintenanceForTest();

    var results: [3]Result = undefined;
    try h.collect(&results);
    h.w.stop();

    for (results) |r| try testing.expect(r == .ok);
    try testing.expect(!st.timed_out);
    try testing.expect(!st.db_read_failed);
    try testing.expect(st.checked);
    try testing.expectEqual(@as(u8, 3), st.stored_count);
}

test "all three schedules with backlogs keep own limits bounds and never skip another pause" {
    var env: TestLmdb = undefined;
    try env.init(2 << 30);
    defer env.deinit();
    const db = &env.db;
    const t0 = RET_BASE_WALL;
    var clk = RetentionClock{};
    clk.set(t0, 0, 10 * std.time.ns_per_s);
    var h: Harness(LmdbBackend) = undefined;
    try h.init(db, .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
        .batch_max = 64,
    });
    defer h.deinit();

    const target = "u:three-schedules-target-person-id";
    const Store = audit_store.AuditStore(LmdbBackend);

    // Seed four regions in bounded LMDB batches (well below TxnFull):
    // blocks 0..11: aged backlog (4800); blocks 12..51: young dirty due blocks
    // (40 * 50); blocks 52..71: target in closed positive blocks (20 * 1000);
    // block 80: one open filler record so open block never touched by sweep.
    {
        var seq_counter: u64 = 1;
        _ = &seq_counter;
        var block: u64 = 0;
        while (block <= 80) : (block += 1) {
            var b = try db.writeBatch();
            var done = false;
            defer if (!done) b.abort();
            var st = (try Store.loadStateIn(&b)).?;
            var filter: [audit_store.BLOOM_BYTES]u8 = undefined;
            audit_store.bloomClear(&filter);
            var count: u64 = 0;
            var base_wall: u64 = t0;
            const start_seq = audit_store.blockFirstSeq(block);
            if (block < 12) {
                base_wall = t0 - 10 * 86_400;
                for (0..400) |j| {
                    var idb: [40]u8 = undefined;
                    const id = try std.fmt.bufPrint(&idb, "u:sched-aged-{d}-{d}", .{ block, j });
                    var f = expTestRawSetPassword(id, base_wall, base_wall);
                    f.log_id = st.log_id;
                    var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                    const val = try audit_store.encodeRecord(&vb, &f);
                    var kb: [11]u8 = undefined;
                    try b.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, start_seq + j, 0), val);
                    audit_store.bloomAdd(&filter, id);
                    count += 1;
                }
            } else if (block >= 12 and block < 52) {
                for (0..50) |j| {
                    var idb: [40]u8 = undefined;
                    const id = try std.fmt.bufPrint(&idb, "u:sched-dirty-{d}-{d}", .{ block, j });
                    var f = expTestRawSetPassword(id, t0, t0);
                    f.log_id = st.log_id;
                    var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                    const val = try audit_store.encodeRecord(&vb, &f);
                    var kb: [11]u8 = undefined;
                    try b.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, start_seq + j, 0), val);
                    audit_store.bloomAdd(&filter, id);
                    count += 1;
                }
            } else if (block >= 52 and block < 72) {
                for (0..1000) |j| {
                    var f = expTestRawSetPassword(target, t0, t0);
                    f.log_id = st.log_id;
                    var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                    const val = try audit_store.encodeRecord(&vb, &f);
                    var kb: [11]u8 = undefined;
                    try b.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, start_seq + j, 0), val);
                }
                audit_store.bloomAdd(&filter, target);
                count = 1000;
            } else if (block == 80) {
                var f = expTestRawSetPassword("u:sched-open-filler", t0, t0);
                f.log_id = st.log_id;
                var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                const val = try audit_store.encodeRecord(&vb, &f);
                var kb: [11]u8 = undefined;
                try b.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, start_seq, 0), val);
                audit_store.bloomAdd(&filter, "u:sched-open-filler");
                count = 1;
            }
            if (count > 0 and block != 80) {
                var fkb: [9]u8 = undefined;
                try b.put(audit_store.NS_AUDIT_META, audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, block), &filter);
                const dirty = block >= 12 and block < 52;
                const bs = audit_store.BlockState{
                    .min_wall_sec = base_wall,
                    .max_wall_sec = base_wall,
                    .last_rebuild_sec = if (dirty) t0 - 25 * 3600 else t0,
                    .dirty = dirty,
                };
                var bb: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
                var skb: [9]u8 = undefined;
                try b.put(audit_store.NS_AUDIT_META, audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, block), try audit_store.encodeBlockState(&bb, &bs));
            }
            if (block == 80) {
                st.next_seq = start_seq + 1;
                try Store.putState(&b, &st);
            }
            done = true;
            try b.commit();
        }
    }
    try h.w.initAuditState();
    h.w.audit_guard_sec = t0;
    h.w.audit_guard_nsec = 0;

    const c = try expTestJobCreate(LmdbBackend, &h, target);
    try testing.expect(c.res == .ok);

    // Deterministic injected-clock loop: at most 6 complete 1 s windows, never
    // crossing a window boundary mid-step. Jumps straight to next due or window
    // boundary so no real time passes and idle gaps cost one no-op turn.
    const ns_s = std.time.ns_per_s;
    var t = clk.mono_ns.load(.monotonic);
    const t_start = t;
    var bucket: u64 = 0;
    var rec_w: u64 = 0;
    var blk_w: u64 = 0;
    var exp_w: u64 = 0;

    var prev_rec_tx = h.w.stats_cleanup_txns.load(.monotonic);
    var prev_blk_rb = h.w.stats_filter_rebuilds.load(.monotonic);
    var prev_exp_wt = h.w.published_expunge.write_txns.load(.acquire);
    var prev_rec_sc = h.w.stats_cleanup_scans.load(.monotonic);
    var prev_blk_st = h.w.dirty_steps_completed;
    var prev_exp_st = h.w.published_expunge.steps.load(.acquire);

    var exp_in_rec_pause = false;
    var exp_in_blk_pause = false;
    var rec_in_exp_pause = false;
    var blk_in_exp_pause = false;
    var rec_in_blk_pause = false;
    var blk_in_rec_pause = false;

    var turns: usize = 0;
    while (bucket < 6) {
        turns += 1;
        try testing.expect(turns < 500_000);
        var cand: u64 = t + 10 * std.time.ns_per_ms;
        for ([_]u64{
            h.w.next_record_cleanup_mono_ns,
            h.w.next_block_scan_mono_ns,
            h.w.next_expunge_mono_ns,
        }) |due| {
            if (due > t and due < cand) cand = due;
        }
        const b_end = t_start + (bucket + 1) * ns_s;
        t = @min(cand, b_end);
        clk.mono_ns.store(t, .monotonic);

        if (t >= b_end) {
            // Every window's write transactions stay within its own 16/s cap.
            try testing.expect(rec_w <= 16);
            try testing.expect(blk_w <= 16);
            try testing.expect(exp_w <= 16);
            rec_w = 0;
            blk_w = 0;
            exp_w = 0;
            bucket += 1;
            if (bucket == 6) break;
        }

        const rec_paused = t < h.w.next_record_cleanup_mono_ns;
        const blk_paused = t < h.w.next_block_scan_mono_ns;
        const exp_paused = t < h.w.next_expunge_mono_ns;

        h.w.runOneCleanupStep(t);

        const cur_rec_tx = h.w.stats_cleanup_txns.load(.monotonic);
        const cur_blk_rb = h.w.stats_filter_rebuilds.load(.monotonic);
        const cur_exp_wt = h.w.published_expunge.write_txns.load(.acquire);
        const cur_rec_sc = h.w.stats_cleanup_scans.load(.monotonic);
        const cur_blk_st = h.w.dirty_steps_completed;
        const cur_exp_st = h.w.published_expunge.steps.load(.acquire);

        const rec_ran = cur_rec_sc != prev_rec_sc;
        const blk_ran = cur_blk_st != prev_blk_st;
        const exp_ran = cur_exp_st != prev_exp_st;
        const ran_count: u8 = (if (rec_ran) @as(u8, 1) else 0) +
            (if (blk_ran) @as(u8, 1) else 0) +
            (if (exp_ran) @as(u8, 1) else 0);
        // At most one schedule's unit per writer maintenance call.
        try testing.expect(ran_count <= 1);
        // Never run an expunge unit before its own due time.
        if (exp_ran) try testing.expect(!exp_paused);

        rec_w += cur_rec_tx - prev_rec_tx;
        blk_w += cur_blk_rb - prev_blk_rb;
        exp_w += cur_exp_wt - prev_exp_wt;
        try testing.expect(h.w.rebuild_pass_txns <= 16);

        if (exp_ran and rec_paused) exp_in_rec_pause = true;
        if (exp_ran and blk_paused) exp_in_blk_pause = true;
        if (rec_ran and exp_paused) rec_in_exp_pause = true;
        if (blk_ran and exp_paused) blk_in_exp_pause = true;
        if (rec_ran and blk_paused) rec_in_blk_pause = true;
        if (blk_ran and rec_paused) blk_in_rec_pause = true;

        prev_rec_tx = cur_rec_tx;
        prev_blk_rb = cur_blk_rb;
        prev_exp_wt = cur_exp_wt;
        prev_rec_sc = cur_rec_sc;
        prev_blk_st = cur_blk_st;
        prev_exp_st = cur_exp_st;
    }

    // Each schedule ran while each other schedule was in its own pause.
    try testing.expect(exp_in_rec_pause);
    try testing.expect(exp_in_blk_pause);
    try testing.expect(rec_in_exp_pause);
    try testing.expect(blk_in_exp_pause);
    try testing.expect(rec_in_blk_pause);
    try testing.expect(blk_in_rec_pause);
    // All three did substantial work in the run.
    try testing.expect(h.w.audit_prune.removed_records > 0);
    try testing.expect(h.w.stats_filter_rebuilds.load(.monotonic) > 0);
    try testing.expect(h.w.published_expunge.records_changed.load(.acquire) > 0 or h.w.expunge_job == null);
}

fn testTimeLe(a_s: u64, a_n: u32, b_s: u64, b_n: u32) bool {
    return a_s < b_s or (a_s == b_s and a_n <= b_n);
}

/// Compares every closed block filter and block state with one built from
/// the currently remaining records: exact bytes and min/max when clean,
/// superset bits and bounding min/max when dirty, and no leaked target bits
/// outside expected positions. With `require_all_clean` every non-empty
/// closed block must be non-dirty exact (and empty closed blocks have no
/// `0x10`/`0x11` keys).
fn expectClosedFiltersMatchRemaining(
    comptime Backend: type,
    db: *Backend,
    target: []const u8,
    require_all_clean: bool,
) !void {
    var txn = try db.readTxn();
    defer txn.abort();
    const st = (try audit_store.AuditStore(Backend).loadStateIn(&txn)).?;
    var target_filter: [audit_store.BLOOM_BYTES]u8 = undefined;
    audit_store.bloomClear(&target_filter);
    audit_store.bloomAdd(&target_filter, target);

    var b: u64 = 0;
    while (audit_store.blockLastSeq(b) < st.next_seq) : (b += 1) {
        var expected: [audit_store.BLOOM_BYTES]u8 = undefined;
        audit_store.bloomClear(&expected);
        var has_any = false;
        var min_s: u64 = 0;
        var min_n: u32 = 0;
        var max_s: u64 = 0;
        var max_n: u32 = 0;
        {
            var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            const sk = audit_store.recordKey(&kb, audit_store.blockFirstSeq(b), 0);
            var it = try txn.iteratorFrom(
                audit_store.NS_AUDIT,
                &[_]u8{audit_store.RECORD_PREFIX},
                sk,
            );
            defer it.deinit();
            while (try it.next()) |entry| {
                const seq = audit_store.keySeq(entry.key) orelse return error.BadKey;
                if (seq > audit_store.blockLastSeq(b) or seq >= st.next_seq) break;
                const d = try audit_store.decodeRecord(entry.value);
                audit_store.addDecodedIdsToFilter(&d, &expected);
                if (!has_any) {
                    has_any = true;
                    min_s = d.wall_sec;
                    min_n = d.wall_nsec;
                    max_s = d.wall_sec;
                    max_n = d.wall_nsec;
                } else {
                    const mn = audit_store.timeMin(min_s, min_n, d.wall_sec, d.wall_nsec);
                    min_s = mn.sec;
                    min_n = mn.nsec;
                    const mx = audit_store.timeMax(max_s, max_n, d.wall_sec, d.wall_nsec);
                    max_s = mx.sec;
                    max_n = mx.nsec;
                }
            }
        }
        var fkb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        const fk = audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, b);
        var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, b);
        const stored = try txn.get(audit_store.NS_AUDIT_META, fk);
        const sraw = try txn.get(audit_store.NS_AUDIT_META, skey);
        if (!has_any) {
            if (require_all_clean) {
                try testing.expect(stored == null and sraw == null);
            }
            continue;
        }
        try testing.expect(stored != null and sraw != null);
        try testing.expectEqual(@as(usize, audit_store.BLOOM_BYTES), stored.?.len);
        const bs = try audit_store.decodeBlockState(sraw.?);
        if (bs.dirty) {
            try testing.expect(!require_all_clean);
            for (0..audit_store.BLOOM_BYTES) |i| {
                try testing.expectEqual(expected[i], stored.?[i] & expected[i]);
            }
            try testing.expect(testTimeLe(bs.min_wall_sec, bs.min_wall_nsec, min_s, min_n));
            try testing.expect(testTimeLe(max_s, max_n, bs.max_wall_sec, bs.max_wall_nsec));
        } else {
            try testing.expectEqualSlices(u8, &expected, stored.?);
            try testing.expectEqual(min_s, bs.min_wall_sec);
            try testing.expectEqual(min_n, bs.min_wall_nsec);
            try testing.expectEqual(max_s, bs.max_wall_sec);
            try testing.expectEqual(max_n, bs.max_wall_nsec);
        }
        for (0..audit_store.BLOOM_BYTES) |i| {
            try testing.expectEqual(@as(u8, 0), (stored.?[i] & target_filter[i]) & ~expected[i]);
        }
    }
}

fn expectOpenAccumulatorExact(
    comptime Backend: type,
    db: *Backend,
    w: anytype,
) !void {
    var txn = try db.readTxn();
    defer txn.abort();
    const st = (try audit_store.AuditStore(Backend).loadStateIn(&txn)).?;
    const ob = w.audit_open_block;
    var expected: [audit_store.BLOOM_BYTES]u8 = undefined;
    audit_store.bloomClear(&expected);
    var has_any = false;
    var min_s: u64 = 0;
    var min_n: u32 = 0;
    var max_s: u64 = 0;
    var max_n: u32 = 0;
    var count: u32 = 0;
    var last_seq: ?u64 = null;
    {
        var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
        const sk = audit_store.recordKey(&kb, audit_store.blockFirstSeq(ob), 0);
        var it = try txn.iteratorFrom(
            audit_store.NS_AUDIT,
            &[_]u8{audit_store.RECORD_PREFIX},
            sk,
        );
        defer it.deinit();
        while (try it.next()) |entry| {
            const seq = audit_store.keySeq(entry.key) orelse return error.BadKey;
            if (seq < audit_store.blockFirstSeq(ob) or seq >= st.next_seq) continue;
            if (audit_store.blockNumberOfSeq(seq) != ob) break;
            const d = try audit_store.decodeRecord(entry.value);
            audit_store.addDecodedIdsToFilter(&d, &expected);
            if (!has_any) {
                has_any = true;
                min_s = d.wall_sec;
                min_n = d.wall_nsec;
                max_s = d.wall_sec;
                max_n = d.wall_nsec;
            } else {
                const mn = audit_store.timeMin(min_s, min_n, d.wall_sec, d.wall_nsec);
                min_s = mn.sec;
                min_n = mn.nsec;
                const mx = audit_store.timeMax(max_s, max_n, d.wall_sec, d.wall_nsec);
                max_s = mx.sec;
                max_n = mx.nsec;
            }
            if (last_seq == null or last_seq.? != seq) {
                count += 1;
                last_seq = seq;
            }
        }
    }
    if (!has_any) {
        min_s = 0;
        min_n = 0;
        max_s = 0;
        max_n = 0;
    }
    try testing.expectEqualSlices(u8, &expected, &w.audit_open_filter);
    try testing.expectEqual(count, w.audit_open_count);
    try testing.expectEqual(min_s, w.audit_open_min_sec);
    try testing.expectEqual(min_n, w.audit_open_min_nsec);
    try testing.expectEqual(max_s, w.audit_open_max_sec);
    try testing.expectEqual(max_n, w.audit_open_max_nsec);
}

/// Seeds multi-part `delete_identity` records (`seq`..`seq+seqs-1`) with
/// `parts_per` parts each. Every `target_mod`-th sequence (when non-zero)
/// names `target` in part 0. Returns next sequence after the seeded span.
fn seedDeleteParts(
    comptime Backend: type,
    db: *Backend,
    first_seq: u64,
    seqs: usize,
    parts_per: u16,
    wall_sec: u64,
    target: []const u8,
    target_mod: u64,
) !u64 {
    const Store = audit_store.AuditStore(Backend);
    var edges: [7]audit_store.EdgeTriple = undefined;
    for (&edges) |*e| e.* = .{ .from = "", .edge_type = "member_of", .to = "" };
    var fb: [7][40]u8 = undefined;
    var tb: [7][40]u8 = undefined;
    var batch = try db.writeBatch();
    var closed = false;
    defer if (!closed) batch.abort();
    var st = (try Store.loadStateIn(&batch)).?;
    var written: usize = 0;
    for (0..seqs) |i| {
        const seq = first_seq + @as(u64, @intCast(i));
        const is_t = target_mod != 0 and (i % target_mod == 0);
        var idb: [40]u8 = undefined;
        const acct_id = try std.fmt.bufPrint(&idb, "u:del-acct-{d}", .{seq});
        for (0..parts_per) |pi| {
            for (0..7) |ei| {
                edges[ei].from = try std.fmt.bufPrint(&fb[ei], "u:m-{d}-{d}-{d}", .{ seq, pi, ei });
                edges[ei].to = try std.fmt.bufPrint(&tb[ei], "g:g-{d}-{d}", .{ seq % 97, ei });
            }
            const p16: u16 = @intCast(pi);
            const f = audit_store.RecordFields{
                .op = .delete_identity,
                .wall_sec = wall_sec,
                .wall_nsec = @intCast(seq % 1000),
                .guard_sec = wall_sec,
                .guard_nsec = 0,
                .log_id = st.log_id,
                .client = "orig-client",
                .transport = @intFromEnum(audit_store.Transport.unix),
                .peer_uid = 1001,
                .id = if (is_t and pi == 0) target else acct_id,
                .edges = &edges,
                .part = p16,
                .more = pi + 1 < parts_per,
                .credential_types = 0,
            };
            var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
            const val = try audit_store.encodeRecord(&vb, &f);
            var kb: [11]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, seq, p16), val);
            written += 1;
            if (written >= 512) {
                st.next_seq = seq + 1;
                try Store.putState(&batch, &st);
                closed = true;
                try batch.commit();
                batch = try db.writeBatch();
                closed = false;
                written = 0;
                st = (try Store.loadStateIn(&batch)).?;
            }
        }
    }
    st.next_seq = first_seq + @as(u64, @intCast(seqs));
    try Store.putState(&batch, &st);
    closed = true;
    try batch.commit();
    return st.next_seq;
}

test "expunge open block multi-part rebuild decodes bounded records per step" {
    const target = "u:exp-open-bounded-target";
    var env: TestLmdb = undefined;
    try env.init(1 << 30);
    defer env.deinit();
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var h: Harness(LmdbBackend) = undefined;
    try h.init(&env.db, .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();

    const next_seq = try seedDeleteParts(LmdbBackend, &env.db, 1, 200, 147, RET_BASE_WALL, target, 20);
    try testing.expectEqual(@as(u64, 201), next_seq);
    try h.w.initAuditState();
    const c = try expTestJobCreate(LmdbBackend, &h, target);
    try testing.expect(c.res == .ok);

    var steps: usize = 0;
    var redacting_steps: usize = 0;
    var max_decodes: u64 = 0;
    while (h.w.expunge_job != null) : (steps += 1) {
        try testing.expect(steps < 20_000);
        const due = h.w.next_expunge_mono_ns;
        if (due != std.math.maxInt(u64) and due > clk.mono_ns.load(.monotonic)) {
            clk.mono_ns.store(due, .monotonic);
        }
        const rc0 = h.w.published_expunge.records_changed.load(.acquire);
        h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
        if (h.w.published_expunge.records_changed.load(.acquire) > rc0) redacting_steps += 1;
        if (h.w.test_step_decodes > max_decodes) max_decodes = h.w.test_step_decodes;
        try testing.expect(h.w.test_step_decodes <= audit_retention.EXPUNGE_EXAMINED_STEP_MAX);
    }
    try testing.expect(redacting_steps >= 3);
    try testing.expectEqual(audit_retention.EXPUNGE_EXAMINED_STEP_MAX, max_decodes);
    try expTestNoIdBytes(LmdbBackend, &env.db, target);
    try expectOpenAccumulatorExact(LmdbBackend, &env.db, &h.w);
    _ = try expTestCheckMarkers(LmdbBackend, &env.db, target, true);
}

test "expunge closed block finish multi-part rebuild decodes bounded records per step" {
    const target = "u:exp-closed-bounded-target";
    var env: TestLmdb = undefined;
    try env.init(1 << 30);
    defer env.deinit();
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var h: Harness(LmdbBackend) = undefined;
    try h.init(&env.db, .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();

    _ = try seedDeleteParts(LmdbBackend, &env.db, 1, 300, 32, RET_BASE_WALL, target, 3);
    // One open-block record so block 0 is closed.
    _ = try expTestSeedRecords(LmdbBackend, &env.db, &[_]ExpTestSeed{
        .{ .seq = 4097, .fields = expBaseSeedFields(.set_password, "u:open-filler-b1") },
    }, RET_BASE_WALL);
    try expTestRebuildClosedMeta(LmdbBackend, &env.db, RET_BASE_WALL);
    try h.w.initAuditState();

    var initial_filter: [audit_store.BLOOM_BYTES]u8 = undefined;
    {
        var txn = try env.db.readTxn();
        defer txn.abort();
        var fkb: [9]u8 = undefined;
        const raw = (try txn.get(audit_store.NS_AUDIT_META, audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, 0))).?;
        @memcpy(&initial_filter, raw);
    }

    const c = try expTestJobCreate(LmdbBackend, &h, target);
    try testing.expect(c.res == .ok);
    var steps: usize = 0;
    var max_decodes: u64 = 0;
    var checked_mid_dirty = false;
    while (h.w.expunge_job != null) : (steps += 1) {
        try testing.expect(steps < 20_000);
        const due = h.w.next_expunge_mono_ns;
        if (due != std.math.maxInt(u64) and due > clk.mono_ns.load(.monotonic)) {
            clk.mono_ns.store(due, .monotonic);
        }
        h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
        if (h.w.test_step_decodes > max_decodes) max_decodes = h.w.test_step_decodes;
        try testing.expect(h.w.test_step_decodes <= audit_retention.EXPUNGE_EXAMINED_STEP_MAX);
        // Validator filter check after every step (backup at any step promise).
        try expectClosedFiltersMatchRemaining(LmdbBackend, &env.db, target, false);
        if (h.w.expunge_job != null and h.w.expunge_job.?.block_changed and
            h.w.expunge_job.?.pos_seq < 4096 and h.w.expunge_job.?.pos_seq > 1)
        {
            var txn = try env.db.readTxn();
            defer txn.abort();
            var fkb: [9]u8 = undefined;
            const raw = (try txn.get(audit_store.NS_AUDIT_META, audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, 0))).?;
            try testing.expectEqualSlices(u8, &initial_filter, raw);
            var skb: [9]u8 = undefined;
            const bs = try audit_store.decodeBlockState((try txn.get(audit_store.NS_AUDIT_META, audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, 0))).?);
            try testing.expect(bs.dirty);
            checked_mid_dirty = true;
        }
    }
    try testing.expect(max_decodes > 0 and max_decodes <= audit_retention.EXPUNGE_EXAMINED_STEP_MAX);
    try testing.expect(checked_mid_dirty);
    try expTestNoIdBytes(LmdbBackend, &env.db, target);
    try expectClosedFiltersMatchRemaining(LmdbBackend, &env.db, target, true);
    _ = try expTestCheckMarkers(LmdbBackend, &env.db, target, true);
}

test "block scan cleanup multi-part rebuild decodes bounded records per step" {
    const target = "u:cleanup-rebuild-bounded-target";
    // Part 1: closed dirty block filter rebuild in bounded chunks.
    {
        var env: TestLmdb = undefined;
        try env.init(1 << 30);
        defer env.deinit();
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var h: Harness(LmdbBackend) = undefined;
        try h.init(&env.db, .{
            .retention_days = null,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer h.deinit();

        _ = try seedDeleteParts(LmdbBackend, &env.db, 1, 120, 64, RET_BASE_WALL, target, 0);
        _ = try expTestSeedRecords(LmdbBackend, &env.db, &[_]ExpTestSeed{
            .{ .seq = 4097, .fields = expBaseSeedFields(.set_password, "u:open-filler-bscan") },
        }, RET_BASE_WALL);
        try expTestRebuildClosedMeta(LmdbBackend, &env.db, RET_BASE_WALL - 25 * 3_600);
        try h.w.initAuditState();

        // Remove some non-target sequences: marks block 0 dirty and leaves
        // removed bits in its filter (true superset).
        var np = h.w.audit_prune;
        _ = try h.w.applyCleanupDelete(&[_]u64{ 2, 3, 4, 5 }, &np);
        h.w.audit_prune = np;
        {
            var batch = try env.db.writeBatch();
            var skb: [9]u8 = undefined;
            const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, 0);
            var bs = try audit_store.decodeBlockState((try batch.get(audit_store.NS_AUDIT_META, skey)).?);
            try testing.expect(bs.dirty);
            bs.last_rebuild_sec = RET_BASE_WALL - 25 * 3_600;
            bs.last_rebuild_nsec = 0;
            var bb: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT_META, skey, try audit_store.encodeBlockState(&bb, &bs));
            try batch.commit();
        }
        h.w.audit_guard_sec = RET_BASE_WALL;
        h.w.audit_guard_nsec = 0;

        var rebuild_turns: usize = 0;
        var chunk_turns_with_decodes: usize = 0;
        while (h.w.stats_filter_rebuilds.load(.monotonic) == 0) : (rebuild_turns += 1) {
            try testing.expect(rebuild_turns < 100);
            h.w.runDirtyStep(h.w.nowMonoNs());
            try testing.expect(h.w.test_step_decodes <= audit_retention.FILTER_REBUILD_STEP_MAX);
            if (h.w.test_step_decodes > 0) chunk_turns_with_decodes += 1;
            if (h.w.stats_filter_rebuilds.load(.monotonic) == 0) {
                // Partial chunk leaves dirty superset filter untouched.
                try expectClosedFiltersMatchRemaining(LmdbBackend, &env.db, target, false);
            }
        }
        try testing.expect(chunk_turns_with_decodes >= 5);
        try expectClosedFiltersMatchRemaining(LmdbBackend, &env.db, target, true);
    }

    // Part 2: cleanup removal from open block decodes nothing whole-block and
    // open accumulator rebuild chunks obey the same bound.
    {
        var db = try MemoryBackend.open("", .{});
        defer db.close();
        try initTestAuditState(&db);
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var w: Writer(MemoryBackend) = undefined;
        try w.init(testing.allocator, &db, testCredentialRing(), .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();
        const ns = try seedDeleteParts(MemoryBackend, &db, 1, 60, 147, RET_BASE_WALL, target, 0);
        try testing.expectEqual(@as(u64, 61), ns);
        try w.initAuditState();
        try testing.expectEqual(@as(u32, 60), w.audit_open_count);

        w.test_step_decodes = 0;
        var np = w.audit_prune;
        _ = try w.applyCleanupDelete(&[_]u64{ 2, 3, 5, 8, 13 }, &np);
        w.audit_prune = np;
        try testing.expect(w.test_step_decodes <= audit_retention.FILTER_REBUILD_STEP_MAX);
        try testing.expect(w.open_rebuild.active and w.open_accum_dirty);

        var turns: usize = 0;
        var dec_turns: usize = 0;
        while (w.open_rebuild.active) : (turns += 1) {
            try testing.expect(turns < 200);
            w.runOpenRebuildStep(w.nowMonoNs());
            try testing.expect(w.test_step_decodes <= audit_retention.FILTER_REBUILD_STEP_MAX);
            if (w.test_step_decodes > 0) dec_turns += 1;
        }
        try testing.expect(dec_turns >= 5);
        try expectOpenAccumulatorExact(MemoryBackend, &db, &w);
        try testing.expectEqual(@as(u32, 55), w.audit_open_count);
    }
}

fn driveExpungeBounded(
    comptime Backend: type,
    h: *Harness(Backend),
    clk: *RetentionClock,
    max_steps: usize,
) !void {
    var steps: usize = 0;
    while (h.w.expunge_job != null) : (steps += 1) {
        try testing.expect(steps < max_steps);
        const due = h.w.next_expunge_mono_ns;
        if (due != std.math.maxInt(u64) and due > clk.mono_ns.load(.monotonic)) {
            clk.mono_ns.store(due, .monotonic);
        }
        h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
        try testing.expect(h.w.test_step_decodes <= audit_retention.EXPUNGE_EXAMINED_STEP_MAX);
    }
    try testing.expect(h.w.expunge_job == null);
}

test "expunge rebuild review cases append during scan and block close during scan" {
    const target = "u:exp-rebuild-review-append-close";
    // Case A: records appended to open block while partial filter build runs.
    {
        var env: TestLmdb = undefined;
        try env.init(1 << 30);
        defer env.deinit();
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var h: Harness(LmdbBackend) = undefined;
        try h.init(&env.db, .{
            .retention_days = null,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
            .batch_max = 64,
        });
        defer h.deinit();
        _ = try seedDeleteParts(LmdbBackend, &env.db, 1, 60, 40, RET_BASE_WALL, target, 7);
        try h.w.initAuditState();
        const c = try expTestJobCreate(LmdbBackend, &h, target);
        try testing.expect(c.res == .ok);
        h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
        try testing.expect(h.w.expunge_job != null and h.w.exp_build.active);
        try testing.expect(h.w.test_step_decodes <= audit_retention.EXPUNGE_EXAMINED_STEP_MAX);

        // Client appends arrive between filter-build chunks.
        const added: usize = 300;
        const flist = try testing.allocator.alloc(Fields, added);
        defer testing.allocator.free(flist);
        const id_bufs = try testing.allocator.alloc([40]u8, added);
        defer testing.allocator.free(id_bufs);
        for (flist, 0..) |*fp, i| {
            const id = try std.fmt.bufPrint(&id_bufs[i], "u:appended-during-scan-{d}", .{i});
            fp.* = identityFields(id, null);
        }
        try expTestRunFieldsBatch(LmdbBackend, &h, flist);
        try expectClosedFiltersMatchRemaining(LmdbBackend, &env.db, target, false);

        try driveExpungeBounded(LmdbBackend, &h, &clk, 20_000);
        try expTestNoIdBytes(LmdbBackend, &env.db, target);
        try expectClosedFiltersMatchRemaining(LmdbBackend, &env.db, target, true);
        try expectOpenAccumulatorExact(LmdbBackend, &env.db, &h.w);
        try testing.expect(!audit_store.bloomHas(&h.w.audit_open_filter, target));
        _ = try expTestCheckMarkers(LmdbBackend, &env.db, target, true);
    }

    // Case B: open block closes during partial filter scan before rebuild
    // completes; close writes dirty superset, expunge rebuilds exact filter.
    {
        var env: TestLmdb = undefined;
        try env.init(1 << 30);
        defer env.deinit();
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var h: Harness(LmdbBackend) = undefined;
        try h.init(&env.db, .{
            .retention_days = null,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
            .batch_max = 64,
        });
        defer h.deinit();
        _ = try seedDeleteParts(LmdbBackend, &env.db, 1, 3_000, 8, RET_BASE_WALL, target, 25);
        try h.w.initAuditState();
        const c = try expTestJobCreate(LmdbBackend, &h, target);
        try testing.expect(c.res == .ok);
        h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
        try testing.expect(h.w.expunge_job != null);
        try testing.expect(h.w.open_accum_dirty);
        try testing.expect(h.w.exp_build.active and h.w.exp_build.block == 0);

        // Push next_seq past block 0's last slot via normal group appends.
        const added: usize = 1_300;
        const flist = try testing.allocator.alloc(Fields, added);
        defer testing.allocator.free(flist);
        const id_bufs = try testing.allocator.alloc([40]u8, added);
        defer testing.allocator.free(id_bufs);
        for (flist, 0..) |*fp, i| {
            const id = try std.fmt.bufPrint(&id_bufs[i], "u:close-during-scan-{d}", .{i});
            fp.* = identityFields(id, null);
        }
        try expTestRunFieldsBatch(LmdbBackend, &h, flist);
        try testing.expect(h.w.audit_open_block > 0); // block 0 closed
        {
            var txn = try env.db.readTxn();
            defer txn.abort();
            var skb: [9]u8 = undefined;
            const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, 0);
            const bs = try audit_store.decodeBlockState((try txn.get(audit_store.NS_AUDIT_META, skey)).?);
            try testing.expect(bs.dirty);
            try testing.expectEqual(@as(u64, 0), bs.last_rebuild_sec);
        }
        try expectClosedFiltersMatchRemaining(LmdbBackend, &env.db, target, false);

        try driveExpungeBounded(LmdbBackend, &h, &clk, 50_000);
        try expTestNoIdBytes(LmdbBackend, &env.db, target);
        try expectClosedFiltersMatchRemaining(LmdbBackend, &env.db, target, true);
        try expectOpenAccumulatorExact(LmdbBackend, &env.db, &h.w);
        _ = try expTestCheckMarkers(LmdbBackend, &env.db, target, true);
    }
}

test "expunge rebuild review case restart during partial filter scan" {
    const target = "u:exp-rebuild-review-restart";
    var env: TestLmdb = undefined;
    try env.init(1 << 30);
    defer env.deinit();
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var h: Harness(LmdbBackend) = undefined;
    try h.init(&env.db, .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();
    _ = try seedDeleteParts(LmdbBackend, &env.db, 1, 300, 20, RET_BASE_WALL, target, 2);
    _ = try expTestSeedRecords(LmdbBackend, &env.db, &[_]ExpTestSeed{
        .{ .seq = 4097, .fields = expBaseSeedFields(.set_password, "u:restart-open-filler") },
    }, RET_BASE_WALL);
    try expTestRebuildClosedMeta(LmdbBackend, &env.db, RET_BASE_WALL);
    try h.w.initAuditState();
    const c = try expTestJobCreate(LmdbBackend, &h, target);
    try testing.expect(c.res == .ok);
    h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
    h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
    try testing.expect(h.w.expunge_job != null);
    try testing.expect(h.w.exp_build.active and h.w.exp_build.block == 0);
    const cursor_before = h.w.expunge_job.?.pos_seq;
    try testing.expect(cursor_before > 1 and cursor_before < 4096);
    // First writer instance stops being used; its partial filter is lost.

    var w2: Writer(LmdbBackend) = undefined;
    try w2.init(testing.allocator, &env.db, testCredentialRing(), .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w2.deinit();
    try testing.expect(w2.expunge_job != null);
    try testing.expect(!w2.exp_build.active);
    try testing.expectEqual(cursor_before, w2.expunge_job.?.pos_seq);

    var steps: usize = 0;
    while (w2.expunge_job != null) : (steps += 1) {
        try testing.expect(steps < 20_000);
        const due = w2.next_expunge_mono_ns;
        if (due != std.math.maxInt(u64) and due > clk.mono_ns.load(.monotonic)) {
            clk.mono_ns.store(due, .monotonic);
        }
        w2.runExpungeStep(clk.mono_ns.load(.monotonic));
        try testing.expect(w2.test_step_decodes <= audit_retention.EXPUNGE_EXAMINED_STEP_MAX);
    }
    try expTestNoIdBytes(LmdbBackend, &env.db, target);
    try expectClosedFiltersMatchRemaining(LmdbBackend, &env.db, target, true);
    try expectOpenAccumulatorExact(LmdbBackend, &env.db, &w2);
    var txn = try env.db.readTxn();
    defer txn.abort();
    const last = try audit_store.decodeExpungeLast((try txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE_LAST)).?);
    // Exactly 150 target parts (i = 0,2,...,298) redacted once each.
    try testing.expectEqual(@as(u64, 150), last.records_changed);
    try testing.expectEqual(@as(u64, 150), last.fields_redacted);
}

test "expunge rebuild review case cleanup behind cursor" {
    const target = "u:exp-rebuild-review-cleanup-behind";
    // Closed block filter build: cleanup removes records behind scan cursor.
    {
        var env: TestLmdb = undefined;
        try env.init(1 << 30);
        defer env.deinit();
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var h: Harness(LmdbBackend) = undefined;
        try h.init(&env.db, .{
            .retention_days = null,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer h.deinit();
        _ = try seedDeleteParts(LmdbBackend, &env.db, 1, 250, 24, RET_BASE_WALL, target, 10);
        _ = try expTestSeedRecords(LmdbBackend, &env.db, &[_]ExpTestSeed{
            .{ .seq = 4097, .fields = expBaseSeedFields(.set_password, "u:cleanup-behind-open") },
        }, RET_BASE_WALL);
        try expTestRebuildClosedMeta(LmdbBackend, &env.db, RET_BASE_WALL);
        try h.w.initAuditState();
        const c = try expTestJobCreate(LmdbBackend, &h, target);
        try testing.expect(c.res == .ok);
        h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
        try testing.expect(h.w.expunge_job != null and h.w.exp_build.active);
        const pos_seq = h.w.expunge_job.?.pos_seq;
        try testing.expect(pos_seq > 20 and pos_seq < 4096);

        var seqs_to_remove: [12]u64 = undefined;
        var n: usize = 0;
        var s: u64 = 2;
        while (s < pos_seq - 1 and n < seqs_to_remove.len) : (s += 1) {
            if ((s - 1) % 10 == 0) continue; // keep non-target removed ids here
            seqs_to_remove[n] = s;
            n += 1;
        }
        try testing.expect(n >= 8);
        var np = h.w.audit_prune;
        _ = try h.w.applyCleanupDelete(seqs_to_remove[0..n], &np);
        h.w.audit_prune = np;
        try expectClosedFiltersMatchRemaining(LmdbBackend, &env.db, target, false);

        try driveExpungeBounded(LmdbBackend, &h, &clk, 20_000);
        try expTestNoIdBytes(LmdbBackend, &env.db, target);
        try expectClosedFiltersMatchRemaining(LmdbBackend, &env.db, target, true);
        try expectOpenAccumulatorExact(LmdbBackend, &env.db, &h.w);
    }

    // Open accumulator rebuild: cleanup removes open sequences behind its cursor.
    {
        var db = try MemoryBackend.open("", .{});
        defer db.close();
        try initTestAuditState(&db);
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var w: Writer(MemoryBackend) = undefined;
        try w.init(testing.allocator, &db, testCredentialRing(), .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();
        _ = try seedDeleteParts(MemoryBackend, &db, 1, 80, 60, RET_BASE_WALL, target, 0);
        try w.initAuditState();
        var np = w.audit_prune;
        _ = try w.applyCleanupDelete(&[_]u64{ 20, 40 }, &np);
        w.audit_prune = np;
        w.runOpenRebuildStep(w.nowMonoNs());
        try testing.expect(w.open_rebuild.active);
        try testing.expect(w.open_rebuild.pos_seq > 5);

        // Remove sequences behind the in-memory rebuild cursor.
        _ = try w.applyCleanupDelete(&[_]u64{ 1, 2, 3 }, &np);
        w.audit_prune = np;
        var turns: usize = 0;
        while (w.open_rebuild.active) : (turns += 1) {
            try testing.expect(turns < 200);
            w.runOpenRebuildStep(w.nowMonoNs());
            try testing.expect(w.test_step_decodes <= audit_retention.FILTER_REBUILD_STEP_MAX);
        }
        try expectOpenAccumulatorExact(MemoryBackend, &db, &w);
        try testing.expectEqual(@as(u32, 75), w.audit_open_count);
    }
}

test "expunge rebuild review case failed and rolled back step" {
    const target = "u:exp-rebuild-review-rollback";
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var h: Harness(MemoryBackend) = undefined;
    try h.init(&db, .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();
    _ = try seedDeleteParts(MemoryBackend, &db, 1, 200, 20, RET_BASE_WALL, target, 2);
    _ = try expTestSeedRecords(MemoryBackend, &db, &[_]ExpTestSeed{
        .{ .seq = 4097, .fields = expBaseSeedFields(.set_password, target) },
        .{ .seq = 4098, .fields = expBaseSeedFields(.set_password, target) },
        .{ .seq = 4099, .fields = expBaseSeedFields(.set_password, "u:rollback-open-other") },
    }, RET_BASE_WALL);
    try expTestRebuildClosedMeta(MemoryBackend, &db, RET_BASE_WALL);
    try h.w.initAuditState();
    const c = try expTestJobCreate(MemoryBackend, &h, target);
    try testing.expect(c.res == .ok);
    h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
    try testing.expect(h.w.expunge_job != null and h.w.exp_build.active);

    const pos_before = h.w.expunge_job.?.pos_seq;
    const build_filter_before = h.w.exp_build.filter;
    var open_filter_before: [audit_store.BLOOM_BYTES]u8 = undefined;
    @memcpy(&open_filter_before, &h.w.audit_open_filter);
    const open_count_before = h.w.audit_open_count;
    const next_seq_before = h.w.audit_state.next_seq;

    // Two failed commits after partial builder progress: nothing partial commits.
    // Budget 4 covers the main commit and best-effort failure-status persist.
    db.fail_commit.store(4, .monotonic);
    for (0..2) |fi| {
        const due = h.w.next_expunge_mono_ns;
        if (due != std.math.maxInt(u64) and due > clk.mono_ns.load(.monotonic)) {
            clk.mono_ns.store(due, .monotonic);
        }
        const mono = clk.mono_ns.load(.monotonic);
        h.w.runExpungeStep(mono);
        try testing.expect(h.w.test_step_decodes <= audit_retention.EXPUNGE_EXAMINED_STEP_MAX);
        try testing.expect(h.w.expunge_job != null);
        try testing.expectEqual(@as(u64, fi + 1), h.w.expunge_job.?.failures);
        try testing.expectEqual(audit_store.ExpungeLastError.write, h.w.expunge_job.?.last_error);
        try testing.expectEqual(mono + std.time.ns_per_s, h.w.next_expunge_mono_ns);
        try testing.expectEqual(pos_before, h.w.expunge_job.?.pos_seq);
        try testing.expectEqualSlices(u8, &build_filter_before, &h.w.exp_build.filter);
        try testing.expectEqualSlices(u8, &open_filter_before, &h.w.audit_open_filter);
        try testing.expectEqual(open_count_before, h.w.audit_open_count);
        try testing.expectEqual(next_seq_before, h.w.audit_state.next_seq);
        try expectClosedFiltersMatchRemaining(MemoryBackend, &db, target, false);
    }

    try driveExpungeBounded(MemoryBackend, &h, &clk, 20_000);
    try expTestNoIdBytes(MemoryBackend, &db, target);
    try expectClosedFiltersMatchRemaining(MemoryBackend, &db, target, true);
    try expectOpenAccumulatorExact(MemoryBackend, &db, &h.w);
    _ = try expTestCheckMarkers(MemoryBackend, &db, target, true);
}

test "expunge metadata errors set meta last error and retry after 60s" {
    const target = "u:exp-meta-error-target";
    const CaseKind = enum { missing_filter, invalid_filter, bad_record_key };
    for ([_]CaseKind{ .missing_filter, .invalid_filter, .bad_record_key }) |kind| {
        var db = try MemoryBackend.open("", .{});
        defer db.close();
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var h: Harness(MemoryBackend) = undefined;
        try h.init(&db, .{
            .retention_days = null,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer h.deinit();

        var seeds: [11]ExpTestSeed = undefined;
        for (&seeds, 0..) |*s, i| {
            s.* = .{ .seq = i + 1, .fields = expBaseSeedFields(.set_password, target) };
        }
        try expTestSeedRecords(MemoryBackend, &db, &seeds, RET_BASE_WALL);
        try expTestSeedRecords(MemoryBackend, &db, &[_]ExpTestSeed{
            .{ .seq = 4097, .fields = expBaseSeedFields(.set_password, "u:far-open-meta-err") },
        }, RET_BASE_WALL);
        try h.w.initAuditState();

        var fkb: [9]u8 = undefined;
        const fkey = audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, 0);
        var saved_filter: [audit_store.BLOOM_BYTES]u8 = undefined;
        var bad_key: [12]u8 = undefined;
        {
            var txn = try db.readTxn();
            defer txn.abort();
            const raw = (try txn.get(audit_store.NS_AUDIT_META, fkey)).?;
            @memcpy(&saved_filter, raw);
        }
        {
            var batch = try db.writeBatch();
            var closed = false;
            defer if (!closed) batch.abort();
            switch (kind) {
                .missing_filter => try batch.delete(audit_store.NS_AUDIT_META, fkey),
                .invalid_filter => try batch.put(audit_store.NS_AUDIT_META, fkey, "short"),
                .bad_record_key => {
                    _ = audit_store.recordKey(bad_key[0..11], 5, 0);
                    bad_key[11] = 0x55;
                    try batch.put(audit_store.NS_AUDIT, &bad_key, "x");
                },
            }
            closed = true;
            try batch.commit();
        }

        const c = try expTestJobCreate(MemoryBackend, &h, target);
        try testing.expect(c.res == .ok);
        const mono0 = clk.mono_ns.load(.monotonic);
        h.w.runExpungeStep(mono0);
        try testing.expect(h.w.expunge_job != null);
        var j = h.w.expunge_job.?;
        try testing.expectEqual(@as(u64, 1), j.failures);
        try testing.expectEqual(audit_store.ExpungeLastError.meta, j.last_error);
        try testing.expectEqual(@as(u64, 3), h.w.published_expunge.last_error.load(.acquire));
        try testing.expect(!j.blocked);
        try testing.expectEqual(mono0 + 60 * std.time.ns_per_s, h.w.next_expunge_mono_ns);

        // No 1 s warning/retry loop: not due at +59 s, retries at +60 s.
        h.w.runExpungeStep(mono0 + 59 * std.time.ns_per_s);
        try testing.expectEqual(@as(u64, 1), h.w.expunge_job.?.failures);
        h.w.runExpungeStep(mono0 + 60 * std.time.ns_per_s);
        j = h.w.expunge_job.?;
        try testing.expectEqual(@as(u64, 2), j.failures);
        try testing.expectEqual(audit_store.ExpungeLastError.meta, j.last_error);
        try testing.expectEqual(mono0 + 120 * std.time.ns_per_s, h.w.next_expunge_mono_ns);
        {
            var txn = try db.readTxn();
            defer txn.abort();
            const pj = try audit_store.decodeExpungeJob((try txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE)).?);
            try testing.expectEqual(audit_store.ExpungeLastError.meta, pj.last_error);
        }

        // Operator repair of the damaged metadata: 60 s due retry then finishes.
        {
            var batch = try db.writeBatch();
            var closed = false;
            defer if (!closed) batch.abort();
            switch (kind) {
                .missing_filter, .invalid_filter => {
                    try batch.put(audit_store.NS_AUDIT_META, fkey, &saved_filter);
                },
                .bad_record_key => {
                    try batch.delete(audit_store.NS_AUDIT, &bad_key);
                },
            }
            closed = true;
            try batch.commit();
        }
        clk.mono_ns.store(mono0 + 120 * std.time.ns_per_s, .monotonic);
        h.w.next_expunge_mono_ns = clk.mono_ns.load(.monotonic);
        var steps: usize = 0;
        while (h.w.expunge_job != null) : (steps += 1) {
            try testing.expect(steps < 1_000);
            const due = h.w.next_expunge_mono_ns;
            if (due != std.math.maxInt(u64) and due > clk.mono_ns.load(.monotonic)) {
                clk.mono_ns.store(due, .monotonic);
            }
            h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
        }
        try expTestNoIdBytes(MemoryBackend, &db, target);
        _ = try expTestCheckMarkers(MemoryBackend, &db, target, true);
    }
}

test "expunge step MapFull grows map on idle server without client writes" {
    const target = "u:exp-maph-full-idle-target";
    var env: TestLmdb = undefined;
    try env.init(1 << 20);
    defer env.deinit();
    var manager: backup.Manager = .{};
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var h: Harness(LmdbBackend) = undefined;
    try h.init(&env.db, .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer h.deinit();
    h.w.backup = &manager;
    // No loop threads run in this synchronous idle-server drive: detach the
    // harness loop so quiesce barriers complete like stopped serving loops.
    h.w.detachLoop(h.loop);

    var seeds: [40]ExpTestSeed = undefined;
    for (&seeds, 0..) |*s, i| {
        s.* = .{ .seq = i + 1, .fields = expBaseSeedFields(.set_password, target) };
    }
    try expTestSeedRecords(LmdbBackend, &env.db, &seeds, RET_BASE_WALL);
    try h.w.initAuditState();
    const c = try expTestJobCreate(LmdbBackend, &h, target);
    try testing.expect(c.res == .ok);

    // Fill remaining map space with non-audit data until real MDB_MAP_FULL.
    const big_val = [_]u8{'f'} ** 1000;
    var fill_idx: u32 = 0;
    while (true) {
        var batch = try env.db.writeBatch();
        var key_buf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "fill-{d}", .{fill_idx});
        batch.put("identities", key, &big_val) catch |err| switch (err) {
            error.MapFull => {
                batch.abort();
                break;
            },
            else => return err,
        };
        batch.commit() catch |err| switch (err) {
            error.MapFull => break,
            else => return err,
        };
        fill_idx += 1;
        if (fill_idx > 10_000) return error.TestFillTooSlow;
    }
    const small_val = [_]u8{'s'} ** 24;
    var small_idx: u32 = 0;
    while (small_idx < 100_000) : (small_idx += 1) {
        var batch = try env.db.writeBatch();
        var key_buf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "sf-{d}", .{small_idx});
        batch.put("identities", key, &small_val) catch |err| switch (err) {
            error.MapFull => {
                batch.abort();
                break;
            },
            else => return err,
        };
        batch.commit() catch |err| switch (err) {
            error.MapFull => break,
            else => return err,
        };
    }

    const map_size_before = env.db.map_size;
    const grows_before = h.w.stats_grows.load(.monotonic);

    // Idle server: writer thread not serving client writes, zero client writes
    // submitted. Expunge step itself must grow the map and complete the erase.
    var steps: usize = 0;
    while (h.w.expunge_job != null) : (steps += 1) {
        try testing.expect(steps < 500);
        h.w.runExpungeStep(h.w.nowMonoNs());
        try testing.expect(h.w.test_step_decodes <= audit_retention.EXPUNGE_EXAMINED_STEP_MAX);
    }
    try testing.expect(env.db.map_size > map_size_before);
    try testing.expect(h.w.stats_grows.load(.monotonic) > grows_before);
    try testing.expectEqual(@as(u64, 0), h.w.published_expunge.failures.load(.acquire));
    try testing.expect(manager.gate_state == .idle);
    try expTestNoIdBytes(LmdbBackend, &env.db, target);
    try expectOpenAccumulatorExact(LmdbBackend, &env.db, &h.w);
}

/// Appends non-target identity audit records through a specific writer and
/// registered loop ring, popping completions before returning.
fn appendFillersOnWriter(w: anytype, loop_idx: u16, count: usize, prefix: []const u8) !void {
    const flist = try testing.allocator.alloc(Fields, count);
    defer testing.allocator.free(flist);
    const id_bufs = try testing.allocator.alloc([64]u8, count);
    defer testing.allocator.free(id_bufs);
    for (flist, 0..) |*fp, i| {
        const id = try std.fmt.bufPrint(&id_bufs[i], "{s}{d}", .{ prefix, i });
        fp.* = identityFields(id, null);
    }
    var i: usize = 0;
    while (i < flist.len) {
        const end = @min(i + 32, flist.len);
        for (flist[i..end], 0..) |f, j| {
            const route = Route{
                .loop = loop_idx,
                .slot = 0,
                .generation = 0,
                .request_id = @intCast(j),
                .context = expTestCtx(),
            };
            const op = try Op.create(testing.allocator, route, f);
            try w.submit(op);
        }
        while (true) {
            w.mutex.lock();
            const n = w.drainQueueLocked();
            w.mutex.unlock();
            if (n == 0) break;
            w.processTaken(w.taken[0..n]);
        }
        var remaining = end - i;
        var guard: usize = 0;
        while (remaining > 0) : (guard += 1) {
            if (guard > 100_000) return error.TestTimeout;
            if (w.quiesceRequested()) w.quiesceAck(loop_idx);
            var pops: [16]*Op = undefined;
            const np = w.popCompletions(loop_idx, &pops);
            for (pops[0..np]) |op| {
                try testing.expect(op.result == .ok);
                op.destroy(testing.allocator);
                remaining -= 1;
            }
        }
        i = end;
    }
}

fn driveWriterExpungeBounded(
    comptime Backend: type,
    w: anytype,
    clk: *RetentionClock,
    max_steps: usize,
) !void {
    _ = Backend;
    var steps: usize = 0;
    while (w.expunge_job != null) : (steps += 1) {
        try testing.expect(steps < max_steps);
        const due = w.next_expunge_mono_ns;
        if (due != std.math.maxInt(u64) and due > clk.mono_ns.load(.monotonic)) {
            clk.mono_ns.store(due, .monotonic);
        }
        w.runExpungeStep(clk.mono_ns.load(.monotonic));
        try testing.expect(w.test_step_decodes <= audit_retention.EXPUNGE_EXAMINED_STEP_MAX);
    }
    try testing.expect(w.expunge_job == null);
}

/// Scenario for close before/after open redaction: 2,000 one-part deletions
/// with target only at seqs 1 and 1,001 (both inside step 1).
fn closeAroundOpenRedactionScenario(step_before_close: bool) !void {
    const target = "u:close-order-target";
    var env: TestLmdb = undefined;
    try env.init(1 << 30);
    defer env.deinit();
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var h: Harness(LmdbBackend) = undefined;
    try h.init(&env.db, .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
        .batch_max = 64,
    });
    defer h.deinit();
    _ = try seedDeleteParts(LmdbBackend, &env.db, 1, 2_000, 1, RET_BASE_WALL, target, 1_000);
    try h.w.initAuditState();
    const c = try expTestJobCreate(LmdbBackend, &h, target);
    try testing.expect(c.res == .ok);
    if (step_before_close) {
        h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
        try testing.expect(h.w.expunge_job != null);
        try testing.expectEqual(@as(u64, 2), h.w.expunge_job.?.records_changed);
    }

    try appendFillersOnWriter(&h.w, h.loop, 2_300, "u:close-order-filler-");
    try testing.expect(h.w.audit_open_block > 0);
    try driveWriterExpungeBounded(LmdbBackend, &h.w, &clk, 50_000);
    try expTestNoIdBytes(LmdbBackend, &env.db, target);
    try expectClosedFiltersMatchRemaining(LmdbBackend, &env.db, target, true);
    try expectOpenAccumulatorExact(LmdbBackend, &env.db, &h.w);
}

test "expunge block close before or after last redaction keeps filters clean and exact" {
    // Goal: job never finishes while a closed filter is non-exact or holds removed id bits.
    // Method: run control order (close then step) and event order (last redaction, close, then job goes on).
    try closeAroundOpenRedactionScenario(false);
    try closeAroundOpenRedactionScenario(true);
}

test "expunge restart and block close orders keep filters clean and exact" {
    // Goal: last redaction before restart/close orders never leaves a dirty or id-bearing closed filter.
    // Method: run restart-then-close and close-then-restart on LMDB with fresh Writer reload between phases.
    const target = "u:restart-order-target";

    // Order: last open redaction, restart, then block closes and job goes on.
    {
        var env: TestLmdb = undefined;
        try env.init(1 << 30);
        defer env.deinit();
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var h: Harness(LmdbBackend) = undefined;
        try h.init(&env.db, .{
            .retention_days = null,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
            .batch_max = 64,
        });
        defer h.deinit();
        _ = try seedDeleteParts(LmdbBackend, &env.db, 1, 2_000, 1, RET_BASE_WALL, target, 1_000);
        try h.w.initAuditState();
        const c = try expTestJobCreate(LmdbBackend, &h, target);
        try testing.expect(c.res == .ok);
        h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
        try testing.expect(h.w.expunge_job != null);
        try testing.expectEqual(@as(u64, 2), h.w.expunge_job.?.records_changed);

        var ep2 = try born.EvPort.init(testing.allocator);
        defer ep2.deinit();
        var w2: Writer(LmdbBackend) = undefined;
        try w2.init(testing.allocator, &env.db, testCredentialRing(), .{
            .retention_days = null,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
            .batch_max = 64,
        });
        defer w2.deinit();
        const loop2 = try w2.registerLoop(&ep2);

        try appendFillersOnWriter(&w2, loop2, 2_300, "u:restart-then-close-");
        try testing.expect(w2.audit_open_block > 0);
        try driveWriterExpungeBounded(LmdbBackend, &w2, &clk, 50_000);
        try expTestNoIdBytes(LmdbBackend, &env.db, target);
        try expectClosedFiltersMatchRemaining(LmdbBackend, &env.db, target, true);
        try expectOpenAccumulatorExact(LmdbBackend, &env.db, &w2);
    }

    // Order: last open redaction, block closes (dirty superset), then restart and job goes on.
    {
        var env: TestLmdb = undefined;
        try env.init(1 << 30);
        defer env.deinit();
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var h: Harness(LmdbBackend) = undefined;
        try h.init(&env.db, .{
            .retention_days = null,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
            .batch_max = 64,
        });
        defer h.deinit();
        _ = try seedDeleteParts(LmdbBackend, &env.db, 1, 2_000, 1, RET_BASE_WALL, target, 1_000);
        try h.w.initAuditState();
        const c = try expTestJobCreate(LmdbBackend, &h, target);
        try testing.expect(c.res == .ok);
        h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
        try testing.expect(h.w.expunge_job != null);
        try testing.expectEqual(@as(u64, 2), h.w.expunge_job.?.records_changed);

        try appendFillersOnWriter(&h.w, h.loop, 2_300, "u:close-then-restart-");
        try testing.expect(h.w.audit_open_block > 0);
        {
            var txn = try env.db.readTxn();
            defer txn.abort();
            var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, 0);
            const raw_s = (try txn.get(audit_store.NS_AUDIT_META, skey)).?;
            const bs = try audit_store.decodeBlockState(raw_s);
            try testing.expect(bs.dirty);
        }

        var ep3 = try born.EvPort.init(testing.allocator);
        defer ep3.deinit();
        var w3: Writer(LmdbBackend) = undefined;
        try w3.init(testing.allocator, &env.db, testCredentialRing(), .{
            .retention_days = null,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
            .batch_max = 64,
        });
        defer w3.deinit();
        try driveWriterExpungeBounded(LmdbBackend, &w3, &clk, 50_000);
        try expTestNoIdBytes(LmdbBackend, &env.db, target);
        try expectClosedFiltersMatchRemaining(LmdbBackend, &env.db, target, true);
        try expectOpenAccumulatorExact(LmdbBackend, &env.db, &w3);
    }
}

test "expunge cleanup behind cursor then block close keeps filters clean and exact" {
    // Goal: cleanup removals behind cursor before block close never leave target bits in a closed filter.
    // Method: redact target in step 1, remove non-target seqs behind cursor, close block via appends, finish job.
    const target = "u:cleanup-close-order-target";
    var env: TestLmdb = undefined;
    try env.init(1 << 30);
    defer env.deinit();
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var h: Harness(LmdbBackend) = undefined;
    try h.init(&env.db, .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
        .batch_max = 64,
    });
    defer h.deinit();
    _ = try seedDeleteParts(LmdbBackend, &env.db, 1, 2_000, 4, RET_BASE_WALL, target, 50_000);
    try h.w.initAuditState();
    const c = try expTestJobCreate(LmdbBackend, &h, target);
    try testing.expect(c.res == .ok);
    h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
    try testing.expect(h.w.expunge_job != null);
    try testing.expectEqual(@as(u64, 1), h.w.expunge_job.?.records_changed);
    const cursor_seq = h.w.expunge_job.?.pos_seq;
    try testing.expect(cursor_seq > 12 and cursor_seq < 2_000);

    var behind: [8]u64 = undefined;
    for (&behind, 0..) |*bp, i| bp.* = @intCast(2 + i);
    var np = h.w.audit_prune;
    _ = try h.w.applyCleanupDelete(&behind, &np);
    h.w.audit_prune = np;
    try testing.expect(h.w.open_accum_dirty);

    try appendFillersOnWriter(&h.w, h.loop, 2_300, "u:cleanup-behind-close-");
    try testing.expect(h.w.audit_open_block > 0);
    try driveWriterExpungeBounded(LmdbBackend, &h.w, &clk, 50_000);
    try expTestNoIdBytes(LmdbBackend, &env.db, target);
    try expectClosedFiltersMatchRemaining(LmdbBackend, &env.db, target, true);
    try expectOpenAccumulatorExact(LmdbBackend, &env.db, &h.w);
}

test "expunge own marker close after last redaction keeps filters clean and exact" {
    // Goal: proof marker closing open block after last target redaction never leaves dirty target filter.
    // Method: put target only at seq 1 with next_seq = 4096 so step 1's marker lands on slot 4096 and closes block 0.
    const target = "u:marker-close-order-target";
    var env: TestLmdb = undefined;
    try env.init(1 << 30);
    defer env.deinit();
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var h: Harness(LmdbBackend) = undefined;
    try h.init(&env.db, .{
        .retention_days = null,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
        .batch_max = 64,
    });
    defer h.deinit();
    const next_seq = try seedDeleteParts(LmdbBackend, &env.db, 1, 4_095, 1, RET_BASE_WALL, target, 50_000);
    try testing.expectEqual(@as(u64, 4_096), next_seq);
    try h.w.initAuditState();
    const c = try expTestJobCreate(LmdbBackend, &h, target);
    try testing.expect(c.res == .ok);
    h.w.runExpungeStep(clk.mono_ns.load(.monotonic));
    // Marker append closed block 0 in the same step as the only target redaction.
    try testing.expect(h.w.audit_open_block > 0);
    try testing.expect(h.w.expunge_job != null);
    try testing.expectEqual(@as(u64, 1), h.w.expunge_job.?.records_changed);

    try driveWriterExpungeBounded(LmdbBackend, &h.w, &clk, 50_000);
    try expTestNoIdBytes(LmdbBackend, &env.db, target);
    try expectClosedFiltersMatchRemaining(LmdbBackend, &env.db, target, true);
    try expectOpenAccumulatorExact(LmdbBackend, &env.db, &h.w);
}

test "open block rebuild never shortens record cleanup pauses" {
    // Goal: open accumulator rebuild never shortens 1 s budget, failure/retry or 60 s record cleanup pauses.
    // Method: run reviewer 147-part budget test at fixed clock and check explicit timer values during rebuild chunks.
    {
        const old_wall = RET_BASE_WALL - 10 * 24 * 3_600;
        var db = try MemoryBackend.open("", .{});
        defer db.close();
        try initTestAuditState(&db);
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var w: Writer(MemoryBackend) = undefined;
        try w.init(testing.allocator, &db, testCredentialRing(), .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();
        _ = try seedDeleteParts(MemoryBackend, &db, 1, 100, 147, old_wall, "u:no-such-target", 0);
        try w.initAuditState();
        w.audit_guard_sec = RET_BASE_WALL;
        w.audit_guard_nsec = 0;

        const now = w.nowMonoNs();
        w.next_record_cleanup_mono_ns = now;
        var turns: usize = 0;
        while (w.next_record_cleanup_mono_ns <= now and turns < 1_000) : (turns += 1) {
            w.runRecordCleanupStep(now);
        }
        const txns = w.stats_cleanup_txns.load(.monotonic);
        try testing.expect(txns <= audit_retention.CLEANUP_TXNS_PER_PASS_MAX);
        try testing.expectEqual(now + audit_retention.BUSY_CHECK_INTERVAL_NS, w.next_record_cleanup_mono_ns);
    }

    // Explicit timer checks for 1 s budget pause, 1 s retry interval and 60 s idle/pause timer.
    {
        const old_wall = RET_BASE_WALL - 10 * 86_400;
        var db = try MemoryBackend.open("", .{});
        defer db.close();
        try initTestAuditState(&db);
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var w: Writer(MemoryBackend) = undefined;
        try w.init(testing.allocator, &db, testCredentialRing(), .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();
        _ = try seedDeleteParts(MemoryBackend, &db, 1, 80, 120, RET_BASE_WALL, "u:no-target-pause", 0);
        _ = try seedDeleteParts(MemoryBackend, &db, 1_000, 20, 1, old_wall, "u:no-target-aged", 0);
        try w.initAuditState();
        w.audit_guard_sec = RET_BASE_WALL;
        w.audit_guard_nsec = 0;

        const now = w.nowMonoNs();
        var rm_idx: u64 = 0;
        for ([_]u64{
            audit_retention.BUSY_CHECK_INTERVAL_NS,
            3 * std.time.ns_per_s,
            audit_retention.IDLE_CHECK_INTERVAL_NS,
        }) |dur| {
            // Ensure a multi-chunk open rebuild is active for this check.
            var np = w.audit_prune;
            rm_idx += 1;
            const seq_to_remove: u64 = 10 + rm_idx * 7;
            _ = try w.applyCleanupDelete(&[_]u64{seq_to_remove}, &np);
            w.audit_prune = np;
            try testing.expect(w.open_rebuild.active);
            const steps_before = w.open_rebuild_steps_completed;
            w.next_record_cleanup_mono_ns = now + dur;
            w.next_open_rebuild_mono_ns = now;
            var i: usize = 0;
            while (i < 4 and w.open_rebuild.active) : (i += 1) {
                w.runOneCleanupStep(now);
                try testing.expectEqual(now + dur, w.next_record_cleanup_mono_ns);
            }
            try testing.expect(w.open_rebuild_steps_completed > steps_before);
        }
    }

    // Real failed cleanup transaction failure deadline stays intact while open rebuild runs.
    {
        const old_wall = RET_BASE_WALL - 10 * 86_400;
        var db = try MemoryBackend.open("", .{});
        defer db.close();
        try initTestAuditState(&db);
        var clk = RetentionClock{};
        clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
        var w: Writer(MemoryBackend) = undefined;
        try w.init(testing.allocator, &db, testCredentialRing(), .{
            .retention_days = 1,
            .clock_fn = RetentionClock.sample,
            .clock_ctx = &clk,
        });
        defer w.deinit();
        _ = try seedDeleteParts(MemoryBackend, &db, 1, 60, 100, old_wall, "u:retry-fail-aged", 0);
        try w.initAuditState();
        w.audit_guard_sec = RET_BASE_WALL;
        w.audit_guard_nsec = 0;

        const now = w.nowMonoNs();
        // Commit one direct removal first so open_rebuild is active, then fail a selected cleanup batch.
        var np = w.audit_prune;
        _ = try w.applyCleanupDelete(&[_]u64{30}, &np);
        w.audit_prune = np;
        try testing.expect(w.open_rebuild.active);
        w.audit_prune.cursor_seq = 0;
        w.audit_prune.cursor_part = 0;

        db.fail_commit.store(1, .monotonic);
        const fails_before = w.stats_cleanup_failures.load(.monotonic);
        w.runRecordCleanupStep(now);
        try testing.expect(w.stats_cleanup_failures.load(.monotonic) > fails_before);
        const fail_due = now + audit_retention.IDLE_CHECK_INTERVAL_NS;
        try testing.expectEqual(fail_due, w.next_record_cleanup_mono_ns);
        try testing.expect(w.open_rebuild.active);

        const steps_before = w.open_rebuild_steps_completed;
        w.next_open_rebuild_mono_ns = now;
        var j: usize = 0;
        while (j < 10) : (j += 1) {
            w.runOneCleanupStep(now);
            try testing.expectEqual(fail_due, w.next_record_cleanup_mono_ns);
        }
        try testing.expect(w.open_rebuild_steps_completed > steps_before);
    }
}

test "open block rebuild progresses when record selection uses full decode budget" {
    // Goal: open rebuild always advances and completes even when record selections use all 1,024 decodes.
    // Method: seed 10 aged seqs then 3,000 future-wall old-guard 2-part seqs and drive runOneCleanupStep at fixed clock.
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    try initTestAuditState(&db);
    var clk = RetentionClock{};
    clk.set(RET_BASE_WALL, 0, 10 * std.time.ns_per_s);
    var w: Writer(MemoryBackend) = undefined;
    try w.init(testing.allocator, &db, testCredentialRing(), .{
        .retention_days = 1,
        .clock_fn = RetentionClock.sample,
        .clock_ctx = &clk,
    });
    defer w.deinit();

    const W_old = RET_BASE_WALL - 10 * 86_400;
    const future_wall = RET_BASE_WALL + 10 * 86_400;
    const Store = audit_store.AuditStore(MemoryBackend);
    {
        var batch = try db.writeBatch();
        var closed = false;
        defer if (!closed) batch.abort();
        var st = (try Store.loadStateIn(&batch)).?;
        var written: usize = 0;
        var seq: u64 = 1;
        while (seq <= 3_010) : (seq += 1) {
            const parts: usize = if (seq <= 10) 1 else 2;
            var idb: [32]u8 = undefined;
            const id = try std.fmt.bufPrint(&idb, "u:fw-rec-{d}", .{seq});
            for (0..parts) |pi| {
                const p16: u16 = @intCast(pi);
                const f = audit_store.RecordFields{
                    .op = .delete_identity,
                    .wall_sec = if (seq <= 10) W_old else future_wall,
                    .wall_nsec = 0,
                    .guard_sec = W_old,
                    .guard_nsec = 0,
                    .log_id = st.log_id,
                    .client = "fw-client",
                    .transport = @intFromEnum(audit_store.Transport.unix),
                    .peer_uid = 1001,
                    .id = id,
                    .part = p16,
                    .more = pi + 1 < parts,
                    .credential_types = 0,
                };
                var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                const val = try audit_store.encodeRecord(&vb, &f);
                var kb: [11]u8 = undefined;
                try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, seq, p16), val);
                written += 1;
                if (written >= 512) {
                    st.next_seq = seq + 1;
                    try Store.putState(&batch, &st);
                    closed = true;
                    try batch.commit();
                    batch = try db.writeBatch();
                    closed = false;
                    written = 0;
                    st = (try Store.loadStateIn(&batch)).?;
                }
            }
        }
        st.next_seq = 3_011;
        try Store.putState(&batch, &st);
        closed = true;
        try batch.commit();
    }
    try w.initAuditState();
    w.audit_guard_sec = RET_BASE_WALL;
    w.audit_guard_nsec = 0;
    w.next_block_scan_mono_ns = std.math.maxInt(u64);

    const now = w.nowMonoNs();
    // First record cleanup removes the 10 aged seqs and skips future-wall seqs up to the 1,024 examine cap.
    w.runRecordCleanupStep(now);
    try testing.expect(w.open_rebuild.active);
    try testing.expectEqual(@as(u64, audit_retention.CLEANUP_EXAMINED_PER_STEP_MAX), w.test_step_decodes);

    const steps_before = w.open_rebuild_steps_completed;
    var turns: usize = 0;
    while (w.open_rebuild.active and turns < 120) : (turns += 1) {
        w.runOneCleanupStep(now);
    }
    try testing.expect(!w.open_rebuild.active);
    try testing.expect(w.open_rebuild_steps_completed >= steps_before + 3);
    try expectOpenAccumulatorExact(MemoryBackend, &db, &w);
}
