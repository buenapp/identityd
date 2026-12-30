//! # LMDB Storage Backend
//!
//! Implements the StorageBackend trait using LMDB (via zig-lmdb).
//! Namespaces map to LMDB named databases (DBI handles).
//!
//! ## Threads
//!
//! Any thread may read: self-contained `get`/`iterator` calls and read
//! transactions (`readTxn`, with `reset`/`renew` through the C API that
//! zig-lmdb does not wrap). One thread at a time writes: LMDB serializes
//! write transactions. `MDB_MAP_FULL` and `MDB_TXN_FULL` surface as
//! `error.MapFull` and `error.TxnFull` and are never retried here; the
//! caller grows the map with `growMap` when no transaction is active.
//!
//! The environment is opened without `MDB_NOTLS`, so a thread may hold at
//! most one read transaction: do not call `get`/`iterator` while a
//! `readTxn` is active. `OpenOptions.max_readers` bounds the threads that
//! read at the same time.
//!
//! ## DBI table
//!
//! `open` opens every namespace in `OpenOptions.namespaces` in one write
//! transaction and fills a fixed table. The table is immutable afterwards
//! and shared read-only by every thread without synchronization (threads
//! that use the backend start after `open` returns). A namespace that is
//! not in the table is a programmer error and panics.
//!
//! ## Cursors
//!
//! A `ReadTxn` keeps one cursor per namespace and renews it with the
//! transaction, so scans inside a read transaction allocate nothing after
//! the first use of each namespace. A second scan of the same namespace
//! while the first is open gets its own cursor, closed with its iterator.
//!
//! ## Nested transactions
//!
//! `WriteBatch.child` begins an LMDB child transaction
//! (`mdb_txn_begin(env, parent, 0, ...)`, exposed by zig-lmdb through
//! `Transaction.Options.parent`). LMDB cannot spill a parent's dirty pages
//! while a child runs, so a child can fail with `MDB_TXN_FULL` when the
//! parent already holds many dirty pages; callers bound the work per parent.
//!
//! ## Core dumps
//!
//! The env map is marked `MADV_NOCORE` at open and again after every map
//! resize (a resize remaps), so crash dumps do not carry credential and
//! document pages. The mapping is found through `kern.proc.vmmap` because
//! LMDB reports `me_mapaddr` only for `MDB_FIXEDMAP` environments; the
//! VMA is matched by the data file's inode and filesystem id.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const lmdb = @import("lmdb");
const backend = @import("backend");

const log = std.log.scoped(.lmdb_backend);

// warn seam: test builds count the exhaustion warning so its distinct
// message can be checked without scraping stderr.
const warnCall = struct {
    var exhausted_calls: usize = 0;

    fn exhausted() void {
        if (builtin.is_test) exhausted_calls += 1;
        log.warn(
            "kern.proc.vmmap lookup failed after {d} attempts: LMDB map stays in core dumps",
            .{VMMAP_ATTEMPTS_MAX},
        );
    }
};

pub const MAX_DBS = 16;
/// Longest namespace name.
const MAX_NAME_LEN = 64;
/// LMDB's default compile-time maximum key size (MDB_MAXKEYSIZE).
pub const MAX_KEY_LEN = 511;
/// Read-write address-space multiplier over the configured map size.
pub const MAP_RESERVE_FACTOR: usize = 256;
/// Platform cap for the read-write address-space reservation.
pub const MAP_RESERVE_MAX: usize = if (@sizeOf(usize) >= 8)
    @as(usize, 1) << 44 // 16 TiB
else
    @as(usize, 1) << 30; // 1 GiB

/// Address-space map size reserved for a configured map size. The default
/// 64 GiB reserve is 16 TiB; larger configured sizes cap at the platform
/// limit (or stay at the configured size when it is already above the cap).
pub fn reservedMapSize(configured: usize) usize {
    if (configured >= MAP_RESERVE_MAX) return configured;
    const product = std.math.mul(usize, configured, MAP_RESERVE_FACTOR) catch
        return configured;
    return @min(product, MAP_RESERVE_MAX);
}

/// Probe whether an anonymous address range of this size can be mapped.
/// Used before a read-write LMDB open; LMDB has no preflight API, and a
/// failed new-environment mmap would leave reserved metadata pages behind.
fn canReserveAddressSpace(size: usize) bool {
    const probe = std.posix.mmap(
        null,
        size,
        std.posix.PROT.NONE,
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
        -1,
        0,
    ) catch return false;
    std.posix.munmap(probe);
    return true;
}

comptime {
    // `ReadTxn.cursor_busy` and `cursor_stale` hold one bit per DBI.
    std.debug.assert(MAX_DBS <= 16);
    std.debug.assert(MAX_KEY_LEN == backend.KEY_LEN_MAX);
}

// zig-lmdb wraps neither mdb_txn_reset, mdb_txn_renew nor mdb_cursor_renew;
// they come from the same compiled mdb.c, typed with zig-lmdb's own types.
const MdbTxnPtr = @typeInfo(@FieldType(lmdb.Transaction, "ptr")).optional.child;
const MdbCursorPtr = @typeInfo(@FieldType(lmdb.Cursor, "ptr")).optional.child;
extern fn mdb_txn_reset(txn: MdbTxnPtr) void;
extern fn mdb_txn_renew(txn: MdbTxnPtr) c_int;
extern fn mdb_cursor_renew(txn: MdbTxnPtr, cursor: MdbCursorPtr) c_int;
extern fn mdb_cursor_get(cursor: MdbCursorPtr, key: *MdbVal, data: *MdbVal, op: c_uint) c_int;
extern fn mdb_env_get_fd(env: ?*anyopaque, fd: *c_int) c_int;

const MdbEnvInfo = extern struct {
    me_mapaddr: ?*anyopaque,
    me_mapsize: usize,
    me_last_pgno: usize,
    me_last_txnid: usize,
    me_maxreaders: c_uint,
    me_numreaders: c_uint,
};
extern fn mdb_env_info(env: *anyopaque, info: *MdbEnvInfo) c_int;

const MdbEnvPtr = @typeInfo(@FieldType(lmdb.Environment, "ptr")).optional.child;
/// LMDB MDB_CP_COMPACT, from mdb.c's public header.
const MDB_CP_COMPACT: c_uint = 0x01;
extern fn mdb_env_copyfd2(env: MdbEnvPtr, fd: c_int, flags: c_uint) c_int;

/// LMDB's MDB_val.
const MdbVal = extern struct { mv_size: usize, mv_data: ?*anyopaque };
const MdbCmpFunc = fn (a: *const MdbVal, b: *const MdbVal) callconv(.c) c_int;
extern fn mdb_set_compare(txn: MdbTxnPtr, dbi: lmdb.Database.DBI, cmp: *const MdbCmpFunc) c_int;
extern fn mdb_put(
    txn: MdbTxnPtr,
    dbi: lmdb.Database.DBI,
    key: *MdbVal,
    value: *MdbVal,
    flags: c_uint,
) c_int;

const MDB_APPEND: c_uint = 0x20000;
// MDB_cursor_op ordinals and MDB_NOTFOUND from lmdb.h.
const MDB_OP_FIRST: c_uint = 0;
const MDB_OP_NEXT: c_uint = 8;
const MDB_OP_SET_RANGE: c_uint = 17;
const MDB_NOTFOUND_RC: c_int = -30798;

fn throwCursorRc(rc: c_int) lmdb.Error!void {
    return switch (rc) {
        0 => {},
        -30799 => error.MDB_KEYEXIST,
        MDB_NOTFOUND_RC => error.MDB_NOTFOUND,
        -30797 => error.MDB_PAGE_NOTFOUND,
        -30796 => error.MDB_CORRUPTED,
        -30795 => error.MDB_PANIC,
        -30794 => error.MDB_VERSION_MISMATCH,
        -30793 => error.MDB_INVALID,
        -30792 => error.MDB_MAP_FULL,
        -30791 => error.MDB_DBS_FULL,
        -30790 => error.MDB_READERS_FULL,
        -30789 => error.MDB_TLS_FULL,
        -30788 => error.MDB_TXN_FULL,
        -30787 => error.MDB_CURSOR_FULL,
        -30786 => error.MDB_PAGE_FULL,
        -30785 => error.MDB_MAP_RESIZED,
        -30784 => error.MDB_INCOMPATIBLE,
        -30783 => error.MDB_BAD_RSLOT,
        -30782 => error.MDB_BAD_TXN,
        -30781 => error.MDB_BAD_VALSIZE,
        -30780 => error.MDB_BAD_DBI,
        @intFromEnum(posix.E.INVAL) => error.INVAL,
        @intFromEnum(posix.E.ACCES) => error.ACCES,
        @intFromEnum(posix.E.NOMEM) => error.NOMEM,
        @intFromEnum(posix.E.NOENT) => error.NOENT,
        @intFromEnum(posix.E.AGAIN) => error.AGAIN,
        @intFromEnum(posix.E.NOSPC) => error.NOSPC,
        @intFromEnum(posix.E.BUSY) => error.BUSY,
        @intFromEnum(posix.E.INTR) => error.INTR,
        @intFromEnum(posix.E.PIPE) => error.PIPE,
        @intFromEnum(posix.E.IO) => error.IO,
        else => error.MDB_UNKNOWN_ERROR,
    };
}

/// One `mdb_cursor_get` returning key and value together.
fn cursorEntry(
    cursor: MdbCursorPtr,
    op: c_uint,
    key_in: ?[]const u8,
) LmdbBackend.Error!?backend.Entry {
    var k: MdbVal = undefined;
    var v: MdbVal = undefined;
    var use_op = op;
    if (key_in) |s| {
        k = .{ .mv_size = s.len, .mv_data = @constCast(s.ptr) };
        use_op = MDB_OP_SET_RANGE;
    } else {
        k = .{ .mv_size = 0, .mv_data = null };
    }
    const rc = mdb_cursor_get(cursor, &k, &v, use_op);
    if (rc == MDB_NOTFOUND_RC) return null;
    try throwCursorRc(rc);
    return .{
        .key = @as([*]u8, @ptrCast(k.mv_data.?))[0..k.mv_size],
        .value = @as([*]u8, @ptrCast(v.mv_data.?))[0..v.mv_size],
    };
}

/// Key order identical to LMDB's default comparator `mdb_cmp_memn`:
/// bytewise unsigned over the common prefix, then the shorter key
/// first. Compares eight bytes at a time; big-endian words order like
/// their bytes.
fn keyOrder(a: []const u8, b: []const u8) std.math.Order {
    const common = @min(a.len, b.len);
    var i: usize = 0;
    while (i + 8 <= common) : (i += 8) {
        const wa = std.mem.readInt(u64, a[i..][0..8], .big);
        const wb = std.mem.readInt(u64, b[i..][0..8], .big);
        if (wa != wb) return std.math.order(wa, wb);
    }
    while (i < common) : (i += 1) {
        if (a[i] != b[i]) return std.math.order(a[i], b[i]);
    }
    return std.math.order(a.len, b.len);
}

/// Test-only installation probe: counting calls proves LMDB comparisons
/// run through `compareKeys`. Never touched outside test builds.
var compare_probe: std.atomic.Value(u64) = .init(0);

/// `keyOrder` behind LMDB's C comparator ABI. The order equals LMDB's
/// default comparator, so existing databases stay valid and other LMDB
/// tools read them; installing it with `mdb_set_compare` makes LMDB
/// independent of the memcmp the binary links (ReleaseSafe always links
/// compiler_rt, whose byte-loop memcmp would otherwise serve every key
/// comparison).
fn compareKeys(a: *const MdbVal, b: *const MdbVal) callconv(.c) c_int {
    if (builtin.is_test) _ = compare_probe.fetchAdd(1, .monotonic);
    return switch (keyOrder(valSlice(a), valSlice(b))) {
        .lt => -1,
        .eq => 0,
        .gt => 1,
    };
}

fn valSlice(v: *const MdbVal) []const u8 {
    if (v.mv_size == 0) return &.{};
    const p: [*]const u8 = @ptrCast(v.mv_data.?);
    return p[0..v.mv_size];
}

// sysctl kern.proc.vmmap record prefix (sys/user.h kinfo_vmentry).
// Records are walked by kve_structsize: kve_path is truncated on
// copyout, so sizeof here is only the fixed prefix actually read.
const KinfoVmentry = extern struct {
    kve_structsize: c_int,
    kve_type: c_int,
    kve_start: u64,
    kve_end: u64,
    kve_offset: u64,
    kve_vn_fileid: u64,
    kve_vn_fsid_freebsd11: u32,
    kve_flags: c_int,
    kve_resident: c_int,
    kve_private_resident: c_int,
    kve_protection: c_int,
    kve_ref_count: c_int,
    kve_shadow_count: c_int,
    kve_vn_type: c_int,
    kve_vn_size: u64,
    kve_vn_rdev_freebsd11: u32,
    kve_vn_mode: u16,
    kve_status: u16,
    kve_vn_fsid: u64,
    kve_vn_rdev: u64,
};
const KVME_TYPE_VNODE = 2;
const KVME_FLAG_NOCOREDUMP = 0x4;
const VMMAP_ATTEMPTS_MAX = 3;
const VMMAP_BUF_SLACK = 4096;

// kern.proc.vmmap seam: tests can substitute synthetic records and ENOMEM
// failures so the bounded retry can be checked without racing mappings.
const vmmapCall = if (builtin.is_test) struct {
    var stub = false;
    var size_calls: usize = 0;
    var read_calls: usize = 0;
    var read_fails: usize = 0;
    var read_error: std.posix.SysCtlError = error.SystemResources;
    var records: []const u8 = &.{};

    fn reset() void {
        stub = false;
        size_calls = 0;
        read_calls = 0;
        read_fails = 0;
        read_error = error.SystemResources;
        records = &.{};
    }

    fn size(mib: []const c_int, len: *usize) std.posix.SysCtlError!void {
        if (!stub) return std.posix.sysctl(mib, null, len, null, 0);
        size_calls += 1;
        len.* = records.len;
    }

    fn read(mib: []const c_int, buf: []u8, len: *usize) std.posix.SysCtlError!void {
        if (!stub) {
            len.* = buf.len;
            return std.posix.sysctl(mib, buf.ptr, len, null, 0);
        }
        read_calls += 1;
        if (read_fails != 0) {
            read_fails -= 1;
            return read_error;
        }
        if (records.len > buf.len) return error.SystemResources;
        @memcpy(buf[0..records.len], records);
        len.* = records.len;
    }
} else struct {
    fn size(mib: []const c_int, len: *usize) std.posix.SysCtlError!void {
        return std.posix.sysctl(mib, null, len, null, 0);
    }

    fn read(mib: []const c_int, buf: []u8, len: *usize) std.posix.SysCtlError!void {
        len.* = buf.len;
        return std.posix.sysctl(mib, buf.ptr, len, null, 0);
    }
};

// madvise seam: test builds record the arguments instead of advising the
// kernel, so a test can check the advised range covers the env map.
// A nonzero result also sets a deterministic errno so the warn log does
// not print a stale value.
const madviseCall = if (builtin.is_test) struct {
    var calls: usize = 0;
    var addr: usize = 0;
    var len: usize = 0;
    var advice: u32 = 0;
    var result: c_int = 0;
    var result_errno: c_int = @intFromEnum(std.posix.E.INVAL);

    fn run(a: usize, l: usize, adv: u32) c_int {
        calls += 1;
        addr = a;
        len = l;
        advice = adv;
        if (result != 0) std.c._errno().* = result_errno;
        return result;
    }
} else struct {
    fn run(a: usize, l: usize, adv: u32) c_int {
        const ptr: *align(std.heap.page_size_min) anyopaque = @ptrFromInt(a);
        return std.c.madvise(ptr, l, adv);
    }
};

/// Exclude the env map from core dumps: a crash would otherwise write
/// every touched LMDB page (credentials, identity documents, edges) into
/// the core file. LMDB reports me_mapaddr only for MDB_FIXEDMAP envs,
/// so the map range comes from the process VM map instead: the vnode
/// entry whose inode and filesystem id match the env's data file
/// (mdb_env_get_fd). A resize remaps, so growMap calls this again.
/// Failure is logged once per call and never fails the caller.
fn excludeMapFromCoreDump(env: lmdb.Environment) void {
    var fd: c_int = 0;
    if (mdb_env_get_fd(env.ptr, &fd) != 0) {
        log.warn("mdb_env_get_fd failed: LMDB map stays in core dumps", .{});
        return;
    }
    const st = std.posix.fstat(fd) catch {
        log.warn("fstat on the LMDB data fd failed: map stays in core dumps", .{});
        return;
    };
    const rec = (findVmEntry(st.ino, st.dev) catch {
        warnCall.exhausted();
        return;
    }) orelse {
        log.warn("LMDB map not found in kern.proc.vmmap: map stays in core dumps", .{});
        return;
    };
    const start: usize = @intCast(rec.kve_start);
    const len: usize = @intCast(rec.kve_end - rec.kve_start);
    const rc = madviseCall.run(start, len, std.c.MADV.NOCORE);
    if (rc != 0) {
        log.warn(
            "madvise MADV_NOCORE on the LMDB map failed (errno {d}): map stays in core dumps",
            .{@intFromEnum(std.posix.errno(rc))},
        );
    }
}

/// Fixed prefix of the VMA record backed by the vnode (ino, fsid), or
/// null when kern.proc.vmmap yields no match. Other threads can add
/// mappings between the size query and the read, so ENOMEM retries are
/// bounded by VMMAP_ATTEMPTS_MAX; exhausting them is reported as
/// error.AttemptsExhausted so the caller can warn about the bound itself.
fn findVmEntry(ino: u64, fsid: u64) error{AttemptsExhausted}!?KinfoVmentry {
    var mib = [_]c_int{ 1, 14, 32, std.c.getpid() }; // CTL_KERN, KERN_PROC, KERN_PROC_VMMAP
    var attempt: usize = 0;
    while (attempt < VMMAP_ATTEMPTS_MAX) : (attempt += 1) {
        var len: usize = 0;
        vmmapCall.size(&mib, &len) catch |err| {
            switch (err) {
                error.SystemResources => continue,
                else => return null,
            }
        };

        const buf_len = std.math.add(usize, len, VMMAP_BUF_SLACK) catch return null;
        const buf = std.heap.page_allocator.alloc(u8, buf_len) catch return null;
        var out_len = buf.len;
        vmmapCall.read(&mib, buf, &out_len) catch |err| {
            std.heap.page_allocator.free(buf);
            switch (err) {
                error.SystemResources => continue,
                else => return null,
            }
        };

        const rec = findVmRecord(buf[0..out_len], ino, fsid);
        std.heap.page_allocator.free(buf);
        return rec;
    }
    return error.AttemptsExhausted;
}

/// First vnode record in a kern.proc.vmmap buffer whose inode and
/// filesystem id both match. Inode numbers are per filesystem (ZFS
/// object numbers repeat across datasets), so an inode-only match can
/// pick an unrelated mapping and leave the env map in core dumps.
fn findVmRecord(buf: []const u8, ino: u64, fsid: u64) ?KinfoVmentry {
    var off: usize = 0;
    while (off + @sizeOf(KinfoVmentry) <= buf.len) {
        const rec: *align(1) const KinfoVmentry = @ptrCast(buf.ptr + off);
        const size: usize = @intCast(rec.kve_structsize);
        if (size < @sizeOf(KinfoVmentry)) break;
        if (rec.kve_type == KVME_TYPE_VNODE and
            rec.kve_vn_fileid == ino and
            rec.kve_vn_fsid == fsid)
        {
            return rec.*;
        }
        off += size;
    }
    return null;
}

const DbiEntry = struct {
    name_buf: [MAX_NAME_LEN]u8,
    name_len: u8,
    dbi: lmdb.Database.DBI,

    fn name(self: *const DbiEntry) []const u8 {
        return self.name_buf[0..self.name_len];
    }

    fn init(ns: []const u8, dbi: lmdb.Database.DBI) DbiEntry {
        std.debug.assert(ns.len <= MAX_NAME_LEN);
        var e = DbiEntry{ .name_buf = undefined, .name_len = @intCast(ns.len), .dbi = dbi };
        @memcpy(e.name_buf[0..ns.len], ns);
        return e;
    }
};

/// A namespace outside the table opened by `open`: a programmer error.
fn unknownNamespace(ns: []const u8) noreturn {
    std.debug.panic("unknown LMDB namespace: {s}", .{ns});
}

pub const Backend = LmdbBackend;

pub const LmdbBackend = struct {
    env: lmdb.Environment,
    /// Filled by `open`, immutable afterwards.
    dbi_table: [MAX_DBS]DbiEntry,
    dbi_count: u8,
    /// Current map size; written only by `growMap` (writer thread, no
    /// transaction active).
    map_size: usize,
    /// Read transactions live right now (created by `readTxn`, `get` and
    /// `iterator`, and by `ReadTxn.renew` until `reset`/`abort`). Every
    /// reader counts itself before its transaction touches the map, so
    /// `growMap` refuses while the count is nonzero.
    active_readers: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    /// Held by `growMap` for the whole resize; checked by every reader
    /// right after it counts itself. The increment and this store are
    /// seq_cst on both sides (Dekker), so a resize either refuses on the
    /// count or meets the reader at the flag: no read transaction is ever
    /// inside the map while it remaps.
    resizing: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    /// Compacting copies reading the mapping right now. The backup gate
    /// keeps copies and growth mutually exclusive; `growMap` checks this
    /// count so a missed gate fails a group as CopyActive instead of
    /// remapping under a live copy.
    active_copies: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

    pub const Error = lmdb.Error || error{
        MapFull,
        TxnFull,
        KeyTooLong,
        RenewFailed,
        /// `growMap` called while a read transaction is active.
        ReadersActive,
        /// `growMap` called while a compacting copy is active.
        CopyActive,
        /// A read began while `growMap` was remapping; safe to retry.
        Resizing,
    };

    comptime {
        backend.assertBackend(LmdbBackend);
    }

    fn openEnvironment(path_z: [*:0]const u8, opts: backend.OpenOptions, map_size: usize) !lmdb.Environment {
        return lmdb.Environment.init(path_z, .{
            .map_size = map_size,
            .max_dbs = @max(opts.max_namespaces, @as(u32, @intCast(opts.namespaces.len))),
            .max_readers = opts.max_readers,
            .read_only = opts.read_only,
            .no_lock = opts.no_lock,
        });
    }

    /// Open the environment and every namespace in `opts.namespaces` (one
    /// write transaction; read-only environments open existing ones).
    pub fn open(path: []const u8, opts: backend.OpenOptions) !LmdbBackend {
        if (opts.namespaces.len > MAX_DBS) return error.TooManyNamespaces;
        if (opts.create) {
            std.fs.cwd().makePath(path) catch |err| switch (err) {
                error.PathAlreadyExists => {},
                else => return err,
            };
        }

        var path_buf: [4096]u8 = undefined;
        if (path.len >= path_buf.len) return error.NameTooLong;
        @memcpy(path_buf[0..path.len], path);
        path_buf[path.len] = 0;

        const reserve_size: ?usize = if (opts.read_only) null else blk: {
            const requested = opts.map_reserve_size orelse reservedMapSize(opts.map_size);
            break :blk if (requested > opts.map_size) requested else null;
        };
        const path_z: [*:0]const u8 = path_buf[0..path.len :0];
        var env: lmdb.Environment = undefined;
        if (reserve_size) |size| {
            if (!canReserveAddressSpace(size)) {
                log.warn(
                    "LMDB reserved map size {d} bytes is unavailable; using configured map size {d} bytes",
                    .{ size, opts.map_size },
                );
                env = try openEnvironment(path_z, opts, opts.map_size);
            } else {
                env = openEnvironment(path_z, opts, size) catch |err| switch (err) {
                    error.NOMEM, error.INVAL => blk: {
                        log.warn(
                            "LMDB reserved map size {d} bytes failed ({s}); using configured map size {d} bytes",
                            .{ size, @errorName(err), opts.map_size },
                        );
                        break :blk try openEnvironment(path_z, opts, opts.map_size);
                    },
                    else => return err,
                };
            }
        } else {
            env = try openEnvironment(path_z, opts, opts.map_size);
        }
        errdefer env.deinit();
        const env_info = try env.info();
        if (reserve_size != null) {
            log.info("LMDB map size {d} bytes (configured {d} bytes)", .{ env_info.map_size, opts.map_size });
        }
        excludeMapFromCoreDump(env);

        var self = LmdbBackend{
            .env = env,
            .dbi_table = undefined,
            .dbi_count = 0,
            .map_size = env_info.map_size,
        };
        try self.openTable(opts.namespaces, !opts.read_only);
        return self;
    }

    fn openTable(self: *LmdbBackend, names: []const []const u8, create: bool) Error!void {
        std.debug.assert(self.dbi_count == 0);
        std.debug.assert(names.len <= MAX_DBS);
        if (names.len == 0) return;
        const mode: lmdb.Transaction.Mode = if (create) .ReadWrite else .ReadOnly;
        const txn = try lmdb.Transaction.init(self.env, .{ .mode = mode });
        for (names) |ns| {
            const dbi = openDbi(txn, ns, create) catch |err| {
                txn.abort();
                return err;
            };
            // The comparator must be installed before any data access.
            // zig-lmdb cannot open a database with DUPSORT, INTEGERKEY
            // or REVERSEKEY, and `openDbi` passes no flags but CREATE,
            // so every namespace keeps the bytewise order `keyOrder`
            // reproduces.
            if (mdb_set_compare(txn.ptr.?, dbi, &compareKeys) != 0) {
                txn.abort();
                return translate(error.INVAL);
            }
            self.dbi_table[self.dbi_count] = DbiEntry.init(ns, dbi);
            self.dbi_count += 1;
        }
        // A failed commit has already freed the transaction.
        txn.commit() catch |err| return translate(err);
        std.debug.assert(self.dbi_count == names.len);
    }

    pub fn close(self: *LmdbBackend) void {
        self.env.deinit();
    }

    /// Open the fixed namespace table on an environment opened without
    /// namespaces (read-only validation after checking the exact set).
    pub fn openNamespaces(self: *LmdbBackend, names: []const []const u8) Error!void {
        std.debug.assert(self.dbi_count == 0);
        try self.openTable(names, false);
    }

    pub const EnvInfo = struct {
        map_size: usize,
        last_pg: u64,
        txnid: u64,
        max_readers: u32,
        num_readers: u32,
    };

    /// Metadata from LMDB's current meta page.
    pub fn envInfo(self: *const LmdbBackend) Error!EnvInfo {
        var raw: MdbEnvInfo = undefined;
        const rc = mdb_env_info(self.env.ptr.?, &raw);
        if (rc != 0) return error.MDB_INVALID;
        return .{
            .map_size = raw.me_mapsize,
            .last_pg = raw.me_last_pgno,
            .txnid = raw.me_last_txnid,
            .max_readers = raw.me_maxreaders,
            .num_readers = raw.me_numreaders,
        };
    }

    /// Stat of the data.mdb descriptor LMDB opened by path.
    pub fn dataFileStat(self: *const LmdbBackend) ?posix.Stat {
        var fd: c_int = -1;
        if (mdb_env_get_fd(self.env.ptr, &fd) != 0 or fd < 0) return null;
        return posix.fstat(fd) catch null;
    }

    /// Double the map size. Refuses with `error.ReadersActive` while any
    /// read transaction is open and `error.CopyActive` while a compacting
    /// copy is active: a resize remaps the file and invalidates the pages a
    /// reader or copy may be touching inside the mapping. The reader
    /// interlock is Dekker's: `resizing` is stored before the count is
    /// loaded and every reader counts itself before it checks the flag, all
    /// sequentially consistent, so at least one side always sees the
    /// other. The backup gate keeps copies and growth mutually exclusive;
    /// the copy check turns a missed gate into a failed group instead of a
    /// remap under a live copy. The caller is expected to grow only with
    /// the process quiesced (writer quiesce barrier); the checks catch a
    /// barrier violation instead of crashing a reader thread. The
    /// core-dump exclusion is re-applied to the new mapping.
    pub fn growMap(self: *LmdbBackend) Error!usize {
        self.resizing.store(true, .seq_cst);
        // Release pairs with the reader's flag load: a reader that
        // observes this store sees the finished remap.
        defer self.resizing.store(false, .release);
        if (self.active_readers.load(.seq_cst) != 0) return error.ReadersActive;
        if (self.active_copies.load(.seq_cst) != 0) return error.CopyActive;
        const new_size = std.math.mul(usize, self.map_size, 2) catch return error.MapFull;
        try self.env.resize(new_size);
        self.map_size = new_size;
        excludeMapFromCoreDump(self.env);
        log.info("map size grown to {d} bytes", .{new_size});
        return new_size;
    }

    /// Run LMDB's compacting copy into `fd`, counting the active copy for
    /// `growMap`'s defensive check. The caller holds the backup gate and
    /// closes `fd`; this returns LMDB's raw return code (0 success,
    /// positive errno such as EPIPE on a cancelled copy, or a negative
    /// MDB_* code such as MDB_INCOMPATIBLE on a page leak).
    pub fn copyFd(self: *LmdbBackend, fd: c_int) c_int {
        _ = self.active_copies.fetchAdd(1, .seq_cst);
        defer _ = self.active_copies.fetchSub(1, .release);
        return mdb_env_copyfd2(self.env.ptr.?, fd, MDB_CP_COMPACT);
    }

    /// Current data.mdb file size, or null when it cannot be read.
    pub fn dataFileSize(self: *LmdbBackend) ?u64 {
        var fd: c_int = -1;
        if (mdb_env_get_fd(self.env.ptr, &fd) != 0 or fd < 0) return null;
        const st = std.posix.fstat(fd) catch return null;
        if (st.size < 0) return null;
        return @intCast(st.size);
    }

    /// Count a new reader before its transaction touches the map; fails
    /// with `error.Resizing` while `growMap` holds the map unmapped. The
    /// seq_cst increment and flag load order against `growMap`'s store
    /// and count load, so a reader that slipped past the count check
    /// always sees the flag. Pair with `leaveReader`.
    fn enterReader(self: *LmdbBackend) Error!void {
        _ = self.active_readers.fetchAdd(1, .seq_cst);
        if (self.resizing.load(.seq_cst)) {
            self.leaveReader();
            return error.Resizing;
        }
    }

    /// Release a reader counted by `enterReader`. The decrement
    /// releases: it orders this reader's last map access before the
    /// count drop that `growMap`'s seq_cst load may observe, so a
    /// resize never unmaps pages a counted reader can still touch.
    fn leaveReader(self: *LmdbBackend) void {
        _ = self.active_readers.fetchSub(1, .release);
    }

    /// Reader slots of the environment (`OpenOptions.max_readers`).
    pub fn maxReaders(self: *const LmdbBackend) Error!u32 {
        return (try self.env.info()).max_readers;
    }

    pub fn get(
        self: *LmdbBackend,
        allocator: std.mem.Allocator,
        ns: []const u8,
        key: []const u8,
    ) !?[]u8 {
        const dbi = self.dbiOf(ns);
        try self.enterReader();
        const txn = lmdb.Transaction.init(self.env, .{ .mode = .ReadOnly }) catch |err| {
            self.leaveReader();
            return err;
        };
        defer {
            txn.abort();
            self.leaveReader();
        }

        const db = lmdb.Database{ .txn = txn, .dbi = dbi };
        const v = try db.get(key) orelse return null;
        return try allocator.dupe(u8, v);
    }

    pub fn put(self: *LmdbBackend, ns: []const u8, key: []const u8, value: []const u8) Error!void {
        var batch = try self.writeBatch();
        batch.put(ns, key, value) catch |err| {
            batch.abort();
            return err;
        };
        // A failed commit frees the transaction; aborting would double free.
        try batch.commit();
    }

    pub fn delete(self: *LmdbBackend, ns: []const u8, key: []const u8) Error!void {
        var batch = try self.writeBatch();
        batch.delete(ns, key) catch |err| {
            batch.abort();
            return err;
        };
        try batch.commit();
    }

    /// Self-contained scan in its own read transaction.
    pub fn iterator(self: *LmdbBackend, ns: []const u8, prefix: []const u8) Error!Iterator {
        if (prefix.len > MAX_KEY_LEN) return error.KeyTooLong;
        const dbi = self.dbiOf(ns);
        try self.enterReader();
        errdefer self.leaveReader();
        const txn = try lmdb.Transaction.init(self.env, .{ .mode = .ReadOnly });
        errdefer txn.abort();
        const db = lmdb.Database{ .txn = txn, .dbi = dbi };
        var iter = Iterator.initFrom(try db.cursor(), prefix, null);
        iter.owned_txn = txn;
        iter.owner = self;
        return iter;
    }

    pub fn iteratorFrom(
        self: *LmdbBackend,
        ns: []const u8,
        prefix: []const u8,
        start_key: []const u8,
    ) Error!Iterator {
        if (prefix.len > MAX_KEY_LEN or start_key.len > MAX_KEY_LEN) return error.KeyTooLong;
        const dbi = self.dbiOf(ns);
        try self.enterReader();
        errdefer self.leaveReader();
        const txn = try lmdb.Transaction.init(self.env, .{ .mode = .ReadOnly });
        errdefer txn.abort();
        const db = lmdb.Database{ .txn = txn, .dbi = dbi };
        var iter = Iterator.initFrom(try db.cursor(), prefix, start_key);
        iter.owned_txn = txn;
        iter.owner = self;
        return iter;
    }

    pub fn readTxn(self: *LmdbBackend) Error!ReadTxn {
        try self.enterReader();
        errdefer self.leaveReader();
        const txn = try lmdb.Transaction.init(self.env, .{ .mode = .ReadOnly });
        return .{ .backend = self, .txn = txn, .active = true };
    }

    pub fn writeBatch(self: *LmdbBackend) Error!WriteBatch {
        const txn = try lmdb.Transaction.init(self.env, .{ .mode = .ReadWrite });
        return .{ .txn = txn, .backend = self, .parent = null };
    }

    // -- Iterator --

    pub const Iterator = struct {
        cursor: lmdb.Cursor,
        /// Set for self-contained scans: aborted by `deinit`.
        owned_txn: ?lmdb.Transaction = null,
        /// Backend that owns `owned_txn`: its reader count is released on
        /// `deinit`.
        owner: ?*LmdbBackend = null,
        /// Set when the cursor is a read transaction's cached cursor:
        /// `deinit` hands it back instead of closing it.
        cache: ?*ReadTxn = null,
        cache_index: u8 = 0,
        prefix: [MAX_KEY_LEN]u8,
        prefix_len: usize,
        start_key: [MAX_KEY_LEN]u8,
        start_len: usize,
        has_start: bool,
        started: bool,

        /// The caller checked `prefix.len <= MAX_KEY_LEN`.
        fn init(cursor: lmdb.Cursor, prefix: []const u8) Iterator {
            return initFrom(cursor, prefix, null);
        }

        fn initFrom(cursor: lmdb.Cursor, prefix: []const u8, start: ?[]const u8) Iterator {
            std.debug.assert(prefix.len <= MAX_KEY_LEN);
            var iter = Iterator{
                .cursor = cursor,
                .prefix = undefined,
                .prefix_len = prefix.len,
                .start_key = undefined,
                .start_len = 0,
                .has_start = false,
                .started = false,
            };
            @memcpy(iter.prefix[0..prefix.len], prefix);
            if (start) |s| {
                std.debug.assert(s.len <= MAX_KEY_LEN);
                @memcpy(iter.start_key[0..s.len], s);
                iter.start_len = s.len;
                iter.has_start = true;
            }
            return iter;
        }

        /// Next entry under the prefix, null past the last one. LMDB errors
        /// are returned, never reported as the end of the scan.
        pub fn next(self: *Iterator) Error!?backend.Entry {
            std.debug.assert(self.cursor.ptr != null);
            const prefix = self.prefix[0..self.prefix_len];
            const entry = if (self.started)
                try cursorEntry(self.cursor.ptr.?, MDB_OP_NEXT, null)
            else blk: {
                self.started = true;
                if (self.has_start) {
                    break :blk try cursorEntry(
                        self.cursor.ptr.?,
                        MDB_OP_SET_RANGE,
                        self.start_key[0..self.start_len],
                    );
                }
                // LMDB rejects an empty seek key; an empty prefix scans from the first key.
                break :blk if (prefix.len == 0)
                    try cursorEntry(self.cursor.ptr.?, MDB_OP_FIRST, null)
                else
                    try cursorEntry(self.cursor.ptr.?, MDB_OP_SET_RANGE, prefix);
            };

            const e = entry orelse return null;
            if (!std.mem.startsWith(u8, e.key, prefix)) return null;
            return e;
        }

        pub fn deinit(self: *Iterator) void {
            std.debug.assert((self.owned_txn == null) == (self.owner == null));
            if (self.cache) |txn| {
                txn.releaseCursor(self.cache_index);
            } else {
                self.cursor.deinit();
            }
            if (self.owned_txn) |txn| {
                txn.abort();
                self.owner.?.leaveReader();
            }
            self.* = undefined;
        }
    };

    // -- Read transaction --

    pub const ReadTxn = struct {
        backend: *LmdbBackend,
        txn: lmdb.Transaction,
        active: bool,
        /// Cached cursor per DBI table index, opened on first use.
        cursors: [MAX_DBS]?MdbCursorPtr = @splat(null),
        /// Bit i: cursor i is held by an open iterator.
        cursor_busy: u16 = 0,
        /// Bit i: cursor i was bound to a snapshot ended by `reset`.
        cursor_stale: u16 = 0,
        /// Cursors opened (cached or not), for tests and statistics.
        cursor_opens: u64 = 0,

        pub fn get(self: *ReadTxn, ns: []const u8, key: []const u8) Error!?[]const u8 {
            std.debug.assert(self.active);
            const db = lmdb.Database{ .txn = self.txn, .dbi = self.backend.dbiOf(ns) };
            return try db.get(key);
        }

        /// Entry count LMDB stores for `ns` in this snapshot.
        pub fn entryCount(self: *ReadTxn, ns: []const u8) Error!usize {
            std.debug.assert(self.active);
            const db = lmdb.Database{ .txn = self.txn, .dbi = self.backend.dbiOf(ns) };
            const st = try db.stat();
            return st.entries;
        }

        /// Constant-time namespace page statistics from `mdb_stat` in this snapshot.
        pub fn namespacePageStats(
            self: *ReadTxn,
            ns: []const u8,
        ) Error!backend.NamespacePageStats {
            std.debug.assert(self.active);
            const db = lmdb.Database{ .txn = self.txn, .dbi = self.backend.dbiOf(ns) };
            const st = try db.stat();
            return .{
                .page_size = st.psize,
                .branch_pages = st.branch_pages,
                .leaf_pages = st.leaf_pages,
                .overflow_pages = st.overflow_pages,
            };
        }

        pub fn iterator(self: *ReadTxn, ns: []const u8, prefix: []const u8) Error!Iterator {
            return self.iteratorFrom(ns, prefix, null);
        }

        pub fn iteratorFrom(
            self: *ReadTxn,
            ns: []const u8,
            prefix: []const u8,
            start_key: ?[]const u8,
        ) Error!Iterator {
            std.debug.assert(self.active);
            if (prefix.len > MAX_KEY_LEN) return error.KeyTooLong;
            if (start_key) |start| if (start.len > MAX_KEY_LEN) return error.KeyTooLong;
            const index = self.backend.indexOf(ns);
            const bit = @as(u16, 1) << @intCast(index);
            if (self.cursor_busy & bit != 0) {
                // Nested scan of one namespace: a private cursor.
                const dbi = self.backend.dbi_table[index].dbi;
                const db = lmdb.Database{ .txn = self.txn, .dbi = dbi };
                self.cursor_opens += 1;
                return Iterator.initFrom(try db.cursor(), prefix, start_key);
            }
            const ptr = try self.cachedCursor(index);
            self.cursor_busy |= bit;
            var iter = Iterator.initFrom(.{ .ptr = ptr }, prefix, start_key);
            iter.cache = self;
            iter.cache_index = @intCast(index);
            return iter;
        }

        fn cachedCursor(self: *ReadTxn, index: usize) Error!MdbCursorPtr {
            const bit = @as(u16, 1) << @intCast(index);
            if (self.cursors[index]) |ptr| {
                if (self.cursor_stale & bit != 0) {
                    const rc = mdb_cursor_renew(self.txn.ptr.?, ptr);
                    if (rc != 0) {
                        log.err("mdb_cursor_renew failed: {d}", .{rc});
                        return error.RenewFailed;
                    }
                    self.cursor_stale &= ~bit;
                }
                return ptr;
            }
            const db = lmdb.Database{ .txn = self.txn, .dbi = self.backend.dbi_table[index].dbi };
            const cursor = try db.cursor();
            self.cursor_opens += 1;
            self.cursors[index] = cursor.ptr.?;
            return cursor.ptr.?;
        }

        fn releaseCursor(self: *ReadTxn, index: u8) void {
            const bit = @as(u16, 1) << @intCast(index);
            std.debug.assert(self.cursor_busy & bit != 0);
            self.cursor_busy &= ~bit;
        }

        /// End the snapshot and keep the handle for `renew`. No iterator
        /// may be open.
        pub fn reset(self: *ReadTxn) void {
            std.debug.assert(self.active);
            std.debug.assert(self.cursor_busy == 0);
            mdb_txn_reset(self.txn.ptr.?);
            self.active = false;
            self.backend.leaveReader();
            for (self.cursors, 0..) |c, i| {
                if (c != null) self.cursor_stale |= @as(u16, 1) << @intCast(i);
            }
        }

        pub fn renew(self: *ReadTxn) Error!void {
            std.debug.assert(!self.active);
            try self.backend.enterReader();
            const rc = mdb_txn_renew(self.txn.ptr.?);
            if (rc != 0) {
                self.backend.leaveReader();
                log.err("mdb_txn_renew failed: {d}", .{rc});
                return error.RenewFailed;
            }
            self.active = true;
        }

        /// Close the cached cursors and free the transaction. No iterator
        /// may be open.
        pub fn abort(self: *ReadTxn) void {
            std.debug.assert(self.cursor_busy == 0);
            for (self.cursors) |c| {
                if (c) |ptr| (lmdb.Cursor{ .ptr = ptr }).deinit();
            }
            const was_active = self.active;
            self.txn.abort();
            if (was_active) self.backend.leaveReader();
            self.* = undefined;
        }
    };

    // -- WriteBatch --

    pub const WriteBatch = struct {
        txn: lmdb.Transaction,
        backend: *LmdbBackend,
        parent: ?*WriteBatch,
        /// Puts and deletes, including those of committed children.
        writes: u32 = 0,
        has_child: bool = false,

        pub fn put(
            self: *WriteBatch,
            ns: []const u8,
            key: []const u8,
            value: []const u8,
        ) Error!void {
            std.debug.assert(!self.has_child);
            const db = lmdb.Database{ .txn = self.txn, .dbi = self.backend.dbiOf(ns) };
            db.set(key, value) catch |err| return translate(err);
            self.writes += 1;
        }

        pub fn delete(self: *WriteBatch, ns: []const u8, key: []const u8) Error!void {
            std.debug.assert(!self.has_child);
            const db = lmdb.Database{ .txn = self.txn, .dbi = self.backend.dbiOf(ns) };
            db.delete(key) catch |err| switch (err) {
                error.MDB_NOTFOUND => {},
                else => return translate(err),
            };
            self.writes += 1;
        }

        /// Append-only put (`MDB_APPEND`): the key must sort after every
        /// existing key in `ns` or the backend returns MDB_KEYEXIST.
        pub fn putAppend(
            self: *WriteBatch,
            ns: []const u8,
            key: []const u8,
            value: []const u8,
        ) Error!void {
            std.debug.assert(!self.has_child);
            var k: MdbVal = .{
                .mv_size = key.len,
                .mv_data = @ptrCast(@constCast(key.ptr)),
            };
            var v: MdbVal = .{
                .mv_size = value.len,
                .mv_data = @ptrCast(@constCast(value.ptr)),
            };
            const dbi = self.backend.dbiOf(ns);
            const rc = mdb_put(self.txn.ptr.?, dbi, &k, &v, MDB_APPEND);
            if (rc != 0) return translateRc(rc);
            self.writes += 1;
        }

        /// Value inside this transaction; valid until its next write.
        pub fn get(self: *WriteBatch, ns: []const u8, key: []const u8) Error!?[]const u8 {
            std.debug.assert(!self.has_child);
            const db = lmdb.Database{ .txn = self.txn, .dbi = self.backend.dbiOf(ns) };
            return try db.get(key);
        }

        /// Scan inside this transaction. Close it before the next write.
        pub fn iterator(self: *WriteBatch, ns: []const u8, prefix: []const u8) Error!Iterator {
            return self.iteratorFrom(ns, prefix, null);
        }

        pub fn iteratorFrom(
            self: *WriteBatch,
            ns: []const u8,
            prefix: []const u8,
            start_key: ?[]const u8,
        ) Error!Iterator {
            std.debug.assert(!self.has_child);
            if (prefix.len > MAX_KEY_LEN) return error.KeyTooLong;
            if (start_key) |start| if (start.len > MAX_KEY_LEN) return error.KeyTooLong;
            const db = lmdb.Database{ .txn = self.txn, .dbi = self.backend.dbiOf(ns) };
            return Iterator.initFrom(try db.cursor(), prefix, start_key);
        }

        /// Begin a nested transaction. The parent must stay at its address
        /// and must not be used until the child commits or aborts.
        pub fn child(self: *WriteBatch) Error!WriteBatch {
            std.debug.assert(!self.has_child);
            const txn = lmdb.Transaction.init(self.backend.env, .{
                .mode = .ReadWrite,
                .parent = self.txn,
            }) catch |err| return translate(err);
            self.has_child = true;
            return .{ .txn = txn, .backend = self.backend, .parent = self };
        }

        /// Commit; on failure LMDB has already freed the transaction.
        pub fn commit(self: *WriteBatch) Error!void {
            std.debug.assert(!self.has_child);
            const parent = self.parent;
            defer if (parent) |p| {
                std.debug.assert(p.has_child);
                p.has_child = false;
            };
            self.txn.commit() catch |err| return translate(err);
            if (parent) |p| p.writes += self.writes;
        }

        pub fn abort(self: *WriteBatch) void {
            std.debug.assert(!self.has_child);
            self.txn.abort();
            if (self.parent) |p| {
                std.debug.assert(p.has_child);
                p.has_child = false;
            }
        }
    };

    // -- Internal --

    fn translate(err: lmdb.Error) Error {
        return switch (err) {
            error.MDB_MAP_FULL => error.MapFull,
            error.MDB_TXN_FULL => error.TxnFull,
            else => |e| e,
        };
    }

    /// Map the result of a direct liblmdb call onto the backend error set.
    fn translateRc(rc: c_int) Error {
        const lmdb_err: lmdb.Error = switch (rc) {
            -30799 => error.MDB_KEYEXIST,
            -30798 => error.MDB_NOTFOUND,
            -30797 => error.MDB_PAGE_NOTFOUND,
            -30796 => error.MDB_CORRUPTED,
            -30795 => error.MDB_PANIC,
            -30794 => error.MDB_VERSION_MISMATCH,
            -30793 => error.MDB_INVALID,
            -30792 => error.MDB_MAP_FULL,
            -30791 => error.MDB_DBS_FULL,
            -30790 => error.MDB_READERS_FULL,
            -30789 => error.MDB_TLS_FULL,
            -30788 => error.MDB_TXN_FULL,
            -30787 => error.MDB_CURSOR_FULL,
            -30786 => error.MDB_PAGE_FULL,
            -30785 => error.MDB_MAP_RESIZED,
            -30784 => error.MDB_INCOMPATIBLE,
            -30783 => error.MDB_BAD_RSLOT,
            -30782 => error.MDB_BAD_TXN,
            -30781 => error.MDB_BAD_VALSIZE,
            -30780 => error.MDB_BAD_DBI,
            @intFromEnum(std.posix.E.INVAL) => error.INVAL,
            @intFromEnum(std.posix.E.ACCES) => error.ACCES,
            @intFromEnum(std.posix.E.NOMEM) => error.NOMEM,
            @intFromEnum(std.posix.E.NOENT) => error.NOENT,
            @intFromEnum(std.posix.E.AGAIN) => error.AGAIN,
            @intFromEnum(std.posix.E.NOSPC) => error.NOSPC,
            @intFromEnum(std.posix.E.BUSY) => error.BUSY,
            @intFromEnum(std.posix.E.INTR) => error.INTR,
            @intFromEnum(std.posix.E.PIPE) => error.PIPE,
            @intFromEnum(std.posix.E.IO) => error.IO,
            else => error.MDB_UNKNOWN_ERROR,
        };
        return translate(lmdb_err);
    }

    fn openDbi(txn: lmdb.Transaction, ns: []const u8, create: bool) Error!lmdb.Database.DBI {
        if (ns.len > MAX_NAME_LEN) return error.MDB_BAD_VALSIZE;
        var name_z: [MAX_NAME_LEN + 1]u8 = undefined;
        @memcpy(name_z[0..ns.len], ns);
        name_z[ns.len] = 0;
        const name: [*:0]const u8 = @ptrCast(name_z[0..ns.len :0]);
        const db = lmdb.Database.open(txn, name, .{ .create = create }) catch |err|
            return translate(err);
        return db.dbi;
    }

    /// Table index of `ns`; panics for a namespace `open` did not open.
    fn indexOf(self: *const LmdbBackend, ns: []const u8) usize {
        for (self.dbi_table[0..self.dbi_count], 0..) |*e, i| {
            if (std.mem.eql(u8, e.name(), ns)) return i;
        }
        unknownNamespace(ns);
    }

    fn dbiOf(self: *const LmdbBackend, ns: []const u8) lmdb.Database.DBI {
        return self.dbi_table[self.indexOf(ns)].dbi;
    }
};

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;

/// Namespaces the tests below use.
const test_namespaces = [_][]const u8{ "identities", "groups", "edges", "ns", "other" };

/// An LMDB environment in a fresh temporary directory.
const TestDb = struct {
    tmp: testing.TmpDir,
    path_buf: [128]u8,
    db: LmdbBackend,

    fn init(self: *TestDb, map_size: usize) !void {
        self.tmp = testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        const path = try backend.testTmpPath(&self.tmp, &self.path_buf, "db");
        self.db = try LmdbBackend.open(path, .{
            .map_size = map_size,
            .map_reserve_size = 0,
            .namespaces = &test_namespaces,
            .max_readers = 9,
        });
    }

    fn deinit(self: *TestDb) void {
        self.db.close();
        self.tmp.cleanup();
    }
};

// Test-only interposition of write(2): record the largest write LMDB's copy
// writer makes into the copy socket. All writes are forwarded to libc.
const TestWriteState = struct {
    fd: std.atomic.Value(c_int) = .init(-1),
    max_size: std.atomic.Value(usize) = .init(0),
    count: std.atomic.Value(u64) = .init(0),
};

var test_write_state: TestWriteState = .{};
const WriteFn = *const fn (fd: c_int, buf: [*]const u8, count: usize) callconv(.c) isize;
var real_write: ?WriteFn = null;
var resolve_write_once = std.once(resolveTestWrite);

fn resolveTestWrite() void {
    const next: ?*anyopaque = @ptrFromInt(std.math.maxInt(usize));
    const sym = std.c.dlsym(next, "write") orelse @panic("write symbol not found");
    real_write = @ptrCast(@alignCast(sym));
}

fn testWriteHook(fd: c_int, buf: [*]const u8, count: usize) callconv(.c) isize {
    resolve_write_once.call();
    if (test_write_state.fd.load(.monotonic) == fd) {
        _ = test_write_state.max_size.fetchMax(count, .monotonic);
        _ = test_write_state.count.fetchAdd(1, .monotonic);
    }
    return real_write.?(fd, buf, count);
}

comptime {
    if (builtin.is_test) {
        @export(&testWriteHook, .{ .name = "write" });
    }
}

fn streamPair() ![2]posix.fd_t {
    var fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &fds) != 0) {
        return error.SocketpairFailed;
    }
    errdefer {
        posix.close(fds[0]);
        posix.close(fds[1]);
    }
    const buf_size: c_int = 4 * 1024 * 1024;
    for (fds) |fd| {
        const bytes = std.mem.asBytes(&buf_size);
        try posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDBUF, bytes);
        try posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVBUF, bytes);
    }
    return .{ fds[0], fds[1] };
}

const CopyDrainReader = struct {
    fd: posix.fd_t,
    buf: []u8,
    total: usize = 0,
    err: ?anyerror = null,

    fn run(self: *CopyDrainReader) void {
        while (true) {
            const n = posix.recv(self.fd, self.buf, 0) catch |err| {
                self.err = err;
                return;
            };
            if (n == 0) return;
            self.total += n;
        }
    }
};

test "LmdbBackend: compacting copy writes MDB_WBUF-sized records" {
    var t: TestDb = undefined;
    try t.init(16 << 20);
    defer t.deinit();
    const db = &t.db;

    const value = try testing.allocator.alloc(u8, 512);
    defer testing.allocator.free(value);
    @memset(value, 'v');
    for (0..120) |chunk| {
        var batch = try db.writeBatch();
        for (0..10) |item| {
            var key_buf: [32]u8 = undefined;
            const key = try std.fmt.bufPrint(&key_buf, "copy-{d}-{d}", .{ chunk, item });
            try batch.put("ns", key, value);
        }
        try batch.commit();
    }

    const fds = try streamPair();
    const read_buf = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(read_buf);
    var reader = CopyDrainReader{ .fd = fds[0], .buf = read_buf };
    const reader_thread = try std.Thread.spawn(.{}, CopyDrainReader.run, .{&reader});
    test_write_state.fd.store(fds[1], .monotonic);
    test_write_state.max_size.store(0, .monotonic);
    test_write_state.count.store(0, .monotonic);
    const rc = db.copyFd(fds[1]);
    test_write_state.fd.store(-1, .monotonic);
    posix.close(fds[1]);
    reader_thread.join();
    posix.close(fds[0]);

    try testing.expectEqual(@as(c_int, 0), rc);
    try testing.expect(reader.err == null);
    try testing.expect(reader.total > 64 * 1024);
    try testing.expect(test_write_state.count.load(.monotonic) > 0);
    const max_write = test_write_state.max_size.load(.monotonic);
    try testing.expect(max_write <= 64 * 1024);
    try testing.expect(max_write > 32 * 1024);
}

test "LmdbBackend: put and get" {
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;

    try db.put("identities", "alice", "data_alice");
    try db.put("identities", "bob", "data_bob");

    const val = try db.get(testing.allocator, "identities", "alice");
    defer if (val) |v| testing.allocator.free(v);
    try testing.expectEqualStrings("data_alice", val.?);

    const missing = try db.get(testing.allocator, "identities", "charlie");
    try testing.expect(missing == null);
}

test "LmdbBackend: putAppend enforces ascending keys" {
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;

    var batch = try db.writeBatch();
    try batch.putAppend("ns", "a", "1");
    try batch.putAppend("ns", "c", "3");
    try testing.expectError(
        error.MDB_KEYEXIST,
        batch.putAppend("ns", "b", "2"),
    );
    batch.abort();

    var good = try db.writeBatch();
    try good.putAppend("ns", "a", "1");
    try good.putAppend("ns", "c", "3");
    try good.commit();
    const a = (try db.get(testing.allocator, "ns", "a")).?;
    defer testing.allocator.free(a);
    try testing.expectEqualStrings("1", a);
    const c = (try db.get(testing.allocator, "ns", "c")).?;
    defer testing.allocator.free(c);
    try testing.expectEqualStrings("3", c);
}

test "LmdbBackend: translateRc maps LMDB and errno results" {
    try testing.expect(LmdbBackend.translateRc(-30799) == error.MDB_KEYEXIST);
    try testing.expect(LmdbBackend.translateRc(-30792) == error.MapFull);
    try testing.expect(LmdbBackend.translateRc(-30788) == error.TxnFull);
    try testing.expect(LmdbBackend.translateRc(@intFromEnum(std.posix.E.INVAL)) ==
        error.INVAL);
    try testing.expect(LmdbBackend.translateRc(@intFromEnum(std.posix.E.ACCES)) ==
        error.ACCES);
    try testing.expect(LmdbBackend.translateRc(@intFromEnum(std.posix.E.NOMEM)) ==
        error.NOMEM);
    try testing.expect(LmdbBackend.translateRc(@intFromEnum(std.posix.E.NOENT)) ==
        error.NOENT);
    try testing.expect(LmdbBackend.translateRc(@intFromEnum(std.posix.E.AGAIN)) ==
        error.AGAIN);
    try testing.expect(LmdbBackend.translateRc(@intFromEnum(std.posix.E.NOSPC)) ==
        error.NOSPC);
    try testing.expect(LmdbBackend.translateRc(@intFromEnum(std.posix.E.BUSY)) ==
        error.BUSY);
    try testing.expect(LmdbBackend.translateRc(@intFromEnum(std.posix.E.INTR)) ==
        error.INTR);
    try testing.expect(LmdbBackend.translateRc(@intFromEnum(std.posix.E.PIPE)) ==
        error.PIPE);
    try testing.expect(LmdbBackend.translateRc(@intFromEnum(std.posix.E.IO)) == error.IO);
    try testing.expect(LmdbBackend.translateRc(99999) == error.MDB_UNKNOWN_ERROR);
}

test "LmdbBackend: namespacePageStats matches mdb_stat and allocated bytes" {
    var t: TestDb = undefined;
    try t.init(16 << 20);
    defer t.deinit();
    var value: [512]u8 = undefined;
    @memset(&value, 'v');
    for (0..500) |i| {
        var kb: [16]u8 = undefined;
        const key = try std.fmt.bufPrint(&kb, "row-{d:0>6}", .{i});
        try t.db.put("identities", key, &value);
    }
    var txn = try t.db.readTxn();
    defer txn.abort();
    const got = try txn.namespacePageStats("identities");
    const db = lmdb.Database{ .txn = txn.txn, .dbi = t.db.dbiOf("identities") };
    const st = try db.stat();
    try testing.expectEqual(@as(u64, st.psize), got.page_size);
    try testing.expectEqual(@as(u64, st.branch_pages), got.branch_pages);
    try testing.expectEqual(@as(u64, st.leaf_pages), got.leaf_pages);
    try testing.expectEqual(@as(u64, st.overflow_pages), got.overflow_pages);
    try testing.expect(st.leaf_pages > 1);
    try testing.expectEqual(
        (@as(u64, st.branch_pages) + @as(u64, st.leaf_pages) + @as(u64, st.overflow_pages)) *
            @as(u64, st.psize),
        got.allocatedBytes(),
    );
    try testing.expect(got.pageCount() > 1);
}

test "LmdbBackend: delete, including a missing key" {
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;

    try db.put("identities", "alice", "data");
    try db.delete("identities", "alice");
    try testing.expect((try db.get(testing.allocator, "identities", "alice")) == null);
    try db.delete("identities", "nonexistent");
}

test "LmdbBackend: overwrite value and separate namespaces" {
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;

    try db.put("identities", "alice", "old");
    try db.put("identities", "alice", "new");
    try db.put("groups", "alice", "group_data");

    const u = try db.get(testing.allocator, "identities", "alice");
    defer if (u) |v| testing.allocator.free(v);
    try testing.expectEqualStrings("new", u.?);

    const r = try db.get(testing.allocator, "groups", "alice");
    defer if (r) |v| testing.allocator.free(v);
    try testing.expectEqualStrings("group_data", r.?);
}

test "LmdbBackend: iterator prefix-bounded with key and value" {
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;

    try db.put("edges", "alice\x00member_of\x00admins", "a");
    try db.put("edges", "alice\x00member_of\x00users", "u");
    try db.put("edges", "bob\x00member_of\x00users", "1");

    var iter = try db.iterator("edges", "alice\x00");
    defer iter.deinit();
    const first = (try iter.next()).?;
    try testing.expectEqualStrings("alice\x00member_of\x00admins", first.key);
    try testing.expectEqualStrings("a", first.value);
    try testing.expectEqualStrings("alice\x00member_of\x00users", (try iter.next()).?.key);
    try testing.expect((try iter.next()) == null);
}

// Two edge keys whose prefixes share their first 256 bytes and differ in the
// edge type after that. A scan for one type must not return the other.
test "LmdbBackend: iterator matches the whole prefix beyond 256 bytes" {
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;

    const from = "a" ** 250;
    const prefix_a = from ++ "\x00member_of_admins\x00";
    const prefix_b = from ++ "\x00member_of_xxxxxx\x00";
    comptime std.debug.assert(prefix_a.len > 256);
    comptime std.debug.assert(std.mem.eql(u8, prefix_a[0..256], prefix_b[0..256]));
    try db.put("edges", prefix_a ++ "target", "1");
    try db.put("edges", prefix_b ++ "other", "1");

    var iter = try db.iterator("edges", prefix_a);
    defer iter.deinit();
    const entry = (try iter.next()) orelse return error.ExpectedEntry;
    try testing.expectEqualStrings(prefix_a ++ "target", entry.key);
    try testing.expect((try iter.next()) == null);
}

test "LmdbBackend: iterator rejects a prefix longer than the maximum key" {
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;

    const too_long = "p" ** (MAX_KEY_LEN + 1);
    try testing.expectError(error.KeyTooLong, db.iterator("edges", too_long));
    var iter = try db.iterator("edges", too_long[0..MAX_KEY_LEN]);
    iter.deinit();

    var txn = try db.readTxn();
    defer txn.abort();
    try testing.expectError(error.KeyTooLong, txn.iterator("edges", too_long));
}

// LMDB rejects an empty seek key, so an empty prefix must start at the first key.
test "LmdbBackend: empty prefix scans the whole namespace" {
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;

    try db.put("identities", "alice", "a");
    try db.put("identities", "bob", "b");

    var iter = try db.iterator("identities", "");
    defer iter.deinit();
    var count: usize = 0;
    while (try iter.next()) |_| count += 1;
    try testing.expectEqual(@as(usize, 2), count);
}

test "LmdbBackend: writeBatch commit and abort" {
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;

    var batch = try db.writeBatch();
    try batch.put("identities", "alice", "a");
    try batch.put("identities", "bob", "b");
    try testing.expectEqual(@as(u32, 2), batch.writes);
    try batch.commit();

    var dropped = try db.writeBatch();
    try dropped.put("identities", "carol", "c");
    dropped.abort();

    const a = try db.get(testing.allocator, "identities", "alice");
    defer if (a) |v| testing.allocator.free(v);
    try testing.expectEqualStrings("a", a.?);
    try testing.expect((try db.get(testing.allocator, "identities", "carol")) == null);
}

// A child sees the parent's writes; its abort drops only its own writes,
// its commit merges them into the parent, and the batch reads them back.
test "LmdbBackend: nested child transactions commit and abort independently" {
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;

    var batch = try db.writeBatch();
    try batch.put("ns", "parent", "p");

    var dropped = try batch.child();
    try testing.expectEqualStrings("p", (try dropped.get("ns", "parent")).?);
    try dropped.put("ns", "dropped", "d");
    dropped.abort();

    var kept = try batch.child();
    try kept.put("ns", "kept", "k");
    try kept.commit();

    try testing.expect((try batch.get("ns", "dropped")) == null);
    try testing.expectEqualStrings("k", (try batch.get("ns", "kept")).?);
    try testing.expectEqual(@as(u32, 2), batch.writes);

    var iter = try batch.iterator("ns", "");
    var count: usize = 0;
    while (try iter.next()) |_| count += 1;
    iter.deinit();
    try testing.expectEqual(@as(usize, 2), count);
    try batch.commit();

    const kept_value = (try db.get(testing.allocator, "ns", "kept")).?;
    defer testing.allocator.free(kept_value);
    try testing.expectEqualStrings("k", kept_value);
}

const HUGE_VALUE_LEN = 3000;
// Headroom above LMDB's 111k-child TxnFull point (see config.zig WRITER_DIRTY_KEYS_DEFAULT).
const TXN_FULL_CHILDREN_MAX: u32 = 200_000;

fn expectHugeValue(db: *LmdbBackend, index: u32) !void {
    var key_buf: [32]u8 = undefined;
    const key = try std.fmt.bufPrint(&key_buf, "k{d}", .{index});
    const value = (try db.get(testing.allocator, "ns", key)) orelse return error.MissingKey;
    defer testing.allocator.free(value);
    try testing.expectEqual(@as(usize, HUGE_VALUE_LEN), value.len);
}

test "LmdbBackend: parent commits after a child hits TxnFull" {
    const build_options = @import("build_options");
    if (!build_options.slow_tests) return error.SkipZigTest;

    var t: TestDb = undefined;
    try t.init(1 << 30);
    defer t.deinit();
    const db = &t.db;
    var parent = try db.writeBatch();
    var value: [HUGE_VALUE_LEN]u8 = undefined;
    @memset(&value, 'v');

    var committed: u32 = 0;
    var hit_txn_full = false;
    while (committed < TXN_FULL_CHILDREN_MAX and !hit_txn_full) {
        var key_buf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "k{d}", .{committed});
        var child = try parent.child();
        child.put("ns", key, &value) catch |err| switch (err) {
            error.TxnFull => {
                child.abort();
                hit_txn_full = true;
                break;
            },
            else => {
                child.abort();
                parent.abort();
                return err;
            },
        };
        child.commit() catch |err| switch (err) {
            error.TxnFull => hit_txn_full = true,
            else => {
                parent.abort();
                return err;
            },
        };
        if (!hit_txn_full) committed += 1;
    }
    if (!hit_txn_full) {
        parent.abort();
        return error.TxnFullNotReached;
    }
    try parent.commit();

    try testing.expect(committed > 0);
    try expectHugeValue(db, 0);
    try expectHugeValue(db, (committed - 1) / 2);
    try expectHugeValue(db, committed - 1);
    var failed_buf: [32]u8 = undefined;
    const failed_key = try std.fmt.bufPrint(&failed_buf, "k{d}", .{committed});
    try testing.expect((try db.get(testing.allocator, "ns", failed_key)) == null);
}

// open() opens every listed namespace at once and sets the reader limit;
// a read-only reopen finds the same namespaces.
test "LmdbBackend: namespaces and max_readers are fixed at open" {
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;

    try testing.expectEqual(@as(u8, test_namespaces.len), db.dbi_count);
    for (test_namespaces, 0..) |ns, i| try testing.expectEqual(i, db.indexOf(ns));
    try testing.expectEqual(@as(u32, 9), try db.maxReaders());

    try db.put("other", "k", "v");
    var txn = try db.readTxn();
    defer txn.abort();
    try testing.expectEqualStrings("v", (try txn.get("other", "k")).?);
}

test "LmdbBackend: read transaction reset and renew see a new snapshot" {
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;
    try db.put("ns", "k", "old");

    var txn = try db.readTxn();
    defer txn.abort();
    try testing.expectEqualStrings("old", (try txn.get("ns", "k")).?);
    try db.put("ns", "k", "new");
    // Same snapshot until reset.
    try testing.expectEqualStrings("old", (try txn.get("ns", "k")).?);
    txn.reset();
    try txn.renew();
    try testing.expectEqualStrings("new", (try txn.get("ns", "k")).?);

    var iter = try txn.iterator("ns", "");
    defer iter.deinit();
    try testing.expectEqualStrings("k", (try iter.next()).?.key);
}

// Scans in a read transaction reuse one cursor per namespace across
// reset/renew and see the new snapshot; a nested scan of the same
// namespace gets a private cursor.
test "LmdbBackend: read transaction cursors are cached across renew" {
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;
    try db.put("edges", "a\x00t\x00b", "");

    var txn = try db.readTxn();
    defer txn.abort();
    for (0..100) |round| {
        if (round > 0) try txn.renew();
        if (round == 50) {
            txn.reset();
            try db.put("edges", "a\x00t\x00c", "");
            try txn.renew();
        }
        var iter = try txn.iterator("edges", "a\x00t\x00");
        var count: usize = 0;
        while (try iter.next()) |_| count += 1;
        iter.deinit();
        try testing.expectEqual(@as(usize, if (round >= 50) 2 else 1), count);
        txn.reset();
    }
    try testing.expectEqual(@as(u64, 1), txn.cursor_opens);

    try txn.renew();
    var outer = try txn.iterator("edges", "a\x00");
    var inner = try txn.iterator("edges", "a\x00t\x00c");
    try testing.expectEqualStrings("a\x00t\x00c", (try inner.next()).?.key);
    inner.deinit();
    try testing.expectEqualStrings("a\x00t\x00b", (try outer.next()).?.key);
    outer.deinit();
    try testing.expectEqual(@as(u64, 2), txn.cursor_opens);
    txn.reset();
}

test "LmdbBackend: reserved map size multiplies and caps per platform" {
    try testing.expectEqual(@as(usize, 256 << 20), reservedMapSize(1 << 20));
    if (@sizeOf(usize) >= 8) {
        try testing.expectEqual(@as(usize, 1) << 44, reservedMapSize(64 << 30));
        try testing.expectEqual(@as(usize, 1) << 44, reservedMapSize(128 << 30));
        try testing.expectEqual(MAP_RESERVE_MAX, reservedMapSize(MAP_RESERVE_MAX));
        try testing.expectEqual(MAP_RESERVE_MAX * 2, reservedMapSize(MAP_RESERVE_MAX * 2));
    }
}

// The configured map size no longer limits LMDB's mapped file: writes
// cross it up to the reserved size without a MapFull, remap or second
// core-dump exclusion. Once the reserve is exhausted the existing growMap
// path doubles the mapped size and the retried batch succeeds.
test "LmdbBackend: reserved map crosses configured size without remap and grows at reserve" {
    var t: TestDb = undefined;
    t.tmp = testing.tmpDir(.{});
    const path = try backend.testTmpPath(&t.tmp, &t.path_buf, "db");
    const configured: usize = 1 << 20;
    const reserve: usize = 4 << 20;
    const calls0 = madviseCall.calls;
    t.db = try LmdbBackend.open(path, .{
        .map_size = configured,
        .map_reserve_size = reserve,
        .namespaces = &test_namespaces,
        .max_readers = 9,
    });
    defer t.deinit();
    const db = &t.db;

    try testing.expectEqual(reserve, db.map_size);
    try testing.expectEqual(reserve, (try db.envInfo()).map_size);
    try testing.expectEqual(calls0 + 1, madviseCall.calls);
    try testing.expectEqual(std.c.MADV.NOCORE, madviseCall.advice);
    try testing.expectEqual(reserve, madviseCall.len);

    const value = [_]u8{'v'} ** 2048;
    var round: usize = 0;
    while (true) : (round += 1) {
        if (round > 128) return error.FillDidNotReachMapFull;
        var batch = try db.writeBatch();
        var i: usize = 0;
        const result = while (i < 512) : (i += 1) {
            var kb: [32]u8 = undefined;
            const key = try std.fmt.bufPrint(&kb, "r{d}-k{d:0>6}", .{ round, i });
            batch.put("ns", key, &value) catch |err| break err;
        } else batch.commit();
        if (result) |_| {
            try testing.expectEqual(reserve, db.map_size);
            try testing.expectEqual(calls0 + 1, madviseCall.calls);
        } else |err| {
            if (i < 512) batch.abort();
            try testing.expectEqual(error.MapFull, err);
            try testing.expect(round >= 1);
            const new_size = try db.growMap();
            try testing.expect(new_size > reserve);
            try testing.expectEqual(calls0 + 2, madviseCall.calls);
            try testing.expectEqual(std.c.MADV.NOCORE, madviseCall.advice);
            try testing.expectEqual(new_size, madviseCall.len);
            var retry = try db.writeBatch();
            try retry.put("ns", "after-grow", &value);
            try retry.commit();
            break;
        }
    }
    const got = (try db.get(testing.allocator, "ns", "after-grow")).?;
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, &value, got);
}

test "LmdbBackend: reopens a database whose file is above the configured map size" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [512]u8 = undefined;
    const path = try backend.testTmpPath(&tmp, &path_buf, "db");
    const configured: usize = 1 << 20;
    const reserve: usize = 4 << 20;
    const value = [_]u8{'p'} ** 2048;
    var first = try LmdbBackend.open(path, .{
        .map_size = configured,
        .map_reserve_size = reserve,
        .namespaces = &test_namespaces,
        .max_readers = 9,
    });
    var round: usize = 0;
    while ((first.dataFileSize() orelse 0) <= configured) : (round += 1) {
        if (round > 64) return error.FillDidNotCrossConfiguredMap;
        var batch = try first.writeBatch();
        for (0..8) |i| {
            var kb: [32]u8 = undefined;
            const key = try std.fmt.bufPrint(&kb, "o{d}-{d}", .{ round, i });
            try batch.put("ns", key, &value);
        }
        try batch.commit();
    }
    try testing.expect(first.map_size == reserve);
    try first.put("ns", "persisted", &value);
    const size_after = first.dataFileSize().?;
    try testing.expect(size_after > configured);
    first.close();

    var reopened = try LmdbBackend.open(path, .{
        .map_size = configured,
        .map_reserve_size = reserve,
        .namespaces = &test_namespaces,
        .max_readers = 9,
    });
    defer reopened.close();
    try testing.expectEqual(reserve, reopened.map_size);
    try testing.expectEqual(size_after, reopened.dataFileSize().?);
    const got = (try reopened.get(testing.allocator, "ns", "persisted")).?;
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, &value, got);
    try reopened.put("ns", "after-reopen", &value);
    try testing.expectEqual(reserve, reopened.map_size);
}

test "LmdbBackend: reserved open falls back under RLIMIT_AS" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [512]u8 = undefined;
    const path = try backend.testTmpPath(&tmp, &path_buf, "db");
    const pid = try std.posix.fork();
    if (pid == 0) {
        const old = std.posix.getrlimit(.AS) catch std.posix.exit(91);
        std.posix.setrlimit(.AS, .{
            .cur = @min(old.max, @as(u64, 2) << 30),
            .max = old.max,
        }) catch std.posix.exit(92);
        var db = LmdbBackend.open(path, .{
            .map_size = 64 << 20,
            .namespaces = &test_namespaces,
            .max_readers = 9,
        }) catch std.posix.exit(93);
        defer db.close();
        if (db.map_size != 64 << 20) std.posix.exit(94);
        db.put("ns", "fallback", "ok") catch std.posix.exit(95);
        std.posix.exit(0);
    }
    const waited = std.posix.waitpid(pid, 0);
    try testing.expect(std.posix.W.IFEXITED(waited.status));
    try testing.expectEqual(@as(u8, 0), std.posix.W.EXITSTATUS(waited.status));
    var file = try tmp.dir.openFile("db/data.mdb", .{});
    defer file.close();
    var buf: [8192]u8 = undefined;
    try testing.expectEqual(@as(usize, 8192), try file.preadAll(&buf, 0));
    const psize: usize = 4096;
    try testing.expectEqual(@as(u64, 64 << 20), std.mem.readInt(u64, buf[32..40], .little));
    try testing.expectEqual(@as(u64, 64 << 20), std.mem.readInt(u64, buf[psize + 32 ..][0..8], .little));
}

// A 1 MiB map fills; the commit fails with MapFull and nothing is retried
// inside the backend. After growMap the same batch fits.
test "LmdbBackend: MapFull surfaces from a batch and growMap recovers" {
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;

    const value = [_]u8{'v'} ** 2048;
    var grows: usize = 0;
    var round: usize = 0;
    var attempts: usize = 0;
    while (round < 4) {
        attempts += 1;
        try testing.expect(attempts <= 16);
        var batch = try db.writeBatch();
        var i: usize = 0;
        const result = while (i < 1024) : (i += 1) {
            var kb: [32]u8 = undefined;
            const key = try std.fmt.bufPrint(&kb, "r{d}-k{d:0>6}", .{ round, i });
            batch.put("ns", key, &value) catch |err| break err;
        } else batch.commit();
        if (result) |_| {
            round += 1;
        } else |err| {
            // A failed put leaves the batch to abort; a failed commit has
            // already freed it.
            if (i < 1024) batch.abort();
            try testing.expectEqual(error.MapFull, err);
            _ = try db.growMap();
            grows += 1;
        }
    }
    try testing.expect(grows > 0);
    try testing.expect(db.map_size > 1 << 20);
}

test "LmdbBackend: open advises MADV_NOCORE over the env map" {
    // Goal: open() excludes exactly the env map VMA from core dumps.
    // Method: the test seam records the madvise arguments; the advised
    // range must have the map size length and contain a value pointer
    // LMDB returned from inside the map.
    var t: TestDb = undefined;
    const calls0 = madviseCall.calls;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;

    try testing.expectEqual(calls0 + 1, madviseCall.calls);
    try testing.expectEqual(std.c.MADV.NOCORE, madviseCall.advice);
    const info = try db.env.info();
    try testing.expectEqual(info.map_size, madviseCall.len);

    try db.put("identities", "probe-key", "probe-value");
    var iter = try db.iterator("identities", "probe-key");
    defer iter.deinit();
    const p = @intFromPtr((try iter.next()).?.value.ptr);
    try testing.expect(p >= madviseCall.addr and p < madviseCall.addr + madviseCall.len);
}

// A resize remaps the file under any page a live reader may be touching
// inside mdb_get, so growMap refuses while a read transaction is active
// instead of crashing the reader thread. Covers every handle kind that
// holds a reader: readTxn (and its renew), self-contained get and
// iterator.
test "LmdbBackend: growMap refuses while a read transaction is active" {
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;
    try db.put("identities", "alice", "doc");

    try testing.expectEqual(@as(u32, 0), db.active_readers.load(.monotonic));

    // A live readTxn blocks the growth until it resets.
    var txn = try db.readTxn();
    try testing.expectEqual(@as(u32, 1), db.active_readers.load(.monotonic));
    try testing.expectError(error.ReadersActive, db.growMap());
    txn.reset();
    try testing.expectEqual(@as(u32, 0), db.active_readers.load(.monotonic));
    _ = try db.growMap();

    // Same after a renew.
    try txn.renew();
    try testing.expectError(error.ReadersActive, db.growMap());
    txn.reset();
    txn.abort();

    // An open standalone iterator blocks it too.
    var iter = try db.iterator("identities", "");
    try testing.expectError(error.ReadersActive, db.growMap());
    iter.deinit();
    try testing.expectEqual(@as(u32, 0), db.active_readers.load(.monotonic));

    // A self-contained get counts its reader for the call only, and an
    // abort on an active transaction releases its reader.
    const val = try db.get(testing.allocator, "identities", "alice");
    defer testing.allocator.free(val.?);
    try testing.expectEqualStrings("doc", val.?);
    try testing.expectEqual(@as(u32, 0), db.active_readers.load(.monotonic));
    var t2 = try db.readTxn();
    t2.abort();
    try testing.expectEqual(@as(u32, 0), db.active_readers.load(.monotonic));
}

/// One of four unparked readers of the resize race test: kind 0 renews
/// and reads on one long-lived transaction, kind 1 is a self-contained
/// `get`, kind 2 a standalone `iterator` scan and kind 3 a fresh
/// `readTxn` aborted after one get. After one first-read barrier they
/// never synchronize again, so each kind's entry path races the remaps.
const ResizeKind = enum { renew, get, iterator, read_txn };

const ResizeReader = struct {
    db: *LmdbBackend,
    kind: ResizeKind,
    stop: std.atomic.Value(bool) = .init(false),
    /// Completed read rounds.
    reads: u64 = 0,
    first_read: std.Thread.ResetEvent = .{},
    /// Reads refused while a resize held the map unmapped.
    resizings: u64 = 0,
    /// Rounds that read a wrong or missing value.
    wrong: u64 = 0,
    errors: u64 = 0,
    last_err: []const u8 = "",

    fn run(self: *ResizeReader) void {
        switch (self.kind) {
            .renew => self.runRenew(),
            else => while (!self.stop.load(.acquire)) self.once() catch |err| {
                if (err == error.Resizing) {
                    self.resizings += 1;
                } else {
                    self.fail(err);
                }
            },
        }
    }

    fn once(self: *ResizeReader) !void {
        switch (self.kind) {
            .get => {
                const v = try self.db.get(std.heap.page_allocator, "identities", "alice");
                defer if (v) |d| std.heap.page_allocator.free(d);
                if (v == null or !std.mem.eql(u8, v.?, "doc-alice")) self.wrong += 1;
            },
            .iterator => {
                var it = try self.db.iterator("identities", "");
                defer it.deinit();
                var n: u32 = 0;
                while (try it.next()) |e| {
                    if (e.value.len == 0) self.wrong += 1;
                    n += 1;
                }
                if (n != 3) self.wrong += 1;
            },
            .read_txn => {
                var txn = try self.db.readTxn();
                defer txn.abort();
                const v = try txn.get("identities", "bob");
                if (v == null or !std.mem.eql(u8, v.?, "doc-bob")) self.wrong += 1;
            },
            .renew => unreachable,
        }
        self.noteRead();
    }

    fn noteRead(self: *ResizeReader) void {
        self.reads += 1;
        self.first_read.set();
    }

    fn runRenew(self: *ResizeReader) void {
        var txn = while (true) {
            break self.db.readTxn() catch |err| {
                if (err == error.Resizing) {
                    self.resizings += 1;
                    continue;
                }
                self.fail(err);
                return;
            };
        };
        defer txn.abort();
        txn.reset();
        while (!self.stop.load(.acquire)) {
            txn.renew() catch |err| {
                if (err == error.Resizing) {
                    self.resizings += 1;
                    continue;
                }
                self.fail(err);
                return;
            };
            const v = txn.get("identities", "carol") catch |err| {
                self.fail(err);
                txn.reset();
                return;
            };
            if (v == null or !std.mem.eql(u8, v.?, "doc-carol")) self.wrong += 1;
            txn.reset();
            self.noteRead();
        }
    }

    fn fail(self: *ResizeReader, err: anyerror) void {
        self.errors += 1;
        self.last_err = @errorName(err);
    }
};

// The interlock, not the count alone, must keep a reader out of the map
// for the whole resize: a reader that slips past growMap's count check
// meets the resizing flag and backs off instead of entering the old map.
// Four threads cover every entry path (renew, get, iterator, readTxn)
// without parking while the test thread remaps; every growMap either
// remaps with no reader inside or refuses.
test "a map resize never runs while a read transaction is entering" {
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;
    try db.put("identities", "alice", "doc-alice");
    try db.put("identities", "bob", "doc-bob");
    try db.put("identities", "carol", "doc-carol");

    // Exercise the remap path before readers enter; the stress loop below
    // is then free to saturate the reader count without making the test
    // depend on a scheduler gap.
    const map_size = db.map_size;
    _ = try db.growMap();
    db.map_size = map_size;
    var grows: u64 = 1;
    var refused: u64 = 0;

    var readers: [4]ResizeReader = undefined;
    var threads: [4]std.Thread = undefined;
    for (&readers, 0..) |*r, k| r.* = .{ .db = db, .kind = @enumFromInt(k) };
    var spawned: usize = 0;
    var joined = false;
    defer {
        if (!joined) {
            for (&readers) |*r| r.stop.store(true, .release);
            for (threads[0..spawned]) |th| th.join();
        }
    }
    for (&threads, &readers) |*th, *r| {
        th.* = try std.Thread.spawn(.{}, ResizeReader.run, .{r});
        spawned += 1;
    }
    for (&readers) |*r| {
        r.first_read.timedWait(5 * std.time.ns_per_s) catch return error.ReadersDidNotStart;
    }

    // mdb_env_set_mapsize remaps even to the same size, so resetting the
    // booked size makes every successful growMap remap again.
    for (0..100_000) |_| {
        if (db.growMap()) |_| {
            db.map_size = map_size;
            grows += 1;
        } else |err| {
            try testing.expectEqual(error.ReadersActive, err);
            refused += 1;
        }
    }
    var control_txn = try db.readTxn();
    const control_result = db.growMap();
    control_txn.abort();
    try testing.expectError(error.ReadersActive, control_result);
    refused += 1;

    for (&readers) |*r| r.stop.store(true, .release);
    for (threads[0..spawned]) |th| th.join();
    joined = true;

    for (readers) |r| {
        std.debug.print(
            "reader kind={s} errors={d} last={s} resizings={d} reads={d} wrong={d}\n",
            .{ @tagName(r.kind), r.errors, r.last_err, r.resizings, r.reads, r.wrong },
        );
        try testing.expectEqual(@as(u64, 0), r.errors);
        try testing.expectEqual(@as(u64, 0), r.wrong);
        try testing.expect(r.reads > 0);
    }
    std.debug.print("grows={d} refused={d}\n", .{ grows, refused });
    try testing.expect(grows > 0);
    try testing.expect(refused > 0);
    try testing.expectEqual(@as(u32, 0), db.active_readers.load(.monotonic));
}

/// Holds one read transaction until released: fills the reader table
/// for the slot exhaustion test.
const SlotHolder = struct {
    db: *LmdbBackend,
    slots: u32,
    started: std.atomic.Value(u32) = .init(0),
    held: std.atomic.Value(u32) = .init(0),
    all_started: std.Thread.ResetEvent = .{},
    release: std.Thread.Semaphore = .{},
    error_mutex: std.Thread.Mutex = .{},
    first_error: ?anyerror = null,

    fn run(self: *SlotHolder) void {
        var txn = self.db.readTxn() catch |err| {
            self.recordError(err);
            self.finishStart();
            return;
        };
        defer txn.abort();
        _ = self.held.fetchAdd(1, .seq_cst);
        self.finishStart();
        self.release.wait();
    }

    fn finishStart(self: *SlotHolder) void {
        if (self.started.fetchAdd(1, .seq_cst) + 1 == self.slots) self.all_started.set();
    }

    fn recordError(self: *SlotHolder, err: anyerror) void {
        self.error_mutex.lock();
        defer self.error_mutex.unlock();
        if (self.first_error == null) self.first_error = err;
    }

    fn firstError(self: *SlotHolder) ?anyerror {
        self.error_mutex.lock();
        defer self.error_mutex.unlock();
        return self.first_error;
    }
};

// A reader whose transaction cannot begin (reader table full) releases
// its count: readTxn, self-contained get and iterator each fail with
// MDB_READERS_FULL and leave active_readers where it was.
test "LmdbBackend: a failed read transaction begin releases its reader count" {
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;
    try db.put("identities", "alice", "doc");

    const slots = 9; // TestDb max_readers
    var holder = SlotHolder{ .db = db, .slots = slots };
    var threads: [slots]std.Thread = undefined;
    var spawned: usize = 0;
    defer {
        for (0..slots) |_| holder.release.post();
        for (threads[0..spawned]) |th| th.join();
    }
    for (&threads) |*th| {
        th.* = try std.Thread.spawn(.{}, SlotHolder.run, .{&holder});
        spawned += 1;
    }
    holder.all_started.timedWait(5 * std.time.ns_per_s) catch return error.HoldersDidNotStart;
    if (holder.firstError()) |err| return err;
    try testing.expectEqual(@as(u32, slots), db.active_readers.load(.seq_cst));

    try testing.expectError(error.MDB_READERS_FULL, db.readTxn());
    try testing.expectEqual(@as(u32, slots), db.active_readers.load(.seq_cst));
    try testing.expectError(
        error.MDB_READERS_FULL,
        db.get(testing.allocator, "identities", "alice"),
    );
    try testing.expectEqual(@as(u32, slots), db.active_readers.load(.seq_cst));
    try testing.expectError(error.MDB_READERS_FULL, db.iterator("identities", ""));
    try testing.expectEqual(@as(u32, slots), db.active_readers.load(.seq_cst));
}

// A resize remaps the data file, so the advice on the old VMA is lost;
// growMap must advise the new mapping again.
test "LmdbBackend: growMap re-applies MADV_NOCORE to the new map" {
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;

    const calls0 = madviseCall.calls;
    const new_size = try db.growMap();
    try testing.expectEqual(calls0 + 1, madviseCall.calls);
    try testing.expectEqual(std.c.MADV.NOCORE, madviseCall.advice);
    try testing.expectEqual(new_size, madviseCall.len);
    try testing.expectEqual(new_size, db.map_size);
}

test "LmdbBackend: a madvise failure does not fail the open" {
    // Goal: open() succeeds and the store still works when MADV_NOCORE
    // cannot be applied. Method: the test seam returns an error.
    var t: TestDb = undefined;
    madviseCall.result = -1;
    defer madviseCall.result = 0;
    const calls0 = madviseCall.calls;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;

    try testing.expectEqual(calls0 + 1, madviseCall.calls);
    try db.put("identities", "alice", "creds");
    const val = try db.get(testing.allocator, "identities", "alice");
    defer if (val) |v| testing.allocator.free(v);
    try testing.expectEqualStrings("creds", val.?);
}

test "LmdbBackend: the env map VMA match requires inode and filesystem" {
    // Goal: a same-inode record on another filesystem is skipped, so the
    // advice can never land on an unrelated mapping (ZFS inode numbers
    // repeat across datasets). Method: a synthetic kern.proc.vmmap
    // buffer holding two vnode records that share an inode but differ
    // in kve_vn_fsid.
    var recs = [_]KinfoVmentry{ std.mem.zeroes(KinfoVmentry), std.mem.zeroes(KinfoVmentry) };
    recs[0].kve_structsize = @sizeOf(KinfoVmentry);
    recs[0].kve_type = KVME_TYPE_VNODE;
    recs[0].kve_start = 0x1000;
    recs[0].kve_end = 0x2000;
    recs[0].kve_vn_fileid = 4242;
    recs[0].kve_vn_fsid = 0xAAAA;
    recs[1] = recs[0];
    recs[1].kve_start = 0x3000;
    recs[1].kve_end = 0x9000;
    recs[1].kve_vn_fsid = 0xBBBB;
    const buf = std.mem.sliceAsBytes(&recs);

    const rec = findVmRecord(buf, 4242, 0xBBBB) orelse return error.VmRecordNotFound;
    try testing.expectEqual(@as(u64, 0x3000), rec.kve_start);
    try testing.expect(findVmRecord(buf, 4242, 0xAAAA) != null);
    try testing.expect(findVmRecord(buf, 4242, 0xCCCC) == null);
}

test "LmdbBackend: the vmmap lookup retries ENOMEM and re-queries the size" {
    // Goal: mappings added between the size query and the read do not lose
    // the VMA. Method: the seam fails one read with ENOMEM, then returns
    // one matching record.
    vmmapCall.reset();
    defer vmmapCall.reset();
    vmmapCall.stub = true;
    vmmapCall.read_fails = 1;

    var recs = [_]KinfoVmentry{std.mem.zeroes(KinfoVmentry)};
    recs[0].kve_structsize = @sizeOf(KinfoVmentry);
    recs[0].kve_type = KVME_TYPE_VNODE;
    recs[0].kve_start = 0x7000;
    recs[0].kve_end = 0x9000;
    recs[0].kve_vn_fileid = 4242;
    recs[0].kve_vn_fsid = 0xAAAA;
    vmmapCall.records = std.mem.sliceAsBytes(&recs);

    const rec = (try findVmEntry(4242, 0xAAAA)) orelse return error.VmEntryNotFound;
    try testing.expectEqual(@as(u64, 0x7000), rec.kve_start);
    try testing.expectEqual(@as(usize, 2), vmmapCall.size_calls);
    try testing.expectEqual(@as(usize, 2), vmmapCall.read_calls);
}

test "LmdbBackend: the vmmap ENOMEM retry is bounded" {
    // Goal: repeated ENOMEM does not loop forever. Method: the seam fails
    // every read and the lookup must stop at VMMAP_ATTEMPTS_MAX.
    vmmapCall.reset();
    defer vmmapCall.reset();
    vmmapCall.stub = true;
    vmmapCall.read_fails = VMMAP_ATTEMPTS_MAX;

    var recs = [_]KinfoVmentry{std.mem.zeroes(KinfoVmentry)};
    recs[0].kve_structsize = @sizeOf(KinfoVmentry);
    recs[0].kve_type = KVME_TYPE_VNODE;
    recs[0].kve_vn_fileid = 4242;
    recs[0].kve_vn_fsid = 0xAAAA;
    vmmapCall.records = std.mem.sliceAsBytes(&recs);

    try testing.expectError(error.AttemptsExhausted, findVmEntry(4242, 0xAAAA));
    try testing.expectEqual(@as(usize, VMMAP_ATTEMPTS_MAX), vmmapCall.size_calls);
    try testing.expectEqual(@as(usize, VMMAP_ATTEMPTS_MAX), vmmapCall.read_calls);
}

test "LmdbBackend: vmmap lookup exhaustion does not fail open or growMap" {
    // Goal: a lookup that exhausts its ENOMEM retries warns and leaves
    // the map in core dumps; it is never a verdict against the open or
    // a growth. Method: the seam fails every read; both calls must
    // succeed and no madvise can be attempted without a record.
    var t: TestDb = undefined;
    vmmapCall.reset();
    defer vmmapCall.reset();
    vmmapCall.stub = true;
    vmmapCall.read_fails = VMMAP_ATTEMPTS_MAX;

    const calls0 = madviseCall.calls;
    const warns0 = warnCall.exhausted_calls;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;
    try testing.expectEqual(calls0, madviseCall.calls);
    try testing.expectEqual(@as(usize, VMMAP_ATTEMPTS_MAX), vmmapCall.read_calls);
    try testing.expectEqual(warns0 + 1, warnCall.exhausted_calls);

    vmmapCall.read_fails = VMMAP_ATTEMPTS_MAX;
    _ = try db.growMap();
    try testing.expectEqual(calls0, madviseCall.calls);
    try testing.expectEqual(@as(usize, 2 * VMMAP_ATTEMPTS_MAX), vmmapCall.read_calls);
    try testing.expectEqual(warns0 + 2, warnCall.exhausted_calls);
}

test "LmdbBackend: a vmmap miss warns not-found, not exhaustion" {
    // Goal: a lookup that finds no matching VMA reports the miss with
    // the not-found warning, never the exhaustion one. Method: the
    // seam returns one VNODE record whose inode and fsid match
    // nothing; the open must read once, count no exhaustion warn, and
    // never reach madvise.
    var t: TestDb = undefined;
    vmmapCall.reset();
    defer vmmapCall.reset();
    vmmapCall.stub = true;

    var recs = [_]KinfoVmentry{std.mem.zeroes(KinfoVmentry)};
    recs[0].kve_structsize = @sizeOf(KinfoVmentry);
    recs[0].kve_type = KVME_TYPE_VNODE;
    recs[0].kve_vn_fileid = 1;
    recs[0].kve_vn_fsid = 1;
    vmmapCall.records = std.mem.sliceAsBytes(&recs);

    const calls0 = madviseCall.calls;
    const warns0 = warnCall.exhausted_calls;
    try t.init(1 << 20);
    defer t.deinit();
    try testing.expectEqual(calls0, madviseCall.calls);
    try testing.expectEqual(@as(usize, 1), vmmapCall.read_calls);
    try testing.expectEqual(warns0, warnCall.exhausted_calls);
}

test "LmdbBackend: vmmap exhaustion is reported, a miss returns null" {
    // Goal: the caller can tell a lookup that ran out of attempts from
    // one that found no matching VMA. Method: the seam fails every read
    // (error.AttemptsExhausted), then returns records that match nothing
    // (null).
    vmmapCall.reset();
    defer vmmapCall.reset();
    vmmapCall.stub = true;
    vmmapCall.read_fails = VMMAP_ATTEMPTS_MAX;

    var recs = [_]KinfoVmentry{std.mem.zeroes(KinfoVmentry)};
    recs[0].kve_structsize = @sizeOf(KinfoVmentry);
    recs[0].kve_type = KVME_TYPE_VNODE;
    recs[0].kve_vn_fileid = 4242;
    recs[0].kve_vn_fsid = 0xAAAA;
    vmmapCall.records = std.mem.sliceAsBytes(&recs);

    try testing.expectError(error.AttemptsExhausted, findVmEntry(4242, 0xAAAA));
    try testing.expect((try findVmEntry(4242, 0xCCCC)) == null);
}

test "LmdbBackend: the real madvise marks the env VMA nocore" {
    // Goal: the syscall path the seam bypasses works end to end: the
    // real madvise accepts MADV_NOCORE on the VMA the lookup returns
    // and the kernel records KVME_FLAG_NOCOREDUMP on it. Method: advise
    // over the found record's range, then re-read the record and check
    // the flag. An LMDB value pointer pins the VMA to the env map.
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;

    var fd: c_int = 0;
    try testing.expectEqual(@as(c_int, 0), mdb_env_get_fd(db.env.ptr, &fd));
    const st = try std.posix.fstat(fd);
    const rec = (try findVmEntry(st.ino, st.dev)) orelse return error.VmEntryNotFound;
    const start: usize = @intCast(rec.kve_start);
    const len: usize = @intCast(rec.kve_end - rec.kve_start);

    try db.put("identities", "probe-key", "probe-value");
    var iter = try db.iterator("identities", "probe-key");
    defer iter.deinit();
    const p = @intFromPtr((try iter.next()).?.value.ptr);
    try testing.expect(p >= start and p < start + len);

    const addr: *align(std.heap.page_size_min) anyopaque = @ptrFromInt(start);
    try testing.expectEqual(@as(c_int, 0), std.c.madvise(addr, len, std.c.MADV.NOCORE));

    const after = (try findVmEntry(st.ino, st.dev)) orelse return error.VmEntryNotFound;
    try testing.expectEqual(rec.kve_start, after.kve_start);
    try testing.expect(after.kve_flags & KVME_FLAG_NOCOREDUMP != 0);
}

test "keyOrder matches std.mem.order exhaustively and randomly" {
    // Every pair of strings of length 0 to 3 over the small alphabet.
    const alphabet = [_]u8{ 0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff };
    var pool: [259][3]u8 = undefined;
    var lens: [259]usize = undefined;
    var count: usize = 0;
    for (0..4) |len| {
        var idx: [3]usize = .{ 0, 0, 0 };
        var total: usize = std.math.pow(usize, alphabet.len, len);
        while (total > 0) : (total -= 1) {
            for (0..len) |p| pool[count][p] = alphabet[idx[p]];
            lens[count] = len;
            count += 1;
            var pos = len;
            while (pos > 0) {
                pos -= 1;
                idx[pos] += 1;
                if (idx[pos] < alphabet.len) break;
                idx[pos] = 0;
            }
        }
    }
    try testing.expectEqual(@as(usize, 259), count);
    for (0..count) |x| {
        for (0..count) |y| {
            const a = pool[x][0..lens[x]];
            const b = pool[y][0..lens[y]];
            try testing.expectEqual(std.mem.order(u8, a, b), keyOrder(a, b));
        }
    }

    // Random pairs with a random shared prefix; one pair in eight equal.
    var prng = std.Random.DefaultPrng.init(0x65);
    const rnd = prng.random();
    for (0..100000) |round| {
        const la = rnd.intRangeAtMost(usize, 0, 64);
        const lb = rnd.intRangeAtMost(usize, 0, 64);
        var a_buf: [64]u8 = undefined;
        var b_buf: [64]u8 = undefined;
        rnd.bytes(a_buf[0..la]);
        const shared = rnd.intRangeAtMost(usize, 0, @min(la, lb));
        @memcpy(b_buf[0..shared], a_buf[0..shared]);
        rnd.bytes(b_buf[shared..lb]);
        const a = a_buf[0..la];
        const b = if (round % 8 == 0) a else b_buf[0..lb];
        try testing.expectEqual(std.mem.order(u8, a, b), keyOrder(a, b));
    }
}

test "keys written with LMDB's default comparator stay valid" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [128]u8 = undefined;
    const path = try backend.testTmpPath(&tmp, &path_buf, "compat-db");

    var zbuf: [4096]u8 = undefined;
    @memcpy(zbuf[0..path.len], path);
    zbuf[path.len] = 0;
    const zpath: [*:0]const u8 = @ptrCast(zbuf[0..path.len :0]);

    var prng = std.Random.DefaultPrng.init(0x6502);
    const rnd = prng.random();
    var expected = std.StringHashMap(void).init(testing.allocator);
    defer {
        var keys = expected.keyIterator();
        while (keys.next()) |k| testing.allocator.free(k.*);
        expected.deinit();
    }

    // Values equal their keys, so a found value also proves the pairing.
    {
        try std.fs.cwd().makePath(path);
        const env = try lmdb.Environment.init(zpath, .{
            .map_size = 1 << 22,
            .max_dbs = 8,
        });
        defer env.deinit();
        const txn = try lmdb.Transaction.init(env, .{ .mode = .ReadWrite });
        const dbi = try lmdb.Database.open(txn, "identities", .{ .create = true });
        for (0..2000) |_| {
            var buf: [64]u8 = undefined;
            const len = rnd.intRangeAtMost(usize, 0, 64);
            rnd.bytes(buf[0..len]);
            const key = buf[0..len];
            dbi.set(key, key) catch |err| {
                // Empty keys stay out when this LMDB rejects them.
                if (err == error.MDB_BAD_VALSIZE and len == 0) continue;
                return err;
            };
            const owned = try testing.allocator.dupe(u8, key);
            try expected.put(owned, {});
        }
        try txn.commit();
    }

    var t = try LmdbBackend.open(path, .{
        .map_size = 1 << 22,
        .namespaces = &test_namespaces,
        .max_readers = 9,
    });
    defer t.close();

    var found: usize = 0;
    var it = expected.keyIterator();
    while (it.next()) |k| {
        const v = try t.get(testing.allocator, "identities", k.*);
        defer if (v) |x| testing.allocator.free(x);
        try testing.expectEqualStrings(k.*, v.?);
        found += 1;
    }
    try testing.expectEqual(expected.count(), found);

    // A full walk comes back in std.mem.order, strictly increasing. The
    // iterator is closed before the inserts: without MDB_NOTLS a thread
    // holds at most one read transaction.
    var prev_buf: [64]u8 = undefined;
    var prev_len: usize = 0;
    var walked: usize = 0;
    var iter = try t.iterator("identities", "");
    while (try iter.next()) |entry| {
        if (walked > 0) {
            const prev = prev_buf[0..prev_len];
            try testing.expectEqual(std.math.Order.lt, std.mem.order(u8, prev, entry.key));
        }
        @memcpy(prev_buf[0..entry.key.len], entry.key);
        prev_len = entry.key.len;
        walked += 1;
    }
    iter.deinit();
    try testing.expectEqual(expected.count(), walked);

    // More inserts through the backend keep the walk sorted and complete.
    for (0..200) |_| {
        var buf: [64]u8 = undefined;
        const len = rnd.intRangeAtMost(usize, 1, 64);
        rnd.bytes(buf[0..len]);
        const key = buf[0..len];
        try t.put("identities", key, key);
        if (!expected.contains(key)) {
            const owned = try testing.allocator.dupe(u8, key);
            try expected.put(owned, {});
        }
    }
    walked = 0;
    var iter2 = try t.iterator("identities", "");
    defer iter2.deinit();
    while (try iter2.next()) |entry| {
        if (walked > 0) {
            const prev = prev_buf[0..prev_len];
            try testing.expectEqual(std.math.Order.lt, std.mem.order(u8, prev, entry.key));
        }
        @memcpy(prev_buf[0..entry.key.len], entry.key);
        prev_len = entry.key.len;
        walked += 1;
    }
    try testing.expectEqual(expected.count(), walked);
}

test "namespace comparisons run through compareKeys" {
    var t: TestDb = undefined;
    try t.init(1 << 20);
    defer t.deinit();
    const db = &t.db;

    for (test_namespaces) |ns| {
        try db.put(ns, "key-a", "1");
        try db.put(ns, "key-b", "2");
        const before = compare_probe.load(.monotonic);
        const v = try db.get(testing.allocator, ns, "key-a");
        defer if (v) |x| testing.allocator.free(x);
        try testing.expectEqualStrings("1", v.?);
        try testing.expect(compare_probe.load(.monotonic) > before);
    }
}
