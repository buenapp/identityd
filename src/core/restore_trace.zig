//! Restore sidecar (`restore.trace`) codec, atomic publication and startup consumption.
//!
//! Sidecar format is a version 1 CBOR map with six keys 0..5 in ascending order:
//! format version, random restore id, SHA-256 of the manifest file bytes,
//! manifest byte size, `data.mdb` data size and staged `data.mdb` inode.
//!
//! Each restore publishes a per-restore hard link `restore.trace.<restore_id hex>`
//! and the fixed `restore.trace` name pointing to one fsynced inode before the
//! `data.mdb` rename, so a later failed restore never destroys an earlier
//! pending restore's trace. Startup runs under the restore guard before
//! listening: sidecars already in `0x00state.consumed_restore_id` are cleaned
//! without a new record; at most one remaining sidecar matching the active
//! `data.mdb` inode gets its restore record and new log id committed with
//! `0x00state` in one transaction; non-matching sidecars are discarded.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const cbor = @import("cbor");
const audit_store = @import("audit_store");
const backup_manifest = @import("backup_manifest");
const lmdb_backend = @import("lmdb_backend");

const log = std.log.scoped(.restore_trace);

pub const SIDECAR_NAME = "restore.trace";
pub const SIDECAR_PREFIX = "restore.trace.";
pub const SIDECAR_SUFFIX_TMP = ".tmp";
pub const TRACE_VERSION: u64 = 1;
pub const MAX_TRACE_BYTES: usize = 1024;
pub const MAX_SIDECAR_FILES: usize = 128;
pub const GROW_ATTEMPTS_MAX: u8 = 8;
pub const TARGET_DATA = "data.mdb";

const Lmdb = lmdb_backend.LmdbBackend;
const AuditStore = audit_store.AuditStore(Lmdb);

pub const Trace = struct {
    restore_id: [16]u8,
    manifest_digest: [32]u8,
    manifest_size: u64,
    data_size: u64,
    staged_ino: u64,
};

pub const Diag = struct {
    buf: [192]u8 = [_]u8{0} ** 192,
    len: usize = 0,

    pub fn text(self: *const Diag) []const u8 {
        return self.buf[0..self.len];
    }

    fn set(self: *Diag, comptime fmt: []const u8, args: anytype) void {
        const s = std.fmt.bufPrint(&self.buf, fmt, args) catch self.buf[0..0];
        self.len = s.len;
    }
};

pub const PublishedSidecar = struct {
    trace: Trace,
    dev: posix.dev_t,
    ino: posix.ino_t,
};

pub const StartupResult = struct {
    audit_created: bool = false,
    restore_applied: bool = false,
    consumed_seq: u64 = 0,
    new_log_id: [16]u8 = [_]u8{0} ** 16,
    map_grew: bool = false,
    sidecars_unlinked: usize = 0,
};

/// Test-only hook run after a restore startup transaction commits and before
/// sidecars are unlinked (used for SIGKILL crash injection in tests).
pub var after_commit_hook: if (builtin.is_test) ?*const fn () void else void =
    if (builtin.is_test) null else {};

/// Test-only seam to force sidecar unlink failure after commit.
pub var test_unlink_fail: if (builtin.is_test) bool else void =
    if (builtin.is_test) false else {};

/// Test-only seam to fail map growth during startup MapFull retry.
pub var test_grow_map_fail: if (builtin.is_test) bool else void =
    if (builtin.is_test) false else {};

// -- CBOR encode/decode --

fn writeUint(out: []u8, pos: *usize, val: u64) !void {
    if (val < 24) {
        try writeByte(out, pos, @intCast(val));
    } else if (val <= 0xff) {
        try writeByte(out, pos, 24);
        try writeByte(out, pos, @intCast(val));
    } else if (val <= 0xffff) {
        if (out.len - pos.* < 3) return error.NoSpace;
        out[pos.*] = 25;
        std.mem.writeInt(u16, out[pos.* + 1 ..][0..2], @intCast(val), .big);
        pos.* += 3;
    } else if (val <= 0xffffffff) {
        if (out.len - pos.* < 5) return error.NoSpace;
        out[pos.*] = 26;
        std.mem.writeInt(u32, out[pos.* + 1 ..][0..4], @intCast(val), .big);
        pos.* += 5;
    } else {
        if (out.len - pos.* < 9) return error.NoSpace;
        out[pos.*] = 27;
        std.mem.writeInt(u64, out[pos.* + 1 ..][0..8], val, .big);
        pos.* += 9;
    }
}

fn writeByte(out: []u8, pos: *usize, b: u8) !void {
    if (pos.* >= out.len) return error.NoSpace;
    out[pos.*] = b;
    pos.* += 1;
}

fn writeBytes(out: []u8, pos: *usize, data: []const u8) !void {
    if (data.len > out.len - pos.*) return error.NoSpace;
    @memcpy(out[pos.*..][0..data.len], data);
    pos.* += data.len;
}

pub fn encodeTrace(out: []u8, trace: *const Trace) ![]const u8 {
    if (trace.manifest_size == 0 or trace.manifest_size > backup_manifest.MAX_MANIFEST_LEN or
        trace.data_size == 0 or trace.staged_ino == 0)
    {
        return error.BadTrace;
    }
    var pos: usize = 0;
    try writeByte(out, &pos, 0xa0 | 6); // map of 6 entries
    try writeUint(out, &pos, 0);
    try writeUint(out, &pos, TRACE_VERSION);
    try writeUint(out, &pos, 1);
    try writeByte(out, &pos, 0x40 | 16);
    try writeBytes(out, &pos, &trace.restore_id);
    try writeUint(out, &pos, 2);
    try writeByte(out, &pos, 0x58);
    try writeByte(out, &pos, 32);
    try writeBytes(out, &pos, &trace.manifest_digest);
    try writeUint(out, &pos, 3);
    try writeUint(out, &pos, trace.manifest_size);
    try writeUint(out, &pos, 4);
    try writeUint(out, &pos, trace.data_size);
    try writeUint(out, &pos, 5);
    try writeUint(out, &pos, trace.staged_ino);
    return out[0..pos];
}

pub fn decodeTrace(data: []const u8) error{BadTrace}!Trace {
    return decodeTraceInner(data) catch error.BadTrace;
}

fn decodeTraceInner(data: []const u8) !Trace {
    if (data.len == 0 or data.len > MAX_TRACE_BYTES) return error.BadTrace;
    var r = cbor.Reader.init(data);
    if ((try r.readMapLen()) != 6) return error.BadTrace;
    var trace: Trace = undefined;

    var key = try r.readUint();
    if (key != 0) return error.BadTrace;
    trace.restore_id = undefined;
    if ((try r.readUint()) != TRACE_VERSION) return error.BadTrace;

    key = try r.readUint();
    if (key != 1) return error.BadTrace;
    const rid = try r.readBytes();
    if (rid.len != 16) return error.BadTrace;
    @memcpy(&trace.restore_id, rid);

    key = try r.readUint();
    if (key != 2) return error.BadTrace;
    const md = try r.readBytes();
    if (md.len != 32) return error.BadTrace;
    @memcpy(&trace.manifest_digest, md);

    key = try r.readUint();
    if (key != 3) return error.BadTrace;
    trace.manifest_size = try r.readUint();
    if (trace.manifest_size == 0 or trace.manifest_size > backup_manifest.MAX_MANIFEST_LEN) return error.BadTrace;

    key = try r.readUint();
    if (key != 4) return error.BadTrace;
    trace.data_size = try r.readUint();
    if (trace.data_size == 0) return error.BadTrace;

    key = try r.readUint();
    if (key != 5) return error.BadTrace;
    trace.staged_ino = try r.readUint();
    if (trace.staged_ino == 0) return error.BadTrace;

    if (!r.atEnd()) return error.BadTrace;
    return trace;
}

// -- File name helpers --

fn isLowerHex(c: u8) bool {
    return (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
}

pub fn perRestoreName(out: *[46]u8, restore_id: *const [16]u8) []const u8 {
    const hex = std.fmt.bytesToHex(restore_id.*, .lower);
    return std.fmt.bufPrint(out, "{s}{s}", .{ SIDECAR_PREFIX, hex[0..] }) catch unreachable;
}

pub fn tempName(out: *[50]u8, restore_id: *const [16]u8) []const u8 {
    const hex = std.fmt.bytesToHex(restore_id.*, .lower);
    return std.fmt.bufPrint(out, "{s}{s}{s}", .{ SIDECAR_PREFIX, hex[0..], SIDECAR_SUFFIX_TMP }) catch unreachable;
}

pub fn isPerRestoreSidecarName(name: []const u8) bool {
    if (name.len != 46 or !std.mem.startsWith(u8, name, SIDECAR_PREFIX)) return false;
    for (name[14..]) |c| if (!isLowerHex(c)) return false;
    return true;
}

pub fn isTempSidecarName(name: []const u8) bool {
    if (name.len != 50 or !std.mem.startsWith(u8, name, SIDECAR_PREFIX)) return false;
    if (!std.mem.endsWith(u8, name, SIDECAR_SUFFIX_TMP)) return false;
    for (name[14..46]) |c| if (!isLowerHex(c)) return false;
    return true;
}

const RELINK_TMP_NAME = ".restore-trace-relink.tmp";

fn isStartupTempName(name: []const u8) bool {
    return isTempSidecarName(name) or std.mem.eql(u8, name, RELINK_TMP_NAME);
}

pub fn isSidecarName(name: []const u8) bool {
    return std.mem.eql(u8, name, SIDECAR_NAME) or isPerRestoreSidecarName(name);
}

fn statKind(st: posix.Stat) u32 {
    return @as(u32, @intCast(st.mode)) & posix.S.IFMT;
}

/// Reason phrases mirror src/core/tls.zig file diagnostics ("no such file",
/// "permission denied", "is a directory") plus symlink/owner phrasing.
fn posixReason(err: anyerror) []const u8 {
    return switch (err) {
        error.FileNotFound => "no such file",
        error.AccessDenied => "permission denied",
        error.IsDir => "is a directory",
        error.SymLinkLoop => "is a symlink",
        else => @errorName(err),
    };
}

/// Fail closed if fixed `restore.trace` already exists and is a symlink,
/// directory, non-regular file or owned by another uid.
pub fn checkFixedTarget(dir_fd: posix.fd_t, expected_uid: u32, diag: *Diag) !void {
    const st = posix.fstatat(dir_fd, SIDECAR_NAME, posix.AT.SYMLINK_NOFOLLOW) catch |err| switch (err) {
        error.FileNotFound => return,
        else => {
            diag.set("cannot stat restore.trace: {s}", .{posixReason(err)});
            return err;
        },
    };
    const kind = statKind(st);
    if (kind == posix.S.IFLNK) {
        diag.set("restore.trace is a symlink; refusing to replace it", .{});
        return error.SidecarSymlink;
    }
    if (kind == posix.S.IFDIR) {
        diag.set("restore.trace is a directory; refusing to replace it", .{});
        return error.SidecarIsDir;
    }
    if (kind != posix.S.IFREG) {
        diag.set("restore.trace is not a regular file", .{});
        return error.SidecarNotRegular;
    }
    if (@as(u32, @intCast(st.uid)) != expected_uid) {
        diag.set("restore.trace owner {d}, expected {d}", .{ st.uid, expected_uid });
        return error.SidecarOwnerMismatch;
    }
}

pub const PublishStage = enum { temp_written, temp_fsynced, before_rename };
pub const PublishHook = *const fn (ctx: ?*anyopaque, stage: PublishStage) void;

pub const PublishOptions = struct {
    ctx: ?*anyopaque = null,
    hook: ?PublishHook = null,
    sync_fn: ?*const fn (ctx: ?*anyopaque, fd: posix.fd_t, is_dir: bool) anyerror!void = null,
    fail_write: ?anyerror = null,
};

fn runSync(fd: posix.fd_t, is_dir: bool, opts: PublishOptions) !void {
    return switch (is_dir) {
        false => if (opts.sync_fn) |sf| sf(opts.ctx, fd, false) else posix.fsync(fd),
        true => if (opts.sync_fn) |sf| sf(opts.ctx, fd, true) else posix.fsync(fd),
    };
}

/// Write and fsync temp sidecar, publish `restore.trace.<rid>` and fixed
/// `restore.trace` to that same inode, fsync directory, close fd. On failure
/// cleans everything this call created without touching other restores'
/// sidecars. Directory fsync runs after both links exist.
pub fn publish(
    dir_fd: posix.fd_t,
    expected_uid: u32,
    input: Trace,
    diag: *Diag,
    opts: PublishOptions,
) !PublishedSidecar {
    try checkFixedTarget(dir_fd, expected_uid, diag);

    var attempt: usize = 0;
    while (attempt < 16) : (attempt += 1) {
        var trace = input;
        std.crypto.random.bytes(&trace.restore_id);
        var encoded_buf: [MAX_TRACE_BYTES]u8 = undefined;
        const encoded = encodeTrace(&encoded_buf, &trace) catch |err| {
            diag.set("cannot encode restore trace: {s}", .{@errorName(err)});
            return error.SidecarWrite;
        };

        var tmp_name_buf: [50]u8 = undefined;
        const tmp_name = tempName(&tmp_name_buf, &trace.restore_id);
        var per_name_buf: [46]u8 = undefined;
        const per_name = perRestoreName(&per_name_buf, &trace.restore_id);

        const tmp_fd = posix.openat(dir_fd, tmp_name, .{
            .ACCMODE = .RDWR,
            .CREAT = true,
            .EXCL = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        }, 0o600) catch |err| switch (err) {
            error.PathAlreadyExists => continue,
            else => {
                diag.set("cannot create temp restore sidecar: {s}", .{posixReason(err)});
                return error.SidecarTempCreate;
            },
        };
        var fd_open = true;
        defer if (fd_open) posix.close(tmp_fd);

        var published = false;
        defer if (!published) cleanupTmpOnly(dir_fd, tmp_name, tmp_fd);

        posix.fchmod(tmp_fd, 0o600) catch |err| {
            diag.set("cannot chmod temp restore sidecar: {s}", .{posixReason(err)});
            return error.SidecarTempCreate;
        };
        if (opts.fail_write) |fw| {
            diag.set("injected restore sidecar write failure: {s}", .{@errorName(fw)});
            return error.SidecarFileWrite;
        }
        var off: usize = 0;
        while (off < encoded.len) {
            const n = posix.write(tmp_fd, encoded[off..]) catch |err| {
                diag.set("cannot write temp restore sidecar: {s}", .{posixReason(err)});
                return error.SidecarFileWrite;
            };
            if (n == 0) {
                diag.set("short write of temp restore sidecar", .{});
                return error.SidecarFileWrite;
            }
            off += n;
        }
        if (opts.hook) |h| h(opts.ctx, .temp_written);
        runSync(tmp_fd, false, opts) catch |err| {
            diag.set("cannot fsync temp restore sidecar: {s}", .{posixReason(err)});
            return error.SidecarFileSync;
        };
        if (opts.hook) |h| h(opts.ctx, .temp_fsynced);
        const st = posix.fstat(tmp_fd) catch |err| {
            diag.set("cannot stat temp restore sidecar: {s}", .{posixReason(err)});
            return error.SidecarFileWrite;
        };
        if (statKind(st) != posix.S.IFREG or @as(u32, @intCast(st.uid)) != expected_uid) {
            diag.set("temp restore sidecar failed metadata check", .{});
            return error.SidecarFileWrite;
        }

        if (opts.hook) |h| h(opts.ctx, .before_rename);
        // Per-restore name is new (random id, collision retried); hard link to it.
        posix.linkat(dir_fd, tmp_name, dir_fd, per_name, 0) catch |err| switch (err) {
            error.PathAlreadyExists => continue, // defer cleans tmp_name only
            else => {
                diag.set("cannot link per-restore sidecar: {s}", .{posixReason(err)});
                return error.SidecarLink;
            },
        };
        // Per-link now holds our inode; rename tmp_name over fixed sidecar.
        // Ensure abort cleanup from here also removes per_name on failure.
        posix.renameat(dir_fd, tmp_name, dir_fd, SIDECAR_NAME) catch |err| {
            unlinkIfOwned(dir_fd, per_name, st.ino);
            diag.set("cannot rename restore.trace: {s}", .{posixReason(err)});
            return error.SidecarRename;
        };
        published = true; // tmp_name is gone; per_name and restore.trace are ours

        // From here on, failure before directory fsync must clean per_name and
        // restore.trace (both link to our inode).
        runSync(dir_fd, true, opts) catch |err| {
            cleanupFixedAndPer(dir_fd, per_name, st.ino);
            diag.set("cannot fsync target directory after restore sidecar publish: {s}", .{posixReason(err)});
            return error.SidecarDirSync;
        };
        posix.close(tmp_fd);
        fd_open = false;

        return .{ .trace = trace, .dev = st.dev, .ino = st.ino };
    }
    diag.set("no unique restore sidecar name available after 16 attempts", .{});
    return error.SidecarLink;
}

fn cleanupTmpOnly(dir_fd: posix.fd_t, tmp_name: []const u8, tmp_fd: posix.fd_t) void {
    const held = posix.fstat(tmp_fd) catch return;
    const path_st = posix.fstatat(dir_fd, tmp_name, posix.AT.SYMLINK_NOFOLLOW) catch return;
    if (path_st.ino == held.ino and path_st.dev == held.dev) {
        posix.unlinkat(dir_fd, tmp_name, 0) catch {};
    }
}

fn unlinkIfOwned(dir_fd: posix.fd_t, name: []const u8, ino: posix.ino_t) void {
    const st = posix.fstatat(dir_fd, name, posix.AT.SYMLINK_NOFOLLOW) catch return;
    if (st.ino == ino) posix.unlinkat(dir_fd, name, 0) catch {};
}

fn cleanupFixedAndPer(dir_fd: posix.fd_t, per_name: []const u8, ino: posix.ino_t) void {
    unlinkIfOwned(dir_fd, per_name, ino);
    unlinkIfOwned(dir_fd, SIDECAR_NAME, ino);
}

/// Remove a published sidecar pair for an unfinished restore (called only
/// before `data.mdb` rename). Unlinks only files whose inode matches ours,
/// never another restore's `restore.trace` or per-restore sidecar. If fixed
/// `restore.trace` was ours and an earlier sidecar still exists, relinks
/// `restore.trace` to the surviving sidecar best effort.
pub fn removePublished(dir_fd: posix.fd_t, pub_side: *const PublishedSidecar) void {
    var per_buf: [46]u8 = undefined;
    const per_name = perRestoreName(&per_buf, &pub_side.trace.restore_id);

    // Remove fixed name first only if it links to our sidecar inode.
    const fixed_st = posix.fstatat(dir_fd, SIDECAR_NAME, posix.AT.SYMLINK_NOFOLLOW) catch null;
    var removed_fixed = false;
    if (fixed_st) |st| {
        if (statKind(st) == posix.S.IFREG and st.ino == pub_side.ino and st.dev == pub_side.dev) {
            posix.unlinkat(dir_fd, SIDECAR_NAME, 0) catch {};
            removed_fixed = true;
        }
    }
    unlinkIfOwned(dir_fd, per_name, pub_side.ino);

    // Restore fixed link from a surviving per-restore sidecar if we removed it.
    if (removed_fixed) {
        relinkFixedFromSurviving(dir_fd);
    }
}

/// Under exclusive restore guard, before stale staging removal: unlink every
/// valid sidecar owned by us whose staged_ino is not the active data.mdb inode
/// (all valid sidecars when no data.mdb exists) and fsync the directory.
/// Sidecars matching the active inode stay; malformed or foreign-owner/mode
/// sidecars stay for startup fail-closed rules. Returns unlinked count.
pub fn sweepUnfinishedSidecars(dir_fd: posix.fd_t, expected_uid: u32) usize {
    const active_ino: ?u64 = blk: {
        const st = posix.fstatat(dir_fd, TARGET_DATA, 0) catch |err| switch (err) {
            error.FileNotFound => break :blk null,
            else => {
                log.warn("restore sidecar sweep cannot stat data.mdb: {s}", .{@errorName(err)});
                return 0;
            },
        };
        break :blk @intCast(st.ino);
    };

    var names: [MAX_SIDECAR_FILES][46]u8 = undefined;
    var lens: [MAX_SIDECAR_FILES]u8 = undefined;
    var count: usize = 0;
    {
        var dir = std.fs.Dir{ .fd = dir_fd };
        var it = dir.iterate();
        while (it.next() catch null) |entry| {
            if (!isSidecarName(entry.name)) continue;
            if (count >= MAX_SIDECAR_FILES) break;
            @memcpy(names[count][0..entry.name.len], entry.name);
            lens[count] = @intCast(entry.name.len);
            count += 1;
        }
    }

    var unlinked: usize = 0;
    for (0..count) |i| {
        const name = names[i][0..lens[i]];
        var diag: Diag = .{};
        const trace = readSidecarTrace(dir_fd, name, expected_uid, &diag) catch continue;
        if (active_ino) |aino| {
            if (trace.staged_ino == aino) continue; // belongs to active database
        }
        posix.unlinkat(dir_fd, name, 0) catch |err| {
            log.warn("restore sidecar sweep unlink failed for {s}: {s}", .{ name, @errorName(err) });
            continue;
        };
        unlinked += 1;
    }
    posix.fsync(dir_fd) catch |err| {
        log.warn("restore sidecar sweep directory fsync failed: {s}", .{@errorName(err)});
    };
    return unlinked;
}

fn relinkFixedFromSurviving(dir_fd: posix.fd_t) void {
    var dir = std.fs.Dir{ .fd = dir_fd };
    var it = dir.iterate();
    while (it.next() catch null) |entry| {
        if (!isPerRestoreSidecarName(entry.name)) continue;
        const fixed_tmp = RELINK_TMP_NAME;
        posix.unlinkat(dir_fd, fixed_tmp, 0) catch {};
        posix.linkat(dir_fd, entry.name, dir_fd, fixed_tmp, 0) catch continue;
        posix.renameat(dir_fd, fixed_tmp, dir_fd, SIDECAR_NAME) catch {
            posix.unlinkat(dir_fd, fixed_tmp, 0) catch {};
        };
        posix.fsync(dir_fd) catch {};
        return;
    }
}

// -- Startup consumption --

const SidecarFile = struct {
    name_buf: [50]u8 = undefined,
    name_len: u8 = 0,
    trace: Trace = undefined,

    fn name(self: *const SidecarFile) []const u8 {
        return self.name_buf[0..self.name_len];
    }
};

fn readSidecarTrace(dir_fd: posix.fd_t, name: []const u8, expected_uid: u32, diag: *Diag) !Trace {
    const pre_st = posix.fstatat(dir_fd, name, posix.AT.SYMLINK_NOFOLLOW) catch |err| {
        diag.set("restore sidecar {s} cannot be stat'ed: {s}", .{ name, posixReason(err) });
        return err;
    };
    const pre_kind = statKind(pre_st);
    if (pre_kind == posix.S.IFLNK) {
        diag.set("restore sidecar {s} is a symlink", .{name});
        return error.SidecarSymlink;
    }
    if (pre_kind == posix.S.IFDIR) {
        diag.set("restore sidecar {s} is a directory", .{name});
        return error.SidecarIsDir;
    }

    const fd = posix.openat(dir_fd, name, .{
        .ACCMODE = .RDONLY,
        .NOFOLLOW = true,
        .NONBLOCK = true,
        .CLOEXEC = true,
    }, 0) catch |err| {
        diag.set("restore sidecar {s} cannot be opened: {s}", .{ name, posixReason(err) });
        return err;
    };
    defer posix.close(fd);

    const st = posix.fstat(fd) catch |err| {
        diag.set("restore sidecar {s} fstat failed: {s}", .{ name, posixReason(err) });
        return err;
    };
    const kind = statKind(st);
    if (kind == posix.S.IFDIR) {
        diag.set("restore sidecar {s} is a directory", .{name});
        return error.SidecarIsDir;
    }
    if (kind != posix.S.IFREG) {
        diag.set("restore sidecar {s} is not a regular file", .{name});
        return error.SidecarNotRegular;
    }
    if (@as(u32, @intCast(st.uid)) != expected_uid) {
        diag.set("restore sidecar {s} wrong owner ({d}, expected {d})", .{ name, st.uid, expected_uid });
        return error.SidecarOwnerMismatch;
    }
    if ((@as(u32, @intCast(st.mode)) & 0o077) != 0) {
        diag.set("restore sidecar {s} permissions too open (mode {o})", .{ name, st.mode });
        return error.SidecarBadMode;
    }
    if (st.size <= 0 or st.size > MAX_TRACE_BYTES) {
        diag.set("restore sidecar {s} has invalid size {d}", .{ name, st.size });
        return error.SidecarMalformed;
    }

    var buf: [MAX_TRACE_BYTES]u8 = undefined;
    var filled: usize = 0;
    while (filled < MAX_TRACE_BYTES) {
        const n = posix.read(fd, buf[filled..MAX_TRACE_BYTES]) catch |err| {
            diag.set("restore sidecar {s} read failed: {s}", .{ name, posixReason(err) });
            return err;
        };
        if (n == 0) break;
        filled += n;
    }
    if (filled == MAX_TRACE_BYTES) {
        var extra: [1]u8 = undefined;
        const more = posix.read(fd, &extra) catch 0;
        if (more > 0) {
            diag.set("restore sidecar {s} too large", .{name});
            return error.SidecarMalformed;
        }
    }
    if (filled != @as(usize, @intCast(st.size)) or filled == 0) {
        diag.set("restore sidecar {s} length {d} does not match size {d}", .{ name, filled, st.size });
        return error.SidecarMalformed;
    }

    const trace = decodeTrace(buf[0..filled]) catch |err| {
        diag.set("restore sidecar {s} malformed CBOR trace: {s}", .{ name, @errorName(err) });
        return error.SidecarMalformed;
    };

    if (isPerRestoreSidecarName(name)) {
        var pbuf: [46]u8 = undefined;
        const expected_name = perRestoreName(&pbuf, &trace.restore_id);
        if (!std.mem.eql(u8, name, expected_name)) {
            diag.set("restore sidecar {s} file name restore id disagrees with content", .{name});
            return error.SidecarMalformed;
        }
    }
    return trace;
}

const BatchOutcome = struct {
    audit_created: bool,
    restore_applied: bool,
    applied_rid: ?[16]u8,
    consumed_restore_id: ?[16]u8,
    consumed_seq: u64,
};

fn startupTxnOnce(
    db: *Lmdb,
    now_sec: u64,
    now_nsec: u32,
    traces: []const Trace,
    active_ino: ?u64,
    new_log_id: *const [16]u8,
) !BatchOutcome {
    var batch = try db.writeBatch();
    var txn_active = true;
    defer if (txn_active) batch.abort();

    const startup_audit = try AuditStore.startupIn(&batch, now_sec, now_nsec);
    var state = startup_audit.state;
    const prune = (try AuditStore.loadPruneIn(&batch)) orelse return error.InvalidAuditState;

    var match_idx: ?usize = null;
    for (traces, 0..) |*t, i| {
        // Consumed restore id is checked before the inode match.
        if (state.consumed_restore_id) |crid| {
            if (std.mem.eql(u8, &t.restore_id, &crid)) continue;
        }
        const aino = active_ino orelse continue;
        if (t.staged_ino != aino) continue;
        if (match_idx != null) return error.AmbiguousRestoreSidecars;
        match_idx = i;
    }

    if (match_idx) |mi| {
        const t = traces[mi];
        const seq = state.next_seq;
        if (seq == 0 or seq == std.math.maxInt(u64)) return error.InvalidAuditState;

        const rf = audit_store.RecordFields{
            .op = .restore,
            .wall_sec = now_sec,
            .wall_nsec = now_nsec,
            .guard_sec = prune.guard_sec,
            .guard_nsec = prune.guard_nsec,
            .log_id = new_log_id.*,
            .restore = .{
                .manifest_digest = t.manifest_digest,
                .restore_id = t.restore_id,
            },
        };
        var rec_buf: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
        const encoded = audit_store.encodeRecord(&rec_buf, &rf) catch return error.InvalidAuditState;
        var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
        try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, seq, 0), encoded);

        // If appending the restore record closes its block, write the exact
        // non-dirty filter and block state covering every record in the block
        // including this restore record.
        const block = audit_store.blockNumberOfSeq(seq);
        if (seq == audit_store.blockLastSeq(block)) {
            var filter: [audit_store.BLOOM_BYTES]u8 = undefined;
            audit_store.bloomClear(&filter);
            var has_any = false;
            var min_s: u64 = 0;
            var min_n: u32 = 0;
            var max_s: u64 = 0;
            var max_n: u32 = 0;
            var fkb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            const start_key = audit_store.recordKey(&fkb, audit_store.blockFirstSeq(block), 0);
            {
                var it = try batch.iteratorFrom(
                    audit_store.NS_AUDIT,
                    &[_]u8{audit_store.RECORD_PREFIX},
                    start_key,
                );
                defer it.deinit();
                while (try it.next()) |entry| {
                    const kseq = audit_store.keySeq(entry.key) orelse return error.InvalidAuditState;
                    if (audit_store.blockNumberOfSeq(kseq) != block or kseq > seq) break;
                    const d = audit_store.decodeRecord(entry.value) catch return error.InvalidAuditState;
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
            if (!has_any) return error.InvalidAuditState;
            var fkey_buf: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            try batch.put(
                audit_store.NS_AUDIT_META,
                audit_store.blockKey(&fkey_buf, audit_store.FILTER_PREFIX, block),
                &filter,
            );
            const bs = audit_store.BlockState{
                .min_wall_sec = min_s,
                .min_wall_nsec = min_n,
                .max_wall_sec = max_s,
                .max_wall_nsec = max_n,
                .last_rebuild_sec = prune.guard_sec,
                .last_rebuild_nsec = prune.guard_nsec,
                .dirty = false,
            };
            var bs_buf: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
            const bs_raw = audit_store.encodeBlockState(&bs_buf, &bs) catch return error.InvalidAuditState;
            var skey_buf: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            try batch.put(
                audit_store.NS_AUDIT_META,
                audit_store.blockKey(&skey_buf, audit_store.BLOCK_STATE_PREFIX, block),
                bs_raw,
            );
        }

        state.log_id = new_log_id.*;
        state.consumed_restore_id = t.restore_id;
        state.next_seq = seq + 1;
        try AuditStore.putState(&batch, &state);
        txn_active = false;
        try batch.commit();
        return .{
            .audit_created = startup_audit.created,
            .restore_applied = true,
            .applied_rid = t.restore_id,
            .consumed_restore_id = t.restore_id,
            .consumed_seq = seq,
        };
    }

    // No restore record: commit newly created audit state (fresh/old DB), or
    // abort without any DB change on an existing database.
    if (startup_audit.created) {
        txn_active = false;
        try batch.commit();
    }
    return .{
        .audit_created = startup_audit.created,
        .restore_applied = false,
        .applied_rid = null,
        .consumed_restore_id = state.consumed_restore_id,
        .consumed_seq = 0,
    };
}

pub fn runStartup(
    db: *Lmdb,
    dir_fd: posix.fd_t,
    expected_uid: u32,
    now_sec: u64,
    now_nsec: u32,
    diag: *Diag,
) !StartupResult {
    var files: [MAX_SIDECAR_FILES]SidecarFile = undefined;
    var file_count: usize = 0;
    {
        var dir = std.fs.Dir{ .fd = dir_fd };
        var it = dir.iterate();
        while (true) {
            const maybe = it.next() catch |err| {
                diag.set("cannot iterate database directory for restore sidecars: {s}", .{posixReason(err)});
                return err;
            };
            const entry = maybe orelse break;
            if (!isSidecarName(entry.name) and !isStartupTempName(entry.name)) continue;
            if (file_count >= MAX_SIDECAR_FILES) {
                diag.set("too many restore sidecar or temp files in database directory", .{});
                return error.TooManyRestoreSidecars;
            }
            var sf = SidecarFile{};
            @memcpy(sf.name_buf[0..entry.name.len], entry.name);
            sf.name_len = @intCast(entry.name.len);
            files[file_count] = sf;
            file_count += 1;
        }
    }

    // Read and validate all non-temp sidecars first; malformed/unreadable sidecar
    // is a startup error and no file is removed or DB modified.
    for (files[0..file_count]) |*sf| {
        if (isStartupTempName(sf.name())) continue;
        sf.trace = readSidecarTrace(dir_fd, sf.name(), expected_uid, diag) catch |err| {
            log.warn("restore sidecar startup failed: {s}", .{diag.text()});
            return err;
        };
    }

    // Unique traces by restore id; two files for one restore id must agree.
    var traces: [MAX_SIDECAR_FILES]Trace = undefined;
    var trace_count: usize = 0;
    for (files[0..file_count]) |sf| {
        if (isStartupTempName(sf.name())) continue;
        var found: ?usize = null;
        for (traces[0..trace_count], 0..) |existing, idx| {
            if (std.mem.eql(u8, &existing.restore_id, &sf.trace.restore_id)) {
                found = idx;
                break;
            }
        }
        if (found) |idx| {
            const e = traces[idx];
            if (e.staged_ino != sf.trace.staged_ino or
                e.manifest_size != sf.trace.manifest_size or
                e.data_size != sf.trace.data_size or
                !std.mem.eql(u8, &e.manifest_digest, &sf.trace.manifest_digest))
            {
                diag.set("conflicting restore sidecar files for one restore id", .{});
                log.warn("restore sidecar startup failed: {s}", .{diag.text()});
                return error.SidecarConflict;
            }
        } else {
            traces[trace_count] = sf.trace;
            trace_count += 1;
        }
    }

    // Follow data.mdb symlinks like LMDB: the relevant inode is the file LMDB
    // opened. Sidecar files above stay O_NOFOLLOW.
    var active_ino: ?u64 = null;
    const dst = posix.fstatat(dir_fd, TARGET_DATA, 0) catch |err| switch (err) {
        error.FileNotFound => null,
        else => {
            diag.set("cannot stat data.mdb inode at startup: {s}", .{posixReason(err)});
            return err;
        },
    };
    if (dst) |st| active_ino = @intCast(st.ino);

    var new_log_id: [16]u8 = undefined;
    std.crypto.random.bytes(&new_log_id);

    var outcome: BatchOutcome = undefined;
    var map_grew = false;
    var attempts: u8 = 0;
    while (true) {
        attempts += 1;
        outcome = startupTxnOnce(
            db,
            now_sec,
            now_nsec,
            traces[0..trace_count],
            active_ino,
            &new_log_id,
        ) catch |err| {
            if (err == error.MapFull and attempts <= GROW_ATTEMPTS_MAX) {
                if (builtin.is_test) {
                    if (test_grow_map_fail) {
                        diag.set("restore startup map growth injected failure", .{});
                        log.warn("{s}", .{diag.text()});
                        return err;
                    }
                }
                _ = db.growMap() catch |grow_err| {
                    diag.set("restore startup map growth failed after MapFull: {s}", .{@errorName(grow_err)});
                    log.warn("{s}", .{diag.text()});
                    return grow_err;
                };
                map_grew = true;
                continue;
            }
            diag.set("restore startup transaction failed: {s}", .{@errorName(err)});
            log.warn("restore startup failed: {s}", .{diag.text()});
            return err;
        };
        break;
    }

    if (outcome.restore_applied) {
        const hex = std.fmt.bytesToHex(outcome.applied_rid.?, .lower);
        log.info("restore record appended: restore_id={s} sequence={d} next_seq={d}", .{
            hex, outcome.consumed_seq, outcome.consumed_seq + 1,
        });
        if (builtin.is_test) {
            if (after_commit_hook) |hook| hook();
        }
    }

    var unlinked: usize = 0;
    // Unlink non-temp sidecar files after handling; unlink failure never stops startup.
    for (files[0..file_count]) |*sf| {
        const name = sf.name();
        if (isStartupTempName(name)) continue;
        if (unlinkStartupSidecar(dir_fd, name)) unlinked += 1;
    }

    // Log one outcome line per distinct restore id.
    for (traces[0..trace_count]) |t| {
        const hex = std.fmt.bytesToHex(t.restore_id, .lower);
        if (outcome.restore_applied and std.mem.eql(u8, &t.restore_id, &outcome.applied_rid.?)) {
            log.info("restore sidecar removed after commit: restore_id={s}", .{hex});
        } else if (outcome.consumed_restore_id != null and
            std.mem.eql(u8, &t.restore_id, &outcome.consumed_restore_id.?))
        {
            log.info("restore sidecar already consumed, removed without new record: restore_id={s}", .{hex});
        } else {
            log.info("restore sidecar discarded, staged inode {d} does not match active data.mdb; no restore record: restore_id={s}", .{ t.staged_ino, hex });
        }
    }

    // Remove leftover temp and relink temp files (ignored and removed at startup).
    for (files[0..file_count]) |*sf| {
        const name = sf.name();
        if (!isStartupTempName(name)) continue;
        _ = unlinkStartupSidecar(dir_fd, name);
    }
    posix.fsync(dir_fd) catch |err| {
        log.warn("restore sidecar directory fsync after cleanup failed: {s}", .{@errorName(err)});
    };

    return .{
        .audit_created = outcome.audit_created,
        .restore_applied = outcome.restore_applied,
        .consumed_seq = outcome.consumed_seq,
        .new_log_id = if (outcome.restore_applied) new_log_id else [_]u8{0} ** 16,
        .map_grew = map_grew,
        .sidecars_unlinked = unlinked,
    };
}

fn unlinkStartupSidecar(dir_fd: posix.fd_t, name: []const u8) bool {
    if (builtin.is_test) {
        if (test_unlink_fail) {
            log.warn("restore sidecar unlink failed for {s}: AccessDenied; server continues", .{name});
            return false;
        }
    }
    posix.unlinkat(dir_fd, name, 0) catch |err| {
        log.warn("restore sidecar unlink failed for {s}: {s}; server continues", .{ name, @errorName(err) });
        return false;
    };
    return true;
}

// -- Unit tests --

const UnitDb = struct {
    tmp: std.testing.TmpDir,
    root_buf: [256]u8 = undefined,
    root: []const u8 = "",
    dir_fd: posix.fd_t = -1,
    db: Lmdb = undefined,

    fn init(self: *UnitDb, map_size: usize) !void {
        self.tmp = std.testing.tmpDir(.{});
        self.root = try self.tmp.dir.realpath(".", &self.root_buf);
        self.dir_fd = try posix.open(self.root, .{
            .ACCMODE = .RDONLY,
            .DIRECTORY = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        }, 0);
        errdefer posix.close(self.dir_fd);
        self.db = try Lmdb.open(self.root, .{
            .map_size = map_size,
            .map_reserve_size = 0,
            .create = true,
            .namespaces = &.{ "credentials", audit_store.NS_AUDIT, audit_store.NS_AUDIT_META, "padding" },
            .max_readers = 8,
        });
    }

    fn deinit(self: *UnitDb) void {
        self.db.close();
        posix.close(self.dir_fd);
        self.tmp.cleanup();
    }

    fn activeIno(self: *const UnitDb) u64 {
        const st = posix.fstatat(self.dir_fd, "data.mdb", 0) catch unreachable;
        return @intCast(st.ino);
    }

    fn otherIno(self: *UnitDb) u64 {
        const fd = posix.openat(self.dir_fd, "other-staged-file", .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .EXCL = true,
            .CLOEXEC = true,
        }, 0o600) catch |err| blk: {
            if (err == error.PathAlreadyExists) {
                break :blk posix.openat(self.dir_fd, "other-staged-file", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0) catch unreachable;
            }
            unreachable;
        };
        defer posix.close(fd);
        const st = posix.fstat(fd) catch unreachable;
        return @intCast(st.ino);
    }

    fn runOk(self: *UnitDb) !StartupResult {
        var diag: Diag = .{};
        return runStartup(&self.db, self.dir_fd, @intCast(posix.geteuid()), 1_700_000_100, 25, &diag) catch |err| {
            std.debug.print("runStartup failed: {s} ({s})\n", .{ diag.text(), @errorName(err) });
            return err;
        };
    }

    fn loadState(self: *UnitDb) !audit_store.State {
        var txn = try self.db.readTxn();
        defer txn.abort();
        return (try AuditStore.loadStateIn(&txn)).?;
    }

    fn writeFile(self: *UnitDb, name: []const u8, bytes: []const u8, mode: posix.mode_t) !void {
        // Unlink first so we never write in place through a shared hard link.
        posix.unlinkat(self.dir_fd, name, 0) catch {};
        const fd = try posix.openat(self.dir_fd, name, .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .EXCL = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        }, mode);
        defer posix.close(fd);
        try posix.fchmod(fd, mode);
        var off: usize = 0;
        while (off < bytes.len) {
            const n = try posix.write(fd, bytes[off..]);
            if (n == 0) return error.WriteZero;
            off += n;
        }
    }

    fn exists(self: *UnitDb, name: []const u8) bool {
        _ = posix.fstatat(self.dir_fd, name, posix.AT.SYMLINK_NOFOLLOW) catch return false;
        return true;
    }

    fn countSidecars(self: *UnitDb) usize {
        var count: usize = 0;
        var dir = std.fs.Dir{ .fd = self.dir_fd };
        var it = dir.iterate();
        while (it.next() catch null) |entry| {
            if (isSidecarName(entry.name) or isTempSidecarName(entry.name)) count += 1;
        }
        return count;
    }

    const Summary = struct {
        seq: u64,
        op: audit_store.OpCode,
        log_id: [16]u8,
        rid: ?[16]u8,
        md: [32]u8,
    };

    fn summaries(self: *UnitDb, out: []Summary) !usize {
        var txn = try self.db.readTxn();
        defer txn.abort();
        var it = try txn.iterator(audit_store.NS_AUDIT, &[_]u8{audit_store.RECORD_PREFIX});
        defer it.deinit();
        var n: usize = 0;
        while (try it.next()) |entry| {
            if (n >= out.len) return error.TooManyRecords;
            const d = try audit_store.decodeRecord(entry.value);
            const seq = audit_store.keySeq(entry.key).?;
            out[n] = .{
                .seq = seq,
                .op = d.op,
                .log_id = d.log_id,
                .rid = if (d.restore) |ri| ri.restore_id else null,
                .md = if (d.restore) |ri| ri.manifest_digest else [_]u8{0} ** 32,
            };
            n += 1;
        }
        return n;
    }
};

fn sampleTraceInput(ino: u64, tag: u8) Trace {
    var md: [32]u8 = [_]u8{tag} ** 32;
    md[0] = 0xff;
    return .{
        .restore_id = undefined,
        .manifest_digest = md,
        .manifest_size = 180,
        .data_size = 8192,
        .staged_ino = ino,
    };
}

test "restore trace codec and file name rules" {
    const t = std.testing;
    const input = sampleTraceInput(4242, 0x11);
    var input_with_id = input;
    input_with_id.restore_id = [_]u8{0x77} ** 16;
    var buf: [MAX_TRACE_BYTES]u8 = undefined;
    const enc = try encodeTrace(&buf, &input_with_id);
    const dec = try decodeTrace(enc);
    try t.expectEqual(input_with_id.restore_id, dec.restore_id);
    try t.expectEqual(input.manifest_digest, dec.manifest_digest);
    try t.expectEqual(input.manifest_size, dec.manifest_size);
    try t.expectEqual(input.data_size, dec.data_size);
    try t.expectEqual(input.staged_ino, dec.staged_ino);

    // Trailing byte, truncated, bad version rejected.
    try t.expectError(error.BadTrace, decodeTrace(enc[0 .. enc.len - 1]));
    var trail: [MAX_TRACE_BYTES]u8 = undefined;
    @memcpy(trail[0..enc.len], enc);
    trail[enc.len] = 0;
    try t.expectError(error.BadTrace, decodeTrace(trail[0 .. enc.len + 1]));
    var badver: [MAX_TRACE_BYTES]u8 = undefined;
    @memcpy(&badver, &buf);
    // Version uint 1 encoded at byte index 2 (map head 0xa6, key 0x00, val 0x01).
    try t.expectEqual(@as(u8, 0x01), badver[2]);
    badver[2] = 2;
    try t.expectError(error.BadTrace, decodeTrace(badver[0..enc.len]));
    var zero_ino = input_with_id;
    zero_ino.staged_ino = 0;
    try t.expectError(error.BadTrace, encodeTrace(&buf, &zero_ino));

    var pb: [46]u8 = undefined;
    const pname = perRestoreName(&pb, &input_with_id.restore_id);
    var tb: [50]u8 = undefined;
    const tname = tempName(&tb, &input_with_id.restore_id);
    try t.expect(isPerRestoreSidecarName(pname));
    try t.expect(isTempSidecarName(tname));
    try t.expect(isSidecarName(SIDECAR_NAME));
    try t.expect(isSidecarName(pname));
    try t.expect(!isTempSidecarName(pname));
    try t.expect(!isPerRestoreSidecarName("restore.trace.UPPER"));
    try t.expect(!isTempSidecarName("restore.trace.bad.tmp"));
}

test "publish sidecars and removePublished keeps earlier pending sidecar" {
    const t = std.testing;
    var u: UnitDb = undefined;
    try u.init(16 << 20);
    defer u.deinit();

    var diag: Diag = .{};
    const p1 = try publish(u.dir_fd, @intCast(posix.geteuid()), sampleTraceInput(111, 1), &diag, .{});
    try t.expectEqual(@as(usize, 2), u.countSidecars()); // fixed + per-restore hard link
    try t.expect(u.exists(SIDECAR_NAME));
    var b1: [46]u8 = undefined;
    const name1 = perRestoreName(&b1, &p1.trace.restore_id);
    try t.expect(u.exists(name1));

    const p2 = try publish(u.dir_fd, @intCast(posix.geteuid()), sampleTraceInput(222, 2), &diag, .{});
    var b2: [46]u8 = undefined;
    const name2 = perRestoreName(&b2, &p2.trace.restore_id);
    try t.expect(u.exists(name1) and u.exists(name2) and u.exists(SIDECAR_NAME));

    // Fixed sidecar names p2 now; per-restore name for p1 is untouched.
    {
        const got = try readSidecarTrace(u.dir_fd, SIDECAR_NAME, @intCast(posix.geteuid()), &diag);
        try t.expectEqual(p2.trace.restore_id, got.restore_id);
    }

    // R2 aborts before data rename: its sidecars go away and fixed link is
    // restored from surviving R1 sidecar.
    removePublished(u.dir_fd, &p2);
    try t.expect(!u.exists(name2));
    try t.expect(u.exists(name1));
    try t.expect(u.exists(SIDECAR_NAME));
    {
        const got = try readSidecarTrace(u.dir_fd, SIDECAR_NAME, @intCast(posix.geteuid()), &diag);
        try t.expectEqual(p1.trace.restore_id, got.restore_id);
    }
}

test "publish refuses symlink directory and foreign owner fixed sidecar fail closed" {
    const t = std.testing;
    // Symlink
    {
        var u: UnitDb = undefined;
        try u.init(16 << 20);
        defer u.deinit();
        try u.writeFile("victim", "keep-me", 0o600);
        try posix.symlinkat("victim", u.dir_fd, SIDECAR_NAME);
        var diag: Diag = .{};
        const ino = u.otherIno();
        try t.expectError(error.SidecarSymlink, publish(u.dir_fd, @intCast(posix.geteuid()), sampleTraceInput(ino, 1), &diag, .{}));
        try t.expect(std.mem.indexOf(u8, diag.text(), "is a symlink") != null);
        const st = try posix.fstatat(u.dir_fd, "victim", posix.AT.SYMLINK_NOFOLLOW);
        try t.expectEqual(@as(i64, 7), st.size); // victim untouched
        const lst = try posix.fstatat(u.dir_fd, SIDECAR_NAME, posix.AT.SYMLINK_NOFOLLOW);
        try t.expectEqual(posix.S.IFLNK, statKind(lst)); // symlink not replaced
    }
    // Directory
    {
        var u: UnitDb = undefined;
        try u.init(16 << 20);
        defer u.deinit();
        try posix.mkdirat(u.dir_fd, SIDECAR_NAME, 0o700);
        var diag: Diag = .{};
        try t.expectError(error.SidecarIsDir, publish(u.dir_fd, @intCast(posix.geteuid()), sampleTraceInput(123, 1), &diag, .{}));
        try t.expect(std.mem.indexOf(u8, diag.text(), "is a directory") != null);
    }
    // Foreign owner (expected uid differs from file owner)
    {
        var u: UnitDb = undefined;
        try u.init(16 << 20);
        defer u.deinit();
        var sb: [MAX_TRACE_BYTES]u8 = undefined;
        var tr = sampleTraceInput(55, 9);
        tr.restore_id = [_]u8{3} ** 16;
        const raw = try encodeTrace(&sb, &tr);
        try u.writeFile(SIDECAR_NAME, raw, 0o600);
        var diag: Diag = .{};
        try t.expectError(error.SidecarOwnerMismatch, publish(u.dir_fd, @as(u32, @intCast(posix.geteuid())) + 1, sampleTraceInput(56, 1), &diag, .{}));
        try t.expect(u.exists(SIDECAR_NAME));
    }
}

test "runStartup matching sidecar appends one restore record and keeps old record log ids" {
    const t = std.testing;
    var u: UnitDb = undefined;
    try u.init(16 << 20);
    defer u.deinit();

    _ = try u.runOk(); // fresh DB initializes audit state with no sidecar
    const st0 = try u.loadState();
    try t.expectEqual(@as(u64, 1), st0.next_seq);
    try t.expect(st0.consumed_restore_id == null);

    // Append two ordinary records (seq 1, 2) with old log id.
    {
        var batch = try u.db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
        for ([_]u64{ 1, 2 }, 0..) |seq, i| {
            const rf = audit_store.RecordFields{
                .op = .set_password,
                .wall_sec = 1_700_000_000 + @as(u64, @intCast(i)),
                .guard_sec = 1_700_000_000,
                .log_id = st0.log_id,
                .client = "c",
                .transport = 1,
                .peer_uid = 1001,
                .id = "u:existing",
            };
            var rb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, seq, 0), try audit_store.encodeRecord(&rb, &rf));
        }
        var st = st0;
        st.next_seq = 3;
        try AuditStore.putState(&batch, &st);
        done = true;
        try batch.commit();
    }

    var diag: Diag = .{};
    const pub1 = try publish(u.dir_fd, @intCast(posix.geteuid()), sampleTraceInput(u.activeIno(), 0x22), &diag, .{});
    try t.expectEqual(@as(usize, 2), u.countSidecars());

    const res = try u.runOk();
    try t.expect(res.restore_applied);
    try t.expect(!res.audit_created);
    try t.expectEqual(@as(u64, 3), res.consumed_seq);
    try t.expectEqual(@as(usize, 0), u.countSidecars());

    const st1 = try u.loadState();
    try t.expect(!std.mem.eql(u8, &st0.log_id, &st1.log_id));
    try t.expectEqual(res.new_log_id, st1.log_id);
    try t.expectEqual(pub1.trace.restore_id, st1.consumed_restore_id.?);
    try t.expectEqual(@as(u64, 4), st1.next_seq);

    var sums: [8]UnitDb.Summary = undefined;
    const n = try u.summaries(&sums);
    try t.expectEqual(@as(usize, 3), n);
    try t.expectEqual(st0.log_id, sums[0].log_id);
    try t.expectEqual(st0.log_id, sums[1].log_id);
    try t.expectEqual(audit_store.OpCode.restore, sums[2].op);
    try t.expectEqual(st1.log_id, sums[2].log_id);
    try t.expectEqual(pub1.trace.restore_id, sums[2].rid.?);
    try t.expectEqual(pub1.trace.manifest_digest, sums[2].md);
}

test "runStartup consumed id checked before inode and unlink failure never duplicates record" {
    const t = std.testing;
    var u: UnitDb = undefined;
    try u.init(16 << 20);
    defer u.deinit();
    _ = try u.runOk();

    var diag: Diag = .{};
    const pub1 = try publish(u.dir_fd, @intCast(posix.geteuid()), sampleTraceInput(u.activeIno(), 0x31), &diag, .{});
    const r1 = try u.runOk();
    try t.expect(r1.restore_applied);
    try t.expectEqual(pub1.trace.restore_id, (try u.loadState()).consumed_restore_id.?);

    // Consumed restore id with mismatching inode: still consumed-cleaned, no
    // record and no log id change.
    const pub_other_ino = try publish(u.dir_fd, @intCast(posix.geteuid()), sampleTraceInput(u.otherIno(), 0x39), &diag, .{});
    _ = pub_other_ino;
    var sb: [MAX_TRACE_BYTES]u8 = undefined;
    var tr_c = sampleTraceInput(u.otherIno(), 0x38);
    tr_c.restore_id = pub1.trace.restore_id;
    try u.writeFile(SIDECAR_NAME, try encodeTrace(&sb, &tr_c), 0o600);
    const before_c = try u.loadState();
    const res_c = try u.runOk();
    try t.expect(!res_c.restore_applied);
    try t.expectEqual(before_c.log_id, (try u.loadState()).log_id);
    try t.expectEqual(@as(usize, 0), u.countSidecars());

    // Consumed restore id with MATCHING inode: also never writes second record.
    var tr_m = sampleTraceInput(u.activeIno(), 0x37);
    tr_m.restore_id = pub1.trace.restore_id;
    try u.writeFile(SIDECAR_NAME, try encodeTrace(&sb, &tr_m), 0o600);
    const res_m = try u.runOk();
    try t.expect(!res_m.restore_applied);
    try t.expectEqual(before_c.log_id, (try u.loadState()).log_id);
    try t.expectEqual(@as(usize, 0), u.countSidecars());

    // Unlink failure after a fresh restore commit leaves sidecar; next start skips.
    _ = try publish(u.dir_fd, @intCast(posix.geteuid()), sampleTraceInput(u.activeIno(), 0x33), &diag, .{});
    if (builtin.is_test) test_unlink_fail = true;
    const r3 = u.runOk();
    if (builtin.is_test) test_unlink_fail = false;
    const res3 = try r3;
    try t.expect(res3.restore_applied);
    try t.expect(u.countSidecars() > 0);

    const st3 = try u.loadState();
    const res4 = try u.runOk();
    try t.expect(!res4.restore_applied);
    const st4 = try u.loadState();
    try t.expectEqual(st3.log_id, st4.log_id);
    try t.expectEqual(st3.next_seq, st4.next_seq);
    try t.expectEqual(@as(usize, 0), u.countSidecars());
}

test "runStartup mismatch or no active inode discards sidecar and keeps old log id" {
    const t = std.testing;
    var u: UnitDb = undefined;
    try u.init(16 << 20);
    defer u.deinit();
    _ = try u.runOk();
    const st0 = try u.loadState();

    var diag: Diag = .{};
    const other_ino = u.otherIno();
    try t.expect(other_ino != u.activeIno());
    _ = try publish(u.dir_fd, @intCast(posix.geteuid()), sampleTraceInput(other_ino, 0x44), &diag, .{});
    // Orphan temp file also present.
    var tb: [50]u8 = undefined;
    const tname = tempName(&tb, &([_]u8{9} ** 16));
    try u.writeFile(tname, "temp", 0o600);

    const res = try u.runOk();
    try t.expect(!res.restore_applied);
    try t.expect(!res.audit_created);
    const st1 = try u.loadState();
    try t.expectEqual(st0.log_id, st1.log_id);
    try t.expectEqual(st0.next_seq, st1.next_seq);
    try t.expect(st1.consumed_restore_id == null);
    try t.expectEqual(@as(usize, 0), u.countSidecars()); // both sidecar and temp removed

    // Brand new empty database (audit state not yet created) with restore.trace
    // present whose staged inode does not match the new data.mdb.
    {
        var u_b: UnitDb = undefined;
        try u_b.init(16 << 20);
        defer u_b.deinit();
        const oino = u_b.otherIno();
        _ = try publish(u_b.dir_fd, @intCast(posix.geteuid()), sampleTraceInput(oino, 0x45), &diag, .{});
        const r = try u_b.runOk();
        try t.expect(r.audit_created);
        try t.expect(!r.restore_applied);
        const s2 = try u_b.loadState();
        try t.expectEqual(@as(u64, 1), s2.next_seq);
        try t.expect(s2.consumed_restore_id == null);
        try t.expectEqual(@as(usize, 0), u_b.countSidecars());
    }
}

test "runStartup two pending restores chooses active inode and records active restore only" {
    const t = std.testing;
    // Case A: R1 active (inode I1), R2 wrote fixed restore.trace naming I2 and crashed.
    {
        var u: UnitDb = undefined;
        try u.init(16 << 20);
        defer u.deinit();
        _ = try u.runOk();
        const active_ino = u.activeIno();
        var diag: Diag = .{};
        const p1 = try publish(u.dir_fd, @intCast(posix.geteuid()), sampleTraceInput(active_ino, 0x51), &diag, .{});
        const other_ino = u.otherIno();
        const p2 = try publish(u.dir_fd, @intCast(posix.geteuid()), sampleTraceInput(other_ino, 0x52), &diag, .{});
        try t.expect(u.countSidecars() >= 2);
        // Simulate fixed restore.trace naming R2 (second publish already did).
        const res = try u.runOk();
        try t.expect(res.restore_applied);
        const st = try u.loadState();
        try t.expectEqual(p1.trace.restore_id, st.consumed_restore_id.?);
        try t.expect(!std.mem.eql(u8, &p2.trace.restore_id, &st.consumed_restore_id.?));
        var sums: [8]UnitDb.Summary = undefined;
        const n = try u.summaries(&sums);
        try t.expectEqual(@as(usize, 1), n);
        try t.expectEqual(p1.trace.restore_id, sums[0].rid.?);
        try t.expectEqual(@as(usize, 0), u.countSidecars());
    }
    // Case B: R1 succeeded rename too (active inode = R2 staged inode) -> only R2 recorded.
    {
        var u: UnitDb = undefined;
        try u.init(16 << 20);
        defer u.deinit();
        _ = try u.runOk();
        const old_ino = u.activeIno();
        var diag: Diag = .{};
        const p1 = try publish(u.dir_fd, @intCast(posix.geteuid()), sampleTraceInput(old_ino, 0x61), &diag, .{});
        // Simulate R2 rename by copying data.mdb? Inode of active data.mdb unchanged
        // unless replaced; simulate active inode as a different value != old_ino
        // and != p1 staged_ino? Use two files: make active inode equal p2 by renaming
        // a distinct file over data.mdb is unsafe with open LMDB. Instead use
        // sidecar S2 staged_ino = active_ino and S1 staged_ino = other file inode
        // (Case A already covers active=R1); test R1 already-consumed leftover plus R2 active.
        var batch = try u.db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        var st = (try AuditStore.loadStateIn(&batch)).?;
        st.consumed_restore_id = p1.trace.restore_id;
        try AuditStore.putState(&batch, &st);
        done = true;
        try batch.commit();
        const log_before = (try u.loadState()).log_id;
        const p2 = try publish(u.dir_fd, @intCast(posix.geteuid()), sampleTraceInput(u.activeIno(), 0x62), &diag, .{});
        const res = try u.runOk();
        try t.expect(res.restore_applied);
        const st1 = try u.loadState();
        try t.expectEqual(p2.trace.restore_id, st1.consumed_restore_id.?);
        try t.expect(!std.mem.eql(u8, &log_before, &st1.log_id));
        var sums: [8]UnitDb.Summary = undefined;
        const n = try u.summaries(&sums);
        try t.expectEqual(@as(usize, 1), n);
        try t.expectEqual(p2.trace.restore_id, sums[0].rid.?);
        try t.expectEqual(@as(usize, 0), u.countSidecars());
    }
}

test "runStartup MapFull grows map and MapFull without growth leaves sidecar and aborts atomically" {
    const t = std.testing;
    // Tiny map size with reserve disabled so growth is observable.
    const map_sz = 512 * 1024;
    var u: UnitDb = undefined;
    try u.init(map_sz);
    defer u.deinit();
    _ = try u.runOk();

    // Fill padding namespace until MapFull.
    {
        var kb: [32]u8 = undefined;
        var idx: usize = 0;
        const val = [_]u8{0xaa} ** 4096;
        while (idx < 100_000) : (idx += 1) {
            const k = try std.fmt.bufPrint(&kb, "pad-{d:0>8}", .{idx});
            u.db.put("padding", k, &val) catch |err| switch (err) {
                error.MapFull => break,
                else => return err,
            };
        }
    }
    const map_before = u.db.map_size;
    var diag: Diag = .{};
    _ = try publish(u.dir_fd, @intCast(posix.geteuid()), sampleTraceInput(u.activeIno(), 0x71), &diag, .{});
    const res = try u.runOk();
    try t.expect(res.restore_applied);
    try t.expect(res.map_grew);
    try t.expect(u.db.map_size > map_before);
    try t.expectEqual(@as(usize, 0), u.countSidecars());
    const st1 = try u.loadState();
    try t.expectEqual(@as(u64, 2), st1.next_seq);
    try t.expect(st1.consumed_restore_id != null);

    // Fresh tiny map, fill it again, disable growth: startup must fail and
    // leave sidecar on disk and state unchanged (no partial record commit).
    var u_b: UnitDb = undefined;
    try u_b.init(map_sz);
    defer u_b.deinit();
    _ = try u_b.runOk();
    {
        var kb: [32]u8 = undefined;
        var idx: usize = 0;
        const val = [_]u8{0xbb} ** 4096;
        while (idx < 100_000) : (idx += 1) {
            const k = try std.fmt.bufPrint(&kb, "pad-{d:0>8}", .{idx});
            u_b.db.put("padding", k, &val) catch |err| switch (err) {
                error.MapFull => break,
                else => return err,
            };
        }
    }
    _ = try publish(u_b.dir_fd, @intCast(posix.geteuid()), sampleTraceInput(u_b.activeIno(), 0x72), &diag, .{});
    if (builtin.is_test) test_grow_map_fail = true;
    defer if (builtin.is_test) {
        test_grow_map_fail = false;
    };
    try t.expectError(error.MapFull, u_b.runOk());
    if (builtin.is_test) test_grow_map_fail = false;
    try t.expect(u_b.exists(SIDECAR_NAME));
    try t.expect(u_b.countSidecars() >= 2);
    const s2 = try u_b.loadState();
    try t.expectEqual(@as(u64, 1), s2.next_seq);
    try t.expect(s2.consumed_restore_id == null);
    var sums: [8]UnitDb.Summary = undefined;
    try t.expectEqual(@as(usize, 0), try u_b.summaries(&sums));
}

test "runStartup malformed symlink directory mode and conflicting sidecars fail closed" {
    const t = std.testing;
    const uid: u32 = @intCast(posix.geteuid());

    // Malformed byte content variants
    const variants = [_][]const u8{
        "not cbor at all",
        "\xa6", // map head only, truncated
        "",
    };
    for (variants) |bad| {
        var u: UnitDb = undefined;
        try u.init(16 << 20);
        defer u.deinit();
        _ = try u.runOk();
        try u.writeFile(SIDECAR_NAME, bad, 0o600);
        var diag: Diag = .{};
        if (runStartup(&u.db, u.dir_fd, uid, 1_700_000_000, 0, &diag)) |_| {
            return error.ExpectedStartupError;
        } else |_| {}
        try t.expect(u.exists(SIDECAR_NAME)); // never silently discarded
        try t.expectEqual(@as(u64, 1), (try u.loadState()).next_seq);
    }

    // Directory named restore.trace -> is a directory reason
    {
        var u: UnitDb = undefined;
        try u.init(16 << 20);
        defer u.deinit();
        _ = try u.runOk();
        try posix.mkdirat(u.dir_fd, SIDECAR_NAME, 0o700);
        var diag: Diag = .{};
        try t.expectError(error.SidecarIsDir, readSidecarTrace(u.dir_fd, SIDECAR_NAME, uid, &diag));
        try t.expect(std.mem.indexOf(u8, diag.text(), "is a directory") != null);
        try t.expectError(error.SidecarIsDir, runStartup(&u.db, u.dir_fd, uid, 1_700_000_000, 0, &diag));
        try t.expectEqual(@as(u64, 1), (try u.loadState()).next_seq);
    }

    // Symlink restore.trace -> startup error mentioning symlink, link untouched
    {
        var u: UnitDb = undefined;
        try u.init(16 << 20);
        defer u.deinit();
        try u.writeFile("real-trace", "data", 0o600);
        try posix.symlinkat("real-trace", u.dir_fd, SIDECAR_NAME);
        var diag: Diag = .{};
        try t.expectError(error.SidecarSymlink, runStartup(&u.db, u.dir_fd, uid, 1_700_000_000, 0, &diag));
        try t.expect(std.mem.indexOf(u8, diag.text(), "is a symlink") != null);
        try t.expect(u.exists("real-trace"));
    }

    // Too-open mode 0644 -> startup error
    {
        var u: UnitDb = undefined;
        try u.init(16 << 20);
        defer u.deinit();
        var sb: [MAX_TRACE_BYTES]u8 = undefined;
        var tr = sampleTraceInput(u.activeIno(), 1);
        tr.restore_id = [_]u8{1} ** 16;
        try u.writeFile(SIDECAR_NAME, try encodeTrace(&sb, &tr), 0o644);
        var diag: Diag = .{};
        try t.expectError(error.SidecarBadMode, runStartup(&u.db, u.dir_fd, uid, 1_700_000_000, 0, &diag));
        try t.expect(u.exists(SIDECAR_NAME));
    }

    // Two different restore ids both claiming active inode -> ambiguous error
    {
        var u: UnitDb = undefined;
        try u.init(16 << 20);
        defer u.deinit();
        _ = try u.runOk();
        var sb: [MAX_TRACE_BYTES]u8 = undefined;
        const ino = u.activeIno();
        var t1 = sampleTraceInput(ino, 1);
        t1.restore_id = [_]u8{0x11} ** 16;
        var t2 = sampleTraceInput(ino, 2);
        t2.restore_id = [_]u8{0x22} ** 16;
        try u.writeFile(SIDECAR_NAME, try encodeTrace(&sb, &t1), 0o600);
        var pb: [46]u8 = undefined;
        try u.writeFile(perRestoreName(&pb, &t2.restore_id), try encodeTrace(&sb, &t2), 0o600);
        var diag: Diag = .{};
        try t.expectError(error.AmbiguousRestoreSidecars, runStartup(&u.db, u.dir_fd, uid, 1_700_000_000, 0, &diag));
        try t.expect(u.exists(SIDECAR_NAME)); // both left for operator
        var b2: [46]u8 = undefined;
        try t.expect(u.exists(perRestoreName(&b2, &t2.restore_id)));
        try t.expectEqual(@as(u64, 1), (try u.loadState()).next_seq);
    }
}

test "runStartup block-closing restore record writes exact closed filter and block state" {
    const t = std.testing;
    var u: UnitDb = undefined;
    try u.init(32 << 20);
    defer u.deinit();
    _ = try u.runOk();

    // Seed seq 1..4095 so next_seq = 4096 (block 0 still open before restore).
    const last_pre = audit_store.BLOOM_BLOCK_RECORDS - 1;
    const special_id = "u:filter-probe-restore-block";
    {
        var batch = try u.db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        var st = (try AuditStore.loadStateIn(&batch)).?;
        const log_id = st.log_id;
        var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
        var seq: u64 = 1;
        while (seq <= last_pre) : (seq += 1) {
            const rf = audit_store.RecordFields{
                .op = .create_identity,
                .wall_sec = 1_700_000_000 + seq,
                .guard_sec = 1_700_000_000,
                .log_id = log_id,
                .client = "c",
                .transport = 1,
                .peer_uid = 1,
                .id = if (seq == 10) special_id else "u:other-records-id",
                .kind_type = 0,
            };
            var rb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, seq, 0), try audit_store.encodeRecord(&rb, &rf));
        }
        st.next_seq = audit_store.BLOOM_BLOCK_RECORDS; // 4096
        try AuditStore.putState(&batch, &st);
        done = true;
        try batch.commit();
    }

    var diag: Diag = .{};
    _ = try publish(u.dir_fd, @intCast(posix.geteuid()), sampleTraceInput(u.activeIno(), 0x81), &diag, .{});
    const res = try u.runOk();
    try t.expect(res.restore_applied);
    try t.expectEqual(@as(u64, audit_store.BLOOM_BLOCK_RECORDS), res.consumed_seq);

    // Block 0 closed: 0x10 and 0x11 must exist and match independent filter calc.
    var expected_filter: [audit_store.BLOOM_BYTES]u8 = undefined;
    audit_store.bloomClear(&expected_filter);
    audit_store.bloomAdd(&expected_filter, special_id);
    audit_store.bloomAdd(&expected_filter, "u:other-records-id");

    var txn = try u.db.readTxn();
    defer txn.abort();
    var fkb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
    const fkey = audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, 0);
    const stored_f = (try txn.get(audit_store.NS_AUDIT_META, fkey)).?;
    try t.expectEqualSlices(u8, &expected_filter, stored_f);
    var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
    const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, 0);
    const bs = try audit_store.decodeBlockState((try txn.get(audit_store.NS_AUDIT_META, skey)).?);
    try t.expect(!bs.dirty);
    // Min wall is seq 1's wall (1_700_000_001); restore record wall is 1_700_000_100
    // which is below seq 4095's wall (1_700_000_000 + 4095), so max is seq 4095 wall.
    try t.expectEqual(@as(u64, 1_700_000_001), bs.min_wall_sec);
    try t.expectEqual(@as(u64, 1_700_000_000 + last_pre), bs.max_wall_sec);
    const st = try AuditStore.validateStartupIn(&txn);
    try t.expectEqual(@as(u64, audit_store.BLOOM_BLOCK_RECORDS + 1), st.next_seq);
}

test "startup removes leftover relink temp file" {
    const t = std.testing;
    var u: UnitDb = undefined;
    try u.init(16 << 20);
    defer u.deinit();
    try u.writeFile(RELINK_TMP_NAME, "stale relink temp", 0o600);
    _ = try u.runOk();
    try t.expect(!u.exists(RELINK_TMP_NAME));
}
