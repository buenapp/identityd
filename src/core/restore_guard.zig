//! # Restore guard
//!
//! One non-blocking lock file `<database directory>/.identityd-restore.lock`
//! shared by daemon startup and held exclusively by offline restore. Each
//! process opens it once, validates regular/owner/mode/link attributes, and
//! keeps the descriptor until the shared or exclusive lock is released.
//! `fcntl` locks are per process, so no second descriptor of this file may be
//! opened or closed while the lock is held.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;

pub const NAME = ".identityd-restore.lock";
pub const MAX_DETAIL = 192;

pub const TestEvent = enum(u8) { open = 1, fcntl = 2, close = 3 };
pub const TestHook = *const fn (ctx: ?*anyopaque, event: TestEvent, fd: posix.fd_t) void;
pub var test_hook: if (builtin.is_test) ?TestHook else void = if (builtin.is_test) null else {};
pub var test_hook_ctx: if (builtin.is_test) ?*anyopaque else void = if (builtin.is_test) null else {};
pub const TestCreateHook = *const fn (ctx: ?*anyopaque) void;
pub var test_before_create_hook: if (builtin.is_test) ?TestCreateHook else void = if (builtin.is_test) null else {};
pub var test_before_create_ctx: if (builtin.is_test) ?*anyopaque else void = if (builtin.is_test) null else {};

fn notifyTest(event: TestEvent, fd: posix.fd_t) void {
    if (builtin.is_test) {
        if (test_hook) |hook| hook(test_hook_ctx, event, fd);
    }
}

pub const Diagnostic = struct {
    detail_buf: [MAX_DETAIL]u8 = [_]u8{0} ** MAX_DETAIL,
    detail_len: u16 = 0,

    pub fn clear(self: *Diagnostic) void {
        self.* = .{};
    }

    pub fn detail(self: *const Diagnostic) []const u8 {
        return self.detail_buf[0..self.detail_len];
    }

    fn set(self: *Diagnostic, comptime fmt: []const u8, args: anytype) void {
        const text = std.fmt.bufPrint(&self.detail_buf, fmt, args) catch {
            const fallback = "detail truncated";
            @memcpy(self.detail_buf[0..fallback.len], fallback);
            self.detail_len = fallback.len;
            return;
        };
        self.detail_len = @intCast(text.len);
    }
};

pub const LockKind = enum { shared, exclusive };

const OpenAttemptError = error{ Exists, GuardOpenFailed, GuardSymlink };

fn openGuardAt(
    dir_fd: posix.fd_t,
    path: []const u8,
    flags: posix.O,
    mode: posix.mode_t,
    diag: *Diagnostic,
) OpenAttemptError!posix.fd_t {
    const path_z = posix.toPosixPath(path) catch {
        diag.set("path is too long", .{});
        return error.GuardOpenFailed;
    };
    while (true) {
        const rc = std.c.openat(dir_fd, &path_z, flags, @as(posix.mode_t, mode));
        switch (posix.errno(rc)) {
            .SUCCESS => return @intCast(rc),
            .INTR => continue,
            .NOENT => {
                diag.set("database directory does not exist", .{});
                return error.GuardOpenFailed;
            },
            .ACCES, .PERM, .ROFS => {
                diag.set("database directory is read-only or not writable", .{});
                return error.GuardOpenFailed;
            },
            .LOOP, .MLINK => {
                diag.set("guard is a symlink", .{});
                return error.GuardSymlink;
            },
            .EXIST => {
                diag.set("guard already exists", .{});
                return error.Exists;
            },
            else => |err| {
                diag.set("open failed: {s}", .{@tagName(err)});
                return error.GuardOpenFailed;
            },
        }
    }
}

pub const OpenError = error{
    GuardOpenFailed,
    GuardStatFailed,
    GuardSymlink,
    GuardNotRegular,
    GuardOwnerMismatch,
    GuardInvalidMode,
    GuardMultipleLinks,
    GuardChanged,
};

pub const LockError = error{ Locked, LockFailed };

fn openExistingGuard(
    dir_fd: posix.fd_t,
    path: []const u8,
    expected_uid: u32,
    diag: *Diagnostic,
) OpenError!Guard {
    const pre = posix.fstatat(dir_fd, path, posix.AT.SYMLINK_NOFOLLOW) catch |err| switch (err) {
        error.FileNotFound => {
            diag.set("guard disappeared while opening", .{});
            return error.GuardChanged;
        },
        error.AccessDenied, error.PermissionDenied => {
            diag.set("database directory is not accessible", .{});
            return error.GuardStatFailed;
        },
        else => {
            diag.set("stat failed: {s}", .{@errorName(err)});
            return error.GuardStatFailed;
        },
    };
    const kind = @as(u32, @intCast(pre.mode)) & posix.S.IFMT;
    if (kind == posix.S.IFLNK) {
        diag.set("guard is a symlink", .{});
        return error.GuardSymlink;
    }
    if (kind != posix.S.IFREG) {
        diag.set("guard is not a regular file", .{});
        return error.GuardNotRegular;
    }
    try validateStat(pre, expected_uid, diag);
    const flags: posix.O = .{
        .ACCMODE = .RDWR,
        .NOFOLLOW = true,
        .NONBLOCK = true,
        .CLOEXEC = true,
    };
    const fd = openGuardAt(dir_fd, path, flags, 0, diag) catch |err| return switch (err) {
        error.Exists => error.GuardOpenFailed,
        error.GuardSymlink => error.GuardSymlink,
        error.GuardOpenFailed => error.GuardOpenFailed,
    };
    errdefer posix.close(fd);
    notifyTest(.open, fd);
    const current = posix.fstat(fd) catch |err| {
        diag.set("fstat failed: {s}", .{@errorName(err)});
        return error.GuardStatFailed;
    };
    if (current.dev != pre.dev or current.ino != pre.ino) {
        diag.set("guard changed while opening", .{});
        return error.GuardChanged;
    }
    try validateStat(current, expected_uid, diag);
    return .{ .fd = fd };
}

pub const Guard = struct {
    fd: posix.fd_t = -1,

    /// Open or create the guard relative to `dir_fd` (or path relative to the
    /// current directory when `dir_fd` is `AT.FDCWD`). The directory is
    /// never created here.
    pub fn openAt(
        dir_fd: posix.fd_t,
        path: []const u8,
        expected_uid: u32,
        diag: *Diagnostic,
    ) OpenError!Guard {
        diag.clear();
        const before = posix.fstatat(dir_fd, path, posix.AT.SYMLINK_NOFOLLOW) catch |err| switch (err) {
            error.FileNotFound => null,
            error.AccessDenied, error.PermissionDenied => {
                diag.set("database directory is not accessible", .{});
                return error.GuardStatFailed;
            },
            else => {
                diag.set("stat failed: {s}", .{@errorName(err)});
                return error.GuardStatFailed;
            },
        };
        if (before != null) {
            return openExistingGuard(dir_fd, path, expected_uid, diag);
        }
        if (builtin.is_test) {
            if (test_before_create_hook) |hook| hook(test_before_create_ctx);
        }

        const create_flags: posix.O = .{
            .ACCMODE = .RDWR,
            .CREAT = true,
            .EXCL = true,
            .NOFOLLOW = true,
            .NONBLOCK = true,
            .CLOEXEC = true,
        };
        const fd = openGuardAt(dir_fd, path, create_flags, 0o600, diag) catch |err| switch (err) {
            error.Exists => return openExistingGuard(dir_fd, path, expected_uid, diag),
            error.GuardSymlink => return error.GuardSymlink,
            error.GuardOpenFailed => return error.GuardOpenFailed,
        };
        errdefer posix.close(fd);
        notifyTest(.open, fd);
        posix.fchmod(fd, 0o600) catch |err| {
            diag.set("chmod failed: {s}", .{@errorName(err)});
            return error.GuardOpenFailed;
        };
        const st = posix.fstat(fd) catch |err| {
            diag.set("fstat failed: {s}", .{@errorName(err)});
            return error.GuardStatFailed;
        };
        try validateStat(st, expected_uid, diag);
        return .{ .fd = fd };
    }

    pub fn lock(self: *Guard, kind: LockKind, diag: *Diagnostic) LockError!void {
        std.debug.assert(self.fd >= 0);
        var fl = std.c.Flock{
            .start = 0,
            .len = 0,
            .pid = 0,
            .type = if (kind == .shared) std.c.F.RDLCK else std.c.F.WRLCK,
            .whence = 0,
            .sysid = 0,
        };
        notifyTest(.fcntl, self.fd);
        _ = posix.fcntl(self.fd, std.c.F.SETLK, @intFromPtr(&fl)) catch |err| switch (err) {
            error.Locked => {
                diag.set("locked by another process", .{});
                return error.Locked;
            },
            else => {
                diag.set("fcntl F_SETLK failed: {s}", .{@errorName(err)});
                return error.LockFailed;
            },
        };
    }

    /// Current conflicting lock type via F_GETLK, for restore conflict
    /// diagnostics. Does not acquire a lock.
    pub fn heldLockKind(self: *const Guard, diag: *Diagnostic) ?LockKind {
        var fl = std.c.Flock{
            .start = 0,
            .len = 0,
            .pid = 0,
            .type = std.c.F.WRLCK,
            .whence = 0,
            .sysid = 0,
        };
        _ = posix.fcntl(self.fd, std.c.F.GETLK, @intFromPtr(&fl)) catch |err| {
            diag.set("fcntl F_GETLK failed: {s}", .{@errorName(err)});
            return null;
        };
        if (fl.type == std.c.F.WRLCK) return .exclusive;
        if (fl.type == std.c.F.RDLCK) return .shared;
        return null;
    }

    pub fn close(self: *Guard) void {
        if (self.fd >= 0) {
            notifyTest(.close, self.fd);
            posix.close(self.fd);
            self.fd = -1;
        }
    }
};

fn validateStat(st: posix.Stat, expected_uid: u32, diag: *Diagnostic) OpenError!void {
    if ((@as(u32, @intCast(st.mode)) & posix.S.IFMT) != posix.S.IFREG) {
        diag.set("guard is not a regular file", .{});
        return error.GuardNotRegular;
    }
    const uid: u32 = @intCast(st.uid);
    if (uid != expected_uid) {
        diag.set("owner {d}, expected {d}", .{ uid, expected_uid });
        return error.GuardOwnerMismatch;
    }
    const mode = @as(u32, @intCast(st.mode)) & 0o7777;
    if (mode != 0o600) {
        diag.set("mode {o:0>4}, expected 0600", .{mode});
        return error.GuardInvalidMode;
    }
    if (st.nlink != 1) {
        diag.set("link count {d}, expected 1", .{st.nlink});
        return error.GuardMultipleLinks;
    }
}

const testing = std.testing;

test "restore guard opens existing and creates missing relative to directory" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const uid: u32 = @intCast(posix.geteuid());
    var dir = try tmp.dir.openDir(".", .{});
    defer dir.close();
    var diag: Diagnostic = .{};
    var guard = try Guard.openAt(dir.fd, NAME, uid, &diag);
    defer guard.close();
    const st = try posix.fstatat(dir.fd, NAME, posix.AT.SYMLINK_NOFOLLOW);
    try testing.expectEqual(@as(u32, 0o600), @as(u32, @intCast(st.mode)) & 0o7777);
    try guard.lock(.exclusive, &diag);

    // A second process opening the same guard sees the exclusive lock.
    const pid = try posix.fork();
    if (pid == 0) {
        var child_diag: Diagnostic = .{};
        var child = Guard.openAt(dir.fd, NAME, uid, &child_diag) catch posix.exit(2);
        defer child.close();
        child.lock(.shared, &child_diag) catch |err| {
            if (err == error.Locked) posix.exit(0);
            posix.exit(2);
        };
        posix.exit(1);
    }
    const waited = posix.waitpid(pid, 0);
    try testing.expect(posix.W.IFEXITED(waited.status));
    try testing.expectEqual(@as(u8, 0), posix.W.EXITSTATUS(waited.status));
}

test "restore guard rejects symlink and invalid attributes" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const uid: u32 = @intCast(posix.geteuid());
    var dir = try tmp.dir.openDir(".", .{});
    defer dir.close();
    try tmp.dir.writeFile(.{ .sub_path = "real", .data = "x" });
    try tmp.dir.symLink("real", NAME, .{});
    var diag: Diagnostic = .{};
    try testing.expectError(error.GuardSymlink, Guard.openAt(dir.fd, NAME, uid, &diag));
    try testing.expect(diag.detail().len > 0);
}

const CreateRaceState = struct {
    dir_fd: posix.fd_t,
    mode: posix.mode_t,
};

fn createGuardRaceHook(ctx: ?*anyopaque) void {
    const state: *CreateRaceState = @ptrCast(@alignCast(ctx.?));
    const flags: posix.O = .{
        .ACCMODE = .RDWR,
        .CREAT = true,
        .EXCL = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    };
    const fd = posix.openat(state.dir_fd, NAME, flags, state.mode) catch return;
    posix.fchmod(fd, state.mode) catch {};
    posix.close(fd);
}

test "restore guard creation race opens the existing guard with checks" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const uid: u32 = @intCast(posix.geteuid());
    var dir = try tmp.dir.openDir(".", .{});
    defer dir.close();
    var state = CreateRaceState{ .dir_fd = dir.fd, .mode = 0o600 };
    test_before_create_hook = &createGuardRaceHook;
    test_before_create_ctx = &state;
    defer {
        test_before_create_hook = null;
        test_before_create_ctx = null;
    }
    var diag: Diagnostic = .{};
    var guard = try Guard.openAt(dir.fd, NAME, uid, &diag);
    defer guard.close();
    try guard.lock(.exclusive, &diag);
    const st = try posix.fstatat(dir.fd, NAME, posix.AT.SYMLINK_NOFOLLOW);
    try testing.expectEqual(@as(u32, 0o600), @as(u32, @intCast(st.mode)) & 0o7777);
    try testing.expectEqual(uid, @as(u32, @intCast(st.uid)));

    try tmp.dir.deleteFile(NAME);
    state.mode = 0o644;
    try testing.expectError(error.GuardInvalidMode, Guard.openAt(dir.fd, NAME, uid, &diag));
}
