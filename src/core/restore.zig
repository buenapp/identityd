//! # Offline restore
//!
//! Restores a verified backup into an offline target database directory.
//! All target operations run relative to one open target directory
//! descriptor; the restore guard, staging directory, staged data file,
//! target lock file and preserved hard link are never reached through
//! symlinks. The staged copy is validated with `backup_validate`'s
//! `validateStagingDirectory` and must be fully verified, including
//! credential checks, before the single data.mdb rename commits the restore.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const openssl = @import("openssl");
const backup_manifest = @import("backup_manifest");
const backup_validate = @import("backup_validate");
const audit_store = @import("audit_store");
const restore_guard = @import("restore_guard");
const restore_trace = @import("restore_trace");
const lmdb_backend = @import("lmdb_backend");
const identity_store = @import("identity_store");
const group_store = @import("group_store");
const edge_store = @import("edge_store");
const credential_store = @import("credential_store");
const credential_crypto = @import("credential_crypto");
const credential_key = @import("credential_key");
const crypto = @import("crypto");
const daemon_mod = @import("daemon");
const config_mod = @import("config");
const born = @import("born");
const client_mod = @import("client");
const LmdbBackend = lmdb_backend.LmdbBackend;

const log = std.log.scoped(.restore);
const assert = std.debug.assert;

pub const MAX_STAGING_NAME = 64;
pub const MAX_PRESERVED_NAME = 96;
const COPY_BUFFER_LEN = 64 * 1024;
const STAGING_PREFIX = ".restore-";
const PRESERVED_PREFIX = "data.mdb.replaced-";
const TARGET_DATA = "data.mdb";
const TARGET_LOCK = "lock.mdb";

var caught_signal = std.atomic.Value(u8).init(0);
var signal_wake_write = std.atomic.Value(posix.fd_t).init(-1);

pub const Stage = enum {
    copy_start,
    copy_chunk,
    copy_done,
    before_validate,
    after_validate,
    before_preserved_link,
    after_preserved_link,
    after_sidecar_sweep,
    before_sidecar_write,
    after_sidecar_write,
    after_sidecar_temp_fsync,
    after_sidecar_publish,
    before_rename_check,
    before_rename,
    after_rename,
    before_lock_removal,
    after_lock_removal,
    before_staging_cleanup,
    after_staging_cleanup,
};

pub const SyncKind = enum {
    target_parent_dir,
    staged_data,
    preserved_link_dir,
    sidecar_file,
    sidecar_dir,
    rename_dir,
    lock_removal_dir,
};

pub const StageHook = *const fn (ctx: ?*anyopaque, stage: Stage) void;

pub const TestControl = struct {
    mu: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    block_stage: ?Stage = null,
    block_release: bool = false,
    entered_stage: ?Stage = null,
    hook: ?StageHook = null,
    hook_ctx: ?*anyopaque = null,
    fixed_time: ?u64 = null,
    fail_staging_write: ?anyerror = null,
    fail_link: ?anyerror = null,
    fail_rename: ?anyerror = null,
    fail_sync_kind: ?SyncKind = null,
    fail_sync_error: anyerror = error.InputOutput,
    fail_lock_removal: ?anyerror = null,
    fail_sidecar_write: ?anyerror = null,
    sync_events: [16]SyncKind = undefined,
    sync_count: usize = 0,
    warn_hook: ?*const fn (ctx: ?*anyopaque, name: []const u8, detail: []const u8) void = null,
    warn_ctx: ?*anyopaque = null,
    validation_child_hook: ?*const fn () void = null,

    pub fn reset(self: *TestControl) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.block_stage = null;
        self.block_release = false;
        self.entered_stage = null;
        self.hook = null;
        self.hook_ctx = null;
        self.fixed_time = null;
        self.fail_staging_write = null;
        self.fail_link = null;
        self.fail_rename = null;
        self.fail_sync_kind = null;
        self.fail_sync_error = error.InputOutput;
        self.fail_lock_removal = null;
        self.fail_sidecar_write = null;
        self.sync_count = 0;
        self.warn_hook = null;
        self.warn_ctx = null;
        self.validation_child_hook = null;
    }

    pub fn block(self: *TestControl, stage: Stage) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.block_stage = stage;
        self.block_release = false;
        self.entered_stage = null;
    }

    pub fn release(self: *TestControl) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.block_release = true;
        self.cond.broadcast();
    }

    pub fn waitEntered(self: *TestControl, stage: Stage, timeout_ms: u64) error{Timeout}!void {
        const deadline = try deadlineAfterMs(timeout_ms);
        self.mu.lock();
        defer self.mu.unlock();
        while (self.entered_stage != stage) {
            const now = try monotonicNs();
            if (now >= deadline) return error.Timeout;
            self.cond.timedWait(&self.mu, deadline - now) catch |err| switch (err) {
                error.Timeout => {},
            };
        }
    }

    pub fn syncKinds(self: *const TestControl) []const SyncKind {
        return self.sync_events[0..self.sync_count];
    }

    fn point(self: *TestControl, stage: Stage) void {
        self.mu.lock();
        if (self.block_stage == stage) {
            self.entered_stage = stage;
            self.cond.broadcast();
            while (!self.block_release) self.cond.wait(&self.mu);
        }
        const hook = self.hook;
        const hook_ctx = self.hook_ctx;
        self.mu.unlock();
        if (hook) |h| h(hook_ctx, stage);
    }

    fn sync(self: *TestControl, fd: posix.fd_t, kind: SyncKind) !void {
        self.mu.lock();
        if (self.sync_count < self.sync_events.len) {
            self.sync_events[self.sync_count] = kind;
            self.sync_count += 1;
        }
        const fail = self.fail_sync_kind == kind;
        const fail_error = self.fail_sync_error;
        self.mu.unlock();
        if (fail) return fail_error;
        return posix.fsync(fd);
    }

    fn stagingWriteError(self: *TestControl) ?anyerror {
        self.mu.lock();
        defer self.mu.unlock();
        return self.fail_staging_write;
    }

    fn linkError(self: *TestControl) ?anyerror {
        self.mu.lock();
        defer self.mu.unlock();
        return self.fail_link;
    }

    fn renameError(self: *TestControl) ?anyerror {
        self.mu.lock();
        defer self.mu.unlock();
        return self.fail_rename;
    }

    fn lockRemovalError(self: *TestControl) ?anyerror {
        self.mu.lock();
        defer self.mu.unlock();
        return self.fail_lock_removal;
    }

    fn sidecarWriteError(self: *TestControl) ?anyerror {
        self.mu.lock();
        defer self.mu.unlock();
        return self.fail_sidecar_write;
    }
};

pub const Options = struct {
    backup_path: []const u8,
    target_path: []const u8,
    map_size: u64,
    key_file: ?[]const u8 = null,
    expected_uid: ?u32 = null,
    replace: bool = false,
    test_control: if (builtin.is_test) ?*TestControl else void =
        if (builtin.is_test) null else {},
};

pub const Success = struct {
    check: backup_validate.CheckResult = .{},
    preserved_buf: [MAX_PRESERVED_NAME]u8 = undefined,
    preserved_len: usize = 0,
    replaced: bool = false,

    pub fn preservedName(self: *const Success) []const u8 {
        return self.preserved_buf[0..self.preserved_len];
    }
};

pub const FailureResult = struct {
    failure: backup_validate.Failure = .{},
    target_changed: bool = false,
    preserved_buf: [MAX_PRESERVED_NAME]u8 = undefined,
    preserved_len: usize = 0,

    pub fn preservedName(self: *const FailureResult) []const u8 {
        return self.preserved_buf[0..self.preserved_len];
    }
};

pub const Outcome = union(enum) {
    ok: Success,
    failed: FailureResult,
};

fn monotonicNs() error{Timeout}!u64 {
    const ts = posix.clock_gettime(.MONOTONIC) catch return error.Timeout;
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

fn deadlineAfterMs(timeout_ms: u64) error{Timeout}!u64 {
    const now = try monotonicNs();
    const extra = std.math.mul(u64, timeout_ms, std.time.ns_per_ms) catch
        return error.Timeout;
    return std.math.add(u64, now, extra) catch std.math.maxInt(u64);
}

pub fn run(options: Options) Outcome {
    var restore_run = Run{
        .options = &options,
        .expected_uid = options.expected_uid orelse @intCast(posix.geteuid()),
        .control = if (builtin.is_test) options.test_control else {},
    };
    return restore_run.execute();
}

const Run = struct {
    options: *const Options,
    expected_uid: u32,
    control: if (builtin.is_test) ?*TestControl else void = if (builtin.is_test) null else {},

    target_fd: posix.fd_t = -1,
    target_created: bool = false,
    guard: restore_guard.Guard = .{},
    lock_fd: posix.fd_t = -1,
    lock_present: bool = false,
    backup_dir_fd: posix.fd_t = -1,
    source: backup_validate.BackupSource = undefined,
    source_open: bool = false,
    manifest: backup_manifest.Manifest = undefined,

    staging_fd: posix.fd_t = -1,
    staging_name_buf: [MAX_STAGING_NAME]u8 = undefined,
    staging_name_len: usize = 0,
    staging_created: bool = false,
    staged_data_fd: posix.fd_t = -1,
    staged_stat: posix.Stat = undefined,
    staging_path_buf: [posix.PATH_MAX]u8 = undefined,
    staging_path_len: usize = 0,

    preserved_name_buf: [MAX_PRESERVED_NAME]u8 = undefined,
    preserved_name_len: usize = 0,
    preserved_created: bool = false,
    stamp_buf: [16]u8 = undefined,
    committed: bool = false,
    manifest_sha256: [32]u8 = undefined,
    manifest_file_size: u64 = 0,
    sidecar_published: bool = false,
    published_sidecar: restore_trace.PublishedSidecar = undefined,

    check_result: backup_validate.CheckResult = .{},
    failure: backup_validate.Failure = .{},
    old_int: posix.Sigaction = undefined,
    old_term: posix.Sigaction = undefined,
    signals_installed: bool = false,
    signal_read_fd: posix.fd_t = -1,
    signal_write_fd: posix.fd_t = -1,

    fn execute(self: *Run) Outcome {
        defer self.uninstallSignals();
        defer if (self.target_fd >= 0) {
            posix.close(self.target_fd);
            self.target_fd = -1;
        };
        defer self.guard.close();
        defer if (self.lock_fd >= 0) {
            posix.close(self.lock_fd);
            self.lock_fd = -1;
        };
        defer self.cleanupSidecarsOnAbort();
        defer self.cleanupPreservedOnAbort();
        defer self.cleanupStagingBestEffort();
        defer if (self.staged_data_fd >= 0) {
            posix.close(self.staged_data_fd);
            self.staged_data_fd = -1;
        };
        defer if (self.source_open) {
            self.source.close();
            self.source_open = false;
        };
        defer if (self.backup_dir_fd >= 0) {
            posix.close(self.backup_dir_fd);
            self.backup_dir_fd = -1;
        };

        self.executeInner() catch |err| {
            if (err != error.Failed and self.failure.name_len == 0) {
                self.failure.set(
                    "InternalError",
                    "restore",
                    null,
                    "restore",
                    "unexpected restore error: {s}",
                    .{@errorName(err)},
                );
            }
            var failed = FailureResult{
                .failure = self.failure,
                .target_changed = self.committed,
            };
            if (self.committed and self.preserved_created) {
                failed.preserved_len = self.preserved_name_len;
                @memcpy(failed.preserved_buf[0..self.preserved_name_len], self.preservedName());
            }
            return .{ .failed = failed };
        };
        var success = Success{
            .check = self.check_result,
            .replaced = self.preserved_created,
        };
        if (self.preserved_created) {
            success.preserved_len = self.preserved_name_len;
            @memcpy(success.preserved_buf[0..self.preserved_name_len], self.preservedName());
        }
        return .{ .ok = success };
    }

    fn executeInner(self: *Run) error{Failed}!void {
        try self.installSignals();
        try self.openTargetDirectory();
        try self.acquireGuard();
        // Exclusive guard held: drop valid sidecars that cannot belong to the
        // active data.mdb before removing staging that could free their inodes.
        _ = restore_trace.sweepUnfinishedSidecars(self.target_fd, self.expected_uid);
        self.point(.after_sidecar_sweep);
        self.cleanupStaleRestores();
        try self.openTargetLock();
        try self.checkReplacementPolicy();
        try self.openBackupSource();
        try self.stageAndValidate();
        try self.preserveIfNeeded();
        try self.checkInterrupted();
        self.point(.before_rename_check);
        try self.checkInterrupted();
        try self.verifyStagedStat();
        try self.publishRestoreSidecar();
        self.point(.before_rename);
        try self.checkInterrupted();
        try self.verifyStagedStat();
        try self.renameAndFinish();
    }

    fn setFailure(
        self: *Run,
        name: []const u8,
        file: []const u8,
        namespace: ?[]const u8,
        kind: ?[]const u8,
        comptime fmt: []const u8,
        args: anytype,
    ) error{Failed} {
        self.failure.set(name, file, namespace, kind, fmt, args);
        return error.Failed;
    }

    fn setFailureError(
        self: *Run,
        name: []const u8,
        file: []const u8,
        namespace: ?[]const u8,
        kind: ?[]const u8,
        err: anyerror,
        comptime context: []const u8,
    ) error{Failed} {
        self.failure.set(name, file, namespace, kind, context ++ ": {s}", .{@errorName(err)});
        return error.Failed;
    }

    fn installSignals(self: *Run) error{Failed}!void {
        const fds = posix.pipe2(.{ .NONBLOCK = true, .CLOEXEC = true }) catch |err| {
            return self.setFailure(
                "InternalError",
                "restore",
                null,
                "restore",
                "cannot create signal wake pipe: {s}",
                .{@errorName(err)},
            );
        };
        self.signal_read_fd = fds[0];
        self.signal_write_fd = fds[1];
        signal_wake_write.store(fds[1], .release);
        caught_signal.store(0, .release);
        const sa = posix.Sigaction{
            .handler = .{ .handler = restoreSignalHandler },
            .mask = posix.sigemptyset(),
            .flags = 0,
        };
        posix.sigaction(posix.SIG.INT, &sa, &self.old_int);
        posix.sigaction(posix.SIG.TERM, &sa, &self.old_term);
        self.signals_installed = true;
    }

    fn uninstallSignals(self: *Run) void {
        if (self.signals_installed) {
            posix.sigaction(posix.SIG.INT, &self.old_int, null);
            posix.sigaction(posix.SIG.TERM, &self.old_term, null);
            self.signals_installed = false;
        }
        signal_wake_write.store(-1, .release);
        if (self.signal_read_fd >= 0) {
            posix.close(self.signal_read_fd);
            self.signal_read_fd = -1;
        }
        if (self.signal_write_fd >= 0) {
            posix.close(self.signal_write_fd);
            self.signal_write_fd = -1;
        }
    }

    fn checkInterrupted(self: *Run) error{Failed}!void {
        const sig = caught_signal.load(.acquire);
        if (sig == 0) return;
        const label = signalLabel(sig);
        return self.setFailure(
            "RestoreInterrupted",
            TARGET_DATA,
            null,
            "restore",
            "received {s} before data rename; old database remains active",
            .{label},
        );
    }

    fn point(self: *Run, stage: Stage) void {
        if (builtin.is_test) {
            if (self.control) |control| control.point(stage);
        }
    }

    fn syncFd(self: *Run, fd: posix.fd_t, kind: SyncKind) !void {
        if (builtin.is_test) {
            if (self.control) |control| return control.sync(fd, kind);
        }
        return posix.fsync(fd);
    }

    fn stagingWriteError(self: *Run) ?anyerror {
        if (builtin.is_test) {
            if (self.control) |control| return control.stagingWriteError();
        }
        return null;
    }

    fn linkError(self: *Run) ?anyerror {
        if (builtin.is_test) {
            if (self.control) |control| return control.linkError();
        }
        return null;
    }

    fn renameError(self: *Run) ?anyerror {
        if (builtin.is_test) {
            if (self.control) |control| return control.renameError();
        }
        return null;
    }

    fn lockRemovalError(self: *Run) ?anyerror {
        if (builtin.is_test) {
            if (self.control) |control| return control.lockRemovalError();
        }
        return null;
    }

    fn openTargetDirectory(self: *Run) error{Failed}!void {
        const path = trimTrailingSlashes(self.options.target_path);
        if (path.len == 0) {
            return self.setFailure(
                "TargetDirectoryOpenFailed",
                self.options.target_path,
                null,
                "target directory",
                "database directory path is empty",
                .{},
            );
        }
        const before = posix.fstatat(posix.AT.FDCWD, path, posix.AT.SYMLINK_NOFOLLOW) catch |err| switch (err) {
            error.FileNotFound => null,
            else => return self.setFailureError(
                "TargetDirectoryStatFailed",
                path,
                null,
                "target directory",
                err,
                "database directory stat failed",
            ),
        };
        if (before) |st| {
            const kind = @as(u32, @intCast(st.mode)) & posix.S.IFMT;
            if (kind == posix.S.IFLNK) {
                return self.setFailure(
                    "TargetDirectorySymlink",
                    path,
                    null,
                    "target directory",
                    "database directory is a symlink",
                    .{},
                );
            }
            if (kind != posix.S.IFDIR) {
                return self.setFailure(
                    "TargetDirectoryNotDirectory",
                    path,
                    null,
                    "target directory",
                    "database path is not a directory",
                    .{},
                );
            }
        } else {
            posix.mkdirat(posix.AT.FDCWD, path, 0o700) catch |err| switch (err) {
                error.PathAlreadyExists => {},
                else => return self.setFailureError(
                    "TargetDirectoryOpenFailed",
                    path,
                    null,
                    "target directory",
                    err,
                    "cannot create database directory",
                ),
            };
            self.target_created = true;
        }

        const flags: posix.O = .{
            .ACCMODE = .RDONLY,
            .DIRECTORY = true,
            .NOFOLLOW = true,
            .NONBLOCK = true,
            .CLOEXEC = true,
        };
        const fd = posix.openat(posix.AT.FDCWD, path, flags, 0) catch |err| switch (err) {
            error.SymLinkLoop => return self.setFailure(
                "TargetDirectorySymlink",
                path,
                null,
                "target directory",
                "database directory is a symlink",
                .{},
            ),
            else => return self.setFailureError(
                "TargetDirectoryOpenFailed",
                path,
                null,
                "target directory",
                err,
                "cannot open database directory",
            ),
        };
        const st = posix.fstat(fd) catch |err| {
            posix.close(fd);
            return self.setFailureError(
                "TargetDirectoryStatFailed",
                path,
                null,
                "target directory",
                err,
                "database directory fstat failed",
            );
        };
        const kind = @as(u32, @intCast(st.mode)) & posix.S.IFMT;
        if (kind != posix.S.IFDIR) {
            posix.close(fd);
            return self.setFailure(
                "TargetDirectoryNotDirectory",
                path,
                null,
                "target directory",
                "database path is not a directory",
                .{},
            );
        }
        const uid: u32 = @intCast(st.uid);
        if (uid != self.expected_uid) {
            posix.close(fd);
            return self.setFailure(
                "TargetDirectoryOwnerMismatch",
                path,
                null,
                "target directory",
                "owner {d}, expected {d}",
                .{ uid, self.expected_uid },
            );
        }
        if (self.target_created) {
            posix.fchmod(fd, 0o700) catch |err| {
                posix.close(fd);
                return self.setFailureError(
                    "TargetDirectoryOpenFailed",
                    path,
                    null,
                    "target directory",
                    err,
                    "cannot set database directory mode",
                );
            };
        }
        const after = posix.fstatat(posix.AT.FDCWD, path, posix.AT.SYMLINK_NOFOLLOW) catch |err| {
            posix.close(fd);
            return self.setFailureError(
                "TargetDirectoryChanged",
                path,
                null,
                "target directory",
                err,
                "database directory path changed while opening",
            );
        };
        if (after.dev != st.dev or after.ino != st.ino) {
            posix.close(fd);
            return self.setFailure(
                "TargetDirectoryChanged",
                path,
                null,
                "target directory",
                "database directory path no longer names the opened directory",
                .{},
            );
        }
        self.target_fd = fd;
        if (self.target_created) {
            try self.syncTargetParent();
        }
    }

    fn syncTargetParent(self: *Run) error{Failed}!void {
        const path = trimTrailingSlashes(self.options.target_path);
        const parent = std.fs.path.dirname(path) orelse ".";
        const parent_fd = posix.openat(
            posix.AT.FDCWD,
            parent,
            .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NONBLOCK = true, .CLOEXEC = true },
            0,
        ) catch |err| return self.setFailureError(
            "TargetDirectorySyncFailed",
            path,
            null,
            "target directory",
            err,
            "cannot open parent directory for sync",
        );
        defer posix.close(parent_fd);
        self.syncFd(parent_fd, .target_parent_dir) catch |err| return self.setFailureError(
            "TargetDirectorySyncFailed",
            path,
            null,
            "target directory",
            err,
            "parent directory fsync after target directory creation failed",
        );
    }

    fn acquireGuard(self: *Run) error{Failed}!void {
        var diag: restore_guard.Diagnostic = .{};
        self.guard = restore_guard.Guard.openAt(
            self.target_fd,
            restore_guard.NAME,
            self.expected_uid,
            &diag,
        ) catch |err| return self.failGuardOpen(err, &diag);
        self.guard.lock(.exclusive, &diag) catch |err| switch (err) {
            error.Locked => {
                var probe_diag: restore_guard.Diagnostic = .{};
                const kind = self.guard.heldLockKind(&probe_diag);
                if (kind == .exclusive) {
                    return self.setFailure(
                        "RestoreInProgress",
                        restore_guard.NAME,
                        null,
                        "restore guard",
                        "another restore holds the restore guard for {s}",
                        .{self.options.target_path},
                    );
                }
                return self.setFailure(
                    "DatabaseInUse",
                    restore_guard.NAME,
                    null,
                    "restore guard",
                    "a daemon holds the restore guard for {s}",
                    .{self.options.target_path},
                );
            },
            else => return self.setFailureError(
                "GuardLockFailed",
                restore_guard.NAME,
                null,
                "restore guard",
                err,
                "restore guard lock failed",
            ),
        };
    }

    fn failGuardOpen(
        self: *Run,
        err: restore_guard.OpenError,
        diag: *const restore_guard.Diagnostic,
    ) error{Failed} {
        const name = switch (err) {
            error.GuardOpenFailed => "GuardOpenFailed",
            error.GuardStatFailed => "GuardStatFailed",
            error.GuardSymlink => "GuardSymlink",
            error.GuardNotRegular => "GuardNotRegular",
            error.GuardOwnerMismatch => "GuardOwnerMismatch",
            error.GuardInvalidMode => "GuardInvalidMode",
            error.GuardMultipleLinks => "GuardMultipleLinks",
            error.GuardChanged => "GuardChanged",
        };
        const detail = if (diag.detail().len > 0) diag.detail() else @errorName(err);
        return self.setFailure(
            name,
            restore_guard.NAME,
            null,
            "restore guard",
            "{s}",
            .{detail},
        );
    }

    fn warnSkip(self: *Run, name: []const u8, detail: []const u8) void {
        log.warn("restore staging cleanup left {s} in place: {s}", .{ name, detail });
        if (builtin.is_test) {
            if (self.control) |control| {
                control.mu.lock();
                const hook = control.warn_hook;
                const ctx = control.warn_ctx;
                control.mu.unlock();
                if (hook) |h| h(ctx, name, detail);
            }
        }
    }

    fn cleanupStaleRestores(self: *Run) void {
        var names: std.ArrayList([]u8) = .empty;
        defer {
            for (names.items) |name| std.heap.page_allocator.free(name);
            names.deinit(std.heap.page_allocator);
        }
        var dir = std.fs.Dir{ .fd = self.target_fd };
        var it = dir.iterate();
        while (true) {
            const maybe = it.next() catch |err| {
                log.warn("restore staging cleanup scan failed: {s}", .{@errorName(err)});
                break;
            };
            const entry = maybe orelse break;
            if (!isStagingName(entry.name)) continue;
            const copy = std.heap.page_allocator.dupe(u8, entry.name) catch {
                log.warn("restore staging cleanup out of memory", .{});
                continue;
            };
            names.append(std.heap.page_allocator, copy) catch {
                std.heap.page_allocator.free(copy);
                log.warn("restore staging cleanup out of memory", .{});
                continue;
            };
        }
        for (names.items) |name| self.removeStaleStaging(name);
    }

    fn removeStaleStaging(self: *Run, name: []const u8) void {
        const dir_flags: posix.O = .{
            .ACCMODE = .RDONLY,
            .DIRECTORY = true,
            .NOFOLLOW = true,
            .NONBLOCK = true,
            .CLOEXEC = true,
        };
        var open_err: posix.E = .SUCCESS;
        const sub_fd = openRelativeAt(self.target_fd, name, dir_flags, 0, &open_err) orelse {
            switch (open_err) {
                .MLINK, .LOOP, .NOTDIR => self.warnSkip(name, "not a directory"),
                else => self.warnSkip(name, @tagName(open_err)),
            }
            return;
        };
        defer posix.close(sub_fd);
        const dir_stat = posix.fstat(sub_fd) catch |err| {
            self.warnSkip(name, @errorName(err));
            return;
        };
        if ((@as(u32, @intCast(dir_stat.mode)) & posix.S.IFMT) != posix.S.IFDIR) {
            self.warnSkip(name, "not a directory");
            return;
        }
        const uid: u32 = @intCast(dir_stat.uid);
        if (uid != self.expected_uid) {
            var detail_buf: [64]u8 = undefined;
            const detail = std.fmt.bufPrint(&detail_buf, "owner {d}, expected {d}", .{
                uid,
                self.expected_uid,
            }) catch "owner mismatch";
            self.warnSkip(name, detail);
            return;
        }
        const mode = @as(u32, @intCast(dir_stat.mode)) & 0o7777;
        if (mode != 0o700) {
            var detail_buf: [64]u8 = undefined;
            const detail = std.fmt.bufPrint(&detail_buf, "mode {o:0>4}, expected 0700", .{mode}) catch
                "invalid mode";
            self.warnSkip(name, detail);
            return;
        }
        if (dir_stat.nlink != 2) {
            var detail_buf: [64]u8 = undefined;
            const detail = std.fmt.bufPrint(&detail_buf, "link count {d}, expected 2", .{dir_stat.nlink}) catch
                "invalid link count";
            self.warnSkip(name, detail);
            return;
        }
        var seen_data = false;
        var entries = std.fs.Dir{ .fd = sub_fd };
        var it = entries.iterate();
        while (true) {
            const maybe = it.next() catch |err| {
                self.warnSkip(name, @errorName(err));
                return;
            };
            const entry = maybe orelse break;
            if (!std.mem.eql(u8, entry.name, TARGET_DATA)) {
                var detail_buf: [96]u8 = undefined;
                const detail = std.fmt.bufPrint(&detail_buf, "unexpected entry {s}", .{entry.name}) catch
                    "unexpected entry";
                self.warnSkip(name, detail);
                return;
            }
            if (seen_data) {
                self.warnSkip(name, "duplicate data.mdb entry");
                return;
            }
            const data_flags: posix.O = .{
                .ACCMODE = .RDONLY,
                .NOFOLLOW = true,
                .NONBLOCK = true,
                .CLOEXEC = true,
            };
            var data_open_err: posix.E = .SUCCESS;
            const data_fd = openRelativeAt(sub_fd, TARGET_DATA, data_flags, 0, &data_open_err) orelse {
                var detail_buf: [64]u8 = undefined;
                const detail = std.fmt.bufPrint(&detail_buf, "data.mdb open failed: {s}", .{@tagName(data_open_err)}) catch
                    "data.mdb open failed";
                self.warnSkip(name, detail);
                return;
            };
            const data_stat = posix.fstat(data_fd) catch |err| {
                posix.close(data_fd);
                self.warnSkip(name, @errorName(err));
                return;
            };
            posix.close(data_fd);
            if ((@as(u32, @intCast(data_stat.mode)) & posix.S.IFMT) != posix.S.IFREG) {
                self.warnSkip(name, "data.mdb is not a regular file");
                return;
            }
            const data_uid: u32 = @intCast(data_stat.uid);
            if (data_uid != self.expected_uid) {
                self.warnSkip(name, "data.mdb owner mismatch");
                return;
            }
            const data_mode = @as(u32, @intCast(data_stat.mode)) & 0o7777;
            if (data_mode != 0o600) {
                var detail_buf: [64]u8 = undefined;
                const detail = std.fmt.bufPrint(&detail_buf, "data.mdb mode {o:0>4}, expected 0600", .{data_mode}) catch
                    "data.mdb invalid mode";
                self.warnSkip(name, detail);
                return;
            }
            if (data_stat.nlink != 1) {
                var detail_buf: [64]u8 = undefined;
                const detail = std.fmt.bufPrint(&detail_buf, "data.mdb link count {d}, expected 1", .{data_stat.nlink}) catch
                    "data.mdb link count";
                self.warnSkip(name, detail);
                return;
            }
            seen_data = true;
        }
        const current = posix.fstatat(self.target_fd, name, posix.AT.SYMLINK_NOFOLLOW) catch |err| {
            self.warnSkip(name, @errorName(err));
            return;
        };
        if (current.dev != dir_stat.dev or current.ino != dir_stat.ino) {
            self.warnSkip(name, "entry changed during cleanup");
            return;
        }
        if (seen_data) {
            posix.unlinkat(sub_fd, TARGET_DATA, 0) catch |err| {
                var detail_buf: [64]u8 = undefined;
                const detail = std.fmt.bufPrint(&detail_buf, "data.mdb unlink failed: {s}", .{@errorName(err)}) catch
                    "data.mdb unlink failed";
                self.warnSkip(name, detail);
                return;
            };
        }
        posix.unlinkat(self.target_fd, name, posix.AT.REMOVEDIR) catch |err| {
            var detail_buf: [64]u8 = undefined;
            const detail = std.fmt.bufPrint(&detail_buf, "remove failed: {s}", .{@errorName(err)}) catch
                "remove failed";
            self.warnSkip(name, detail);
        };
    }

    fn openTargetLock(self: *Run) error{Failed}!void {
        const before = posix.fstatat(self.target_fd, TARGET_LOCK, posix.AT.SYMLINK_NOFOLLOW) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return self.setFailureError(
                "TargetLockStatFailed",
                TARGET_LOCK,
                null,
                "target lock",
                err,
                "target lock.mdb stat failed",
            ),
        };
        const kind = @as(u32, @intCast(before.mode)) & posix.S.IFMT;
        if (kind == posix.S.IFLNK) {
            return self.setFailure(
                "TargetLockSymlink",
                TARGET_LOCK,
                null,
                "target lock",
                "target lock.mdb is a symlink",
                .{},
            );
        }
        if (kind != posix.S.IFREG) {
            return self.setFailure(
                "TargetLockNotRegular",
                TARGET_LOCK,
                null,
                "target lock",
                "target lock.mdb is not a regular file",
                .{},
            );
        }
        const flags: posix.O = .{
            .ACCMODE = .RDWR,
            .NOFOLLOW = true,
            .NONBLOCK = true,
            .CLOEXEC = true,
        };
        const fd = posix.openat(self.target_fd, TARGET_LOCK, flags, 0) catch |err| switch (err) {
            error.SymLinkLoop => return self.setFailure(
                "TargetLockSymlink",
                TARGET_LOCK,
                null,
                "target lock",
                "target lock.mdb is a symlink",
                .{},
            ),
            else => return self.setFailureError(
                "TargetLockOpenFailed",
                TARGET_LOCK,
                null,
                "target lock",
                err,
                "target lock.mdb open failed",
            ),
        };
        const st = posix.fstat(fd) catch |err| {
            posix.close(fd);
            return self.setFailureError(
                "TargetLockStatFailed",
                TARGET_LOCK,
                null,
                "target lock",
                err,
                "target lock.mdb fstat failed",
            );
        };
        if (st.dev != before.dev or st.ino != before.ino) {
            posix.close(fd);
            return self.setFailure(
                "TargetLockChanged",
                TARGET_LOCK,
                null,
                "target lock",
                "target lock.mdb changed while opening",
                .{},
            );
        }
        if ((@as(u32, @intCast(st.mode)) & posix.S.IFMT) != posix.S.IFREG) {
            posix.close(fd);
            return self.setFailure(
                "TargetLockNotRegular",
                TARGET_LOCK,
                null,
                "target lock",
                "target lock.mdb is not a regular file",
                .{},
            );
        }
        const uid: u32 = @intCast(st.uid);
        if (uid != self.expected_uid) {
            posix.close(fd);
            return self.setFailure(
                "TargetLockOwnerMismatch",
                TARGET_LOCK,
                null,
                "target lock",
                "owner {d}, expected {d}",
                .{ uid, self.expected_uid },
            );
        }
        if (st.nlink != 1) {
            posix.close(fd);
            return self.setFailure(
                "TargetLockMultipleLinks",
                TARGET_LOCK,
                null,
                "target lock",
                "link count {d}, expected 1",
                .{st.nlink},
            );
        }
        var fl = std.c.Flock{
            .start = 0,
            .len = 0,
            .pid = 0,
            .type = std.c.F.WRLCK,
            .whence = 0,
            .sysid = 0,
        };
        _ = posix.fcntl(fd, std.c.F.SETLK, @intFromPtr(&fl)) catch |err| switch (err) {
            error.Locked => {
                posix.close(fd);
                return self.setFailure(
                    "DatabaseInUse",
                    TARGET_LOCK,
                    null,
                    "target lock",
                    "target lock.mdb is locked by another process",
                    .{},
                );
            },
            else => {
                posix.close(fd);
                return self.setFailureError(
                    "TargetLockFailed",
                    TARGET_LOCK,
                    null,
                    "target lock",
                    err,
                    "target lock.mdb locking failed",
                );
            },
        };
        self.lock_fd = fd;
        self.lock_present = true;
    }

    fn checkReplacementPolicy(self: *Run) error{Failed}!void {
        const exists = try self.inspectTargetData();
        if (!exists) return;
        if (!self.options.replace) {
            return self.setFailure(
                "TargetExists",
                TARGET_DATA,
                null,
                "target data",
                "target database already exists; use --replace to preserve and replace it",
                .{},
            );
        }
    }

    fn inspectTargetData(self: *Run) error{Failed}!bool {
        const st = posix.fstatat(self.target_fd, TARGET_DATA, posix.AT.SYMLINK_NOFOLLOW) catch |err| switch (err) {
            error.FileNotFound => return false,
            else => return self.setFailureError(
                "TargetDataStatFailed",
                TARGET_DATA,
                null,
                "target data",
                err,
                "target data.mdb stat failed",
            ),
        };
        const kind = @as(u32, @intCast(st.mode)) & posix.S.IFMT;
        if (kind == posix.S.IFLNK) {
            return self.setFailure(
                "TargetDataSymlink",
                TARGET_DATA,
                null,
                "target data",
                "target data.mdb is a symlink",
                .{},
            );
        }
        if (kind != posix.S.IFREG) {
            return self.setFailure(
                "TargetDataNotRegular",
                TARGET_DATA,
                null,
                "target data",
                "target data.mdb is not a regular file",
                .{},
            );
        }
        return true;
    }

    fn openBackupSource(self: *Run) error{Failed}!void {
        const directory = backup_validate.openDirectory(
            self.options.backup_path,
            self.expected_uid,
            &self.failure,
        ) orelse return error.Failed;
        self.backup_dir_fd = directory.fd;
        self.source = backup_validate.openBackupSource(
            directory,
            self.expected_uid,
            &self.failure,
        ) orelse return error.Failed;
        self.source_open = true;
        self.manifest = self.source.manifest;

        // SHA-256 over the exact manifest file bytes, recorded in sidecar and
        // restore record so operators can compare against the backup manifest.
        const mfd = self.source.manifest_fd orelse return self.setFailure(
            "ManifestReadFailed",
            "manifest",
            null,
            null,
            "manifest descriptor not open",
            .{},
        );
        var mbuf: [backup_manifest.MAX_MANIFEST_LEN + 1]u8 = undefined;
        var mlen: usize = 0;
        while (mlen < mbuf.len) {
            const n = posix.pread(mfd, mbuf[mlen..], @intCast(mlen)) catch |err| {
                return self.setFailureError(
                    "ManifestReadFailed",
                    "manifest",
                    null,
                    null,
                    err,
                    "manifest read for sidecar digest failed",
                );
            };
            if (n == 0) break;
            mlen += n;
        }
        if (mlen == 0 or mlen > backup_manifest.MAX_MANIFEST_LEN) {
            return self.setFailure(
                "ManifestTooLarge",
                "manifest",
                null,
                null,
                "manifest byte size {d} is outside manifest format bounds",
                .{mlen},
            );
        }
        std.crypto.hash.sha2.Sha256.hash(mbuf[0..mlen], &self.manifest_sha256, .{});
        self.manifest_file_size = @intCast(mlen);
    }

    fn sidecarPublishHook(ctx: ?*anyopaque, stage: restore_trace.PublishStage) void {
        const self: *Run = @ptrCast(@alignCast(ctx.?));
        switch (stage) {
            .temp_written => self.point(.after_sidecar_write),
            .temp_fsynced => self.point(.after_sidecar_temp_fsync),
            .before_rename => {},
        }
    }

    fn sidecarPublishSync(ctx: ?*anyopaque, fd: posix.fd_t, is_dir: bool) anyerror!void {
        const self: *Run = @ptrCast(@alignCast(ctx.?));
        return self.syncFd(fd, if (is_dir) .sidecar_dir else .sidecar_file);
    }

    fn publishRestoreSidecar(self: *Run) error{Failed}!void {
        self.point(.before_sidecar_write);
        try self.checkInterrupted();

        // Fail closed before touching anything if fixed sidecar is a planted
        // symlink, directory, non-regular file or owned by another uid.
        var check_diag: restore_trace.Diag = .{};
        restore_trace.checkFixedTarget(self.target_fd, self.expected_uid, &check_diag) catch |err| {
            return self.setFailure(
                sidecarFailureName(err),
                restore_trace.SIDECAR_NAME,
                null,
                "restore sidecar",
                "{s}",
                .{check_diag.text()},
            );
        };

        var fail_write: ?anyerror = null;
        if (builtin.is_test) {
            if (self.control) |control| fail_write = control.sidecarWriteError();
        }
        var diag: restore_trace.Diag = .{};
        const staged_ino: u64 = @intCast(self.staged_stat.ino);
        const published = restore_trace.publish(
            self.target_fd,
            self.expected_uid,
            .{
                .restore_id = undefined,
                .manifest_digest = self.manifest_sha256,
                .manifest_size = self.manifest_file_size,
                .data_size = self.manifest.data_size,
                .staged_ino = staged_ino,
            },
            &diag,
            .{
                .ctx = self,
                .hook = if (builtin.is_test) sidecarPublishHook else null,
                .sync_fn = if (builtin.is_test) sidecarPublishSync else null,
                .fail_write = fail_write,
            },
        ) catch |err| {
            return self.setFailure(
                sidecarFailureName(err),
                restore_trace.SIDECAR_NAME,
                null,
                "restore sidecar",
                "{s}",
                .{diag.text()},
            );
        };
        self.published_sidecar = published;
        self.sidecar_published = true;
        self.point(.after_sidecar_publish);
        try self.checkInterrupted();
    }

    fn sidecarFailureName(err: anyerror) []const u8 {
        return switch (err) {
            error.SidecarSymlink => "RestoreSidecarSymlink",
            error.SidecarIsDir => "RestoreSidecarIsDirectory",
            error.SidecarNotRegular => "RestoreSidecarNotRegular",
            error.SidecarOwnerMismatch => "RestoreSidecarOwnerMismatch",
            error.SidecarLink, error.SidecarRename, error.SidecarDirSync => "RestoreSidecarPublishFailed",
            else => "RestoreSidecarWriteFailed",
        };
    }

    fn cleanupSidecarsOnAbort(self: *Run) void {
        if (self.committed or !self.sidecar_published or self.target_fd < 0) return;
        restore_trace.removePublished(self.target_fd, &self.published_sidecar);
        self.sidecar_published = false;
    }

    fn stageAndValidate(self: *Run) error{Failed}!void {
        try self.createStaging();
        self.point(.copy_start);
        try self.copySource();
        self.point(.copy_done);
        try self.checkInterrupted();
        self.closeSource();
        self.point(.before_validate);
        try self.checkInterrupted();
        try self.validateStaged();
        self.point(.after_validate);
        try self.checkInterrupted();
    }

    fn createStaging(self: *Run) error{Failed}!void {
        const pid: u64 = @intCast(std.c.getpid());
        var counter: u32 = 1;
        while (counter <= 1_000_000) : (counter += 1) {
            const name = std.fmt.bufPrint(
                &self.staging_name_buf,
                STAGING_PREFIX ++ "{d}-{d}",
                .{ pid, counter },
            ) catch return self.setFailure(
                "StagingCreateFailed",
                "restore staging",
                null,
                "restore staging",
                "staging name is too long",
                .{},
            );
            self.staging_name_len = name.len;
            posix.mkdirat(self.target_fd, name, 0o700) catch |err| switch (err) {
                error.PathAlreadyExists => continue,
                else => return self.setFailureError(
                    "StagingCreateFailed",
                    self.stagingName(),
                    null,
                    "restore staging",
                    err,
                    "cannot create staging directory",
                ),
            };
            self.staging_created = true;
            const flags: posix.O = .{
                .ACCMODE = .RDONLY,
                .DIRECTORY = true,
                .NOFOLLOW = true,
                .NONBLOCK = true,
                .CLOEXEC = true,
            };
            const fd = posix.openat(self.target_fd, self.stagingName(), flags, 0) catch |err| {
                return self.setFailureError(
                    "StagingOpenFailed",
                    self.stagingName(),
                    null,
                    "restore staging",
                    err,
                    "cannot open staging directory",
                );
            };
            posix.fchmod(fd, 0o700) catch |err| {
                posix.close(fd);
                return self.setFailureError(
                    "StagingOpenFailed",
                    self.stagingName(),
                    null,
                    "restore staging",
                    err,
                    "cannot set staging directory mode",
                );
            };
            const st = posix.fstat(fd) catch |err| {
                posix.close(fd);
                return self.setFailureError(
                    "StagingOpenFailed",
                    self.stagingName(),
                    null,
                    "restore staging",
                    err,
                    "staging directory fstat failed",
                );
            };
            if ((@as(u32, @intCast(st.mode)) & posix.S.IFMT) != posix.S.IFDIR or
                @as(u32, @intCast(st.uid)) != self.expected_uid or
                (@as(u32, @intCast(st.mode)) & 0o7777) != 0o700)
            {
                posix.close(fd);
                return self.setFailure(
                    "StagingOpenFailed",
                    self.stagingName(),
                    null,
                    "restore staging",
                    "staging directory metadata does not match owner and mode 0700",
                    .{},
                );
            }
            self.staging_fd = fd;
            break;
        }
        if (!self.staging_created) {
            return self.setFailure(
                "StagingCreateFailed",
                "restore staging",
                null,
                "restore staging",
                "no unique staging directory name available",
                .{},
            );
        }

        const data_flags: posix.O = .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .EXCL = true,
            .NOFOLLOW = true,
            .NONBLOCK = true,
            .CLOEXEC = true,
        };
        const data_fd = posix.openat(self.staging_fd, TARGET_DATA, data_flags, 0o600) catch |err| {
            return self.setFailureError(
                "StagingCreateFailed",
                TARGET_DATA,
                null,
                "staging data",
                err,
                "cannot create staged data.mdb",
            );
        };
        posix.fchmod(data_fd, 0o600) catch |err| {
            posix.close(data_fd);
            return self.setFailureError(
                "StagingCreateFailed",
                TARGET_DATA,
                null,
                "staging data",
                err,
                "cannot set staged data.mdb mode",
            );
        };
        const st = posix.fstat(data_fd) catch |err| {
            posix.close(data_fd);
            return self.setFailureError(
                "StagingCreateFailed",
                TARGET_DATA,
                null,
                "staging data",
                err,
                "staged data.mdb fstat failed",
            );
        };
        if ((@as(u32, @intCast(st.mode)) & posix.S.IFMT) != posix.S.IFREG or
            @as(u32, @intCast(st.uid)) != self.expected_uid or
            (@as(u32, @intCast(st.mode)) & 0o7777) != 0o600 or
            st.nlink != 1)
        {
            posix.close(data_fd);
            return self.setFailure(
                "StagingCreateFailed",
                TARGET_DATA,
                null,
                "staging data",
                "staged data.mdb metadata does not match regular owner mode 0600 single link",
                .{},
            );
        }
        self.staged_data_fd = data_fd;
    }

    fn copySource(self: *Run) error{Failed}!void {
        var hasher = openssl.Sha256.init() catch |err| return self.setFailureError(
            "StagingHashFailed",
            TARGET_DATA,
            null,
            "staging data",
            err,
            "SHA-256 init failed",
        );
        defer hasher.deinit();
        var buf: [COPY_BUFFER_LEN]u8 = undefined;
        var copied: u64 = 0;
        while (true) {
            try self.checkInterrupted();
            self.point(.copy_chunk);
            const n = posix.read(self.source.data_fd, &buf) catch |err| return self.setFailureError(
                "DataReadFailed",
                TARGET_DATA,
                null,
                "backup data",
                err,
                "backup data.mdb read failed",
            );
            if (n == 0) break;
            if (builtin.is_test) {
                if (self.stagingWriteError()) |err| return self.setFailureError(
                    "StagingWriteFailed",
                    TARGET_DATA,
                    null,
                    "staging data",
                    err,
                    "staged data.mdb write failed",
                );
            }
            hasher.update(buf[0..n]) catch |err| return self.setFailureError(
                "StagingHashFailed",
                TARGET_DATA,
                null,
                "staging data",
                err,
                "SHA-256 update failed",
            );
            var off: usize = 0;
            while (off < n) {
                const wrote = posix.write(self.staged_data_fd, buf[off..n]) catch |err| return self.setFailureError(
                    "StagingWriteFailed",
                    TARGET_DATA,
                    null,
                    "staging data",
                    err,
                    "staged data.mdb write failed",
                );
                if (wrote == 0) return self.setFailure(
                    "StagingWriteFailed",
                    TARGET_DATA,
                    null,
                    "staging data",
                    "staged data.mdb write returned zero",
                    .{},
                );
                off += wrote;
            }
            copied += n;
        }
        try self.checkInterrupted();
        const after = posix.fstat(self.source.data_fd) catch |err| return self.setFailureError(
            "DataReadFailed",
            TARGET_DATA,
            null,
            "backup data",
            err,
            "backup data.mdb stat failed",
        );
        if (!statSame(self.source.data_stat, after)) {
            return self.setFailure(
                "FileChanged",
                TARGET_DATA,
                null,
                "backup data",
                "backup data.mdb changed while copying",
                .{},
            );
        }
        if (copied != self.manifest.data_size) {
            return self.setFailure(
                "SizeMismatch",
                TARGET_DATA,
                null,
                "staging data",
                "copied {d} bytes, manifest requires {d}",
                .{ copied, self.manifest.data_size },
            );
        }
        var digest: [32]u8 = undefined;
        hasher.final(&digest) catch |err| return self.setFailureError(
            "StagingHashFailed",
            TARGET_DATA,
            null,
            "staging data",
            err,
            "SHA-256 final failed",
        );
        if (!std.mem.eql(u8, &digest, &self.manifest.digest)) {
            const want = std.fmt.bytesToHex(self.manifest.digest, .lower);
            const got = std.fmt.bytesToHex(digest, .lower);
            return self.setFailure(
                "DigestMismatch",
                TARGET_DATA,
                null,
                "staging data",
                "manifest {s}, copied {s}",
                .{ want[0..], got[0..] },
            );
        }
        try self.checkInterrupted();
        self.syncFd(self.staged_data_fd, .staged_data) catch |err| return self.setFailureError(
            "StagedDataSyncFailed",
            TARGET_DATA,
            null,
            "staging data",
            err,
            "staged data.mdb fsync failed",
        );
        self.staged_stat = posix.fstat(self.staged_data_fd) catch |err| return self.setFailureError(
            "StagedFileChanged",
            TARGET_DATA,
            null,
            "staging data",
            err,
            "staged data.mdb fstat failed",
        );
        const path_st = posix.fstatat(self.staging_fd, TARGET_DATA, posix.AT.SYMLINK_NOFOLLOW) catch |err| return self.setFailureError(
            "StagedFileChanged",
            TARGET_DATA,
            null,
            "staging data",
            err,
            "staged data.mdb path stat failed",
        );
        if ((@as(u32, @intCast(path_st.mode)) & posix.S.IFMT) != posix.S.IFREG or
            !stagedStatEqual(self.staged_stat, path_st))
        {
            return self.setFailure(
                "StagedFileChanged",
                TARGET_DATA,
                null,
                "staging data",
                "staged data.mdb changed during staging",
                .{},
            );
        }
    }

    fn validateStaged(self: *Run) error{Failed}!void {
        const target = trimTrailingSlashes(self.options.target_path);
        const staged_path = std.fmt.bufPrint(
            &self.staging_path_buf,
            "{s}/{s}",
            .{ target, self.stagingName() },
        ) catch return self.setFailure(
            "StagingOpenFailed",
            self.stagingName(),
            null,
            "restore staging",
            "staging path is too long",
            .{},
        );
        self.staging_path_len = staged_path.len;
        const directory = backup_validate.Directory{
            .fd = self.staging_fd,
            .path = staged_path,
        };
        var validation_options = backup_validate.Options{
            .map_size = self.options.map_size,
            .key_file = self.options.key_file,
            .expected_uid = self.expected_uid,
            .interrupt_fd = self.signal_read_fd,
        };
        if (builtin.is_test) {
            if (self.control) |control| {
                control.mu.lock();
                const hook = control.validation_child_hook;
                control.mu.unlock();
                if (hook) |h| validation_options.test_child_hook = h;
            }
        }
        const outcome = backup_validate.validateStagingDirectory(directory, self.manifest, validation_options);
        switch (outcome) {
            .failed => |f| {
                self.failure = f;
                return error.Failed;
            },
            .ok => |res| {
                if (res.status != .verified) {
                    const detail = switch (res.partial_reason) {
                        .key_file_not_configured => "[credentials] key_file is not configured; credential checks were not run; backup is not fully verified",
                        .key_file_not_found => "key file is missing; credential checks were not run; backup is not fully verified",
                        .none => "credential checks were not run; backup is not fully verified",
                    };
                    return self.setFailure(
                        "CredentialChecksNotRun",
                        TARGET_DATA,
                        "credentials",
                        "credential check record",
                        "{s}",
                        .{detail},
                    );
                }
                if (!backup_validate.mapSizeMatchesConfigured(res.map_size_backup, self.options.map_size)) {
                    log.warn("backup map size {d} bytes differs from configured target map size {d} bytes", .{
                        res.map_size_backup,
                        self.options.map_size,
                    });
                }
                if (res.map_size_mapped != self.options.map_size) {
                    log.info("LMDB mapped {d} bytes with configured map size {d} bytes", .{
                        res.map_size_mapped,
                        self.options.map_size,
                    });
                }
                self.check_result = res;
            },
        }
    }

    fn closeSource(self: *Run) void {
        if (!self.source_open) return;
        self.source.close();
        self.source_open = false;
    }

    fn preserveIfNeeded(self: *Run) error{Failed}!void {
        self.point(.before_preserved_link);
        try self.checkInterrupted();
        const exists = try self.inspectTargetData();
        if (!exists) return;
        if (!self.options.replace) {
            return self.setFailure(
                "TargetExists",
                TARGET_DATA,
                null,
                "target data",
                "target database already exists; use --replace to preserve and replace it",
                .{},
            );
        }
        const stamp = formatPreservedTimestamp(&self.stamp_buf, self.preservedSeconds());
        var counter: u32 = 0;
        var linked = false;
        while (counter <= 1_000_000) : (counter += 1) {
            const name = if (counter == 0)
                std.fmt.bufPrint(
                    &self.preserved_name_buf,
                    PRESERVED_PREFIX ++ "{s}",
                    .{stamp},
                ) catch return self.setFailure(
                    "PreservedNameTooLong",
                    TARGET_DATA,
                    null,
                    "preserved file",
                    "preserved file name is too long",
                    .{},
                )
            else
                std.fmt.bufPrint(
                    &self.preserved_name_buf,
                    PRESERVED_PREFIX ++ "{s}-{d}",
                    .{ stamp, counter },
                ) catch return self.setFailure(
                    "PreservedNameTooLong",
                    TARGET_DATA,
                    null,
                    "preserved file",
                    "preserved file name is too long",
                    .{},
                );
            self.preserved_name_len = name.len;
            if (builtin.is_test) {
                if (self.linkError()) |err| return self.setFailureError(
                    "PreservedLinkFailed",
                    TARGET_DATA,
                    null,
                    "preserved file",
                    err,
                    "hard link of existing data.mdb failed",
                );
            }
            posix.linkat(self.target_fd, TARGET_DATA, self.target_fd, name, 0) catch |err| switch (err) {
                error.PathAlreadyExists => continue,
                else => return self.setFailureError(
                    "PreservedLinkFailed",
                    TARGET_DATA,
                    null,
                    "preserved file",
                    err,
                    "hard link of existing data.mdb failed",
                ),
            };
            self.preserved_created = true;
            linked = true;
            break;
        }
        if (!linked) {
            return self.setFailure(
                "PreservedLinkFailed",
                TARGET_DATA,
                null,
                "preserved file",
                "no unique preserved file name available",
                .{},
            );
        }
        self.point(.after_preserved_link);
        try self.checkInterrupted();
        self.syncFd(self.target_fd, .preserved_link_dir) catch |err| return self.setFailureError(
            "PreservedLinkSyncFailed",
            TARGET_DATA,
            null,
            "target directory",
            err,
            "target directory fsync after preserved link failed",
        );
    }

    fn verifyStagedStat(self: *Run) error{Failed}!void {
        const held = posix.fstat(self.staged_data_fd) catch |err| return self.setFailureError(
            "StagedFileChanged",
            TARGET_DATA,
            null,
            "staging data",
            err,
            "staged data.mdb fstat failed",
        );
        const path_st = posix.fstatat(self.staging_fd, TARGET_DATA, posix.AT.SYMLINK_NOFOLLOW) catch |err| return self.setFailureError(
            "StagedFileChanged",
            TARGET_DATA,
            null,
            "staging data",
            err,
            "staged data.mdb path stat failed",
        );
        if ((@as(u32, @intCast(path_st.mode)) & posix.S.IFMT) != posix.S.IFREG or
            !stagedStatEqual(held, self.staged_stat) or
            !stagedStatEqual(path_st, self.staged_stat))
        {
            return self.setFailure(
                "StagedFileChanged",
                TARGET_DATA,
                null,
                "staging data",
                "staged data.mdb device, inode, size or modification time changed after validation",
                .{},
            );
        }
    }

    fn renameAndFinish(self: *Run) error{Failed}!void {
        if (builtin.is_test) {
            if (self.renameError()) |err| return self.setFailureError(
                "RenameFailed",
                TARGET_DATA,
                null,
                "target data",
                err,
                "data rename failed",
            );
        }
        posix.renameat(self.staging_fd, TARGET_DATA, self.target_fd, TARGET_DATA) catch |err| return self.setFailureError(
            "RenameFailed",
            TARGET_DATA,
            null,
            "target data",
            err,
            "data rename failed",
        );
        self.committed = true;
        self.point(.after_rename);
        self.syncFd(self.target_fd, .rename_dir) catch |err| return self.postRenameFailure(
            "RenameDirSyncFailed",
            err,
            "target directory fsync after data rename failed",
        );
        self.point(.before_lock_removal);
        if (self.lock_present) {
            if (builtin.is_test) {
                if (self.lockRemovalError()) |err| return self.postRenameFailure(
                    "LockRemovalFailed",
                    err,
                    "removing old lock.mdb failed",
                );
            }
            posix.unlinkat(self.target_fd, TARGET_LOCK, 0) catch |err| switch (err) {
                error.FileNotFound => {},
                else => return self.postRenameFailure(
                    "LockRemovalFailed",
                    err,
                    "removing old lock.mdb failed",
                ),
            };
        }
        self.syncFd(self.target_fd, .lock_removal_dir) catch |err| return self.postRenameFailure(
            "LockRemovalDirSyncFailed",
            err,
            "target directory fsync after lock.mdb removal failed",
        );
        self.point(.after_lock_removal);
        self.point(.before_staging_cleanup);
        self.removeStaging() catch |err| return self.postRenameFailure(
            "StagingCleanupFailed",
            err,
            "removing restore staging directory failed",
        );
        self.point(.after_staging_cleanup);
    }

    fn postRenameFailure(self: *Run, name: []const u8, err: anyerror, context: []const u8) error{Failed} {
        if (self.preserved_created) {
            return self.setFailure(
                name,
                TARGET_DATA,
                null,
                "target data",
                "{s}: {s}; new data.mdb is active; preserved old database is {s}; verify before starting identityd",
                .{ context, @errorName(err), self.preservedName() },
            );
        }
        return self.setFailure(
            name,
            TARGET_DATA,
            null,
            "target data",
            "{s}: {s}; new data.mdb is active; no old database was preserved; verify before starting identityd",
            .{ context, @errorName(err) },
        );
    }

    fn removeStaging(self: *Run) !void {
        if (!self.staging_created) return;
        if (self.staging_fd >= 0) {
            posix.unlinkat(self.staging_fd, TARGET_DATA, 0) catch |err| switch (err) {
                error.FileNotFound => {},
                else => return err,
            };
            posix.close(self.staging_fd);
            self.staging_fd = -1;
        }
        posix.unlinkat(self.target_fd, self.stagingName(), posix.AT.REMOVEDIR) catch |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        };
        self.staging_created = false;
    }

    fn cleanupStagingBestEffort(self: *Run) void {
        self.removeStaging() catch |err| {
            log.warn("restore staging cleanup failed for {s}: {s}", .{
                self.stagingName(),
                @errorName(err),
            });
        };
    }

    fn cleanupPreservedOnAbort(self: *Run) void {
        if (!self.preserved_created or self.committed) return;
        posix.unlinkat(self.target_fd, self.preservedName(), 0) catch |err| switch (err) {
            error.FileNotFound => {},
            else => log.warn("restore preserved link cleanup failed for {s}: {s}", .{
                self.preservedName(),
                @errorName(err),
            }),
        };
        self.preserved_created = false;
    }

    fn preservedSeconds(self: *Run) u64 {
        if (builtin.is_test) {
            if (self.control) |control| {
                control.mu.lock();
                const fixed = control.fixed_time;
                control.mu.unlock();
                if (fixed) |seconds| return seconds;
            }
        }
        const ts = posix.clock_gettime(.REALTIME) catch return 0;
        return if (ts.sec < 0) 0 else @intCast(ts.sec);
    }

    fn stagingName(self: *const Run) []const u8 {
        return self.staging_name_buf[0..self.staging_name_len];
    }

    fn preservedName(self: *const Run) []const u8 {
        return self.preserved_name_buf[0..self.preserved_name_len];
    }
};

fn restoreSignalHandler(signum: c_int) callconv(.c) void {
    const value: u8 = if (signum > 0 and signum <= 255) @intCast(signum) else 255;
    caught_signal.store(value, .release);
    const fd = signal_wake_write.load(.monotonic);
    if (fd >= 0) {
        const byte = [_]u8{value};
        _ = std.c.write(fd, &byte, 1);
    }
}

fn signalLabel(signum: u8) []const u8 {
    return switch (signum) {
        2 => "SIGINT",
        15 => "SIGTERM",
        else => "termination signal",
    };
}

fn trimTrailingSlashes(path: []const u8) []const u8 {
    var end = path.len;
    while (end > 1 and path[end - 1] == '/') end -= 1;
    return path[0..end];
}

fn statSame(a: posix.Stat, b: posix.Stat) bool {
    return a.dev == b.dev and
        a.ino == b.ino and
        a.nlink == b.nlink and
        a.mode == b.mode and
        a.uid == b.uid and
        a.size == b.size and
        a.mtim.sec == b.mtim.sec and
        a.mtim.nsec == b.mtim.nsec;
}

fn stagedStatEqual(a: posix.Stat, b: posix.Stat) bool {
    return a.dev == b.dev and
        a.ino == b.ino and
        a.size == b.size and
        a.mtim.sec == b.mtim.sec and
        a.mtim.nsec == b.mtim.nsec;
}

fn isStagingName(name: []const u8) bool {
    if (!std.mem.startsWith(u8, name, STAGING_PREFIX)) return false;
    const rest = name[STAGING_PREFIX.len..];
    const dash = std.mem.indexOfScalar(u8, rest, '-') orelse return false;
    return isPositiveDecimal(rest[0..dash]) and isPositiveDecimal(rest[dash + 1 ..]);
}

fn isPositiveDecimal(text: []const u8) bool {
    if (text.len == 0 or text[0] == '0') return false;
    for (text) |c| {
        if (c < '0' or c > '9') return false;
    }
    return true;
}

fn openRelativeAt(
    dir_fd: posix.fd_t,
    name: []const u8,
    flags: posix.O,
    mode: posix.mode_t,
    err_out: *posix.E,
) ?posix.fd_t {
    const path_z = posix.toPosixPath(name) catch {
        err_out.* = .NAMETOOLONG;
        return null;
    };
    while (true) {
        const rc = std.c.openat(dir_fd, &path_z, flags, @as(posix.mode_t, mode));
        switch (posix.errno(rc)) {
            .SUCCESS => return @intCast(rc),
            .INTR => continue,
            else => |err| {
                err_out.* = err;
                return null;
            },
        }
    }
}

fn formatPreservedTimestamp(buf: *[16]u8, seconds: u64) []const u8 {
    const epoch_seconds = std.time.epoch.EpochSeconds{ .secs = seconds };
    const day = epoch_seconds.getEpochDay().calculateYearDay();
    const month_day = day.calculateMonthDay();
    const day_seconds = epoch_seconds.getDaySeconds();
    return std.fmt.bufPrint(buf, "{d:0>4}{d:0>2}{d:0>2}T{d:0>2}{d:0>2}{d:0>2}Z", .{
        day.year,
        month_day.month.numeric(),
        month_day.day_index + 1,
        day_seconds.getHoursIntoDay(),
        day_seconds.getMinutesIntoHour(),
        day_seconds.getSecondsIntoMinute(),
    }) catch unreachable;
}

const testing = std.testing;
const CredentialStore = credential_store.CredentialStore(LmdbBackend);
const IdentityStore = identity_store.IdentityStore(LmdbBackend);
const GroupStore = group_store.GroupStore(LmdbBackend);
const EdgeStore = edge_store.EdgeStore(LmdbBackend);

fn concatPath(buf: []u8, dir: []const u8, name: []const u8) ![]const u8 {
    if (dir.len + 1 + name.len > buf.len) return error.NameTooLong;
    @memcpy(buf[0..dir.len], dir);
    buf[dir.len] = '/';
    @memcpy(buf[dir.len + 1 ..][0..name.len], name);
    return buf[0 .. dir.len + 1 + name.len];
}

fn writeFileMode(path: []const u8, data: []const u8, mode: posix.mode_t) !void {
    const flags: posix.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .TRUNC = true,
        .CLOEXEC = true,
        .NOFOLLOW = true,
    };
    const fd = try posix.open(path, flags, mode);
    defer posix.close(fd);
    try posix.fchmod(fd, mode);
    var off: usize = 0;
    while (off < data.len) {
        const n = try posix.write(fd, data[off..]);
        if (n == 0) return error.WriteZero;
        off += n;
    }
}

extern "c" fn mkfifo(path: [*:0]const u8, mode: posix.mode_t) c_int;

fn createFifo(path: []const u8) !void {
    const path_z = try posix.toPosixPath(path);
    if (mkfifo(&path_z, 0o600) != 0) return error.FifoCreateFailed;
}

fn makePrivateDir(path: []const u8) !void {
    std.fs.cwd().makeDir(path) catch |err| switch (err) {
        error.PathAlreadyExists => {},
        else => return err,
    };
    var dir = try std.fs.openDirAbsolute(path, .{});
    defer dir.close();
    try dir.chmod(0o700);
}

fn chmodPath(path: []const u8, mode: posix.mode_t) !void {
    var dir = try std.fs.openDirAbsolute(path, .{});
    defer dir.close();
    try dir.chmod(mode);
}

fn testKey(seed: u8) [credential_crypto.KEY_BYTES]u8 {
    var key: [credential_crypto.KEY_BYTES]u8 = undefined;
    for (&key, 0..) |*b, i| b.* = seed +% @as(u8, @intCast(i));
    return key;
}

fn writeTestKeyFile(
    path: []const u8,
    active: u32,
    ids: []const u32,
    keys: []const [credential_crypto.KEY_BYTES]u8,
) !void {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);
    try out.writer(testing.allocator).print("identityd-key-v1\nactive {x:0>8}\n", .{active});
    for (ids, keys) |id, *key| {
        var b64_buf: [std.base64.url_safe_no_pad.Encoder.calcSize(credential_crypto.KEY_BYTES)]u8 = undefined;
        const b64 = std.base64.url_safe_no_pad.Encoder.encode(&b64_buf, key);
        try out.writer(testing.allocator).print("key {x:0>8} raw {s}\n", .{ id, b64 });
    }
    try writeFileMode(path, out.items, 0o600);
}

fn buildTestDb(
    key_id: u32,
    key: *const [credential_crypto.KEY_BYTES]u8,
    db_path: []const u8,
    display_name: []const u8,
    with_checks: bool,
) !void {
    var db = try LmdbBackend.open(db_path, .{
        .map_size = 16 << 20,
        .map_reserve_size = 0,
        .create = true,
        .namespaces = &backup_validate.NAMESPACES,
        .max_readers = 8,
    });
    defer db.close();
    try db.put(
        credential_store.NS_CREDENTIALS,
        audit_store.SCHEMA_MARKER_KEY,
        audit_store.SCHEMA_MARKER_VALUE,
    );
    var audit_state: audit_store.State = .{
        .log_id = [_]u8{0x52} ** 16,
        .next_seq = 1,
    };
    var state_buf: [audit_store.MAX_STATE_BYTES]u8 = undefined;
    try db.put(
        audit_store.NS_AUDIT_META,
        audit_store.KEY_STATE,
        try audit_store.encodeState(&state_buf, &audit_state),
    );
    var audit_prune: audit_store.PruneState = .{
        .guard_sec = 1700000000,
        .guard_nsec = 0,
    };
    var prune_buf: [audit_store.MAX_PRUNE_BYTES]u8 = undefined;
    try db.put(
        audit_store.NS_AUDIT_META,
        audit_store.KEY_PRUNE,
        try audit_store.encodePrune(&prune_buf, &audit_prune),
    );
    if (with_checks) {
        var check_key: [credential_key.CHECK_KEY_LEN]u8 = undefined;
        var check_value: [credential_key.CHECK_VALUE_LEN]u8 = undefined;
        defer crypto.secureZero(&check_value);
        try credential_key.checkKey(key_id, &check_key);
        try credential_key.encodeCheck(key_id, key, &check_value);
        try db.put(credential_store.NS_CREDENTIALS, &check_key, &check_value);
    }
    var identities = IdentityStore.init(&db);
    try identities.create(testing.allocator, .{
        .id = "user:alice",
        .display_name = display_name,
        .email = "alice@example.com",
        .handle = "alice",
        .identity_type = .user,
        .status = .active,
        .created_at = 1,
        .updated_at = 1,
        .attributes = &.{},
    });
    var groups = GroupStore.init(&db);
    try groups.create(testing.allocator, .{
        .id = "group:staff",
        .name = "staff",
        .description = "Staff",
        .group_type = .group,
        .created_at = 1,
        .updated_at = 1,
        .attributes = &.{},
    });
    var edges = EdgeStore.init(&db);
    try edges.addEdge("user:alice", "member_of", "group:staff", "lead");
    if (with_checks) {
        var ring: credential_crypto.KeyRing = .{};
        defer ring.wipe();
        ring.active_key_id = key_id;
        try ring.add(key_id, key);
        var batch = try db.writeBatch();
        var work: credential_crypto.Work = .{};
        defer work.wipe();
        var scram: [crypto.CREDENTIAL_LEN]u8 = undefined;
        for (&scram, 0..) |*b, i| b.* = @intCast((i * 3 + 1) & 0xff);
        try CredentialStore.putEncryptedIn(&batch, "user:alice", .password, &scram, &ring, &work);
        var totp: [credential_store.TOTP_VALUE_LEN]u8 = undefined;
        for (&totp, 0..) |*b, i| b.* = @intCast((i * 5 + 2) & 0xff);
        try CredentialStore.putEncryptedIn(&batch, "user:alice", .totp, &totp, &ring, &work);
        const phc = "$argon2id$v=19$m=64,t=1,p=1$c2FsdA$aGFzaA";
        try CredentialStore.putEncryptedIn(&batch, "user:alice", .argon2id, phc, &ring, &work);
        try batch.commit();
    }
}

fn buildOldTestDb(
    key_id: u32,
    key: *const [credential_crypto.KEY_BYTES]u8,
    db_path: []const u8,
    display_name: []const u8,
) !void {
    var db = try LmdbBackend.open(db_path, .{
        .map_size = 16 << 20,
        .map_reserve_size = 0,
        .create = true,
        .namespaces = backup_validate.OLD_NAMESPACES,
        .max_readers = 8,
    });
    defer db.close();
    var check_key: [credential_key.CHECK_KEY_LEN]u8 = undefined;
    var check_value: [credential_key.CHECK_VALUE_LEN]u8 = undefined;
    defer crypto.secureZero(&check_value);
    try credential_key.checkKey(key_id, &check_key);
    try credential_key.encodeCheck(key_id, key, &check_value);
    try db.put(credential_store.NS_CREDENTIALS, &check_key, &check_value);
    var identities = IdentityStore.init(&db);
    try identities.create(testing.allocator, .{
        .id = "user:alice",
        .display_name = display_name,
        .email = "alice@example.com",
        .handle = "alice",
        .identity_type = .user,
        .status = .active,
        .created_at = 1,
        .updated_at = 1,
        .attributes = &.{},
    });
}

fn publishTestBackup(root: []const u8, db_path: []const u8, backup_path: []const u8) !void {
    try makePrivateDir(backup_path);
    var data_buf: [512]u8 = undefined;
    const data_path = try concatPath(&data_buf, db_path, TARGET_DATA);
    const bytes = try std.fs.cwd().readFileAlloc(testing.allocator, data_path, 64 << 20);
    defer testing.allocator.free(bytes);
    var backup_data_buf: [512]u8 = undefined;
    const backup_data = try concatPath(&backup_data_buf, backup_path, TARGET_DATA);
    try writeFileMode(backup_data, bytes, 0o600);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
    var manifest_buf: [backup_manifest.MAX_MANIFEST_LEN]u8 = undefined;
    const manifest = backup_manifest.format(&manifest_buf, bytes.len, &digest);
    var backup_manifest_buf: [512]u8 = undefined;
    const manifest_path = try concatPath(&backup_manifest_buf, backup_path, "manifest");
    try writeFileMode(manifest_path, manifest, 0o600);
    _ = root;
}

const TestFixture = struct {
    tmp: testing.TmpDir,
    root_buf: [512]u8 = undefined,
    key_buf: [512]u8 = undefined,
    backup_a_buf: [512]u8 = undefined,
    backup_b_buf: [512]u8 = undefined,
    target_buf: [512]u8 = undefined,
    fresh_buf: [512]u8 = undefined,
    root: []const u8 = "",
    key_path: []const u8 = "",
    backup_a: []const u8 = "",
    backup_b: []const u8 = "",
    target: []const u8 = "",
    fresh: []const u8 = "",
    key_id: u32 = 0x01020304,
    key: [credential_crypto.KEY_BYTES]u8 = undefined,

    fn init(self: *TestFixture) !void {
        self.tmp = testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        self.root = try self.tmp.dir.realpath(".", &self.root_buf);
        self.key_id = 0x01020304;
        self.key = testKey(0x40);
        self.key_path = try concatPath(&self.key_buf, self.root, "key");
        try writeTestKeyFile(self.key_path, self.key_id, &.{self.key_id}, &.{self.key});
        self.backup_a = try concatPath(&self.backup_a_buf, self.root, "backup-a");
        self.backup_b = try concatPath(&self.backup_b_buf, self.root, "backup-b");
        self.target = try concatPath(&self.target_buf, self.root, "target");
        self.fresh = try concatPath(&self.fresh_buf, self.root, "fresh");
        var db_buf: [512]u8 = undefined;
        const db_a = try concatPath(&db_buf, self.root, "db-a");
        try buildTestDb(self.key_id, &self.key, db_a, "Alice A", true);
        try publishTestBackup(self.root, db_a, self.backup_a);
        const db_b = try concatPath(&db_buf, self.root, "db-b");
        try buildTestDb(self.key_id, &self.key, db_b, "Alice B", true);
        try publishTestBackup(self.root, db_b, self.backup_b);
        try buildTestDb(self.key_id, &self.key, self.target, "Old Target", true);
        try chmodPath(self.target, 0o700);
    }

    fn deinit(self: *TestFixture) void {
        self.tmp.cleanup();
    }

    fn options(
        self: *TestFixture,
        target_path: []const u8,
        backup_path: []const u8,
        replace: bool,
        control: ?*TestControl,
    ) Options {
        return .{
            .backup_path = backup_path,
            .target_path = target_path,
            .map_size = 16 << 20,
            .key_file = self.key_path,
            .expected_uid = @intCast(posix.geteuid()),
            .replace = replace,
            .test_control = control,
        };
    }
};

fn readDisplayName(path: []const u8) ![]u8 {
    var db = try LmdbBackend.open(path, .{
        .map_size = 16 << 20,
        .create = false,
        .read_only = true,
        .no_lock = true,
        .namespaces = &backup_validate.NAMESPACES,
        .max_readers = 4,
    });
    defer db.close();
    var txn = try db.readTxn();
    defer txn.abort();
    const view = (try IdentityStore.lookupIn(&txn, "user:alice")) orelse return error.MissingIdentity;
    return try testing.allocator.dupe(u8, view.display_name);
}

fn expectDisplayName(path: []const u8, expected: []const u8) !void {
    const got = try readDisplayName(path);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(expected, got);
}

fn expectDisplayNameFromFile(f: *TestFixture, tag: []const u8, file_path: []const u8, expected: []const u8) !void {
    var dir_buf: [512]u8 = undefined;
    const dir = try std.fmt.bufPrint(&dir_buf, "{s}/inspect-{s}", .{ f.root, tag });
    try makePrivateDir(dir);
    var data_buf: [512]u8 = undefined;
    const dest = try concatPath(&data_buf, dir, TARGET_DATA);
    const bytes = try std.fs.cwd().readFileAlloc(testing.allocator, file_path, 64 << 20);
    defer testing.allocator.free(bytes);
    try writeFileMode(dest, bytes, 0o600);
    try expectDisplayName(dir, expected);
}

fn pathExists(path: []const u8) bool {
    _ = posix.fstatat(posix.AT.FDCWD, path, posix.AT.SYMLINK_NOFOLLOW) catch return false;
    return true;
}

fn existsEntry(dir: []const u8, name: []const u8) !bool {
    var buf: [512]u8 = undefined;
    return pathExists(try concatPath(&buf, dir, name));
}

fn countStagingEntries(dir_path: []const u8) !usize {
    var dir = try std.fs.openDirAbsolute(dir_path, .{ .iterate = true });
    defer dir.close();
    var it = dir.iterate();
    var count: usize = 0;
    while (try it.next()) |entry| {
        if (std.mem.startsWith(u8, entry.name, STAGING_PREFIX)) count += 1;
    }
    return count;
}

const RunningDaemon = struct {
    pid: posix.pid_t,
    client: client_mod.Client,
    reaped: bool = false,

    fn closeClient(self: *RunningDaemon) void {
        if (self.client.fd >= 0) {
            self.client.close();
            self.client.fd = -1;
        }
    }

    fn start(f: *TestFixture, target_path: []const u8, socket_path: []const u8) !RunningDaemon {
        posix.unlink(socket_path) catch {};
        const pid = try posix.fork();
        if (pid == 0) {
            var arena_state = std.heap.ArenaAllocator.init(std.heap.page_allocator);
            defer arena_state.deinit();
            const clients = [_]config_mod.Config.Client{.{
                .name = "restore-test",
                .uid = @intCast(posix.geteuid()),
            }};
            var config = config_mod.Config{};
            config.server.socket = socket_path;
            config.server.workers = 1;
            config.server.crypto_threads = 1;
            config.server.max_connections = 4;
            config.database.path = target_path;
            config.database.map_size = 16 << 20;
            config.credentials.key_file = f.key_path;
            config.backup.directory = null;
            config.argon2.memory_kib = 8;
            config.argon2.iterations = 1;
            config.argon2.parallelism = 1;
            config.scram.iterations = 4096;
            config.clients = &clients;
            var early_ep: ?born.EvPort = null;
            daemon_mod.run(std.heap.page_allocator, arena_state.allocator(), .{ .config = config }, &early_ep) catch |err| {
                std.debug.print("restore test daemon failed: {s}\n", .{@errorName(err)});
                posix.exit(1);
            };
            posix.exit(0);
        }
        var client: ?client_mod.Client = null;
        var reaped = false;
        const ready_deadline = std.time.milliTimestamp() + 30_000;
        while (std.time.milliTimestamp() < ready_deadline) {
            const w = posix.waitpid(pid, posix.W.NOHANG);
            if (w.pid == pid) {
                reaped = true;
                break;
            }
            if (client_mod.Client.connect(testing.allocator, socket_path)) |c| {
                client = c;
                break;
            } else |_| {}
            std.Thread.yield() catch {};
        }
        if (client) |c| {
            return .{ .pid = pid, .client = c, .reaped = false };
        }
        // Never signal or wait again a PID already reaped above.
        if (reaped) return error.DaemonNotReady;
        posix.kill(pid, posix.SIG.KILL) catch {};
        _ = posix.waitpid(pid, 0);
        return error.DaemonNotReady;
    }

    fn readDisplay(self: *RunningDaemon) ![]u8 {
        const identity = (try self.client.getIdentity("user:alice")) orelse return error.MissingIdentity;
        defer identity.deinit(testing.allocator);
        return try testing.allocator.dupe(u8, identity.display_name);
    }

    fn expectDisplay(self: *RunningDaemon, expected: []const u8) !void {
        const got = try self.readDisplay();
        defer testing.allocator.free(got);
        try testing.expectEqualStrings(expected, got);
    }

    fn stop(self: *RunningDaemon) !void {
        self.closeClient();
        if (self.reaped) return;
        posix.kill(self.pid, posix.SIG.TERM) catch {};
        const waited = posix.waitpid(self.pid, 0);
        if (waited.pid == self.pid) self.reaped = true;
        if (posix.W.IFSIGNALED(waited.status) or
            !posix.W.IFEXITED(waited.status) or
            posix.W.EXITSTATUS(waited.status) != 0)
        {
            return error.DaemonExitFailed;
        }
    }

    fn abort(self: *RunningDaemon) void {
        self.closeClient();
        if (self.reaped) return;
        posix.kill(self.pid, posix.SIG.KILL) catch {};
        const w = posix.waitpid(self.pid, 0);
        if (w.pid == self.pid) self.reaped = true;
    }
};

fn startDaemonExpectFailure(f: *TestFixture, target_path: []const u8, socket_path: []const u8, out_buf: []u8) ![]const u8 {
    const pipe_fds = try posix.pipe();
    const pid = try posix.fork();
    if (pid == 0) {
        posix.close(pipe_fds[0]);
        posix.dup2(pipe_fds[1], posix.STDERR_FILENO) catch posix.exit(99);
        posix.close(pipe_fds[1]);
        var arena_state = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena_state.deinit();
        const clients = [_]config_mod.Config.Client{.{
            .name = "restore-test",
            .uid = @intCast(posix.geteuid()),
        }};
        var config = config_mod.Config{};
        config.server.socket = socket_path;
        config.server.workers = 1;
        config.server.crypto_threads = 1;
        config.server.max_connections = 4;
        config.database.path = target_path;
        config.database.map_size = 16 << 20;
        config.credentials.key_file = f.key_path;
        config.backup.directory = null;
        config.argon2.memory_kib = 8;
        config.argon2.iterations = 1;
        config.argon2.parallelism = 1;
        config.scram.iterations = 4096;
        config.clients = &clients;
        var early_ep: ?born.EvPort = null;
        daemon_mod.run(std.heap.page_allocator, arena_state.allocator(), .{ .config = config }, &early_ep) catch {
            posix.exit(1);
        };
        posix.exit(0);
    }
    posix.close(pipe_fds[1]);
    const waited = waitChildExit(pid, 500) orelse {
        posix.kill(pid, posix.SIG.KILL) catch {};
        _ = posix.waitpid(pid, 0);
        posix.close(pipe_fds[0]);
        return error.DaemonUnexpectedStart;
    };
    var len: usize = 0;
    while (len < out_buf.len) {
        const n = posix.read(pipe_fds[0], out_buf[len..]) catch 0;
        if (n == 0) break;
        len += n;
    }
    posix.close(pipe_fds[0]);
    if (!posix.W.IFEXITED(waited.status) or posix.W.EXITSTATUS(waited.status) == 0) {
        return error.DaemonUnexpectedStart;
    }
    return out_buf[0..len];
}

fn waitChildExit(pid: posix.pid_t, max_tries: usize) ?posix.WaitPidResult {
    var tries: usize = 0;
    while (tries < max_tries) : (tries += 1) {
        const waited = posix.waitpid(pid, posix.W.NOHANG);
        if (waited.pid != 0) return waited;
        std.Thread.sleep(10 * std.time.ns_per_ms);
    }
    return null;
}

const StageSignal = struct {
    stage: Stage,
    signal: u8,
};

fn signalStageHook(ctx: ?*anyopaque, stage: Stage) void {
    const action: *StageSignal = @ptrCast(@alignCast(ctx.?));
    if (action.stage != stage) return;
    posix.kill(std.c.getpid(), action.signal) catch {};
}

fn killRestoreAtStage(
    f: *TestFixture,
    target_path: []const u8,
    backup_path: []const u8,
    replace: bool,
    stage: Stage,
) !u32 {
    const pid = try posix.fork();
    if (pid == 0) {
        var control: TestControl = .{};
        control.reset();
        var action = StageSignal{ .stage = stage, .signal = posix.SIG.KILL };
        control.hook = signalStageHook;
        control.hook_ctx = &action;
        switch (run(f.options(target_path, backup_path, replace, &control))) {
            .ok => posix.exit(0),
            .failed => posix.exit(1),
        }
    }
    const waited = posix.waitpid(pid, 0);
    return waited.status;
}

const HoldTarget = enum { guard_shared, guard_exclusive, lmdb_shared };

const LockHolder = struct {
    pid: posix.pid_t,
    release_fd: posix.fd_t,

    fn release(self: *LockHolder) void {
        if (self.release_fd >= 0) {
            posix.close(self.release_fd);
            self.release_fd = -1;
        }
        _ = posix.waitpid(self.pid, 0);
    }
};

fn holdLock(target_path: []const u8, which: HoldTarget) !LockHolder {
    const ready = try posix.pipe();
    const done = try posix.pipe();
    const pid = try posix.fork();
    if (pid == 0) {
        posix.close(ready[0]);
        posix.close(done[1]);
        const uid: u32 = @intCast(posix.geteuid());
        switch (which) {
            .guard_shared, .guard_exclusive => {
                var guard_buf: [512]u8 = undefined;
                const guard_path = std.fmt.bufPrint(&guard_buf, "{s}/{s}", .{
                    trimTrailingSlashes(target_path),
                    restore_guard.NAME,
                }) catch posix.exit(70);
                var diag: restore_guard.Diagnostic = .{};
                var guard = restore_guard.Guard.openAt(posix.AT.FDCWD, guard_path, uid, &diag) catch posix.exit(71);
                defer guard.close();
                guard.lock(
                    if (which == .guard_shared) .shared else .exclusive,
                    &diag,
                ) catch posix.exit(72);
                _ = posix.write(ready[1], "R") catch posix.exit(73);
                var byte: [1]u8 = undefined;
                _ = posix.read(done[0], &byte) catch 0;
                posix.exit(0);
            },
            .lmdb_shared => {
                var lock_buf: [512]u8 = undefined;
                const lock_path = std.fmt.bufPrint(&lock_buf, "{s}/{s}", .{
                    trimTrailingSlashes(target_path),
                    TARGET_LOCK,
                }) catch posix.exit(70);
                const flags: posix.O = .{ .ACCMODE = .RDWR, .NOFOLLOW = true, .CLOEXEC = true };
                const fd = posix.open(lock_path, flags, 0) catch posix.exit(71);
                defer posix.close(fd);
                var fl = std.c.Flock{
                    .start = 0,
                    .len = 0,
                    .pid = 0,
                    .type = std.c.F.RDLCK,
                    .whence = 0,
                    .sysid = 0,
                };
                _ = posix.fcntl(fd, std.c.F.SETLK, @intFromPtr(&fl)) catch posix.exit(72);
                _ = posix.write(ready[1], "R") catch posix.exit(73);
                var byte: [1]u8 = undefined;
                _ = posix.read(done[0], &byte) catch 0;
                posix.exit(0);
            },
        }
    }
    posix.close(ready[1]);
    posix.close(done[0]);
    var byte: [1]u8 = undefined;
    const n = posix.read(ready[0], &byte) catch 0;
    posix.close(ready[0]);
    if (n != 1) {
        posix.close(done[1]);
        posix.kill(pid, posix.SIG.KILL) catch {};
        _ = posix.waitpid(pid, 0);
        return error.LockHolderFailed;
    }
    return .{ .pid = pid, .release_fd = done[1] };
}

fn childGuardLockBlocked(target_path: []const u8) bool {
    const pid = posix.fork() catch return false;
    if (pid == 0) {
        const uid: u32 = @intCast(posix.geteuid());
        var guard_buf: [512]u8 = undefined;
        const guard_path = std.fmt.bufPrint(&guard_buf, "{s}/{s}", .{
            trimTrailingSlashes(target_path),
            restore_guard.NAME,
        }) catch posix.exit(2);
        var diag: restore_guard.Diagnostic = .{};
        var guard = restore_guard.Guard.openAt(posix.AT.FDCWD, guard_path, uid, &diag) catch posix.exit(2);
        defer guard.close();
        guard.lock(.exclusive, &diag) catch |err| {
            if (err == error.Locked) posix.exit(0);
            posix.exit(2);
        };
        posix.exit(1);
    }
    const waited = posix.waitpid(pid, 0);
    return posix.W.IFEXITED(waited.status) and posix.W.EXITSTATUS(waited.status) == 0;
}

fn childLmdbLockBlocked(target_path: []const u8) bool {
    const pid = posix.fork() catch return false;
    if (pid == 0) {
        var lock_buf: [512]u8 = undefined;
        const lock_path = std.fmt.bufPrint(&lock_buf, "{s}/{s}", .{
            trimTrailingSlashes(target_path),
            TARGET_LOCK,
        }) catch posix.exit(2);
        const flags: posix.O = .{ .ACCMODE = .RDWR, .NOFOLLOW = true, .CLOEXEC = true };
        const fd = posix.open(lock_path, flags, 0) catch posix.exit(2);
        defer posix.close(fd);
        var fl = std.c.Flock{
            .start = 0,
            .len = 0,
            .pid = 0,
            .type = std.c.F.WRLCK,
            .whence = 0,
            .sysid = 0,
        };
        _ = posix.fcntl(fd, std.c.F.SETLK, @intFromPtr(&fl)) catch |err| {
            if (err == error.Locked) posix.exit(0);
            posix.exit(2);
        };
        posix.exit(1);
    }
    const waited = posix.waitpid(pid, 0);
    return posix.W.IFEXITED(waited.status) and posix.W.EXITSTATUS(waited.status) == 0;
}

test "restore replaces a fresh target after full staged validation" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    const outcome = run(f.options(f.fresh, f.backup_a, false, null));
    switch (outcome) {
        .ok => |ok| {
            try testing.expectEqual(backup_validate.Status.verified, ok.check.status);
            try testing.expectEqual(@as(u64, 1), ok.check.namespace_counts[0]);
            try testing.expectEqual(@as(u64, 3), ok.check.credential_count);
            try testing.expectEqual(@as(usize, 0), ok.preserved_len);
        },
        .failed => |failed| {
            std.debug.print("unexpected restore failure {s}: {s}\n", .{ failed.failure.name(), failed.failure.detail() });
            return error.ExpectedSuccess;
        },
    }
    try expectDisplayName(f.fresh, "Alice A");
}

test "restore refuses an existing target without replace" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    switch (run(f.options(f.target, f.backup_a, false, null))) {
        .ok => return error.ExpectedFailure,
        .failed => |failed| {
            try testing.expectEqualStrings("TargetExists", failed.failure.name());
            try testing.expect(!failed.target_changed);
        },
    }
    try expectDisplayName(f.target, "Old Target");
}

test "restore with replace preserves old data and switches to backup data" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var old_data_buf: [512]u8 = undefined;
    const old_data = try concatPath(&old_data_buf, f.target, TARGET_DATA);
    const old_stat = try posix.fstatat(posix.AT.FDCWD, old_data, posix.AT.SYMLINK_NOFOLLOW);
    var preserved_name_buf: [MAX_PRESERVED_NAME]u8 = undefined;
    var preserved_name_len: usize = 0;
    switch (run(f.options(f.target, f.backup_a, true, null))) {
        .ok => |ok| {
            try testing.expect(ok.preserved_len > 0);
            preserved_name_len = ok.preserved_len;
            @memcpy(preserved_name_buf[0..ok.preserved_len], ok.preservedName());
        },
        .failed => |failed| {
            std.debug.print("unexpected restore failure {s}: {s}\n", .{ failed.failure.name(), failed.failure.detail() });
            return error.ExpectedSuccess;
        },
    }
    try expectDisplayName(f.target, "Alice A");
    var preserved_buf: [512]u8 = undefined;
    const preserved = try concatPath(&preserved_buf, f.target, preserved_name_buf[0..preserved_name_len]);
    const preserved_stat = try posix.fstatat(posix.AT.FDCWD, preserved, posix.AT.SYMLINK_NOFOLLOW);
    try testing.expectEqual(old_stat.dev, preserved_stat.dev);
    try testing.expectEqual(old_stat.ino, preserved_stat.ino);
    try testing.expectEqual(old_stat.size, preserved_stat.size);
    try testing.expectEqual(@as(u32, 1), @as(u32, @intCast(preserved_stat.nlink)));
    try expectDisplayNameFromFile(&f, "old", preserved, "Old Target");
    try testing.expect(!pathExists(try concatPath(&old_data_buf, f.target, TARGET_LOCK)));
}

test "restore replace preserves the old inode and works twice before a daemon starts" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var control: TestControl = .{};
    control.reset();
    control.fixed_time = 1798000000;
    defer control.reset();
    var first_name_buf: [MAX_PRESERVED_NAME]u8 = undefined;
    var first_name_len: usize = 0;
    switch (run(f.options(f.target, f.backup_a, true, &control))) {
        .ok => |ok| {
            try testing.expect(ok.preserved_len > 0);
            first_name_len = ok.preserved_len;
            @memcpy(first_name_buf[0..ok.preserved_len], ok.preservedName());
        },
        .failed => |failed| {
            std.debug.print("first restore failed {s}: {s}\n", .{ failed.failure.name(), failed.failure.detail() });
            return error.ExpectedSuccess;
        },
    }
    try expectDisplayName(f.target, "Alice A");
    var preserved_buf: [512]u8 = undefined;
    const first_preserved = try concatPath(&preserved_buf, f.target, first_name_buf[0..first_name_len]);
    try testing.expect(pathExists(first_preserved));
    try expectDisplayNameFromFile(&f, "first", first_preserved, "Old Target");
    try testing.expect(!pathExists(try concatPath(&preserved_buf, f.target, TARGET_LOCK)));

    var second_name_buf: [MAX_PRESERVED_NAME]u8 = undefined;
    var second_name_len: usize = 0;
    control.reset();
    control.fixed_time = 1798000000;
    switch (run(f.options(f.target, f.backup_b, true, &control))) {
        .ok => |ok| {
            try testing.expect(ok.preserved_len > 0);
            second_name_len = ok.preserved_len;
            @memcpy(second_name_buf[0..ok.preserved_len], ok.preservedName());
        },
        .failed => |failed| {
            std.debug.print("second restore failed {s}: {s}\n", .{ failed.failure.name(), failed.failure.detail() });
            return error.ExpectedSuccess;
        },
    }
    try expectDisplayName(f.target, "Alice B");
    try testing.expect(!std.mem.eql(u8, first_name_buf[0..first_name_len], second_name_buf[0..second_name_len]));
    var second_preserved_buf: [512]u8 = undefined;
    const second_preserved = try concatPath(&second_preserved_buf, f.target, second_name_buf[0..second_name_len]);
    try testing.expect(pathExists(second_preserved));
    try expectDisplayNameFromFile(&f, "second", second_preserved, "Alice A");
}

const LockProbeState = struct {
    target_path: []const u8,
    checks: [4]bool = .{ false, false, false, false },
};

fn lockProbeHook(ctx: ?*anyopaque, stage: Stage) void {
    const state: *LockProbeState = @ptrCast(@alignCast(ctx.?));
    if (stage == .before_rename) {
        state.checks[0] = childGuardLockBlocked(state.target_path);
        state.checks[1] = childLmdbLockBlocked(state.target_path);
    } else if (stage == .before_lock_removal) {
        state.checks[2] = childGuardLockBlocked(state.target_path);
        state.checks[3] = childLmdbLockBlocked(state.target_path);
    }
}

test "restore holds guard and target lock right before rename and lock removal" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var control: TestControl = .{};
    control.reset();
    var probes = LockProbeState{ .target_path = f.target };
    control.hook = lockProbeHook;
    control.hook_ctx = &probes;
    switch (run(f.options(f.target, f.backup_a, true, &control))) {
        .ok => {},
        .failed => |failed| {
            std.debug.print("restore failed {s}: {s}\n", .{ failed.failure.name(), failed.failure.detail() });
            return error.ExpectedSuccess;
        },
    }
    for (probes.checks) |blocked| try testing.expect(blocked);
}

test "restore fails DatabaseInUse while a daemon holds the guard" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var holder = try holdLock(f.target, .guard_shared);
    defer holder.release();
    switch (run(f.options(f.target, f.backup_a, true, null))) {
        .ok => return error.ExpectedFailure,
        .failed => |failed| {
            try testing.expectEqualStrings("DatabaseInUse", failed.failure.name());
            try testing.expect(!failed.target_changed);
        },
    }
    try expectDisplayName(f.target, "Old Target");
}

test "restore fails RestoreInProgress while another restore holds the guard" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var holder = try holdLock(f.target, .guard_exclusive);
    defer holder.release();
    switch (run(f.options(f.target, f.backup_a, true, null))) {
        .ok => return error.ExpectedFailure,
        .failed => |failed| {
            try testing.expectEqualStrings("RestoreInProgress", failed.failure.name());
            try testing.expect(!failed.target_changed);
        },
    }
    try expectDisplayName(f.target, "Old Target");
}

test "restore refuses a target lock held by another LMDB process" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var holder = try holdLock(f.target, .lmdb_shared);
    defer holder.release();
    switch (run(f.options(f.target, f.backup_a, true, null))) {
        .ok => return error.ExpectedFailure,
        .failed => |failed| {
            try testing.expectEqualStrings("DatabaseInUse", failed.failure.name());
            try testing.expect(std.mem.indexOf(u8, failed.failure.detail(), "lock.mdb") != null);
        },
    }
    try expectDisplayName(f.target, "Old Target");
}

test "restore fails DatabaseInUse while a daemon runs on the target" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var sock_buf: [512]u8 = undefined;
    const sock = try concatPath(&sock_buf, f.root, "s.sock");
    var daemon = try RunningDaemon.start(&f, f.target, sock);
    defer daemon.stop() catch {};
    try daemon.expectDisplay("Old Target");
    switch (run(f.options(f.target, f.backup_a, true, null))) {
        .ok => return error.ExpectedFailure,
        .failed => |failed| {
            try testing.expectEqualStrings("DatabaseInUse", failed.failure.name());
            try testing.expect(!failed.target_changed);
        },
    }
    try daemon.expectDisplay("Old Target");
}

var validation_child_pid_path: ?[]const u8 = null;

fn holdValidationChildHook() void {
    if (validation_child_pid_path) |path| {
        var text_buf: [32]u8 = undefined;
        const text = std.fmt.bufPrint(&text_buf, "{d}\n", .{std.c.getpid()}) catch return;
        const fd = posix.open(path, .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .TRUNC = true,
            .CLOEXEC = true,
        }, 0o600) catch return;
        _ = posix.write(fd, text) catch {};
        posix.close(fd);
    }
    while (true) std.Thread.sleep(60 * std.time.ns_per_s);
}

fn processAlive(pid: posix.pid_t) bool {
    posix.kill(pid, 0) catch |err| return err != error.ProcessNotFound;
    return true;
}

fn waitForPidFile(path: []const u8, max_tries: usize) ?posix.pid_t {
    var tries: usize = 0;
    while (tries < max_tries) : (tries += 1) {
        if (posix.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0)) |fd| {
            defer posix.close(fd);
            var buf: [32]u8 = undefined;
            const n = posix.read(fd, &buf) catch 0;
            if (n > 0) {
                if (std.fmt.parseInt(posix.pid_t, std.mem.trim(u8, buf[0..n], " \r\n\t"), 10)) |pid| {
                    return pid;
                } else |_| {}
            }
        } else |_| {}
        std.Thread.sleep(10 * std.time.ns_per_ms);
    }
    return null;
}

test "signal during validation stops restore promptly and reaps the validation child" {
    const signals = [_]u8{ posix.SIG.INT, posix.SIG.TERM };
    for (signals) |sig| {
        for ([_]bool{ false, true }) |to_group| {
            var f: TestFixture = undefined;
            try f.init();
            defer f.deinit();
            var path_buf: [512]u8 = undefined;
            const pid_path = try concatPath(&path_buf, f.root, "validation-child.pid");
            validation_child_pid_path = pid_path;
            defer validation_child_pid_path = null;
            var control: TestControl = .{};
            control.reset();
            control.validation_child_hook = &holdValidationChildHook;
            const pid = try posix.fork();
            if (pid == 0) {
                posix.setpgid(0, 0) catch {};
                switch (run(f.options(f.target, f.backup_a, true, &control))) {
                    .ok => posix.exit(2),
                    .failed => |failed| {
                        const ok = std.mem.eql(u8, failed.failure.name(), "RestoreInterrupted") and
                            !failed.target_changed;
                        posix.exit(if (ok) 1 else 2);
                    },
                }
            }
            var reaped = false;
            var child_pid: ?posix.pid_t = null;
            defer {
                if (!reaped) {
                    posix.kill(-pid, posix.SIG.KILL) catch {};
                    posix.kill(pid, posix.SIG.KILL) catch {};
                    _ = posix.waitpid(pid, 0);
                }
                if (child_pid) |cp| {
                    if (processAlive(cp)) posix.kill(cp, posix.SIG.KILL) catch {};
                }
            }
            child_pid = waitForPidFile(pid_path, 500) orelse return error.ValidationChildNotHeld;
            const start_ns = try monotonicNs();
            if (to_group) {
                posix.kill(-pid, sig) catch return error.SignalFailed;
            } else {
                posix.kill(pid, sig) catch return error.SignalFailed;
            }
            const waited = waitChildExit(pid, 500) orelse return error.RestoreDidNotStopAfterSignal;
            reaped = true;
            const elapsed_ms = ((try monotonicNs()) - start_ns) / std.time.ns_per_ms;
            try testing.expect(elapsed_ms < 5_000);
            try testing.expect(posix.W.IFEXITED(waited.status));
            try testing.expectEqual(@as(u8, 1), posix.W.EXITSTATUS(waited.status));
            try testing.expect(!processAlive(child_pid.?));
            try expectDisplayName(f.target, "Old Target");
            try testing.expectEqual(@as(usize, 0), try countStagingEntries(f.target));
            try testing.expectEqual(@as(usize, 0), try countPreservedEntries(f.target));
        }
    }
}

test "signal before rename stops restore cleanly with the old database active" {
    const signals = [_]u8{ posix.SIG.INT, posix.SIG.TERM };
    for (signals) |sig| {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var control: TestControl = .{};
        control.reset();
        var action = StageSignal{ .stage = .before_rename, .signal = sig };
        control.hook = signalStageHook;
        control.hook_ctx = &action;
        switch (run(f.options(f.target, f.backup_a, true, &control))) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| {
                try testing.expectEqualStrings("RestoreInterrupted", failed.failure.name());
                try testing.expect(!failed.target_changed);
            },
        }
        try expectDisplayName(f.target, "Old Target");
        try testing.expectEqual(@as(usize, 0), try countStagingEntries(f.target));
        try testing.expectEqual(@as(usize, 0), try countPreservedEntries(f.target));
    }
}

test "signal after rename still finishes lock removal and staging cleanup" {
    const signals = [_]u8{ posix.SIG.INT, posix.SIG.TERM };
    for (signals) |sig| {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var control: TestControl = .{};
        control.reset();
        var action = StageSignal{ .stage = .after_rename, .signal = sig };
        control.hook = signalStageHook;
        control.hook_ctx = &action;
        switch (run(f.options(f.target, f.backup_a, true, &control))) {
            .ok => |ok| try testing.expect(ok.preserved_len > 0),
            .failed => |failed| {
                std.debug.print("restore failed {s}: {s}\n", .{ failed.failure.name(), failed.failure.detail() });
                return error.ExpectedSuccess;
            },
        }
        try expectDisplayName(f.target, "Alice A");
        try testing.expect(!try existsEntry(f.target, TARGET_LOCK));
        try testing.expectEqual(@as(usize, 0), try countStagingEntries(f.target));
        try testing.expectEqual(@as(usize, 1), try countPreservedEntries(f.target));
    }
}

fn countPreservedEntries(dir_path: []const u8) !usize {
    var dir = try std.fs.openDirAbsolute(dir_path, .{ .iterate = true });
    defer dir.close();
    var it = dir.iterate();
    var count: usize = 0;
    while (try it.next()) |entry| {
        if (std.mem.startsWith(u8, entry.name, "data.mdb.replaced-")) count += 1;
    }
    return count;
}

fn countSidecarFiles(dir_path: []const u8) !usize {
    var dir = try std.fs.openDirAbsolute(dir_path, .{ .iterate = true });
    defer dir.close();
    var it = dir.iterate();
    var count: usize = 0;
    while (try it.next()) |entry| {
        if (restore_trace.isSidecarName(entry.name) or restore_trace.isTempSidecarName(entry.name)) count += 1;
    }
    return count;
}

test "sidecar write sync publish and data rename failures before rename remove all sidecars" {
    // fail_sidecar_write (ENOSPC)
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var control: TestControl = .{};
        control.reset();
        control.fail_sidecar_write = error.NoSpaceLeft;
        switch (run(f.options(f.target, f.backup_a, true, &control))) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| {
                try testing.expectEqualStrings("RestoreSidecarWriteFailed", failed.failure.name());
                try testing.expect(!failed.target_changed);
            },
        }
        try testing.expectEqual(@as(usize, 0), try countSidecarFiles(f.target));
        try expectDisplayName(f.target, "Old Target");
    }
    // sidecar file fsync failure
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var control: TestControl = .{};
        control.reset();
        control.fail_sync_kind = .sidecar_file;
        switch (run(f.options(f.target, f.backup_a, true, &control))) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| {
                try testing.expectEqualStrings("RestoreSidecarWriteFailed", failed.failure.name());
                try testing.expect(!failed.target_changed);
            },
        }
        try testing.expectEqual(@as(usize, 0), try countSidecarFiles(f.target));
        try expectDisplayName(f.target, "Old Target");
    }
    // sidecar directory fsync failure after publish rename
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var control: TestControl = .{};
        control.reset();
        control.fail_sync_kind = .sidecar_dir;
        switch (run(f.options(f.target, f.backup_a, true, &control))) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| {
                try testing.expectEqualStrings("RestoreSidecarPublishFailed", failed.failure.name());
                try testing.expect(!failed.target_changed);
            },
        }
        try testing.expectEqual(@as(usize, 0), try countSidecarFiles(f.target));
        try expectDisplayName(f.target, "Old Target");
    }
    // data.mdb rename failure after sidecar published
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var control: TestControl = .{};
        control.reset();
        control.fail_rename = error.AccessDenied;
        switch (run(f.options(f.target, f.backup_a, true, &control))) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| {
                try testing.expectEqualStrings("RenameFailed", failed.failure.name());
                try testing.expect(!failed.target_changed);
            },
        }
        try testing.expectEqual(@as(usize, 0), try countSidecarFiles(f.target));
        try testing.expectEqual(@as(usize, 0), try countStagingEntries(f.target));
        try expectDisplayName(f.target, "Old Target");
    }
    // pre-sidecar failure (preserved link ENOSPC) never touches sidecars
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var control: TestControl = .{};
        control.reset();
        control.fail_link = error.NoSpaceLeft;
        switch (run(f.options(f.target, f.backup_a, true, &control))) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| {
                try testing.expectEqualStrings("PreservedLinkFailed", failed.failure.name());
                try testing.expect(!failed.target_changed);
            },
        }
        try testing.expectEqual(@as(usize, 0), try countSidecarFiles(f.target));
        try expectDisplayName(f.target, "Old Target");
    }
}

test "SIGINT and SIGTERM after sidecar publish before rename clean sidecar and keep old database" {
    for ([_]u8{ posix.SIG.INT, posix.SIG.TERM }) |sig| {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var control: TestControl = .{};
        control.reset();
        var action = StageSignal{ .stage = .after_sidecar_publish, .signal = sig };
        control.hook = signalStageHook;
        control.hook_ctx = &action;
        switch (run(f.options(f.target, f.backup_a, true, &control))) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| {
                try testing.expectEqualStrings("RestoreInterrupted", failed.failure.name());
                try testing.expect(!failed.target_changed);
            },
        }
        try testing.expectEqual(@as(usize, 0), try countSidecarFiles(f.target));
        try testing.expectEqual(@as(usize, 0), try countStagingEntries(f.target));
        try expectDisplayName(f.target, "Old Target");
    }
}

test "post-rename failure keeps sidecar and next daemon start consumes restore record once" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var control: TestControl = .{};
    control.reset();
    control.fail_sync_kind = .rename_dir;
    switch (run(f.options(f.target, f.backup_a, true, &control))) {
        .ok => return error.ExpectedFailure,
        .failed => |failed| {
            try testing.expectEqualStrings("RenameDirSyncFailed", failed.failure.name());
            try testing.expect(failed.target_changed);
        },
    }
    try testing.expect(try existsEntry(f.target, "restore.trace"));
    try testing.expectEqual(@as(usize, 2), try countSidecarFiles(f.target));

    var side_buf: [512]u8 = undefined;
    const side_path = try concatPath(&side_buf, f.target, "restore.trace");
    const side_bytes = try std.fs.cwd().readFileAlloc(testing.allocator, side_path, restore_trace.MAX_TRACE_BYTES);
    defer testing.allocator.free(side_bytes);
    const trace = try restore_trace.decodeTrace(side_bytes);

    var sock_buf: [512]u8 = undefined;
    const sock = try concatPath(&sock_buf, f.root, "s.sock");
    var daemon = try RunningDaemon.start(&f, f.target, sock);
    var stopped = false;
    defer if (!stopped) daemon.abort();
    try daemon.expectDisplay("Alice A");
    try daemon.stop();
    stopped = true;

    try testing.expectEqual(@as(usize, 0), try countSidecarFiles(f.target));
    var db = try LmdbBackend.open(f.target, .{
        .map_size = 16 << 20,
        .create = false,
        .read_only = true,
        .no_lock = true,
        .namespaces = &backup_validate.NAMESPACES,
        .max_readers = 4,
    });
    defer db.close();
    var txn = try db.readTxn();
    defer txn.abort();
    const state = try audit_store.AuditStore(LmdbBackend).loadStateIn(&txn);
    try testing.expectEqual(trace.restore_id, state.?.consumed_restore_id.?);
    var count_restore: usize = 0;
    var it = try txn.iterator(audit_store.NS_AUDIT, &[_]u8{audit_store.RECORD_PREFIX});
    defer it.deinit();
    while (try it.next()) |entry| {
        const d = try audit_store.decodeRecord(entry.value);
        if (d.op == .restore) count_restore += 1;
    }
    try testing.expectEqual(@as(usize, 1), count_restore);
}

test "sidecar symlink directory and unwritable target sidecar create fail closed before rename" {
    // Symlink restore.trace pointing at data.mdb: refused and never followed/replaced.
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var dpath_buf: [512]u8 = undefined;
        const dpath = try concatPath(&dpath_buf, f.target, TARGET_DATA);
        var spath_buf: [512]u8 = undefined;
        const spath = try concatPath(&spath_buf, f.target, "restore.trace");
        try posix.symlink(dpath, spath);
        switch (run(f.options(f.target, f.backup_a, true, null))) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| {
                try testing.expectEqualStrings("RestoreSidecarSymlink", failed.failure.name());
                try testing.expect(!failed.target_changed);
                try testing.expect(std.mem.indexOf(u8, failed.failure.detail(), "is a symlink") != null);
            },
        }
        const lst = try posix.fstatat(posix.AT.FDCWD, spath, posix.AT.SYMLINK_NOFOLLOW);
        try testing.expectEqual(posix.S.IFLNK, @as(u32, @intCast(lst.mode)) & posix.S.IFMT);
        try testing.expectEqual(@as(usize, 0), try countStagingEntries(f.target));
        try expectDisplayName(f.target, "Old Target");
    }
    // Directory named restore.trace: refused before data rename.
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var spath_buf: [512]u8 = undefined;
        const spath = try concatPath(&spath_buf, f.target, "restore.trace");
        try posix.mkdir(spath, 0o700);
        switch (run(f.options(f.target, f.backup_a, true, null))) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| {
                try testing.expectEqualStrings("RestoreSidecarIsDirectory", failed.failure.name());
                try testing.expect(std.mem.indexOf(u8, failed.failure.detail(), "is a directory") != null);
            },
        }
        try expectDisplayName(f.target, "Old Target");
        try posix.rmdir(spath);
    }
    // Target directory becomes non-writable right before sidecar temp creation.
    if (posix.geteuid() != 0) {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var control: TestControl = .{};
        control.reset();
        var ro_ctx: ReadonlyDirHookCtx = .{ .path = f.target };
        control.hook = ReadonlyDirHookCtx.hookFn;
        control.hook_ctx = &ro_ctx;
        const outcome = run(f.options(f.target, f.backup_a, true, &control));
        // Restore permissions before any cleanup or assertions.
        try posix.fchmodat(posix.AT.FDCWD, f.target, 0o700, 0);
        switch (outcome) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| {
                try testing.expectEqualStrings("RestoreSidecarWriteFailed", failed.failure.name());
                try testing.expect(std.mem.indexOf(u8, failed.failure.detail(), "permission denied") != null);
            },
        }
        try testing.expectEqual(@as(usize, 0), try countSidecarFiles(f.target));
        try expectDisplayName(f.target, "Old Target");
    }
}

const ReadonlyDirHookCtx = struct {
    path: []const u8,
    fn hookFn(ctx: ?*anyopaque, stage: Stage) void {
        const self: *ReadonlyDirHookCtx = @ptrCast(@alignCast(ctx.?));
        if (stage == .before_sidecar_write) {
            posix.fchmodat(posix.AT.FDCWD, self.path, 0o500, 0) catch {};
        }
    }
};

test "SIGKILL of idctl restore after sidecar durable before rename discarded by real daemon startup" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    const status = try killRestoreAtStage(&f, f.target, f.backup_a, true, .after_sidecar_publish);
    try testing.expect(posix.W.IFSIGNALED(status));
    try testing.expectEqual(@as(u32, @intCast(posix.SIG.KILL)), @as(u32, @intCast(posix.W.TERMSIG(status))));
    try testing.expect(try existsEntry(f.target, "restore.trace"));
    try testing.expect(try existsEntry(f.target, "data.mdb"));

    var sock_buf: [512]u8 = undefined;
    const sock = try concatPath(&sock_buf, f.root, "s.sock");
    var daemon = try RunningDaemon.start(&f, f.target, sock);
    var stopped = false;
    defer if (!stopped) daemon.abort();
    // Old database data is still active (not restored backup data).
    try daemon.expectDisplay("Old Target");
    try daemon.stop();
    stopped = true;
    try testing.expectEqual(@as(usize, 0), try countSidecarFiles(f.target));

    var db = try LmdbBackend.open(f.target, .{
        .map_size = 16 << 20,
        .create = false,
        .read_only = true,
        .no_lock = true,
        .namespaces = &backup_validate.NAMESPACES,
        .max_readers = 4,
    });
    defer db.close();
    var txn = try db.readTxn();
    defer txn.abort();
    const state = try audit_store.AuditStore(LmdbBackend).loadStateIn(&txn);
    try testing.expect(state.?.consumed_restore_id == null);
}

test "crash before preserved link leaves old data and staging for the next restore" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    const status = try killRestoreAtStage(&f, f.target, f.backup_a, true, .before_preserved_link);
    try testing.expect(posix.W.IFSIGNALED(status));
    try testing.expectEqual(@as(u8, posix.SIG.KILL), posix.W.TERMSIG(status));
    try testing.expect((try countStagingEntries(f.target)) > 0);
    try testing.expectEqual(@as(usize, 0), try countPreservedEntries(f.target));
    var sock_buf: [512]u8 = undefined;
    const sock = try concatPath(&sock_buf, f.root, "s.sock");
    var daemon = try RunningDaemon.start(&f, f.target, sock);
    try daemon.expectDisplay("Old Target");
    try daemon.stop();

    switch (run(f.options(f.target, f.backup_b, true, null))) {
        .ok => {},
        .failed => |failed| {
            std.debug.print("next restore failed {s}: {s}\n", .{ failed.failure.name(), failed.failure.detail() });
            return error.ExpectedSuccess;
        },
    }
    try expectDisplayName(f.target, "Alice B");
    try testing.expectEqual(@as(usize, 0), try countStagingEntries(f.target));
}

test "crash after preserved link keeps old data and preserved file" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    const status = try killRestoreAtStage(&f, f.target, f.backup_a, true, .after_preserved_link);
    try testing.expect(posix.W.IFSIGNALED(status));
    try expectDisplayName(f.target, "Old Target");
    try testing.expectEqual(@as(usize, 1), try countPreservedEntries(f.target));
    try testing.expect((try countStagingEntries(f.target)) > 0);
    var sock_buf: [512]u8 = undefined;
    const sock = try concatPath(&sock_buf, f.root, "s.sock");
    var daemon = try RunningDaemon.start(&f, f.target, sock);
    try daemon.expectDisplay("Old Target");
    try daemon.stop();
}

test "crash after rename before lock removal leaves new data and old lock" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    const status = try killRestoreAtStage(&f, f.target, f.backup_a, true, .before_lock_removal);
    try testing.expect(posix.W.IFSIGNALED(status));
    try expectDisplayName(f.target, "Alice A");
    try testing.expect(try existsEntry(f.target, TARGET_LOCK));
    try testing.expectEqual(@as(usize, 1), try countPreservedEntries(f.target));
    var sock_buf: [512]u8 = undefined;
    const sock = try concatPath(&sock_buf, f.root, "s.sock");
    var daemon = try RunningDaemon.start(&f, f.target, sock);
    try daemon.expectDisplay("Alice A");
    try daemon.stop();
}

test "crash after lock removal leaves new data without lock and next daemon reads it" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    const status = try killRestoreAtStage(&f, f.target, f.backup_a, true, .after_lock_removal);
    try testing.expect(posix.W.IFSIGNALED(status));
    try expectDisplayName(f.target, "Alice A");
    try testing.expect(!try existsEntry(f.target, TARGET_LOCK));
    try testing.expectEqual(@as(usize, 1), try countPreservedEntries(f.target));
    var sock_buf: [512]u8 = undefined;
    const sock = try concatPath(&sock_buf, f.root, "s.sock");
    var daemon = try RunningDaemon.start(&f, f.target, sock);
    try daemon.expectDisplay("Alice A");
    try daemon.stop();
}

test "crash during second replace keeps first restored database active" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    switch (run(f.options(f.target, f.backup_a, true, null))) {
        .ok => {},
        .failed => return error.ExpectedSuccess,
    }
    const status = try killRestoreAtStage(&f, f.target, f.backup_b, true, .after_preserved_link);
    try testing.expect(posix.W.IFSIGNALED(status));
    try expectDisplayName(f.target, "Alice A");
    try testing.expectEqual(@as(usize, 2), try countPreservedEntries(f.target));
    var sock_buf: [512]u8 = undefined;
    const sock = try concatPath(&sock_buf, f.root, "s.sock");
    var daemon = try RunningDaemon.start(&f, f.target, sock);
    try daemon.expectDisplay("Alice A");
    try daemon.stop();
}

test "restore round trip preserves all records and old database can be started again" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var preserved_name_buf: [MAX_PRESERVED_NAME]u8 = undefined;
    var preserved_len: usize = 0;
    switch (run(f.options(f.target, f.backup_a, true, null))) {
        .ok => |ok| {
            preserved_len = ok.preserved_len;
            @memcpy(preserved_name_buf[0..preserved_len], ok.preservedName());
        },
        .failed => |failed| {
            std.debug.print("restore failed {s}: {s}\n", .{ failed.failure.name(), failed.failure.detail() });
            return error.ExpectedSuccess;
        },
    }
    try expectDisplayName(f.target, "Alice A");
    var preserved_buf: [512]u8 = undefined;
    const preserved = try concatPath(&preserved_buf, f.target, preserved_name_buf[0..preserved_len]);
    var old_dir_buf: [512]u8 = undefined;
    const old_dir = try concatPath(&old_dir_buf, f.root, "old-restored");
    try makePrivateDir(old_dir);
    var old_data_buf: [512]u8 = undefined;
    const old_data = try concatPath(&old_data_buf, old_dir, TARGET_DATA);
    const bytes = try std.fs.cwd().readFileAlloc(testing.allocator, preserved, 64 << 20);
    defer testing.allocator.free(bytes);
    try writeFileMode(old_data, bytes, 0o600);
    var sock_buf: [512]u8 = undefined;
    const sock = try concatPath(&sock_buf, f.root, "s.sock");
    var daemon = try RunningDaemon.start(&f, old_dir, sock);
    try daemon.expectDisplay("Old Target");
    try daemon.stop();
}

test "restore twice without lock.mdb works and daemon starts after" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    switch (run(f.options(f.target, f.backup_a, true, null))) {
        .ok => {},
        .failed => return error.ExpectedSuccess,
    }
    try testing.expect(!try existsEntry(f.target, TARGET_LOCK));
    switch (run(f.options(f.target, f.backup_b, true, null))) {
        .ok => {},
        .failed => |failed| {
            std.debug.print("second restore failed {s}: {s}\n", .{ failed.failure.name(), failed.failure.detail() });
            return error.ExpectedSuccess;
        },
    }
    try testing.expect(!try existsEntry(f.target, TARGET_LOCK));
    try expectDisplayName(f.target, "Alice B");
    var sock_buf: [512]u8 = undefined;
    const sock = try concatPath(&sock_buf, f.root, "s.sock");
    var daemon = try RunningDaemon.start(&f, f.target, sock);
    try daemon.expectDisplay("Alice B");
    try daemon.stop();
}

const RestoreThread = struct {
    f: *TestFixture,
    target_path: []const u8,
    backup_path: []const u8,
    replace: bool,
    control: *TestControl,
    outcome: ?Outcome = null,

    fn threadMain(self: *RestoreThread) void {
        self.outcome = run(self.f.options(
            self.target_path,
            self.backup_path,
            self.replace,
            self.control,
        ));
    }
};

test "daemon start during restore fails immediately with RestoreInProgress" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var control: TestControl = .{};
    control.reset();
    control.block(.after_validate);
    var rt = RestoreThread{
        .f = &f,
        .target_path = f.target,
        .backup_path = f.backup_a,
        .replace = true,
        .control = &control,
    };
    const thread = try std.Thread.spawn(.{}, RestoreThread.threadMain, .{&rt});
    var joined = false;
    defer if (!joined) {
        control.release();
        thread.join();
    };
    try control.waitEntered(.after_validate, 5000);
    var sock_buf: [512]u8 = undefined;
    const sock = try concatPath(&sock_buf, f.root, "s.sock");
    var out_buf: [8192]u8 = undefined;
    const message = try startDaemonExpectFailure(&f, f.target, sock, &out_buf);
    try testing.expect(std.mem.indexOf(u8, message, "RestoreInProgress") != null);
    try testing.expect(std.mem.indexOf(u8, message, f.target) != null);
    try testing.expect(std.mem.indexOf(u8, message, restore_guard.NAME) != null);
    try testing.expect(!pathExists(sock));
    control.release();
    thread.join();
    joined = true;
    switch (rt.outcome.?) {
        .ok => {},
        .failed => |failed| {
            std.debug.print("restore failed {s}: {s}\n", .{ failed.failure.name(), failed.failure.detail() });
            return error.ExpectedSuccess;
        },
    }
    try expectDisplayName(f.target, "Alice A");
}

test "restore fails hard link creation without changing the target" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var control: TestControl = .{};
    control.reset();
    control.fail_link = error.NoSpaceLeft;
    switch (run(f.options(f.target, f.backup_a, true, &control))) {
        .ok => return error.ExpectedFailure,
        .failed => |failed| {
            try testing.expectEqualStrings("PreservedLinkFailed", failed.failure.name());
            try testing.expect(std.mem.indexOf(u8, failed.failure.detail(), "NoSpaceLeft") != null);
            try testing.expect(!failed.target_changed);
        },
    }
    try expectDisplayName(f.target, "Old Target");
    try testing.expectEqual(@as(usize, 0), try countStagingEntries(f.target));
    try testing.expectEqual(@as(usize, 0), try countPreservedEntries(f.target));
}

test "restore rename failure leaves old database active and cleans staging and preserved link" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var control: TestControl = .{};
    control.reset();
    control.fail_rename = error.InputOutput;
    switch (run(f.options(f.target, f.backup_a, true, &control))) {
        .ok => return error.ExpectedFailure,
        .failed => |failed| {
            try testing.expectEqualStrings("RenameFailed", failed.failure.name());
            try testing.expect(!failed.target_changed);
        },
    }
    try expectDisplayName(f.target, "Old Target");
    try testing.expectEqual(@as(usize, 0), try countStagingEntries(f.target));
    try testing.expectEqual(@as(usize, 0), try countPreservedEntries(f.target));
}

test "restore succeeds while a stuck predecessor holds only the backup directory lock" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var backup_lock_buf: [512]u8 = undefined;
    const backup_dir = try concatPath(&backup_lock_buf, f.root, "predecessor-backups");
    try makePrivateDir(backup_dir);
    var lock_buf: [512]u8 = undefined;
    const lock_path = try concatPath(&lock_buf, backup_dir, ".identityd-backup.lock");
    const ready = try posix.pipe();
    const done = try posix.pipe();
    const pid = try posix.fork();
    if (pid == 0) {
        posix.close(ready[0]);
        posix.close(done[1]);
        const flags: posix.O = .{
            .ACCMODE = .RDWR,
            .CREAT = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        };
        const fd = posix.open(lock_path, flags, 0o600) catch posix.exit(71);
        defer posix.close(fd);
        var fl = std.c.Flock{
            .start = 0,
            .len = 0,
            .pid = 0,
            .type = std.c.F.WRLCK,
            .whence = 0,
            .sysid = 0,
        };
        _ = posix.fcntl(fd, std.c.F.SETLK, @intFromPtr(&fl)) catch posix.exit(72);
        _ = posix.write(ready[1], "R") catch posix.exit(73);
        var byte: [1]u8 = undefined;
        _ = posix.read(done[0], &byte) catch 0;
        posix.exit(0);
    }
    posix.close(ready[1]);
    posix.close(done[0]);
    var released = false;
    defer if (!released) {
        posix.close(done[1]);
        _ = posix.waitpid(pid, 0);
    };
    var byte: [1]u8 = undefined;
    try testing.expectEqual(@as(usize, 1), try posix.read(ready[0], &byte));
    posix.close(ready[0]);
    switch (run(f.options(f.target, f.backup_a, true, null))) {
        .ok => {},
        .failed => |failed| {
            std.debug.print("restore with backup lock held failed {s}: {s}\n", .{ failed.failure.name(), failed.failure.detail() });
            return error.ExpectedSuccess;
        },
    }
    try expectDisplayName(f.target, "Alice A");
    posix.close(done[1]);
    released = true;
    _ = posix.waitpid(pid, 0);
}

test "restore staging write failure removes staging and keeps old database" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var control: TestControl = .{};
    control.reset();
    control.fail_staging_write = error.NoSpaceLeft;
    switch (run(f.options(f.target, f.backup_a, true, &control))) {
        .ok => return error.ExpectedFailure,
        .failed => |failed| {
            try testing.expectEqualStrings("StagingWriteFailed", failed.failure.name());
            try testing.expect(std.mem.indexOf(u8, failed.failure.detail(), "NoSpaceLeft") != null);
            try testing.expect(!failed.target_changed);
        },
    }
    try expectDisplayName(f.target, "Old Target");
    try testing.expectEqual(@as(usize, 0), try countStagingEntries(f.target));
    try testing.expectEqual(@as(usize, 0), try countPreservedEntries(f.target));
}

test "restore pre-rename fsync failures leave old database active and remove staging" {
    const SyncFailure = struct { kind: SyncKind, name: []const u8 };
    const cases = [_]SyncFailure{
        .{ .kind = .staged_data, .name = "StagedDataSyncFailed" },
        .{ .kind = .preserved_link_dir, .name = "PreservedLinkSyncFailed" },
    };
    for (cases) |case| {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var control: TestControl = .{};
        control.reset();
        control.fail_sync_kind = case.kind;
        control.fail_sync_error = error.NoSpaceLeft;
        switch (run(f.options(f.target, f.backup_a, true, &control))) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| {
                try testing.expectEqualStrings(case.name, failed.failure.name());
                try testing.expect(std.mem.indexOf(u8, failed.failure.detail(), "NoSpaceLeft") != null);
                try testing.expect(!failed.target_changed);
            },
        }
        try expectDisplayName(f.target, "Old Target");
        try testing.expectEqual(@as(usize, 0), try countStagingEntries(f.target));
        try testing.expectEqual(@as(usize, 0), try countPreservedEntries(f.target));
    }
}

test "restore post-rename failures report changed target and preserved file" {
    const Failure = struct { kind: ?SyncKind, lock_fail: bool, name: []const u8 };
    const cases = [_]Failure{
        .{ .kind = .rename_dir, .lock_fail = false, .name = "RenameDirSyncFailed" },
        .{ .kind = .lock_removal_dir, .lock_fail = false, .name = "LockRemovalDirSyncFailed" },
        .{ .kind = null, .lock_fail = true, .name = "LockRemovalFailed" },
    };
    for (cases) |case| {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var control: TestControl = .{};
        control.reset();
        if (case.kind) |kind| {
            control.fail_sync_kind = kind;
            control.fail_sync_error = error.InputOutput;
        }
        if (case.lock_fail) control.fail_lock_removal = error.InputOutput;
        switch (run(f.options(f.target, f.backup_a, true, &control))) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| {
                try testing.expectEqualStrings(case.name, failed.failure.name());
                try testing.expect(failed.target_changed);
                try testing.expect(failed.preserved_len > 0);
                try testing.expect(std.mem.indexOf(u8, failed.failure.detail(), "new data.mdb is active") != null);
                try testing.expect(std.mem.indexOf(u8, failed.failure.detail(), failed.preservedName()) != null);
            },
        }
        try expectDisplayName(f.target, "Alice A");
        try testing.expectEqual(@as(usize, 1), try countPreservedEntries(f.target));
        try testing.expectEqual(@as(usize, 0), try countStagingEntries(f.target));
    }
}

test "restore records fsync calls in commit order" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var control: TestControl = .{};
    control.reset();
    switch (run(f.options(f.target, f.backup_a, true, &control))) {
        .ok => {},
        .failed => return error.ExpectedSuccess,
    }
    const kinds = control.syncKinds();
    try testing.expectEqual(@as(usize, 6), kinds.len);
    try testing.expectEqual(SyncKind.staged_data, kinds[0]);
    try testing.expectEqual(SyncKind.preserved_link_dir, kinds[1]);
    try testing.expectEqual(SyncKind.sidecar_file, kinds[2]);
    try testing.expectEqual(SyncKind.sidecar_dir, kinds[3]);
    try testing.expectEqual(SyncKind.rename_dir, kinds[4]);
    try testing.expectEqual(SyncKind.lock_removal_dir, kinds[5]);

    var fresh_control: TestControl = .{};
    fresh_control.reset();
    switch (run(f.options(f.fresh, f.backup_a, false, &fresh_control))) {
        .ok => {},
        .failed => return error.ExpectedSuccess,
    }
    const fresh_kinds = fresh_control.syncKinds();
    try testing.expectEqual(@as(usize, 6), fresh_kinds.len);
    try testing.expectEqual(SyncKind.target_parent_dir, fresh_kinds[0]);
    try testing.expectEqual(SyncKind.staged_data, fresh_kinds[1]);
    try testing.expectEqual(SyncKind.sidecar_file, fresh_kinds[2]);
    try testing.expectEqual(SyncKind.sidecar_dir, fresh_kinds[3]);
    try testing.expectEqual(SyncKind.rename_dir, fresh_kinds[4]);
    try testing.expectEqual(SyncKind.lock_removal_dir, fresh_kinds[5]);
}

const ChangeKind = enum { inode, mtime, size };

const ChangeStagedState = struct {
    target_path: []const u8,
    alt_path: []const u8,
    kind: ChangeKind,
    stage: Stage = .before_rename_check,
    done: bool = false,
};

fn findStagingDataPath(target_path: []const u8, buf: *[512]u8) ?[]const u8 {
    var dir = std.fs.openDirAbsolute(target_path, .{ .iterate = true }) catch return null;
    defer dir.close();
    var it = dir.iterate();
    while (it.next() catch null) |entry| {
        if (!isStagingName(entry.name)) continue;
        return std.fmt.bufPrint(buf, "{s}/{s}/{s}", .{
            trimTrailingSlashes(target_path),
            entry.name,
            TARGET_DATA,
        }) catch null;
    }
    return null;
}

fn changeStagedHook(ctx: ?*anyopaque, stage: Stage) void {
    const state: *ChangeStagedState = @ptrCast(@alignCast(ctx.?));
    if (state.done or stage != state.stage) return;
    var path_buf: [512]u8 = undefined;
    const staged_path = findStagingDataPath(state.target_path, &path_buf) orelse return;
    const st = posix.fstatat(posix.AT.FDCWD, staged_path, posix.AT.SYMLINK_NOFOLLOW) catch return;
    const flags: posix.O = .{ .ACCMODE = .RDWR, .NOFOLLOW = true, .CLOEXEC = true };
    switch (state.kind) {
        .inode => {
            const bytes = std.fs.cwd().readFileAlloc(std.heap.page_allocator, staged_path, 64 << 20) catch return;
            defer std.heap.page_allocator.free(bytes);
            writeFileMode(state.alt_path, bytes, 0o600) catch return;
            const fd = posix.open(state.alt_path, flags, 0) catch return;
            defer posix.close(fd);
            const ts = posix.timespec{ .sec = st.mtim.sec, .nsec = st.mtim.nsec };
            const times = [2]posix.timespec{ ts, ts };
            posix.futimens(fd, &times) catch return;
            posix.rename(state.alt_path, staged_path) catch return;
        },
        .mtime => {
            const fd = posix.open(staged_path, flags, 0) catch return;
            defer posix.close(fd);
            const ts = posix.timespec{ .sec = st.mtim.sec + 10, .nsec = st.mtim.nsec };
            const times = [2]posix.timespec{ ts, ts };
            posix.futimens(fd, &times) catch return;
        },
        .size => {
            const fd = posix.open(staged_path, flags, 0) catch return;
            defer posix.close(fd);
            posix.ftruncate(fd, @intCast(st.size + 1)) catch return;
            const ts = posix.timespec{ .sec = st.mtim.sec, .nsec = st.mtim.nsec };
            const times = [2]posix.timespec{ ts, ts };
            posix.futimens(fd, &times) catch return;
        },
    }
    state.done = true;
}

test "restore rejects a staged file whose inode, size or mtime changed after validation" {
    const kinds = [_]ChangeKind{ .inode, .mtime, .size };
    for (kinds) |kind| {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var alt_buf: [512]u8 = undefined;
        const alt_path = try std.fmt.bufPrint(&alt_buf, "{s}/staged-alt-{s}", .{
            f.root,
            @tagName(kind),
        });
        var control: TestControl = .{};
        control.reset();
        var state = ChangeStagedState{
            .target_path = f.fresh,
            .alt_path = alt_path,
            .kind = kind,
        };
        control.hook = changeStagedHook;
        control.hook_ctx = &state;
        switch (run(f.options(f.fresh, f.backup_a, false, &control))) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| {
                try testing.expectEqualStrings("StagedFileChanged", failed.failure.name());
                try testing.expect(!failed.target_changed);
            },
        }
        try testing.expect(!try existsEntry(f.fresh, TARGET_DATA));
        try testing.expectEqual(@as(usize, 0), try countStagingEntries(f.fresh));
    }
}

test "staged file change after sidecar publish caught by pre-rename staged stat recheck" {
    for ([_]ChangeKind{ .mtime, .inode }) |kind| {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var alt_buf: [512]u8 = undefined;
        const alt_path = try std.fmt.bufPrint(&alt_buf, "{s}/staged-late-{s}", .{
            f.root,
            @tagName(kind),
        });
        var control: TestControl = .{};
        control.reset();
        var state = ChangeStagedState{
            .target_path = f.fresh,
            .alt_path = alt_path,
            .kind = kind,
            .stage = .after_sidecar_publish,
        };
        control.hook = changeStagedHook;
        control.hook_ctx = &state;
        switch (run(f.options(f.fresh, f.backup_a, false, &control))) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| {
                try testing.expectEqualStrings("StagedFileChanged", failed.failure.name());
                try testing.expect(!failed.target_changed);
            },
        }
        try testing.expect(!try existsEntry(f.fresh, TARGET_DATA));
        try testing.expectEqual(@as(usize, 0), try countSidecarFiles(f.fresh));
    }
}

test "restore rejects symlinked target directory, guard, lock and data paths" {
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var link_buf: [512]u8 = undefined;
        const link_path = try concatPath(&link_buf, f.root, "target-link");
        try posix.symlink(f.target, link_path);
        switch (run(f.options(link_path, f.backup_a, true, null))) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| try testing.expectEqualStrings("TargetDirectorySymlink", failed.failure.name()),
        }
        try expectDisplayName(f.target, "Old Target");
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var redirect_buf: [512]u8 = undefined;
        const redirect = try concatPath(&redirect_buf, f.root, "guard-redirect");
        try writeFileMode(redirect, "guard", 0o600);
        var link_buf: [512]u8 = undefined;
        const guard_link = try concatPath(&link_buf, f.target, restore_guard.NAME);
        try posix.symlink(redirect, guard_link);
        switch (run(f.options(f.target, f.backup_a, true, null))) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| try testing.expectEqualStrings("GuardSymlink", failed.failure.name()),
        }
        try expectDisplayName(f.target, "Old Target");
        const redirect_stat = try posix.fstatat(posix.AT.FDCWD, redirect, posix.AT.SYMLINK_NOFOLLOW);
        try testing.expect((@as(u32, @intCast(redirect_stat.mode)) & posix.S.IFMT) == posix.S.IFREG);
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var redirect_buf: [512]u8 = undefined;
        const redirect = try concatPath(&redirect_buf, f.root, "lock-redirect");
        try writeFileMode(redirect, "lock", 0o600);
        var lock_buf: [512]u8 = undefined;
        const lock_path = try concatPath(&lock_buf, f.target, TARGET_LOCK);
        try posix.unlink(lock_path);
        try posix.symlink(redirect, lock_path);
        switch (run(f.options(f.target, f.backup_a, true, null))) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| try testing.expectEqualStrings("TargetLockSymlink", failed.failure.name()),
        }
        try expectDisplayName(f.target, "Old Target");
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var redirect_buf: [512]u8 = undefined;
        const redirect = try concatPath(&redirect_buf, f.root, "data-redirect");
        try writeFileMode(redirect, "data", 0o600);
        try makePrivateDir(f.fresh);
        var link_buf: [512]u8 = undefined;
        const data_link = try concatPath(&link_buf, f.fresh, TARGET_DATA);
        try posix.symlink(redirect, data_link);
        switch (run(f.options(f.fresh, f.backup_a, false, null))) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| try testing.expectEqualStrings("TargetDataSymlink", failed.failure.name()),
        }
        const redirect_stat = try posix.fstatat(posix.AT.FDCWD, redirect, posix.AT.SYMLINK_NOFOLLOW);
        try testing.expect((@as(u32, @intCast(redirect_stat.mode)) & posix.S.IFMT) == posix.S.IFREG);
    }
}

test "restore rejects a non-directory target path" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var file_buf: [512]u8 = undefined;
    const file_path = try concatPath(&file_buf, f.root, "not-a-dir");
    try writeFileMode(file_path, "x", 0o600);
    switch (run(f.options(file_path, f.backup_a, false, null))) {
        .ok => return error.ExpectedFailure,
        .failed => |failed| try testing.expectEqualStrings("TargetDirectoryNotDirectory", failed.failure.name()),
    }
}

const WarnRecorder = struct {
    names: [12][64]u8 = undefined,
    name_lens: [12]usize = @splat(0),
    details: [12][80]u8 = undefined,
    detail_lens: [12]usize = @splat(0),
    count: usize = 0,

    fn hook(ctx: ?*anyopaque, name: []const u8, detail: []const u8) void {
        const self: *WarnRecorder = @ptrCast(@alignCast(ctx.?));
        if (self.count >= self.names.len) return;
        const n = @min(name.len, self.names[0].len);
        @memcpy(self.names[self.count][0..n], name[0..n]);
        self.name_lens[self.count] = n;
        const d = @min(detail.len, self.details[0].len);
        @memcpy(self.details[self.count][0..d], detail[0..d]);
        self.detail_lens[self.count] = d;
        self.count += 1;
    }

    fn warned(self: *const WarnRecorder, name: []const u8) bool {
        for (0..self.count) |i| {
            if (std.mem.eql(u8, self.names[i][0..self.name_lens[i]], name)) return true;
        }
        return false;
    }

    fn warnedContaining(self: *const WarnRecorder, name: []const u8, detail: []const u8) bool {
        for (0..self.count) |i| {
            if (!std.mem.eql(u8, self.names[i][0..self.name_lens[i]], name)) continue;
            if (std.mem.indexOf(u8, self.details[i][0..self.detail_lens[i]], detail) != null) return true;
        }
        return false;
    }
};

test "restore cleans only valid stale staging and leaves other entries with warnings" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    try makePrivateDir(f.fresh);
    var stale_buf: [512]u8 = undefined;
    const stale = try concatPath(&stale_buf, f.fresh, ".restore-123-1");
    try makePrivateDir(stale);
    var stale_data_buf: [512]u8 = undefined;
    try writeFileMode(try concatPath(&stale_data_buf, stale, TARGET_DATA), "partial", 0o600);
    var stale_empty_buf: [512]u8 = undefined;
    const stale_empty = try concatPath(&stale_empty_buf, f.fresh, ".restore-123-9");
    try makePrivateDir(stale_empty);

    var stale_bad_buf: [512]u8 = undefined;
    const stale_bad = try concatPath(&stale_bad_buf, f.fresh, ".restore-123-2-extra");
    try makePrivateDir(stale_bad);
    var extra_entry_buf: [512]u8 = undefined;
    const extra_entry_dir = try concatPath(&extra_entry_buf, f.fresh, ".restore-13-14");
    try makePrivateDir(extra_entry_dir);
    var extra_file_buf: [512]u8 = undefined;
    try writeFileMode(try concatPath(&extra_file_buf, extra_entry_dir, "extra"), "keep", 0o600);
    var other_buf: [512]u8 = undefined;
    try makePrivateDir(try concatPath(&other_buf, f.fresh, ".restore-abc-1"));
    var keep_buf: [512]u8 = undefined;
    try makePrivateDir(try concatPath(&keep_buf, f.fresh, ".other"));

    var outside_buf: [512]u8 = undefined;
    const outside = try concatPath(&outside_buf, f.root, "outside-dir");
    try makePrivateDir(outside);
    var outside_file_buf: [512]u8 = undefined;
    try writeFileMode(try concatPath(&outside_file_buf, outside, "keep"), "keep", 0o600);
    var link_buf: [512]u8 = undefined;
    const stale_link = try concatPath(&link_buf, f.fresh, ".restore-999-1");
    try posix.symlink(outside, stale_link);

    var nested_buf: [512]u8 = undefined;
    const nested = try concatPath(&nested_buf, f.fresh, ".restore-1-2");
    try makePrivateDir(nested);
    var nested_mine_buf: [512]u8 = undefined;
    const nested_mine = try concatPath(&nested_mine_buf, nested, "mine");
    try makePrivateDir(nested_mine);
    var nested_deep_buf: [512]u8 = undefined;
    const nested_deep = try concatPath(&nested_deep_buf, nested_mine, "deep");
    try makePrivateDir(nested_deep);
    var nested_file_buf: [512]u8 = undefined;
    try writeFileMode(try concatPath(&nested_file_buf, nested_deep, "file"), "keep", 0o600);

    var plain_buf: [512]u8 = undefined;
    try writeFileMode(try concatPath(&plain_buf, f.fresh, ".restore-3-4"), "keep", 0o600);

    var badmode_buf: [512]u8 = undefined;
    const badmode = try concatPath(&badmode_buf, f.fresh, ".restore-5-6");
    try makePrivateDir(badmode);
    try chmodPath(badmode, 0o755);

    var bad_data_buf: [512]u8 = undefined;
    const bad_data_dir = try concatPath(&bad_data_buf, f.fresh, ".restore-7-8");
    try makePrivateDir(bad_data_dir);
    var bad_data_file_buf: [512]u8 = undefined;
    const bad_data_file = try concatPath(&bad_data_file_buf, bad_data_dir, TARGET_DATA);
    try writeFileMode(bad_data_file, "partial", 0o644);

    var linked_data_buf: [512]u8 = undefined;
    const linked_data_dir = try concatPath(&linked_data_buf, f.fresh, ".restore-9-10");
    try makePrivateDir(linked_data_dir);
    var linked_file_buf: [512]u8 = undefined;
    const linked_file = try concatPath(&linked_file_buf, linked_data_dir, TARGET_DATA);
    try writeFileMode(linked_file, "partial", 0o600);
    var linked_outside_buf: [512]u8 = undefined;
    const linked_outside = try concatPath(&linked_outside_buf, f.root, "linked-outside");
    try posix.link(linked_file, linked_outside);

    var symlink_data_buf: [512]u8 = undefined;
    const symlink_data_dir = try concatPath(&symlink_data_buf, f.fresh, ".restore-11-12");
    try makePrivateDir(symlink_data_dir);
    var symlink_data_target_buf: [512]u8 = undefined;
    const symlink_data_target = try concatPath(&symlink_data_target_buf, f.root, "data-outside");
    try writeFileMode(symlink_data_target, "partial", 0o600);
    var symlink_data_file_buf: [512]u8 = undefined;
    const symlink_data_file = try concatPath(&symlink_data_file_buf, symlink_data_dir, TARGET_DATA);
    try posix.symlink(symlink_data_target, symlink_data_file);

    var holder = try holdLock(f.fresh, .guard_shared);
    switch (run(f.options(f.fresh, f.backup_a, false, null))) {
        .ok => return error.ExpectedFailure,
        .failed => |failed| try testing.expectEqualStrings("DatabaseInUse", failed.failure.name()),
    }
    try testing.expect(try existsEntry(f.fresh, ".restore-123-1"));
    holder.release();

    var control: TestControl = .{};
    control.reset();
    var recorder: WarnRecorder = .{};
    control.warn_hook = WarnRecorder.hook;
    control.warn_ctx = &recorder;
    switch (run(f.options(f.fresh, f.backup_a, false, &control))) {
        .ok => {},
        .failed => |failed| {
            std.debug.print("restore after cleanup failed {s}: {s}\n", .{ failed.failure.name(), failed.failure.detail() });
            return error.ExpectedSuccess;
        },
    }
    try expectDisplayName(f.fresh, "Alice A");
    try testing.expect(!try existsEntry(f.fresh, ".restore-123-1"));
    try testing.expect(!try existsEntry(f.fresh, ".restore-123-9"));
    try testing.expect(try existsEntry(f.fresh, ".restore-999-1"));
    try testing.expect(try existsEntry(f.fresh, ".restore-1-2"));
    try testing.expect(try existsEntry(f.fresh, ".restore-1-2/mine/deep/file"));
    try testing.expect(try existsEntry(f.fresh, ".restore-3-4"));
    try testing.expect(try existsEntry(f.fresh, ".restore-5-6"));
    try testing.expect(try existsEntry(f.fresh, ".restore-7-8"));
    try testing.expect(try existsEntry(f.fresh, ".restore-7-8/data.mdb"));
    try testing.expect(try existsEntry(f.fresh, ".restore-9-10"));
    try testing.expect(try existsEntry(f.fresh, ".restore-11-12"));
    try testing.expect(try existsEntry(f.fresh, ".restore-13-14"));
    try testing.expect(try existsEntry(f.fresh, ".restore-13-14/extra"));
    try testing.expect(try existsEntry(f.fresh, ".restore-123-2-extra"));
    try testing.expect(try existsEntry(f.fresh, ".restore-abc-1"));
    try testing.expect(try existsEntry(f.fresh, ".other"));
    try testing.expect(try existsEntry(outside, "keep"));
    try testing.expect(pathExists(linked_outside));
    try testing.expect(pathExists(symlink_data_target));
    try testing.expect(recorder.warned(".restore-999-1"));
    try testing.expect(recorder.warned(".restore-1-2"));
    try testing.expect(recorder.warned(".restore-3-4"));
    try testing.expect(recorder.warnedContaining(".restore-5-6", "0755"));
    try testing.expect(recorder.warnedContaining(".restore-7-8", "0644"));
    try testing.expect(recorder.warnedContaining(".restore-9-10", "link count 2"));
    try testing.expect(recorder.warnedContaining(".restore-11-12", "data.mdb open failed"));
    try testing.expect(recorder.warnedContaining(".restore-13-14", "unexpected entry extra"));
    try testing.expect(!recorder.warned(".restore-123-2-extra"));
    try testing.expect(!recorder.warned(".restore-abc-1"));
    try testing.expect(!recorder.warned(".other"));
}

test "next restore cleans staging after a kill at every restore stage" {
    const stages = [_]Stage{
        .copy_start,
        .copy_chunk,
        .copy_done,
        .before_validate,
        .after_validate,
        .before_preserved_link,
        .after_preserved_link,
        .before_rename_check,
        .before_rename,
        .after_rename,
        .before_lock_removal,
        .after_lock_removal,
        .before_staging_cleanup,
    };
    for (stages) |stage| {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        const status = try killRestoreAtStage(&f, f.target, f.backup_a, true, stage);
        try testing.expect(posix.W.IFSIGNALED(status));
        try testing.expectEqual(@as(u8, posix.SIG.KILL), posix.W.TERMSIG(status));
        try testing.expect((try countStagingEntries(f.target)) > 0);
        switch (run(f.options(f.target, f.backup_b, true, null))) {
            .ok => {},
            .failed => |failed| {
                std.debug.print("cleanup restore after {s} failed {s}: {s}\n", .{
                    @tagName(stage),
                    failed.failure.name(),
                    failed.failure.detail(),
                });
                return error.ExpectedSuccess;
            },
        }
        try expectDisplayName(f.target, "Alice B");
        try testing.expectEqual(@as(usize, 0), try countStagingEntries(f.target));
    }
}

test "stale staging FIFO data.mdb does not block cleanup" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    try makePrivateDir(f.fresh);
    var stale_buf: [512]u8 = undefined;
    const stale = try concatPath(&stale_buf, f.fresh, ".restore-9-1");
    try makePrivateDir(stale);
    var fifo_buf: [512]u8 = undefined;
    const fifo_path = try concatPath(&fifo_buf, stale, TARGET_DATA);
    try createFifo(fifo_path);

    const pid = try posix.fork();
    if (pid == 0) {
        switch (run(f.options(f.fresh, f.backup_a, false, null))) {
            .ok => posix.exit(0),
            .failed => posix.exit(2),
        }
    }
    const waited = waitChildExit(pid, 300) orelse {
        posix.kill(pid, posix.SIG.KILL) catch {};
        _ = posix.waitpid(pid, 0);
        return error.StaleFifoBlocked;
    };
    try testing.expect(posix.W.IFEXITED(waited.status));
    try testing.expectEqual(@as(u8, 0), posix.W.EXITSTATUS(waited.status));
    try expectDisplayName(f.fresh, "Alice A");
    const fifo_stat = try posix.fstatat(posix.AT.FDCWD, fifo_path, posix.AT.SYMLINK_NOFOLLOW);
    try testing.expect((@as(u32, @intCast(fifo_stat.mode)) & posix.S.IFMT) == posix.S.IFIFO);
    try testing.expect(try existsEntry(f.fresh, ".restore-9-1"));
}

test "restore of an old seven-namespace backup upgrades on daemon startup" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var old_db_buf: [512]u8 = undefined;
    const old_db = try concatPath(&old_db_buf, f.root, "old-db");
    try buildOldTestDb(f.key_id, &f.key, old_db, "Old Seven");
    var old_backup_buf: [512]u8 = undefined;
    const old_backup = try concatPath(&old_backup_buf, f.root, "backup-old");
    try publishTestBackup(f.root, old_db, old_backup);

    switch (run(f.options(f.fresh, old_backup, false, null))) {
        .ok => {},
        .failed => |failed| {
            std.debug.print("old backup restore failed: {s}: {s}\n", .{
                failed.failure.name(),
                failed.failure.detail(),
            });
            return error.RestoreFailed;
        },
    }
    var sock_buf: [512]u8 = undefined;
    const sock = try concatPath(&sock_buf, f.root, "s.sock");
    var daemon = try RunningDaemon.start(&f, f.fresh, sock);
    var stopped = false;
    defer if (!stopped) daemon.abort();
    try daemon.expectDisplay("Old Seven");
    try daemon.stop();
    stopped = true;

    var db = try LmdbBackend.open(f.fresh, .{
        .map_size = 16 << 20,
        .create = false,
        .read_only = true,
        .no_lock = true,
        .namespaces = &backup_validate.NAMESPACES,
        .max_readers = 4,
    });
    defer db.close();
    var txn = try db.readTxn();
    defer txn.abort();
    const marker = (try txn.get(
        credential_store.NS_CREDENTIALS,
        audit_store.SCHEMA_MARKER_KEY,
    )).?;
    try testing.expectEqualStrings(audit_store.SCHEMA_MARKER_VALUE, marker);
    const state_raw = (try txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_STATE)).?;
    const state = try audit_store.decodeState(state_raw);
    // Startup creates audit state on the old 7-namespace database and appends
    // the restore record from the matching restore sidecar in one transaction.
    try testing.expectEqual(@as(u64, 2), state.next_seq);
    try testing.expectEqual(@as(usize, 1), try txn.entryCount(audit_store.NS_AUDIT));
    try testing.expectEqual(@as(usize, 2), try txn.entryCount(audit_store.NS_AUDIT_META));
    var rkb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
    const rraw = (try txn.get(audit_store.NS_AUDIT, audit_store.recordKey(&rkb, 1, 0))).?;
    const rd = try audit_store.decodeRecord(rraw);
    try testing.expectEqual(audit_store.OpCode.restore, rd.op);
    try testing.expect(rd.restore != null);
    try testing.expectEqual(state.consumed_restore_id.?, rd.restore.?.restore_id);
    try testing.expectEqual(state.log_id, rd.log_id);
    try testing.expect(!try existsEntry(f.fresh, "restore.trace"));
}

test "daemon startup ignores leftover restore staging entries" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var stale_buf: [512]u8 = undefined;
    const stale = try concatPath(&stale_buf, f.target, ".restore-321-1");
    try makePrivateDir(stale);
    var data_buf: [512]u8 = undefined;
    try writeFileMode(try concatPath(&data_buf, stale, TARGET_DATA), "leftover", 0o600);
    var sock_buf: [512]u8 = undefined;
    const sock = try concatPath(&sock_buf, f.root, "s.sock");
    var daemon = try RunningDaemon.start(&f, f.target, sock);
    try daemon.expectDisplay("Old Target");
    try daemon.stop();
    try testing.expect(try existsEntry(f.target, ".restore-321-1"));
}

test "restore refuses missing or wrong key and plaintext backups without touching target" {
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var missing_buf: [512]u8 = undefined;
        const missing = try concatPath(&missing_buf, f.root, "missing-key");
        var opts = f.options(f.target, f.backup_a, true, null);
        opts.key_file = missing;
        switch (run(opts)) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| {
                try testing.expectEqualStrings("CredentialChecksNotRun", failed.failure.name());
                try testing.expect(!failed.target_changed);
            },
        }
        try expectDisplayName(f.target, "Old Target");
        try testing.expectEqual(@as(usize, 0), try countStagingEntries(f.target));
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var opts = f.options(f.target, f.backup_a, true, null);
        opts.key_file = null;
        switch (run(opts)) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| try testing.expectEqualStrings("CredentialChecksNotRun", failed.failure.name()),
        }
        try expectDisplayName(f.target, "Old Target");
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var wrong_buf: [512]u8 = undefined;
        const wrong_path = try concatPath(&wrong_buf, f.root, "wrong-key");
        const wrong_key = testKey(0x90);
        try writeTestKeyFile(wrong_path, f.key_id, &.{f.key_id}, &.{wrong_key});
        var opts = f.options(f.target, f.backup_a, true, null);
        opts.key_file = wrong_path;
        switch (run(opts)) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| {
                try testing.expectEqualStrings("CredentialCheckFailed", failed.failure.name());
                try testing.expect(!failed.target_changed);
            },
        }
        try expectDisplayName(f.target, "Old Target");
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var plain_db_buf: [512]u8 = undefined;
        const plain_db = try concatPath(&plain_db_buf, f.root, "plain-db");
        try buildTestDb(f.key_id, &f.key, plain_db, "Plain", false);
        var plain_backup_buf: [512]u8 = undefined;
        const plain_backup = try concatPath(&plain_backup_buf, f.root, "plain-backup");
        try publishTestBackup(f.root, plain_db, plain_backup);
        switch (run(f.options(f.fresh, plain_backup, false, null))) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| {
                try testing.expectEqualStrings("PlaintextDatabase", failed.failure.name());
                try testing.expect(!failed.target_changed);
            },
        }
        try testing.expect(!try existsEntry(f.fresh, TARGET_DATA));
        try testing.expectEqual(@as(usize, 0), try countStagingEntries(f.fresh));
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var key_buf: [512]u8 = undefined;
        const key_path = try concatPath(&key_buf, f.root, "other-key");
        const other_key = testKey(0x77);
        try writeTestKeyFile(key_path, 0x11111111, &.{0x11111111}, &.{other_key});
        var opts = f.options(f.target, f.backup_a, true, null);
        opts.key_file = key_path;
        switch (run(opts)) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| {
                try testing.expectEqualStrings("MissingDatabaseKey", failed.failure.name());
                try testing.expect(!failed.target_changed);
            },
        }
        try expectDisplayName(f.target, "Old Target");
        try testing.expectEqual(@as(usize, 0), try countStagingEntries(f.target));
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var key_buf: [512]u8 = undefined;
        const key_path = try concatPath(&key_buf, f.root, "inactive-key");
        const extra_key = testKey(0x78);
        try writeTestKeyFile(key_path, 0x22222222, &.{ f.key_id, 0x22222222 }, &.{ f.key, extra_key });
        var opts = f.options(f.target, f.backup_a, true, null);
        opts.key_file = key_path;
        switch (run(opts)) {
            .ok => return error.ExpectedFailure,
            .failed => |failed| {
                try testing.expectEqualStrings("ActiveKeyNotInDatabase", failed.failure.name());
                try testing.expect(!failed.target_changed);
            },
        }
        try expectDisplayName(f.target, "Old Target");
        try testing.expectEqual(@as(usize, 0), try countStagingEntries(f.target));
    }
}

test "restore rejects a corrupted backup before touching the target" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var manifest_buf: [512]u8 = undefined;
    const manifest_path = try concatPath(&manifest_buf, f.backup_a, "manifest");
    const original = try std.fs.cwd().readFileAlloc(testing.allocator, manifest_path, 512);
    defer testing.allocator.free(original);
    var copy: [backup_manifest.MAX_MANIFEST_LEN]u8 = undefined;
    try testing.expect(original.len <= copy.len);
    @memcpy(copy[0..original.len], original);
    const at = std.mem.indexOfScalar(u8, copy[0..original.len], '\n').? + 1;
    // Change one hex digit of the digest line.
    const digest_at = std.mem.indexOf(u8, copy[0..original.len], "data-sha256 ").? + "data-sha256 ".len;
    copy[digest_at] = if (copy[digest_at] == 'a') 'b' else 'a';
    _ = at;
    try writeFileMode(manifest_path, copy[0..original.len], 0o600);
    switch (run(f.options(f.target, f.backup_a, true, null))) {
        .ok => return error.ExpectedFailure,
        .failed => |failed| {
            try testing.expectEqualStrings("DigestMismatch", failed.failure.name());
            try testing.expect(!failed.target_changed);
        },
    }
    try expectDisplayName(f.target, "Old Target");
    try testing.expectEqual(@as(usize, 0), try countStagingEntries(f.target));
}

test "restore creates a missing target directory mode 0700 and preserves an existing mode" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    switch (run(f.options(f.fresh, f.backup_a, false, null))) {
        .ok => {},
        .failed => return error.ExpectedSuccess,
    }
    const fresh_stat = try posix.fstatat(posix.AT.FDCWD, f.fresh, posix.AT.SYMLINK_NOFOLLOW);
    try testing.expect((@as(u32, @intCast(fresh_stat.mode)) & posix.S.IFMT) == posix.S.IFDIR);
    try testing.expectEqual(@as(u32, 0o700), @as(u32, @intCast(fresh_stat.mode)) & 0o7777);
    try testing.expectEqual(@as(u32, @intCast(posix.geteuid())), @as(u32, @intCast(fresh_stat.uid)));

    try chmodPath(f.target, 0o750);
    switch (run(f.options(f.target, f.backup_a, true, null))) {
        .ok => {},
        .failed => return error.ExpectedSuccess,
    }
    const target_stat = try posix.fstatat(posix.AT.FDCWD, f.target, posix.AT.SYMLINK_NOFOLLOW);
    try testing.expectEqual(@as(u32, 0o750), @as(u32, @intCast(target_stat.mode)) & 0o7777);
}

fn ownStagingCount(target: []const u8) usize {
    var pbuf: [64]u8 = undefined;
    const prefix = std.fmt.bufPrint(&pbuf, ".restore-{d}-", .{std.c.getpid()}) catch return 1;
    var dir = std.fs.openDirAbsolute(target, .{ .iterate = true }) catch return 1;
    defer dir.close();
    var it = dir.iterate();
    var n: usize = 0;
    while (it.next() catch null) |entry| {
        if (std.mem.startsWith(u8, entry.name, prefix)) n += 1;
    }
    return n;
}

const SidecarSweepCheck = struct {
    target: []const u8,
    must_exist: []const u8 = "",
    must_not_exist: []const u8 = "",
    malformed_name: []const u8 = "",
    all_sidecars_gone: bool = false,
    check_no_data: bool = false,
    ok: bool = false,
    ran: bool = false,

    fn hook(ctx: ?*anyopaque, stage: Stage) void {
        const self: *SidecarSweepCheck = @ptrCast(@alignCast(ctx.?));
        if (stage != .after_sidecar_sweep) return;
        self.ran = true;
        var good = true;
        if (self.all_sidecars_gone and (countSidecarFiles(self.target) catch 1) != 0) good = false;
        if (self.must_not_exist.len > 0 and (existsEntry(self.target, self.must_not_exist) catch true)) good = false;
        if (self.must_exist.len > 0 and !(existsEntry(self.target, self.must_exist) catch false)) good = false;
        if (self.malformed_name.len > 0 and !(existsEntry(self.target, self.malformed_name) catch false)) good = false;
        // Runs before R2 creates its own staging directory/file (stale staging
        // from a crashed child may still be present before cleanupStaleRestores).
        if ((ownStagingCount(self.target)) != 0) good = false;
        if (self.check_no_data and (existsEntry(self.target, "data.mdb") catch true)) good = false;
        self.ok = good;
    }
};

test "sidecar sweep removes crashed restore sidecars before next staged file and before failure" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();

    // R1 crashes after sidecar publish and before data.mdb rename.
    const status = try killRestoreAtStage(&f, f.target, f.backup_a, true, .after_sidecar_publish);
    try testing.expect(posix.W.IFSIGNALED(status));
    try testing.expect(try countSidecarFiles(f.target) >= 2);
    var r1_per_buf: [46]u8 = undefined;
    var r1_per_name: []const u8 = "";
    {
        var dir = try std.fs.openDirAbsolute(f.target, .{ .iterate = true });
        defer dir.close();
        var it = dir.iterate();
        while (try it.next()) |entry| {
            if (restore_trace.isPerRestoreSidecarName(entry.name)) {
                @memcpy(r1_per_buf[0..entry.name.len], entry.name);
                r1_per_name = r1_per_buf[0..entry.name.len];
                break;
            }
        }
    }
    try testing.expect(r1_per_name.len > 0);

    // R2 runs: sweep must already have removed R1's sidecars before R2 creates
    // its staging directory/file. Then R2 fails at rename and leaves no sidecars.
    var state = SidecarSweepCheck{
        .target = f.target,
        .all_sidecars_gone = true,
        .must_not_exist = r1_per_name,
    };
    var control: TestControl = .{};
    control.reset();
    control.hook = SidecarSweepCheck.hook;
    control.hook_ctx = &state;
    control.fail_rename = error.AccessDenied;
    switch (run(f.options(f.target, f.backup_a, true, &control))) {
        .ok => return error.ExpectedFailure,
        .failed => |failed| {
            try testing.expectEqualStrings("RenameFailed", failed.failure.name());
            try testing.expect(!failed.target_changed);
        },
    }
    try testing.expect(state.ran and state.ok);
    try testing.expectEqual(@as(usize, 0), try countSidecarFiles(f.target));
    try expectDisplayName(f.target, "Old Target");
}

test "sidecar sweep keeps active-matching sidecar and leaves malformed sidecars" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();

    var dpath_buf: [512]u8 = undefined;
    const dpath = try concatPath(&dpath_buf, f.target, "data.mdb");
    const dst = try posix.fstatat(posix.AT.FDCWD, dpath, 0);
    const active_ino: u64 = @intCast(dst.ino);

    // Matching valid sidecar A and stale valid sidecar B use explicit inode
    // numbers (does not depend on the filesystem reusing an inode).
    var tr_a: restore_trace.Trace = .{
        .restore_id = [_]u8{0xaa} ** 16,
        .manifest_digest = [_]u8{0x11} ** 32,
        .manifest_size = 180,
        .data_size = 8192,
        .staged_ino = active_ino,
    };
    var tr_b = tr_a;
    tr_b.restore_id = [_]u8{0xbb} ** 16;
    tr_b.staged_ino = active_ino + 999_999_999;

    var sb: [restore_trace.MAX_TRACE_BYTES]u8 = undefined;
    var ab: [46]u8 = undefined;
    const name_a = try testing.allocator.dupe(u8, restore_trace.perRestoreName(&ab, &tr_a.restore_id));
    defer testing.allocator.free(name_a);
    var bb: [46]u8 = undefined;
    const name_b = try testing.allocator.dupe(u8, restore_trace.perRestoreName(&bb, &tr_b.restore_id));
    defer testing.allocator.free(name_b);

    var path_buf: [512]u8 = undefined;
    try writeFileMode(try concatPath(&path_buf, f.target, name_a), try restore_trace.encodeTrace(&sb, &tr_a), 0o600);
    try writeFileMode(try concatPath(&path_buf, f.target, name_b), try restore_trace.encodeTrace(&sb, &tr_b), 0o600);
    // Fixed restore.trace matching active inode too (hard link to A's file or own file).
    try writeFileMode(try concatPath(&path_buf, f.target, "restore.trace"), try restore_trace.encodeTrace(&sb, &tr_a), 0o600);

    // Malformed sidecar C at a per-restore name: must stay during sweep.
    const mal_name = "restore.trace.cccccccccccccccccccccccccccccccc";
    try testing.expect(restore_trace.isPerRestoreSidecarName(mal_name));
    try writeFileMode(try concatPath(&path_buf, f.target, mal_name), "malformed sidecar bytes", 0o600);

    var state = SidecarSweepCheck{
        .target = f.target,
        .must_exist = name_a,
        .must_not_exist = name_b,
        .malformed_name = mal_name,
    };
    var control: TestControl = .{};
    control.reset();
    control.hook = SidecarSweepCheck.hook;
    control.hook_ctx = &state;
    switch (run(f.options(f.target, f.backup_a, true, &control))) {
        .ok => {},
        .failed => |failed| {
            std.debug.print("restore failed {s}: {s}\n", .{ failed.failure.name(), failed.failure.detail() });
            return error.ExpectedSuccess;
        },
    }
    try testing.expect(state.ran and state.ok);
}

test "sidecar sweep without data.mdb removes all valid sidecars before staging" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();

    try makePrivateDir(f.fresh);
    try testing.expect(!try existsEntry(f.fresh, "data.mdb"));
    var tr: restore_trace.Trace = .{
        .restore_id = [_]u8{0xdd} ** 16,
        .manifest_digest = [_]u8{0x22} ** 32,
        .manifest_size = 180,
        .data_size = 8192,
        .staged_ino = 424242,
    };
    var sb: [restore_trace.MAX_TRACE_BYTES]u8 = undefined;
    var path_buf: [512]u8 = undefined;
    try writeFileMode(try concatPath(&path_buf, f.fresh, "restore.trace"), try restore_trace.encodeTrace(&sb, &tr), 0o600);
    var pb: [46]u8 = undefined;
    try writeFileMode(try concatPath(&path_buf, f.fresh, restore_trace.perRestoreName(&pb, &tr.restore_id)), try restore_trace.encodeTrace(&sb, &tr), 0o600);

    var state = SidecarSweepCheck{
        .target = f.fresh,
        .all_sidecars_gone = true,
        .check_no_data = true,
    };
    var control: TestControl = .{};
    control.reset();
    control.hook = SidecarSweepCheck.hook;
    control.hook_ctx = &state;
    switch (run(f.options(f.fresh, f.backup_a, false, &control))) {
        .ok => {},
        .failed => |failed| {
            std.debug.print("restore failed {s}: {s}\n", .{ failed.failure.name(), failed.failure.detail() });
            return error.ExpectedSuccess;
        },
    }
    try testing.expect(state.ran and state.ok);
    try testing.expect(try existsEntry(f.fresh, "data.mdb"));
}

test "RunningDaemon.start returns DaemonNotReady without double wait when child exits early" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();

    var key_buf: [512]u8 = undefined;
    const saved_key = f.key_path;
    f.key_path = try concatPath(&key_buf, f.root, "missing-key-for-early-exit");
    defer f.key_path = saved_key;

    var sock_buf: [512]u8 = undefined;
    const sock = try concatPath(&sock_buf, f.root, "s.sock");
    try testing.expectError(error.DaemonNotReady, RunningDaemon.start(&f, f.target, sock));
    try testing.expect(!try existsEntry(f.root, "s.sock"));
}
