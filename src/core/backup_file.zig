//! # Backup file sink
//!
//! The file sink runs on the job's sink thread and owns every filesystem
//! operation below the configured backup directory: staging creation, paced
//! data writes, hashing, fsyncs, manifest creation, the atomic publish
//! rename and cleanup. The backup directory fd is owned by the backup
//! service and stays open until the service is released.
//!
//! ## Pacing
//!
//! Output writes to `data.mdb` spend bytes from a token bucket with a
//! 1 MiB capacity refilled from the monotonic clock at `max_write_rate`
//! bytes per second. When a write must wait, the sink waits on the job
//! condition until the deadline; a cancel broadcasts that condition and is
//! observed before the wait returns. While receiving, the sink also fsyncs
//! the staging data file after every `SYNC_INTERVAL_BYTES` written, so dirty
//! backup output stays bounded; cancel is checked around each sync and the
//! final hash pass still fsyncs the complete file before publication.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const backup = @import("backup");
const backup_manifest = @import("backup_manifest");
const openssl = @import("openssl");

const assert = std.debug.assert;

/// Longest backup directory name component plus the daemon-generated name.
pub const MAX_NAME_LEN = 64;
/// Manifest format 1 is at most 256 bytes.
pub const MAX_MANIFEST_LEN = backup_manifest.MAX_MANIFEST_LEN;
/// Pacer bucket capacity; also the largest single pacing wait cycle.
pub const PACING_CAPACITY: u64 = 1024 * 1024;
/// Sync the staging data file on the sink thread after this many bytes.
pub const SYNC_INTERVAL_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum candidate final names tried by one publish before failing with
/// `error.BackupNameCollisionLimit`. Counters advance within one UTC second.
pub const PUBLISH_MAX_ATTEMPTS: u32 = 64;
const IO_BUFFER_LEN: usize = 64 * 1024;

const log = std.log.scoped(.backup_file);
const failure_log = if (builtin.is_test) log.warn else log.err;

pub const Stage = enum {
    prepare_mkdir,
    prepare_dir_open,
    prepare_data_open,
    receive_write,
    receive_sync,
    receive_after_eof,
    hash_open,
    hash_read,
    data_fsync,
    manifest_create,
    manifest_write,
    manifest_fsync,
    staging_fsync,
    rename,
    dir_fsync,
    cleanup,
};

/// Test seam: block the sink at one stage or fail that stage. All waits use
/// the control condition and are released explicitly by the test.
pub const TestControl = struct {
    mu: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    block_stage: ?Stage = null,
    block_release: bool = false,
    entered_stage: ?Stage = null,
    fail_stage: ?Stage = null,
    fail_error: anyerror = error.InputOutput,
    fixed_timestamp: ?u64 = null,
    fsync_data: u32 = 0,
    fsync_manifest: u32 = 0,
    fsync_staging: u32 = 0,
    fsync_dir: u32 = 0,
    fsync_sync: u32 = 0,
    sync_interval_bytes: ?u64 = null,

    pub fn reset(self: *TestControl) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.block_stage = null;
        self.block_release = false;
        self.entered_stage = null;
        self.fail_stage = null;
        self.fail_error = error.InputOutput;
        self.fixed_timestamp = null;
        self.fsync_data = 0;
        self.fsync_manifest = 0;
        self.fsync_staging = 0;
        self.fsync_dir = 0;
        self.fsync_sync = 0;
        self.sync_interval_bytes = null;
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

    pub fn failAt(self: *TestControl, stage: Stage, err: anyerror) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.fail_stage = stage;
        self.fail_error = err;
    }

    fn point(self: *TestControl, stage: Stage) anyerror!void {
        if (self.block_stage == stage) {
            self.mu.lock();
            self.entered_stage = stage;
            self.cond.broadcast();
            while (!self.block_release) {
                self.cond.wait(&self.mu);
            }
            self.mu.unlock();
        }
        if (self.fail_stage == stage) return self.fail_error;
    }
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

fn realtimeSeconds() u64 {
    const ts = posix.clock_gettime(.REALTIME) catch return 0;
    if (ts.sec < 0) return 0;
    return @intCast(ts.sec);
}

fn formatBackupTimestamp(buf: *[20]u8, seconds: u64) []const u8 {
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

fn writeAll(fd: posix.fd_t, bytes: []const u8) !void {
    var off: usize = 0;
    while (off < bytes.len) {
        const n = try posix.write(fd, bytes[off..]);
        if (n == 0) return error.WriteZero;
        off += n;
    }
}

const SyncStep = struct {
    sync: bool,
    pending: u64,
};

/// Account for one written buffer against the receive sync interval.
fn syncAfterWrite(pending: u64, written: u64, interval: u64) SyncStep {
    assert(interval > 0);
    const total = std.math.add(u64, pending, written) catch
        return .{ .sync = true, .pending = 0 };
    if (total < interval) return .{ .sync = false, .pending = total };
    return .{ .sync = true, .pending = total % interval };
}

fn checkDescriptor(
    st: posix.Stat,
    expected_type: u32,
    expected_mode: u32,
    expected_uid: u32,
) !void {
    if ((@as(u32, @intCast(st.mode)) & posix.S.IFMT) != expected_type) return error.WrongType;
    if (@as(u32, @intCast(st.uid)) != expected_uid) return error.OwnerMismatch;
    if ((@as(u32, @intCast(st.mode)) & 0o7777) != expected_mode) return error.InvalidMode;
}

pub const FileSink = struct {
    root_fd: posix.fd_t,
    dir_path: []const u8,
    max_write_rate: u64,
    temp_id: u64,
    backup_id: u64,

    staging_name_buf: [MAX_NAME_LEN]u8 = undefined,
    staging_name_len: usize = 0,
    staging_created: bool = false,
    staging_dirfd: posix.fd_t = -1,
    data_fd: posix.fd_t = -1,
    renamed_final: bool = false,
    final_name_buf: [MAX_NAME_LEN]u8 = undefined,
    final_name_len: usize = 0,
    copied_bytes: u64 = 0,
    digest_hex: [64]u8 = undefined,
    manifest_buf: [MAX_MANIFEST_LEN]u8 = undefined,
    manifest_len: usize = 0,

    tokens: u64 = 0,
    sync_interval_bytes: u64 = SYNC_INTERVAL_BYTES,
    bytes_since_sync: u64 = 0,
    last_refill_ns: u64 = 0,
    started_ns: u64 = 0,
    receive_started_ns: u64 = 0,
    receive_done_ns: u64 = 0,
    hash_started_ns: u64 = 0,
    hash_done_ns: u64 = 0,
    publish_started_ns: u64 = 0,
    publish_done_ns: u64 = 0,

    test_control: if (builtin.is_test) ?*TestControl else void =
        if (builtin.is_test) null else {},

    const vtable = backup.Sink.VTable{
        .prepare = prepareFn,
        .receive = receiveFn,
        .hash = hashFn,
        .publish = publishFn,
        .cleanup = cleanupFn,
    };

    pub fn init(
        root_fd: posix.fd_t,
        dir_path: []const u8,
        max_write_rate: u64,
        temp_id: u64,
        backup_id: u64,
    ) FileSink {
        assert(max_write_rate >= 1);
        return .{
            .root_fd = root_fd,
            .dir_path = dir_path,
            .max_write_rate = max_write_rate,
            .sync_interval_bytes = SYNC_INTERVAL_BYTES,
            .temp_id = temp_id,
            .backup_id = backup_id,
        };
    }

    pub fn interface(self: *FileSink) backup.Sink {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn testPoint(self: *FileSink, stage: Stage) anyerror!void {
        if (builtin.is_test) {
            if (self.test_control) |control| try control.point(stage);
        }
    }

    fn stagingName(self: *const FileSink) []const u8 {
        return self.staging_name_buf[0..self.staging_name_len];
    }

    fn finalName(self: *const FileSink) []const u8 {
        return self.final_name_buf[0..self.final_name_len];
    }

    pub fn resultPath(self: *const FileSink, out: []u8) ![]const u8 {
        if (!self.renamed_final) return error.NotPublished;
        const name = self.finalName();
        if (self.dir_path.len + 1 + name.len > out.len) return error.NameTooLong;
        @memcpy(out[0..self.dir_path.len], self.dir_path);
        out[self.dir_path.len] = '/';
        @memcpy(out[self.dir_path.len + 1 ..][0..name.len], name);
        return out[0 .. self.dir_path.len + 1 + name.len];
    }

    fn prepareFn(ctx: *anyopaque, job: *backup.Job) anyerror!void {
        const self: *FileSink = @ptrCast(@alignCast(ctx));
        return self.prepare(job);
    }

    fn receiveFn(ctx: *anyopaque, job: *backup.Job, sink_fd: posix.fd_t) anyerror!void {
        const self: *FileSink = @ptrCast(@alignCast(ctx));
        return self.receive(job, sink_fd);
    }

    fn hashFn(ctx: *anyopaque, job: *backup.Job) anyerror!void {
        const self: *FileSink = @ptrCast(@alignCast(ctx));
        return self.hash(job);
    }

    fn publishFn(ctx: *anyopaque, job: *backup.Job) anyerror!void {
        const self: *FileSink = @ptrCast(@alignCast(ctx));
        return self.publish(job);
    }

    fn cleanupFn(ctx: *anyopaque, job: *backup.Job) void {
        const self: *FileSink = @ptrCast(@alignCast(ctx));
        self.cleanup(job);
    }

    fn prepare(self: *FileSink, job: *backup.Job) !void {
        const euid: u32 = @intCast(posix.geteuid());
        self.started_ns = monotonicNs() catch 0;
        const pid: posix.pid_t = std.c.getpid();
        self.staging_name_len = (std.fmt.bufPrint(
            &self.staging_name_buf,
            ".tmp-{d}-{d}",
            .{ pid, self.temp_id },
        ) catch return error.NameTooLong).len;

        try self.testPoint(.prepare_mkdir);
        posix.mkdirat(self.root_fd, self.stagingName(), 0o700) catch |err| return err;
        self.staging_created = true;
        errdefer self.cleanup(job);
        try self.testPoint(.prepare_dir_open);

        const dir_flags: posix.O = .{
            .ACCMODE = .RDONLY,
            .DIRECTORY = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        };
        self.staging_dirfd = try posix.openat(self.root_fd, self.stagingName(), dir_flags, 0);
        try posix.fchmod(self.staging_dirfd, 0o700);
        const dst = try posix.fstat(self.staging_dirfd);
        checkDescriptor(dst, posix.S.IFDIR, 0o700, euid) catch |err| return err;

        try self.testPoint(.prepare_data_open);
        const data_flags: posix.O = .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .EXCL = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        };
        self.data_fd = try posix.openat(self.staging_dirfd, "data.mdb", data_flags, 0o600);
        try posix.fchmod(self.data_fd, 0o600);
        const data_stat = try posix.fstat(self.data_fd);
        checkDescriptor(data_stat, posix.S.IFREG, 0o600, euid) catch |err| return err;
        if (data_stat.nlink != 1) return error.MultipleLinks;

        self.tokens = PACING_CAPACITY;
        self.bytes_since_sync = 0;
        self.last_refill_ns = monotonicNs() catch 0;
        self.receive_started_ns = self.last_refill_ns;
    }

    fn checkCancel(job: *backup.Job) error{BackupCanceled}!void {
        if (job.cancelRequested()) return error.BackupCanceled;
    }

    fn syncInterval(self: *const FileSink) u64 {
        if (builtin.is_test) {
            if (self.test_control) |control| {
                if (control.sync_interval_bytes) |interval| return interval;
            }
        }
        return self.sync_interval_bytes;
    }

    fn syncReceiveData(self: *FileSink) !void {
        try posix.fsync(self.data_fd);
        if (builtin.is_test) {
            if (self.test_control) |control| control.fsync_sync += 1;
        }
    }

    fn syncData(self: *FileSink, fd: posix.fd_t) !void {
        try posix.fsync(fd);
        if (builtin.is_test) {
            if (self.test_control) |control| control.fsync_data += 1;
        }
    }

    fn syncManifest(self: *FileSink, fd: posix.fd_t) !void {
        try posix.fsync(fd);
        if (builtin.is_test) {
            if (self.test_control) |control| control.fsync_manifest += 1;
        }
    }

    fn syncStaging(self: *FileSink) !void {
        try posix.fsync(self.staging_dirfd);
        if (builtin.is_test) {
            if (self.test_control) |control| control.fsync_staging += 1;
        }
    }

    fn fsyncDirectory(self: *FileSink) !void {
        try posix.fsync(self.root_fd);
        if (builtin.is_test) {
            if (self.test_control) |control| control.fsync_dir += 1;
        }
    }

    fn publishTimestamp(self: *const FileSink) u64 {
        if (builtin.is_test) {
            if (self.test_control) |control| {
                if (control.fixed_timestamp) |fixed| return fixed;
            }
        }
        return realtimeSeconds();
    }

    fn refill(self: *FileSink, now_ns: u64) void {
        if (now_ns <= self.last_refill_ns) {
            if (now_ns < self.last_refill_ns) self.last_refill_ns = now_ns;
            return;
        }
        const elapsed = now_ns - self.last_refill_ns;
        const added_u128 = (@as(u128, elapsed) * @as(u128, self.max_write_rate)) /
            std.time.ns_per_s;
        const added: u64 = @intCast(@min(added_u128, @as(u128, PACING_CAPACITY)));
        self.tokens = @min(PACING_CAPACITY, self.tokens +| added);
        self.last_refill_ns = now_ns;
    }

    fn pace(self: *FileSink, job: *backup.Job, bytes: u64) !void {
        var remaining = bytes;
        while (remaining > 0) {
            try checkCancel(job);
            const chunk = @min(remaining, PACING_CAPACITY);
            var now = try monotonicNs();
            self.refill(now);
            if (self.tokens < chunk) {
                const deficit = chunk - self.tokens;
                const wait_u128 = (@as(u128, deficit) * std.time.ns_per_s +
                    @as(u128, self.max_write_rate) - 1) / @as(u128, self.max_write_rate);
                const wait_ns: u64 = @intCast(wait_u128);
                const deadline = std.math.add(u64, now, wait_ns) catch std.math.maxInt(u64);
                if (!job.awaitPacingDeadline(deadline)) return error.BackupCanceled;
                now = try monotonicNs();
                self.refill(now);
                continue;
            }
            self.tokens -= chunk;
            remaining -= chunk;
        }
    }

    fn receive(self: *FileSink, job: *backup.Job, sink_fd: posix.fd_t) !void {
        self.receive_started_ns = monotonicNs() catch self.receive_started_ns;
        var buf: [IO_BUFFER_LEN]u8 = undefined;
        while (true) {
            try checkCancel(job);
            const n = posix.read(sink_fd, &buf) catch |err| switch (err) {
                error.WouldBlock => return error.UnexpectedWouldBlock,
                else => return err,
            };
            if (n == 0) break;
            try self.pace(job, n);
            try self.testPoint(.receive_write);
            try checkCancel(job);
            try writeAll(self.data_fd, buf[0..n]);
            self.copied_bytes += n;
            const step = syncAfterWrite(self.bytes_since_sync, n, self.syncInterval());
            self.bytes_since_sync = step.pending;
            if (step.sync) {
                try checkCancel(job);
                try self.testPoint(.receive_sync);
                try checkCancel(job);
                try self.syncReceiveData();
                try checkCancel(job);
            }
        }
        try checkCancel(job);
        try self.testPoint(.receive_after_eof);
        if (self.data_fd >= 0) {
            posix.close(self.data_fd);
            self.data_fd = -1;
        }
        self.receive_done_ns = monotonicNs() catch 0;
    }

    fn hash(self: *FileSink, job: *backup.Job) !void {
        self.hash_started_ns = monotonicNs() catch 0;
        try checkCancel(job);
        try self.testPoint(.hash_open);
        const flags: posix.O = .{
            .ACCMODE = .RDWR,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        };
        const fd = try posix.openat(self.staging_dirfd, "data.mdb", flags, 0);
        defer posix.close(fd);
        const euid: u32 = @intCast(posix.geteuid());
        const st = try posix.fstat(fd);
        checkDescriptor(st, posix.S.IFREG, 0o600, euid) catch |err| return err;
        if (st.nlink != 1) return error.MultipleLinks;
        if (st.size < 0 or @as(u64, @intCast(st.size)) != self.copied_bytes) {
            return error.StagingSizeMismatch;
        }

        var hasher = try openssl.Sha256.init();
        defer hasher.deinit();
        var remaining = self.copied_bytes;
        var buf: [IO_BUFFER_LEN]u8 = undefined;
        while (remaining > 0) {
            try checkCancel(job);
            try self.testPoint(.hash_read);
            try checkCancel(job);
            const want: usize = @intCast(@min(remaining, buf.len));
            const n = try posix.read(fd, buf[0..want]);
            if (n == 0) return error.StagingTruncated;
            try hasher.update(buf[0..n]);
            remaining -= n;
        }
        var digest: [32]u8 = undefined;
        try hasher.final(&digest);
        self.digest_hex = std.fmt.bytesToHex(digest, .lower);
        try checkCancel(job);

        try self.testPoint(.data_fsync);
        try checkCancel(job);
        try self.syncData(fd);
        try checkCancel(job);

        const manifest_text = backup_manifest.format(&self.manifest_buf, self.copied_bytes, &digest);
        self.manifest_len = manifest_text.len;

        try checkCancel(job);
        try self.testPoint(.manifest_create);
        const manifest_flags: posix.O = .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .EXCL = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        };
        const mfd = try posix.openat(self.staging_dirfd, "manifest", manifest_flags, 0o600);
        defer posix.close(mfd);
        try posix.fchmod(mfd, 0o600);
        const mst = try posix.fstat(mfd);
        checkDescriptor(mst, posix.S.IFREG, 0o600, euid) catch |err| return err;
        if (mst.nlink != 1) return error.MultipleLinks;

        try self.testPoint(.manifest_write);
        try checkCancel(job);
        try writeAll(mfd, self.manifest_buf[0..self.manifest_len]);
        try checkCancel(job);
        try self.testPoint(.manifest_fsync);
        try checkCancel(job);
        try self.syncManifest(mfd);
        try checkCancel(job);

        try self.testPoint(.staging_fsync);
        try checkCancel(job);
        try self.syncStaging();
        try checkCancel(job);
        self.hash_done_ns = monotonicNs() catch 0;
    }

    fn publish(self: *FileSink, job: *backup.Job) !void {
        self.publish_started_ns = monotonicNs() catch 0;
        var timestamp_buf: [20]u8 = undefined;
        const timestamp = formatBackupTimestamp(&timestamp_buf, self.publishTimestamp());
        var counter = self.backup_id;

        var published = false;
        var attempt: u32 = 0;
        while (attempt < PUBLISH_MAX_ATTEMPTS) : (attempt += 1) {
            self.final_name_len = (std.fmt.bufPrint(
                &self.final_name_buf,
                "backup-{s}-{d}",
                .{ timestamp, counter },
            ) catch return error.NameTooLong).len;

            const existing = posix.fstatat(
                self.root_fd,
                self.finalName(),
                posix.AT.SYMLINK_NOFOLLOW,
            ) catch |err| switch (err) {
                error.FileNotFound => null,
                else => return err,
            };
            if (existing != null) {
                counter = std.math.add(u64, counter, 1) catch
                    return error.BackupNameCollisionLimit;
                continue;
            }

            try self.testPoint(.rename);
            // Exclusive backup directory lock bars other daemons here, and a
            // directory rename never replaces a file, symlink or non-empty dir.
            // Only an empty dir made by a non-daemon between check and rename
            // could be replaced, losing no data; collisions use next counter.
            posix.renameat(
                self.root_fd,
                self.stagingName(),
                self.root_fd,
                self.finalName(),
            ) catch |err| {
                if (err == error.PathAlreadyExists or err == error.NotDir) {
                    counter = std.math.add(u64, counter, 1) catch
                        return error.BackupNameCollisionLimit;
                    continue;
                }
                return err;
            };
            published = true;
            break;
        }
        if (!published) {
            failure_log(
                "backup publish name collision limit reached: dir={s} timestamp={s} attempts={d}",
                .{ self.dir_path, timestamp, PUBLISH_MAX_ATTEMPTS },
            );
            return error.BackupNameCollisionLimit;
        }
        self.backup_id = counter;
        self.renamed_final = true;
        if (self.staging_dirfd >= 0) {
            posix.close(self.staging_dirfd);
            self.staging_dirfd = -1;
        }
        self.testPoint(.dir_fsync) catch |err| {
            failure_log(
                "backup publish fsync failed after rename: path={s} error={s} durability uncertain",
                .{ self.dir_path, @errorName(err) },
            );
            return err;
        };
        self.fsyncDirectory() catch |err| {
            failure_log(
                "backup publish fsync failed after rename: path={s} error={s} durability uncertain",
                .{ self.dir_path, @errorName(err) },
            );
            return err;
        };
        self.publish_done_ns = monotonicNs() catch 0;
        self.logSuccess(job);
    }

    fn logSuccess(self: *FileSink, job: *backup.Job) void {
        var path_buf: [posix.PATH_MAX]u8 = undefined;
        const path = self.resultPath(&path_buf) catch self.dir_path;
        const stats = job.copyStats();
        const duration_ns = self.publish_done_ns -| self.started_ns;
        const copy_ns = stats.copy_ns;
        const hash_ns = self.hash_done_ns -| self.hash_started_ns;
        const source_growth: i64 = @as(i64, @intCast(stats.source_bytes_after)) -
            @as(i64, @intCast(stats.source_bytes_before));
        log.info(
            "backup complete: path={s} duration_ms={d} copy_ms={d} hash_fsync_ms={d} " ++
                "bytes={d} sha256={s} source_growth_bytes={d} rate_bytes_per_s={d}",
            .{
                path,
                @as(f64, @floatFromInt(duration_ns)) / std.time.ns_per_ms,
                @as(f64, @floatFromInt(copy_ns)) / std.time.ns_per_ms,
                @as(f64, @floatFromInt(hash_ns)) / std.time.ns_per_ms,
                self.copied_bytes,
                self.digest_hex,
                source_growth,
                self.max_write_rate,
            },
        );
    }

    fn cleanup(self: *FileSink, job: *backup.Job) void {
        if (self.data_fd >= 0) {
            posix.close(self.data_fd);
            self.data_fd = -1;
        }
        if (self.staging_dirfd >= 0) {
            if (!self.renamed_final) {
                posix.unlinkat(self.staging_dirfd, "manifest", 0) catch |err| switch (err) {
                    error.FileNotFound => {},
                    else => failure_log("backup cleanup unlink manifest failed: {s}", .{
                        @errorName(err),
                    }),
                };
                posix.unlinkat(self.staging_dirfd, "data.mdb", 0) catch |err| switch (err) {
                    error.FileNotFound => {},
                    else => failure_log("backup cleanup unlink data failed: {s}", .{
                        @errorName(err),
                    }),
                };
            }
            posix.close(self.staging_dirfd);
            self.staging_dirfd = -1;
        }
        if (!self.renamed_final and self.staging_created) {
            posix.unlinkat(self.root_fd, self.stagingName(), posix.AT.REMOVEDIR) catch |err| switch (err) {
                error.FileNotFound => {},
                else => failure_log("backup cleanup staging dir failed: {s}", .{@errorName(err)}),
            };
        }
        self.staging_created = false;
        _ = job;
    }
};

const testing = std.testing;

test "backup timestamp formatting is UTC compact" {
    var buf: [20]u8 = undefined;
    try testing.expectEqualStrings("19700101T000000Z", formatBackupTimestamp(&buf, 0));
    try testing.expectEqualStrings(
        "20211206T134522Z",
        formatBackupTimestamp(&buf, 1638798322),
    );
}

test "pacer tokens refill at the configured rate" {
    var sink = FileSink.init(-1, "/x", 2 * 1024 * 1024, 1, 1);
    sink.tokens = 0;
    sink.last_refill_ns = 1000;
    sink.refill(1000 + std.time.ns_per_s / 2);
    try testing.expectEqual(@as(u64, 1024 * 1024), sink.tokens);
    sink.refill(1000 + std.time.ns_per_s * 10);
    try testing.expectEqual(@as(u64, PACING_CAPACITY), sink.tokens);
}

test "receive sync interval arithmetic at zero, exact multiples and partial blocks" {
    const interval: u64 = 16;
    // No bytes written: no sync and nothing pending.
    try testing.expectEqual(SyncStep{ .sync = false, .pending = 0 }, syncAfterWrite(0, 0, interval));
    // A partial block stays pending until the interval is reached.
    try testing.expectEqual(SyncStep{ .sync = false, .pending = 15 }, syncAfterWrite(0, 15, interval));
    try testing.expectEqual(SyncStep{ .sync = false, .pending = 15 }, syncAfterWrite(14, 1, interval));
    // An exact multiple syncs and leaves zero pending.
    try testing.expectEqual(SyncStep{ .sync = true, .pending = 0 }, syncAfterWrite(15, 1, interval));
    try testing.expectEqual(SyncStep{ .sync = true, .pending = 0 }, syncAfterWrite(0, 16, interval));
    // A write crossing the boundary with a trailing partial block syncs at
    // the boundary and keeps only the trailing bytes pending.
    try testing.expectEqual(SyncStep{ .sync = true, .pending = 3 }, syncAfterWrite(0, 19, interval));
    // A large write crossing multiple intervals syncs once and preserves
    // the remainder modulo the interval.
    try testing.expectEqual(SyncStep{ .sync = true, .pending = 2 }, syncAfterWrite(0, 34, interval));
    // The final partial block has no sync of its own; the final data fsync
    // covers it before publication.
    try testing.expectEqual(SyncStep{ .sync = false, .pending = 7 }, syncAfterWrite(3, 4, interval));
}
