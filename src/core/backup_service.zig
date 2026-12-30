//! # Backup service and coordinator
//!
//! A `Service` owns the backup manager, backup-directory lock, coordinator
//! thread, completion rings and the allocated jobs. The coordinator starts
//! one file-sink job at a time, observes job transitions through the
//! manager observer, and posts one completion to the originating worker
//! event loop. The service mutex is never held across storage calls. The
//! only job method called under the service mutex is `Job.snapshot` from
//! `activeSnapshot`, so the lock order is service mutex then job mutex and
//! never the reverse. Job observer notifications take the service mutex only
//! after the job mutex is released, and `on_sink_exit` runs after the sink
//! unlocks the job mutex.
//!
//! ## Ownership and lifetime
//!
//! Service, jobs and file-sink contexts are allocated from the process-wide
//! `smp_allocator`, never from the daemon's allocator. The coordinator owns
//! `Service.active` until the job reaches terminal completion and sets
//! `coordinator_released`. The sink exit callback sets `sink_done`, waits for
//! `coordinator_released`, calls `Job.deinit` (which waits for all manager
//! pins), clears `active` and frees the `ServiceJob`. The coordinator never
//! frees jobs and never waits for pins or a blocked sink. The daemon detaches
//! its owner reference only after stopping the coordinator. If a sink thread
//! is still blocked, the service keeps the backup-directory lock, directory
//! descriptor, job memory and file-sink context alive. The sink thread
//! removes its staging directory when storage returns, releases the service
//! resources last, closes the lock and directory descriptors and frees the
//! backup path and completion rings. The `Service` allocation itself stays
//! valid for process lifetime so a late sink or direct test job can never
//! touch a freed manager mutex. Thus an abandoned sink touches only
//! process-lifetime memory, the standard logger and descriptors still owned
//! by the service.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const born = @import("born");
const backup = @import("backup");
const backup_file = @import("backup_file");
const lmdb_backend = @import("lmdb_backend");

const log = std.log.scoped(.backup_service);
const failure_log = if (builtin.is_test) log.warn else log.err;
const assert = std.debug.assert;

/// Maximum deferred backup requests in flight across all workers.
pub const MAX_REQUESTS: usize = 32;
/// Event loops a service can serve.
pub const LOOPS_MAX: usize = 256;
/// Reply reservation for one backup completion (path frame plus header).
pub const REPLY_RESERVE: usize = posix.PATH_MAX + 64;

pub const ServiceOptions = struct {
    directory: ?[]const u8 = null,
    max_write_rate: u64 = 512 * 1024 * 1024,
    database_path: ?[]const u8 = null,
    key_file_path: ?[]const u8 = null,
};

pub const Status = enum {
    enabled,
    disabled_no_directory,
    disabled_locked,
};

pub const Request = struct {
    loop: u16,
    slot: u32,
    generation: u32,
    request_id: u32,
};

pub const CompletionKind = enum(u8) {
    ok,
    canceled,
    busy,
    disabled,
    failed,
    drop,
};

pub const Completion = struct {
    slot: u32 = 0,
    generation: u32 = 0,
    request_id: u32 = 0,
    kind: CompletionKind = .failed,
    path_len: u16 = 0,
    path_buf: [posix.PATH_MAX]u8 = undefined,
    detail_len: u8 = 0,
    detail_buf: [128]u8 = undefined,

    pub fn path(self: *const Completion) []const u8 {
        return self.path_buf[0..self.path_len];
    }

    pub fn detail(self: *const Completion) []const u8 {
        return self.detail_buf[0..self.detail_len];
    }
};

pub const SubmitError = error{ QueueFull, NotStarted, Disabled, Closed };

const Ring = struct {
    ep: *born.EvPort,
    mutex: std.Thread.Mutex = .{},
    done: []Completion,
    head: usize = 0,
    len: usize = 0,
};

const ServiceJob = struct {
    service: *Service,
    job: backup.Job,
    sink: backup_file.FileSink,
    request: Request,
    client_resolved: bool = false,
    override_kind: ?CompletionKind = null,
    sink_done: bool = false,
    /// The coordinator will no longer read or write this job. The sink thread
    /// waits for this before calling Job.deinit and freeing the ServiceJob.
    coordinator_released: bool = false,
    started_ns: u64 = 0,
};

pub const Service = struct {
    allocator: std.mem.Allocator,
    mutex: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    manager: backup.Manager = .{},

    status: Status = .disabled_no_directory,
    closed: bool = false,
    max_write_rate: u64 = 512 * 1024 * 1024,
    backup_dir_path: ?[]u8 = null,
    dir_fd: posix.fd_t = -1,
    lock_fd: posix.fd_t = -1,
    lmdb_db: ?*lmdb_backend.LmdbBackend = null,
    next_temp_id: std.atomic.Value(u64) = .init(1),
    next_backup_id: std.atomic.Value(u64) = .init(1),

    coordinator: ?std.Thread = null,
    coordinator_started: bool = false,
    coordinator_done: bool = true,
    coordinator_stop: bool = false,
    events_pending: bool = false,
    requests: [MAX_REQUESTS]Request = undefined,
    req_head: usize = 0,
    req_len: usize = 0,
    active: ?*ServiceJob = null,
    live_jobs: u32 = 0,
    owner_detached: bool = false,

    loops: [LOOPS_MAX]Ring = undefined,
    loop_count: u16 = 0,
    outstanding: std.atomic.Value(u32) = .init(0),
    completed_total: std.atomic.Value(u64) = .init(0),
    freed_jobs: std.atomic.Value(u64) = .init(0),

    test_sink: if (builtin.is_test) ?*backup_file.TestControl else void =
        if (builtin.is_test) null else {},

    pub fn create(options: ServiceOptions) !*Service {
        const self = try std.heap.smp_allocator.create(Service);
        self.* = .{ .allocator = std.heap.smp_allocator };
        self.init(options) catch |err| {
            if (self.dir_fd >= 0) posix.close(self.dir_fd);
            if (self.lock_fd >= 0) posix.close(self.lock_fd);
            if (self.backup_dir_path) |path| self.allocator.free(path);
            std.heap.smp_allocator.destroy(self);
            return err;
        };
        return self;
    }

    fn init(self: *Service, options: ServiceOptions) !void {
        self.max_write_rate = options.max_write_rate;
        self.manager.setObserver(.{ .ctx = self, .func = observerFn });
        if (options.directory == null) {
            self.status = .disabled_no_directory;
            return;
        }
        const dir = options.directory.?;
        if (dir.len == 0 or dir.len > posix.PATH_MAX - 80) return error.BackupPathTooLong;
        self.backup_dir_path = try self.allocator.dupe(u8, dir);
        errdefer {
            self.allocator.free(self.backup_dir_path.?);
            self.backup_dir_path = null;
        }
        const euid: u32 = @intCast(posix.geteuid());
        try self.openBackupDirectory(dir, euid);
        try self.checkPathOverlap(options);
        try self.openAndLock(euid);
        if (self.status == .disabled_locked) return;
        self.cleanupStaleTemps();
    }

    fn openBackupDirectory(self: *Service, dir: []const u8, euid: u32) !void {
        const flags: posix.O = .{
            .ACCMODE = .RDONLY,
            .DIRECTORY = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        };
        self.dir_fd = posix.open(dir, flags, 0) catch |err| {
            failure_log("backup directory {s}: open failed ({s})", .{ dir, @errorName(err) });
            return err;
        };
        const st = posix.fstat(self.dir_fd) catch |err| {
            failure_log("backup directory {s}: fstat failed ({s})", .{ dir, @errorName(err) });
            return err;
        };
        if ((@as(u32, @intCast(st.mode)) & posix.S.IFMT) != posix.S.IFDIR) {
            failure_log("backup directory {s}: not a directory", .{dir});
            return error.NotDirectory;
        }
        if (@as(u32, @intCast(st.uid)) != euid) {
            failure_log("backup directory {s}: owner {d}, expected {d}", .{
                dir,
                @as(u32, @intCast(st.uid)),
                euid,
            });
            return error.OwnerMismatch;
        }
        if ((@as(u32, @intCast(st.mode)) & 0o7777) != 0o700) {
            failure_log("backup directory {s}: mode {o:0>4}, expected 0700", .{
                dir,
                @as(u32, @intCast(st.mode)) & 0o7777,
            });
            return error.InvalidMode;
        }
    }

    fn checkPathOverlap(self: *Service, options: ServiceOptions) !void {
        const backup_canon = try canonicalizePath(self.allocator, options.directory.?);
        defer self.allocator.free(backup_canon);
        if (options.database_path) |db_path| {
            const db_canon = try canonicalizePath(self.allocator, db_path);
            defer self.allocator.free(db_canon);
            if (isSameOrInside(backup_canon, db_canon)) {
                failure_log("backup directory {s} is the database directory or inside {s}", .{
                    options.directory.?,
                    db_path,
                });
                return error.BackupInsideDatabase;
            }
        }
        if (options.key_file_path) |key_path| {
            const key_canon = try canonicalizePath(self.allocator, key_path);
            defer self.allocator.free(key_canon);
            if (isSameOrInside(key_canon, backup_canon)) {
                failure_log("backup directory {s} contains the credential key file {s}", .{
                    options.directory.?,
                    key_path,
                });
                return error.KeyInsideBackupDirectory;
            }
        }
    }

    fn openAndLock(self: *Service, euid: u32) !void {
        const lock_name = ".identityd-backup.lock";
        const create_flags: posix.O = .{
            .ACCMODE = .RDWR,
            .CREAT = true,
            .EXCL = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        };
        const fd = posix.openat(self.dir_fd, lock_name, create_flags, 0o600) catch |err| switch (err) {
            error.PathAlreadyExists => blk: {
                const existing_flags: posix.O = .{
                    .ACCMODE = .RDWR,
                    .NOFOLLOW = true,
                    .CLOEXEC = true,
                };
                break :blk try posix.openat(self.dir_fd, lock_name, existing_flags, 0);
            },
            else => {
                failure_log("backup lock {s}/{s}: open failed ({s})", .{
                    self.backup_dir_path.?,
                    lock_name,
                    @errorName(err),
                });
                return err;
            },
        };
        errdefer posix.close(fd);
        try validateLockFile(fd, euid, self.backup_dir_path.?, lock_name);
        try posix.fchmod(fd, 0o600);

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
                failure_log(
                    "BackupDirectoryInUse: backup directory {s} lock {s}/{s} is held by another process; " ++
                        "starting with backup disabled",
                    .{ self.backup_dir_path.?, self.backup_dir_path.?, lock_name },
                );
                posix.close(fd);
                posix.close(self.dir_fd);
                self.dir_fd = -1;
                self.status = .disabled_locked;
                return;
            },
            else => {
                failure_log("backup lock {s}/{s}: locking failed ({s})", .{
                    self.backup_dir_path.?,
                    lock_name,
                    @errorName(err),
                });
                return err;
            },
        };
        self.lock_fd = fd;
        self.status = .enabled;
    }

    fn cleanupStaleTemps(self: *Service) void {
        const euid: u32 = @intCast(posix.geteuid());
        var names: std.ArrayList([]u8) = .empty;
        defer {
            for (names.items) |name| self.allocator.free(name);
            names.deinit(self.allocator);
        }
        var dir = std.fs.Dir{ .fd = self.dir_fd };
        var it = dir.iterate();
        while (true) {
            const maybe = it.next() catch |err| {
                failure_log("backup directory startup cleanup scan failed: {s}", .{
                    @errorName(err),
                });
                break;
            };
            const entry = maybe orelse break;
            if (!std.mem.startsWith(u8, entry.name, ".tmp-")) continue;
            const copy = self.allocator.dupe(u8, entry.name) catch {
                failure_log("backup directory startup cleanup out of memory", .{});
                continue;
            };
            names.append(self.allocator, copy) catch {
                self.allocator.free(copy);
                failure_log("backup directory startup cleanup out of memory", .{});
                continue;
            };
        }
        for (names.items) |name| {
            removeEntryAt(self.dir_fd, name, euid) catch |err| {
                failure_log("backup directory startup cleanup skipped {s}: {s}", .{
                    name,
                    @errorName(err),
                });
            };
        }
    }

    pub fn setLmdbDatabase(self: *Service, db: *lmdb_backend.LmdbBackend) void {
        self.mutex.lock();
        self.lmdb_db = db;
        self.mutex.unlock();
    }

    pub fn isEnabled(self: *const Service) bool {
        return self.status == .enabled;
    }

    pub fn directoryPath(self: *const Service) ?[]const u8 {
        return self.backup_dir_path;
    }

    pub fn hasActiveJob(self: *Service) bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.active != null;
    }

    pub fn completedTotal(self: *Service) u64 {
        return self.completed_total.load(.monotonic);
    }

    pub fn freedTotal(self: *Service) u64 {
        return self.freed_jobs.load(.monotonic);
    }

    pub fn activeSnapshot(self: *Service) ?backup.Snapshot {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.active) |sj| return sj.job.snapshot();
        return null;
    }

    pub fn registerLoop(self: *Service, ep: *born.EvPort) error{ TooManyLoops, OutOfMemory }!u16 {
        if (self.coordinator_started or self.loop_count >= LOOPS_MAX) return error.TooManyLoops;
        const done = try self.allocator.alloc(Completion, MAX_REQUESTS);
        const index = self.loop_count;
        self.loops[index] = .{ .ep = ep, .done = done };
        self.loop_count += 1;
        return index;
    }

    pub fn startCoordinator(self: *Service) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.status != .enabled) return;
        if (self.coordinator_started) return error.AlreadyStarted;
        self.coordinator_stop = false;
        self.events_pending = false;
        self.coordinator_done = false;
        const thread = std.Thread.spawn(.{}, coordinatorMain, .{self}) catch |err| {
            self.coordinator_done = true;
            return err;
        };
        self.coordinator = thread;
        self.coordinator_started = true;
    }

    pub fn stopCoordinator(self: *Service) void {
        self.mutex.lock();
        const thread = if (self.coordinator_started) self.coordinator else null;
        if (thread != null) {
            self.coordinator_stop = true;
            self.cond.broadcast();
        }
        self.mutex.unlock();
        if (thread) |t| t.join();
        self.mutex.lock();
        self.coordinator = null;
        self.coordinator_started = false;
        self.coordinator_done = true;
        self.mutex.unlock();
    }

    pub fn close(self: *Service) void {
        self.mutex.lock();
        if (self.closed) {
            self.mutex.unlock();
            return;
        }
        self.closed = true;
        self.events_pending = true;
        self.cond.broadcast();
        self.mutex.unlock();
        self.manager.close();
        self.jobChanged();
    }

    pub fn detachOwner(self: *Service) void {
        var destroy = false;
        self.mutex.lock();
        if (!self.owner_detached) {
            self.owner_detached = true;
            if (self.live_jobs == 0 and self.coordinator_done and self.active == null) {
                destroy = true;
            }
        }
        self.mutex.unlock();
        if (destroy) self.destroyService();
    }

    fn destroyService(self: *Service) void {
        if (self.lock_fd >= 0) {
            posix.close(self.lock_fd);
            self.lock_fd = -1;
        }
        if (self.dir_fd >= 0) {
            posix.close(self.dir_fd);
            self.dir_fd = -1;
        }
        if (self.backup_dir_path) |path| {
            self.allocator.free(path);
            self.backup_dir_path = null;
        }
        for (self.loops[0..self.loop_count]) |*ring| {
            self.allocator.free(ring.done);
        }
        self.loop_count = 0;
        // The Service struct stays valid for the process lifetime: abandoned
        // sink and direct test jobs may still reference its manager mutex.
    }

    fn destroyJob(self: *Service, sj: *ServiceJob) void {
        _ = self.freed_jobs.fetchAdd(1, .monotonic);
        self.allocator.destroy(sj);
    }

    fn observerFn(ctx: *anyopaque, job: *backup.Job) void {
        _ = job;
        const self: *Service = @ptrCast(@alignCast(ctx));
        self.jobChanged();
    }

    fn jobChanged(self: *Service) void {
        self.mutex.lock();
        self.events_pending = true;
        self.cond.broadcast();
        self.mutex.unlock();
    }

    pub fn submit(
        self: *Service,
        loop: u16,
        slot: u32,
        generation: u32,
        request_id: u32,
    ) SubmitError!void {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.closed) return error.Closed;
        if (self.status != .enabled) return error.Disabled;
        if (!self.coordinator_started) return error.NotStarted;
        if (self.req_len == MAX_REQUESTS or
            self.outstanding.load(.monotonic) >= MAX_REQUESTS)
        {
            return error.QueueFull;
        }
        const tail = (self.req_head + self.req_len) % MAX_REQUESTS;
        self.requests[tail] = .{
            .loop = loop,
            .slot = slot,
            .generation = generation,
            .request_id = request_id,
        };
        self.req_len += 1;
        _ = self.outstanding.fetchAdd(1, .monotonic);
        self.events_pending = true;
        self.cond.signal();
    }

    pub fn popCompletion(self: *Service, loop: u16, out: *Completion) bool {
        if (loop >= self.loop_count) return false;
        const ring = &self.loops[loop];
        var found = false;
        {
            ring.mutex.lock();
            defer ring.mutex.unlock();
            if (ring.len != 0) {
                out.* = ring.done[ring.head];
                ring.head = (ring.head + 1) % MAX_REQUESTS;
                ring.len -= 1;
                found = true;
            }
        }
        if (!found) return false;
        _ = self.outstanding.fetchSub(1, .monotonic);
        return true;
    }

    fn pushCompletion(self: *Service, loop: u16, completion: Completion) void {
        assert(loop < self.loop_count);
        const ring = &self.loops[loop];
        {
            ring.mutex.lock();
            defer ring.mutex.unlock();
            assert(ring.len < ring.done.len);
            ring.done[(ring.head + ring.len) % MAX_REQUESTS] = completion;
            ring.len += 1;
        }
        _ = self.completed_total.fetchAdd(1, .monotonic);
        ring.ep.wake();
    }

    fn sendCompletion(
        self: *Service,
        request: Request,
        kind: CompletionKind,
        path: ?[]const u8,
        detail: ?[]const u8,
    ) void {
        var completion = Completion{
            .slot = request.slot,
            .generation = request.generation,
            .request_id = request.request_id,
            .kind = kind,
        };
        if (path) |p| {
            const n = @min(p.len, completion.path_buf.len);
            @memcpy(completion.path_buf[0..n], p[0..n]);
            completion.path_len = @intCast(n);
        }
        if (detail) |d| {
            const n = @min(d.len, completion.detail_buf.len);
            @memcpy(completion.detail_buf[0..n], d[0..n]);
            completion.detail_len = @intCast(n);
        }
        self.pushCompletion(request.loop, completion);
    }

    fn sinkDone(self: *Service, sj: *ServiceJob) void {
        var free_service = false;
        self.mutex.lock();
        sj.sink_done = true;
        self.events_pending = true;
        self.cond.broadcast();
        while (!sj.coordinator_released) self.cond.wait(&self.mutex);
        self.mutex.unlock();

        // Job.deinit waits for manager pins, then the sink thread frees the
        // ServiceJob. A pinned job cannot be freed here.
        sj.job.deinit();

        self.mutex.lock();
        if (self.active == sj) self.active = null;
        assert(self.live_jobs > 0);
        self.live_jobs -= 1;
        self.events_pending = true;
        self.cond.broadcast();
        if (self.owner_detached and self.live_jobs == 0 and
            self.coordinator_done and self.active == null)
        {
            free_service = true;
        }
        self.mutex.unlock();
        if (free_service) self.destroyService();
        self.destroyJob(sj);
    }

    fn sinkExitedCallback(job: *backup.Job) void {
        const sj: *ServiceJob = @ptrCast(@alignCast(job.user_data.?));
        sj.service.sinkDone(sj);
    }

    fn jobStateTerminal(state: backup.State) bool {
        return switch (state) {
            .done, .failed, .cancelled => true,
            else => false,
        };
    }

    fn failureDetail(snapshot: backup.Snapshot) []const u8 {
        if (snapshot.failure) |err| {
            return switch (err) {
                error.CopyFailed => if (snapshot.copy_rc == -30784) "MDB_INCOMPATIBLE" else "BackupFailed",
                else => @errorName(err),
            };
        }
        return "BackupFailed";
    }

    fn completeActive(self: *Service, sj: *ServiceJob) bool {
        if (sj.client_resolved) return false;
        const snapshot = sj.job.snapshot();
        switch (snapshot.state) {
            .done => {
                var path_buf: [posix.PATH_MAX]u8 = undefined;
                const path = sj.sink.resultPath(&path_buf) catch {
                    sj.client_resolved = true;
                    self.sendCompletion(sj.request, .failed, null, "BackupFailed");
                    return true;
                };
                sj.client_resolved = true;
                self.sendCompletion(sj.request, .ok, path, null);
                return true;
            },
            .failed => {
                const detail = failureDetail(snapshot);
                sj.client_resolved = true;
                self.sendCompletion(sj.request, .failed, null, detail);
                failure_log("backup failed: request_id={d} state=failed error={s}", .{
                    sj.request.request_id,
                    detail,
                });
                return true;
            },
            .cancelled => {
                const kind = sj.override_kind orelse .canceled;
                sj.client_resolved = true;
                switch (kind) {
                    .busy => self.sendCompletion(sj.request, .busy, null, null),
                    .disabled => self.sendCompletion(sj.request, .disabled, null, null),
                    else => self.sendCompletion(sj.request, .canceled, null, null),
                }
                if (kind == .canceled) {
                    log.info("backup cancelled: request_id={d} source={s}", .{
                        sj.request.request_id,
                        if (snapshot.cancel_source) |source| @tagName(source) else "none",
                    });
                }
                return true;
            },
            else => return false,
        }
    }

    fn checkActive(self: *Service) bool {
        var did_work = false;
        var active: ?*ServiceJob = null;
        var released = false;
        self.mutex.lock();
        active = self.active;
        if (active) |sj| released = sj.coordinator_released;
        self.mutex.unlock();
        if (active) |sj| {
            if (released) return false;
            const snapshot = sj.job.snapshot();
            if (!sj.client_resolved and self.isClosedSnapshot()) {
                if (snapshot.state == .publishing) {
                    sj.client_resolved = true;
                    self.sendCompletion(sj.request, .drop, null, null);
                    did_work = true;
                }
            }
            if (!sj.client_resolved and snapshot.state == .starting and
                snapshot.sink_ready and !snapshot.cancel_requested)
            {
                sj.job.coordinatorStartCopy() catch |err| switch (err) {
                    error.BackupBusy => {
                        sj.override_kind = .busy;
                        sj.job.cancel(.shutdown);
                        did_work = true;
                    },
                    error.ManagerClosed => {
                        sj.job.cancel(.shutdown);
                        did_work = true;
                    },
                    error.Cancelled, error.Failed => {
                        did_work = true;
                    },
                    error.NotStarted, error.ThreadSpawnFailed => {
                        did_work = true;
                    },
                };
            }
            if (!sj.client_resolved and jobStateTerminal(snapshot.state)) {
                did_work = self.completeActive(sj) or did_work;
            }
            if (sj.client_resolved) {
                self.mutex.lock();
                if (sj.sink_done and !sj.coordinator_released) {
                    sj.coordinator_released = true;
                    self.events_pending = true;
                    self.cond.broadcast();
                    did_work = true;
                }
                self.mutex.unlock();
            }
        }
        return did_work;
    }

    fn isClosedSnapshot(self: *Service) bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.closed;
    }

    fn startJob(self: *Service, request: Request) void {
        var closed = false;
        var enabled = false;
        var dir_fd: posix.fd_t = -1;
        var backup_path: ?[]const u8 = null;
        var database: ?*lmdb_backend.LmdbBackend = null;
        var rate: u64 = 512 * 1024 * 1024;
        self.mutex.lock();
        closed = self.closed;
        enabled = self.status == .enabled;
        dir_fd = self.dir_fd;
        backup_path = self.backup_dir_path;
        database = self.lmdb_db;
        rate = self.max_write_rate;
        self.mutex.unlock();

        const db = database orelse {
            self.sendCompletion(request, .failed, null, "BackupFailed");
            return;
        };
        if (closed) {
            self.sendCompletion(request, .canceled, null, null);
            return;
        }
        if (!enabled or dir_fd < 0 or backup_path == null) {
            self.sendCompletion(request, .disabled, null, null);
            return;
        }
        const sj = self.allocator.create(ServiceJob) catch {
            self.sendCompletion(request, .failed, null, "BackupFailed");
            return;
        };
        const temp_id = self.next_temp_id.fetchAdd(1, .monotonic);
        const backup_id = self.next_backup_id.fetchAdd(1, .monotonic);
        sj.* = .{
            .service = self,
            .job = undefined,
            .sink = backup_file.FileSink.init(
                dir_fd,
                backup_path.?,
                rate,
                temp_id,
                backup_id,
            ),
            .request = request,
        };
        if (builtin.is_test) {
            self.mutex.lock();
            sj.sink.test_control = self.test_sink;
            self.mutex.unlock();
        }
        sj.job.init(&self.manager, db, sj.sink.interface()) catch {
            self.destroyJob(sj);
            self.sendCompletion(request, .failed, null, "BackupFailed");
            return;
        };
        sj.job.user_data = sj;
        sj.job.detach_sink = true;
        sj.job.on_sink_exit = sinkExitedCallback;
        sj.started_ns = monotonicNs() catch 0;

        self.mutex.lock();
        if (self.active != null or self.closed) {
            const closed_now = self.closed;
            self.mutex.unlock();
            sj.job.deinit();
            self.destroyJob(sj);
            self.sendCompletion(request, if (closed_now) .canceled else .busy, null, null);
            return;
        }
        self.active = sj;
        self.live_jobs += 1;
        self.mutex.unlock();

        sj.job.start() catch |err| {
            self.mutex.lock();
            if (self.active == sj) self.active = null;
            self.live_jobs -= 1;
            self.mutex.unlock();
            sj.job.deinit();
            self.destroyJob(sj);
            switch (err) {
                error.BackupBusy => self.sendCompletion(request, .busy, null, null),
                error.ManagerClosed => self.sendCompletion(request, .canceled, null, null),
                error.ThreadSpawnFailed => self.sendCompletion(request, .failed, null, "BackupFailed"),
            }
            return;
        };
    }

    fn processRequests(self: *Service) bool {
        var did_work = false;
        while (true) {
            var request: Request = undefined;
            self.mutex.lock();
            if (self.req_len == 0) {
                self.mutex.unlock();
                return did_work;
            }
            request = self.requests[self.req_head];
            self.req_head = (self.req_head + 1) % MAX_REQUESTS;
            self.req_len -= 1;
            const busy = self.active != null;
            const closed = self.closed;
            const disabled = self.status != .enabled;
            self.mutex.unlock();

            if (closed) {
                self.sendCompletion(request, .canceled, null, null);
                did_work = true;
                continue;
            }
            if (disabled) {
                self.sendCompletion(request, .disabled, null, null);
                did_work = true;
                continue;
            }
            if (busy) {
                self.sendCompletion(request, .busy, null, null);
                did_work = true;
                continue;
            }
            self.startJob(request);
            did_work = true;
        }
    }

    fn coordinatorWork(self: *Service) void {
        var loops: usize = 0;
        while (loops < 64) : (loops += 1) {
            var work = self.checkActive();
            if (self.processRequests()) work = true;
            if (!work) return;
        }
        // Rearm the coordinator so a work backlog resumes without a new event.
        self.mutex.lock();
        self.events_pending = true;
        self.cond.broadcast();
        self.mutex.unlock();
    }

    fn coordinatorMain(self: *Service) void {
        while (true) {
            self.mutex.lock();
            while (!self.coordinator_stop and self.req_len == 0 and !self.events_pending) {
                self.cond.wait(&self.mutex);
            }
            if (self.coordinator_stop) {
                self.coordinator_done = true;
                if (self.active) |sj| {
                    sj.coordinator_released = true;
                }
                self.req_len = 0;
                self.cond.broadcast();
                self.mutex.unlock();
                return;
            }
            self.events_pending = false;
            self.mutex.unlock();
            self.coordinatorWork();
        }
    }
};

fn validateLockFile(fd: posix.fd_t, euid: u32, dir: []const u8, name: []const u8) !void {
    const st = posix.fstat(fd) catch |err| {
        failure_log("backup lock {s}/{s}: fstat failed ({s})", .{ dir, name, @errorName(err) });
        return err;
    };
    if ((@as(u32, @intCast(st.mode)) & posix.S.IFMT) != posix.S.IFREG) {
        failure_log("backup lock {s}/{s}: not a regular file", .{ dir, name });
        return error.NotRegular;
    }
    if (@as(u32, @intCast(st.uid)) != euid) {
        failure_log("backup lock {s}/{s}: owner {d}, expected {d}", .{
            dir,
            name,
            @as(u32, @intCast(st.uid)),
            euid,
        });
        return error.OwnerMismatch;
    }
    if ((@as(u32, @intCast(st.mode)) & 0o7777) != 0o600) {
        failure_log("backup lock {s}/{s}: mode {o:0>4}, expected 0600", .{
            dir,
            name,
            @as(u32, @intCast(st.mode)) & 0o7777,
        });
        return error.InvalidMode;
    }
    if (st.nlink != 1) {
        failure_log("backup lock {s}/{s}: link count {d}, expected 1", .{
            dir,
            name,
            st.nlink,
        });
        return error.MultipleLinks;
    }
}

fn removeEntryAt(parent_fd: posix.fd_t, name: []const u8, euid: u32) !void {
    const st = try posix.fstatat(parent_fd, name, posix.AT.SYMLINK_NOFOLLOW);
    if (@as(u32, @intCast(st.uid)) != euid) return error.OwnerMismatch;
    const kind = @as(u32, @intCast(st.mode)) & posix.S.IFMT;
    if (kind == posix.S.IFDIR) {
        const flags: posix.O = .{
            .ACCMODE = .RDONLY,
            .DIRECTORY = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        };
        const sub_fd = try posix.openat(parent_fd, name, flags, 0);
        defer posix.close(sub_fd);
        while (true) {
            var dir = std.fs.Dir{ .fd = sub_fd };
            var it = dir.iterate();
            const entry = (try it.next()) orelse break;
            if (entry.name.len > 255) return error.NameTooLong;
            var name_buf: [255]u8 = undefined;
            @memcpy(name_buf[0..entry.name.len], entry.name);
            try removeEntryAt(sub_fd, name_buf[0..entry.name.len], euid);
        }
        try posix.unlinkat(parent_fd, name, posix.AT.REMOVEDIR);
    } else {
        try posix.unlinkat(parent_fd, name, 0);
    }
}

fn canonicalizePath(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    var owned_abs: ?[]u8 = null;
    defer if (owned_abs) |abs| allocator.free(abs);
    var absolute: []const u8 = path;
    if (!std.fs.path.isAbsolute(path)) {
        const cwd = try std.process.getCwdAlloc(allocator);
        defer allocator.free(cwd);
        owned_abs = try std.fs.path.join(allocator, &.{ cwd, path });
        absolute = owned_abs.?;
    }
    var trimmed = absolute;
    while (trimmed.len > 1 and trimmed[trimmed.len - 1] == '/') {
        trimmed = trimmed[0 .. trimmed.len - 1];
    }
    if (std.fs.cwd().realpathAlloc(allocator, trimmed)) |real| {
        return real;
    } else |err| switch (err) {
        error.FileNotFound, error.NotDir => {},
        else => return err,
    }
    var candidate = trimmed;
    while (true) {
        const parent = std.fs.path.dirname(candidate) orelse break;
        if (std.fs.cwd().realpathAlloc(allocator, parent)) |base| {
            defer allocator.free(base);
            const rest = trimmed[parent.len..];
            const rest_rel = if (rest.len > 0 and rest[0] == '/') rest[1..] else rest;
            if (rest_rel.len == 0) return allocator.dupe(u8, base);
            return std.fs.path.resolve(allocator, &.{ base, rest_rel });
        } else |err| switch (err) {
            error.FileNotFound, error.NotDir => {},
            else => return err,
        }
        if (std.mem.eql(u8, parent, candidate)) break;
        candidate = parent;
    }
    return std.fs.path.resolve(allocator, &.{trimmed});
}

fn isSameOrInside(child: []const u8, parent: []const u8) bool {
    if (std.mem.eql(u8, parent, "/")) return child.len >= 1 and child[0] == '/';
    if (std.mem.eql(u8, child, parent)) return true;
    return child.len > parent.len and std.mem.startsWith(u8, child, parent) and
        child[parent.len] == '/';
}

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

const testing = std.testing;

const test_namespaces = [_][]const u8{"identities"};

fn tmpPath(tmp: *testing.TmpDir, buf: []u8, name: []const u8) ![]const u8 {
    const root = try tmp.dir.realpath(".", buf);
    if (root.len + 1 + name.len > buf.len) return error.NameTooLong;
    buf[root.len] = std.fs.path.sep;
    @memcpy(buf[root.len + 1 ..][0..name.len], name);
    return buf[0 .. root.len + 1 + name.len];
}

fn makePrivateDir(tmp: *testing.TmpDir, name: []const u8) !void {
    try tmp.dir.makeDir(name);
    var dir = try tmp.dir.openDir(name, .{ .iterate = true });
    defer dir.close();
    try dir.chmod(0o700);
}

fn countBackupEntries(dir_path: []const u8, prefix: []const u8) !usize {
    var dir = try std.fs.cwd().openDir(dir_path, .{ .iterate = true });
    defer dir.close();
    var it = dir.iterate();
    var count: usize = 0;
    while (try it.next()) |entry| {
        if (std.mem.startsWith(u8, entry.name, prefix)) count += 1;
    }
    return count;
}

fn fileMode(path: []const u8) !u32 {
    const flags: posix.O = .{ .ACCMODE = .RDONLY, .CLOEXEC = true };
    const fd = try posix.open(path, flags, 0);
    defer posix.close(fd);
    const st = try posix.fstat(fd);
    return @as(u32, @intCast(st.mode)) & 0o7777;
}

const Fixture = struct {
    tmp: testing.TmpDir,
    db_path_buf: [256]u8 = undefined,
    backup_dir_buf: [256]u8 = undefined,
    db_path: []const u8 = "",
    backup_dir: []const u8 = "",
    db: lmdb_backend.LmdbBackend = undefined,
    service: *Service = undefined,
    ep: born.EvPort = undefined,
    loop: u16 = 0,
    control: backup_file.TestControl = .{},
    initialized: bool = false,

    fn init(self: *Fixture) !void {
        self.control = .{};
        self.initialized = false;
        self.tmp = testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        self.db_path = try tmpPath(&self.tmp, &self.db_path_buf, "db");
        self.backup_dir = try tmpPath(&self.tmp, &self.backup_dir_buf, "backups");
        try makePrivateDir(&self.tmp, "backups");
        self.db = try lmdb_backend.LmdbBackend.open(self.db_path, .{
            .map_size = 16 << 20,
            .map_reserve_size = 0,
            .create = true,
            .namespaces = &test_namespaces,
            .max_readers = 16,
        });
        errdefer self.db.close();
        self.service = try Service.create(.{
            .directory = self.backup_dir,
            .database_path = self.db_path,
        });
        errdefer {
            self.service.stopCoordinator();
            self.service.detachOwner();
        }
        self.service.setLmdbDatabase(&self.db);
        self.service.test_sink = &self.control;
        self.ep = try born.EvPort.init(testing.allocator);
        errdefer self.ep.deinit();
        self.loop = try self.service.registerLoop(&self.ep);
        try self.service.startCoordinator();
        self.initialized = true;
    }

    fn deinit(self: *Fixture) void {
        if (!self.initialized) return;
        self.waitNoActive(5000) catch {};
        self.service.close();
        self.service.stopCoordinator();
        self.service.detachOwner();
        self.ep.deinit();
        self.db.close();
        self.tmp.cleanup();
    }

    fn submit(self: *Fixture, request_id: u32) !void {
        try self.service.submit(self.loop, 0, 1, request_id);
    }

    fn takeCompletion(self: *Fixture, timeout_ms: u64) !Completion {
        const deadline = try deadlineAfterMs(timeout_ms);
        var completion: Completion = undefined;
        while (true) {
            if (self.service.popCompletion(self.loop, &completion)) return completion;
            const now = try monotonicNs();
            if (now >= deadline) return error.Timeout;
            const remaining_ms = @min(@as(u64, 10), (deadline - now + std.time.ns_per_ms - 1) /
                std.time.ns_per_ms);
            var events: [8]born.Event = undefined;
            _ = self.ep.wait(&events, @intCast(remaining_ms)) catch 0;
        }
    }

    fn waitNoActive(self: *Fixture, timeout_ms: u64) !void {
        const deadline = try deadlineAfterMs(timeout_ms);
        while (self.service.hasActiveJob()) {
            if (try monotonicNs() >= deadline) return error.Timeout;
            std.Thread.yield() catch |err| switch (err) {
                error.SystemCannotYield => {},
            };
        }
    }

    fn waitFreed(self: *Fixture, wanted: u64, timeout_ms: u64) !void {
        const deadline = try deadlineAfterMs(timeout_ms);
        while (self.service.freedTotal() < wanted) {
            if (try monotonicNs() >= deadline) return error.Timeout;
            std.Thread.yield() catch |err| switch (err) {
                error.SystemCannotYield => {},
            };
        }
    }

    fn putLarge(self: *Fixture, count: usize, value_len: usize) !void {
        const value = try testing.allocator.alloc(u8, value_len);
        defer testing.allocator.free(value);
        @memset(value, 'x');
        for (0..count) |i| {
            var key_buf: [32]u8 = undefined;
            const key = try std.fmt.bufPrint(&key_buf, "large-{d}", .{i});
            try self.db.put("identities", key, value);
        }
    }

    fn startPinnedBackup(self: *Fixture, rid: u32) !*backup.Job {
        self.control.reset();
        self.control.block(.receive_write);
        try self.submit(rid);
        try self.control.waitEntered(.receive_write, 5000);
        return self.service.manager.beginGrowth() orelse error.NoActiveCopy;
    }

    fn waitReadyForFree(self: *Fixture, timeout_ms: u64) !void {
        const deadline = try deadlineAfterMs(timeout_ms);
        while (true) {
            self.service.mutex.lock();
            const ready = if (self.service.active) |sj|
                sj.sink_done and sj.coordinator_released
            else
                true;
            self.service.mutex.unlock();
            if (ready) return;
            if (try monotonicNs() >= deadline) return error.Timeout;
            std.Thread.yield() catch |err| switch (err) {
                error.SystemCannotYield => {},
            };
        }
    }

    fn expectOnlyFinal(self: *Fixture, path: []const u8) !void {
        _ = self;
        var dir = try std.fs.cwd().openDir(path, .{ .iterate = true });
        defer dir.close();
        var it = dir.iterate();
        var names: [4][32]u8 = undefined;
        var lens: [4]usize = undefined;
        var count: usize = 0;
        while (try it.next()) |entry| {
            try testing.expect(count < names.len);
            @memcpy(names[count][0..entry.name.len], entry.name);
            lens[count] = entry.name.len;
            count += 1;
        }
        var has_data = false;
        var has_manifest = false;
        for (0..count) |i| {
            const name = names[i][0..lens[i]];
            if (std.mem.eql(u8, name, "data.mdb")) has_data = true;
            if (std.mem.eql(u8, name, "manifest")) has_manifest = true;
            try testing.expect(!std.mem.startsWith(u8, name, ".tmp-"));
        }
        try testing.expect(has_data);
        try testing.expect(has_manifest);
    }
};

test "backup service publishes a complete format 1 backup" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.db.put("identities", "user:a", "payload");
    try f.submit(7);
    const completion = try f.takeCompletion(5000);
    try testing.expectEqual(@as(u32, 7), completion.request_id);
    try testing.expectEqual(CompletionKind.ok, completion.kind);
    const backup_path = try testing.allocator.dupe(u8, completion.path());
    defer testing.allocator.free(backup_path);
    try f.waitNoActive(5000);
    try testing.expectEqual(@as(u32, 1), f.control.fsync_data);
    try testing.expectEqual(@as(u32, 1), f.control.fsync_manifest);
    try testing.expectEqual(@as(u32, 1), f.control.fsync_staging);
    try testing.expectEqual(@as(u32, 1), f.control.fsync_dir);

    try testing.expectEqual(@as(u32, 0o700), try fileMode(backup_path));
    var data_path_buf: [512]u8 = undefined;
    const data_path = try std.fmt.bufPrint(&data_path_buf, "{s}/data.mdb", .{backup_path});
    var manifest_path_buf: [512]u8 = undefined;
    const manifest_path = try std.fmt.bufPrint(&manifest_path_buf, "{s}/manifest", .{backup_path});
    try testing.expectEqual(@as(u32, 0o600), try fileMode(data_path));
    try testing.expectEqual(@as(u32, 0o600), try fileMode(manifest_path));
    try f.expectOnlyFinal(backup_path);

    const data_file = try std.fs.cwd().openFile(data_path, .{});
    defer data_file.close();
    const data_stat = try data_file.stat();
    const data_bytes = try data_file.readToEndAlloc(testing.allocator, 64 << 20);
    defer testing.allocator.free(data_bytes);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data_bytes, &digest, .{});
    const digest_hex = std.fmt.bytesToHex(digest, .lower);

    const manifest_text = try std.fs.cwd().readFileAlloc(testing.allocator, manifest_path, 256);
    defer testing.allocator.free(manifest_text);
    var expected_buf: [256]u8 = undefined;
    const expected = try std.fmt.bufPrint(
        &expected_buf,
        "identityd-backup-v1\nformat 1\ndata-size {d}\ndata-sha256 {s}\n",
        .{ data_stat.size, digest_hex },
    );
    try testing.expectEqualStrings(expected, manifest_text);

    var backup_db = try lmdb_backend.LmdbBackend.open(backup_path, .{
        .map_size = 16 << 20,
        .read_only = true,
        .namespaces = &test_namespaces,
        .max_readers = 4,
    });
    defer backup_db.close();
    const value = (try backup_db.get(testing.allocator, "identities", "user:a")).?;
    defer testing.allocator.free(value);
    try testing.expectEqualStrings("payload", value);
}

test "backup service returns busy for a second overlapping request" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    f.control.block(.prepare_data_open);
    try f.submit(1);
    try f.control.waitEntered(.prepare_data_open, 5000);
    try f.submit(2);
    const second = try f.takeCompletion(5000);
    try testing.expectEqual(@as(u32, 2), second.request_id);
    try testing.expectEqual(CompletionKind.busy, second.kind);
    f.control.release();
    const first = try f.takeCompletion(5000);
    try testing.expectEqual(@as(u32, 1), first.request_id);
    try testing.expectEqual(CompletionKind.ok, first.kind);
    try f.waitNoActive(5000);
}

test "backup service failure seams leave no final backup" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const stages = [_]backup_file.Stage{
        .prepare_mkdir,
        .prepare_dir_open,
        .prepare_data_open,
        .receive_write,
        .receive_after_eof,
        .hash_open,
        .hash_read,
        .data_fsync,
        .manifest_create,
        .manifest_write,
        .manifest_fsync,
        .staging_fsync,
        .rename,
    };
    for (stages, 0..) |stage, i| {
        f.control.reset();
        f.control.failAt(stage, error.InputOutput);
        const rid: u32 = @intCast(100 + i);
        try f.submit(rid);
        const completion = try f.takeCompletion(5000);
        try testing.expectEqual(rid, completion.request_id);
        try testing.expectEqual(CompletionKind.failed, completion.kind);
        try testing.expectEqualStrings("InputOutput", completion.detail());
        try f.waitNoActive(5000);
        var dir = try std.fs.cwd().openDir(f.backup_dir, .{ .iterate = true });
        defer dir.close();
        var it = dir.iterate();
        while (try it.next()) |entry| {
            try testing.expect(!std.mem.startsWith(u8, entry.name, ".tmp-"));
            try testing.expect(!std.mem.startsWith(u8, entry.name, "backup-"));
        }
    }
}

test "backup publish directory fsync failure leaves complete final but reports failed" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    f.control.failAt(.dir_fsync, error.InputOutput);
    try f.submit(3);
    const completion = try f.takeCompletion(5000);
    try testing.expectEqual(CompletionKind.failed, completion.kind);
    try testing.expectEqualStrings("InputOutput", completion.detail());
    try f.waitNoActive(5000);
    var dir = try std.fs.cwd().openDir(f.backup_dir, .{ .iterate = true });
    defer dir.close();
    var it = dir.iterate();
    var found_final = false;
    while (try it.next()) |entry| {
        if (std.mem.startsWith(u8, entry.name, "backup-")) {
            found_final = true;
            var path_buf: [512]u8 = undefined;
            const path = try std.fmt.bufPrint(&path_buf, "{s}/{s}", .{
                f.backup_dir,
                entry.name,
            });
            try f.expectOnlyFinal(path);
        }
    }
    try testing.expect(found_final);
}

test "backup cancel while hashing blocks never publishes" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.db.put("identities", "user:a", "payload");
    f.control.block(.data_fsync);
    try f.submit(9);
    try f.control.waitEntered(.data_fsync, 5000);
    f.service.manager.cancelActive(.shutdown);
    const completion = try f.takeCompletion(5000);
    try testing.expectEqual(CompletionKind.canceled, completion.kind);
    f.control.release();
    try f.waitNoActive(5000);
    var dir = try std.fs.cwd().openDir(f.backup_dir, .{ .iterate = true });
    defer dir.close();
    var it = dir.iterate();
    while (try it.next()) |entry| {
        try testing.expect(!std.mem.startsWith(u8, entry.name, ".tmp-"));
        try testing.expect(!std.mem.startsWith(u8, entry.name, "backup-"));
    }
}

test "backup periodic receive sync succeeds and keeps the final sync" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.db.put("identities", "user:a", "payload");
    f.control.sync_interval_bytes = 1;
    try f.submit(12);
    const completion = try f.takeCompletion(5000);
    try testing.expectEqual(CompletionKind.ok, completion.kind);
    const backup_path = try testing.allocator.dupe(u8, completion.path());
    defer testing.allocator.free(backup_path);
    try f.waitNoActive(5000);
    try testing.expect(f.control.fsync_sync >= 1);
    try testing.expectEqual(@as(u32, 1), f.control.fsync_data);
    try f.expectOnlyFinal(backup_path);
}

test "backup periodic receive sync failure leaves no final backup" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.db.put("identities", "user:a", "payload");
    f.control.sync_interval_bytes = 1;
    f.control.failAt(.receive_sync, error.NoSpaceLeft);
    try f.submit(13);
    const completion = try f.takeCompletion(5000);
    try testing.expectEqual(CompletionKind.failed, completion.kind);
    try testing.expectEqualStrings("NoSpaceLeft", completion.detail());
    try f.waitNoActive(5000);
    var dir = try std.fs.cwd().openDir(f.backup_dir, .{ .iterate = true });
    defer dir.close();
    var it = dir.iterate();
    while (try it.next()) |entry| {
        try testing.expect(!std.mem.startsWith(u8, entry.name, ".tmp-"));
        try testing.expect(!std.mem.startsWith(u8, entry.name, "backup-"));
    }
}

test "backup cancel during periodic receive sync leaves no final backup" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.db.put("identities", "user:a", "payload");
    f.control.sync_interval_bytes = 1;
    f.control.block(.receive_sync);
    try f.submit(14);
    try f.control.waitEntered(.receive_sync, 5000);
    f.service.manager.cancelActive(.shutdown);
    const completion = try f.takeCompletion(5000);
    try testing.expectEqual(CompletionKind.canceled, completion.kind);
    f.control.release();
    try f.waitNoActive(5000);
    var dir = try std.fs.cwd().openDir(f.backup_dir, .{ .iterate = true });
    defer dir.close();
    var it = dir.iterate();
    while (try it.next()) |entry| {
        try testing.expect(!std.mem.startsWith(u8, entry.name, ".tmp-"));
        try testing.expect(!std.mem.startsWith(u8, entry.name, "backup-"));
    }
}

test "backup cancel in publishing still finishes the complete publication" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    f.control.block(.dir_fsync);
    try f.submit(11);
    try f.control.waitEntered(.dir_fsync, 5000);
    f.service.manager.cancelActive(.shutdown);
    f.control.release();
    const completion = try f.takeCompletion(5000);
    try testing.expectEqual(CompletionKind.ok, completion.kind);
    try f.waitNoActive(5000);
    try f.expectOnlyFinal(completion.path());
}

fn makeSentinelBackupDir(f: *Fixture, counter: u32) !void {
    var dir_rel: [128]u8 = undefined;
    const d = try std.fmt.bufPrint(&dir_rel, "backups/backup-19700101T000000Z-{d}", .{counter});
    try f.tmp.dir.makeDir(d);
    var man_rel: [160]u8 = undefined;
    const m = try std.fmt.bufPrint(&man_rel, "{s}/manifest", .{d});
    var content_buf: [32]u8 = undefined;
    const content = try std.fmt.bufPrint(&content_buf, "keep-{d}", .{counter});
    try f.tmp.dir.writeFile(.{ .sub_path = m, .data = content });
}

fn expectSentinelBackupDir(f: *Fixture, counter: u32) !void {
    var dir_rel: [128]u8 = undefined;
    const d = try std.fmt.bufPrint(&dir_rel, "backups/backup-19700101T000000Z-{d}", .{counter});
    var man_rel: [160]u8 = undefined;
    const m = try std.fmt.bufPrint(&man_rel, "{s}/manifest", .{d});
    const kept = try f.tmp.dir.readFileAlloc(testing.allocator, m, 64);
    defer testing.allocator.free(kept);
    var expected_buf: [32]u8 = undefined;
    const expected = try std.fmt.bufPrint(&expected_buf, "keep-{d}", .{counter});
    try testing.expectEqualStrings(expected, kept);
    var data_rel: [160]u8 = undefined;
    try testing.expectError(error.FileNotFound, f.tmp.dir.access(
        try std.fmt.bufPrint(&data_rel, "{s}/data.mdb", .{d}),
        .{},
    ));
}

fn expectPublishedCounter(f: *Fixture, completion: *const Completion, counter: u32) !void {
    var name_buf: [64]u8 = undefined;
    const name = try std.fmt.bufPrint(&name_buf, "backup-19700101T000000Z-{d}", .{counter});
    var expected_buf: [512]u8 = undefined;
    const expected = try std.fmt.bufPrint(&expected_buf, "{s}/{s}", .{ f.backup_dir, name });
    try testing.expectEqualStrings(expected, completion.path());
    try f.expectOnlyFinal(completion.path());
}

test "backup publish advances past existing final name without overwriting" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    f.control.fixed_timestamp = 0;
    f.service.next_backup_id.store(1, .monotonic);
    try makeSentinelBackupDir(&f, 1);

    try f.submit(4);
    const completion = try f.takeCompletion(5000);
    try testing.expectEqual(CompletionKind.ok, completion.kind);
    try f.waitNoActive(5000);
    try expectPublishedCounter(&f, &completion, 2);
    try expectSentinelBackupDir(&f, 1);
    try testing.expectEqual(@as(usize, 2), try countBackupEntries(f.backup_dir, "backup-"));
    try testing.expectEqual(@as(usize, 0), try countBackupEntries(f.backup_dir, ".tmp-"));
}

test "backup publish skips several taken final names" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    f.control.fixed_timestamp = 0;
    f.service.next_backup_id.store(1, .monotonic);
    for (1..5) |counter| try makeSentinelBackupDir(&f, @intCast(counter));

    try f.submit(5);
    const completion = try f.takeCompletion(5000);
    try testing.expectEqual(CompletionKind.ok, completion.kind);
    try f.waitNoActive(5000);
    try expectPublishedCounter(&f, &completion, 5);
    for (1..5) |counter| try expectSentinelBackupDir(&f, @intCast(counter));
    try testing.expectEqual(@as(usize, 5), try countBackupEntries(f.backup_dir, "backup-"));
    try testing.expectEqual(@as(usize, 0), try countBackupEntries(f.backup_dir, ".tmp-"));
}

test "backup publish advances past file and symlink final names" {
    var f1: Fixture = undefined;
    try f1.init();
    defer f1.deinit();
    f1.control.fixed_timestamp = 0;
    f1.service.next_backup_id.store(1, .monotonic);
    try f1.tmp.dir.writeFile(.{
        .sub_path = "backups/backup-19700101T000000Z-1",
        .data = "plain-file",
    });
    try f1.submit(6);
    const c1 = try f1.takeCompletion(5000);
    try testing.expectEqual(CompletionKind.ok, c1.kind);
    try f1.waitNoActive(5000);
    try expectPublishedCounter(&f1, &c1, 2);
    const file_kept = try f1.tmp.dir.readFileAlloc(
        testing.allocator,
        "backups/backup-19700101T000000Z-1",
        64,
    );
    defer testing.allocator.free(file_kept);
    try testing.expectEqualStrings("plain-file", file_kept);
    try testing.expectEqual(@as(usize, 2), try countBackupEntries(f1.backup_dir, "backup-"));

    var f2: Fixture = undefined;
    try f2.init();
    defer f2.deinit();
    f2.control.fixed_timestamp = 0;
    f2.service.next_backup_id.store(1, .monotonic);
    try f2.tmp.dir.writeFile(.{
        .sub_path = "backups/symlink-target",
        .data = "target-keep",
    });
    try f2.tmp.dir.symLink(
        "symlink-target",
        "backups/backup-19700101T000000Z-1",
        .{},
    );
    try f2.tmp.dir.symLink(
        "missing-target",
        "backups/backup-19700101T000000Z-2",
        .{},
    );
    try f2.submit(7);
    const c2 = try f2.takeCompletion(5000);
    try testing.expectEqual(CompletionKind.ok, c2.kind);
    try f2.waitNoActive(5000);
    try expectPublishedCounter(&f2, &c2, 3);
    var link_buf: [128]u8 = undefined;
    try testing.expectEqualStrings(
        "symlink-target",
        try f2.tmp.dir.readLink("backups/backup-19700101T000000Z-1", &link_buf),
    );
    var dangling_buf: [128]u8 = undefined;
    try testing.expectEqualStrings(
        "missing-target",
        try f2.tmp.dir.readLink("backups/backup-19700101T000000Z-2", &dangling_buf),
    );
    const target_kept = try f2.tmp.dir.readFileAlloc(
        testing.allocator,
        "backups/symlink-target",
        64,
    );
    defer testing.allocator.free(target_kept);
    try testing.expectEqualStrings("target-keep", target_kept);
    try testing.expectEqual(@as(usize, 3), try countBackupEntries(f2.backup_dir, "backup-"));
    try testing.expectEqual(@as(usize, 0), try countBackupEntries(f2.backup_dir, ".tmp-"));
}

test "backup publish collision attempt limit fails cleanly and preserves names" {
    var f_ok: Fixture = undefined;
    try f_ok.init();
    defer f_ok.deinit();
    f_ok.control.fixed_timestamp = 0;
    f_ok.service.next_backup_id.store(1, .monotonic);
    for (1..backup_file.PUBLISH_MAX_ATTEMPTS) |counter| {
        try makeSentinelBackupDir(&f_ok, @intCast(counter));
    }
    try f_ok.submit(8);
    const ok_completion = try f_ok.takeCompletion(5000);
    try testing.expectEqual(CompletionKind.ok, ok_completion.kind);
    try f_ok.waitNoActive(5000);
    try expectPublishedCounter(&f_ok, &ok_completion, backup_file.PUBLISH_MAX_ATTEMPTS);

    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    f.control.fixed_timestamp = 0;
    f.service.next_backup_id.store(1, .monotonic);
    for (1..backup_file.PUBLISH_MAX_ATTEMPTS + 1) |counter| {
        try makeSentinelBackupDir(&f, @intCast(counter));
    }
    try f.submit(9);
    const completion = try f.takeCompletion(5000);
    try testing.expectEqual(CompletionKind.failed, completion.kind);
    try testing.expectEqualStrings("BackupNameCollisionLimit", completion.detail());
    try f.waitNoActive(5000);
    for (1..backup_file.PUBLISH_MAX_ATTEMPTS + 1) |counter| {
        try expectSentinelBackupDir(&f, @intCast(counter));
    }
    try testing.expectEqual(
        @as(usize, backup_file.PUBLISH_MAX_ATTEMPTS),
        try countBackupEntries(f.backup_dir, "backup-"),
    );
    try testing.expectEqual(@as(usize, 0), try countBackupEntries(f.backup_dir, ".tmp-"));
}

const ClaimRaceEntry = enum { non_empty_dir, regular_file, symlink };

fn checkClaimedBeforeRename(kind: ClaimRaceEntry) !void {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    f.control.fixed_timestamp = 0;
    f.service.next_backup_id.store(1, .monotonic);
    f.control.block(.rename);
    defer f.control.release();

    try f.submit(10);
    try f.control.waitEntered(.rename, 5000);
    // Candidate is absent at the pre-check and claimed while paused at the
    // seam, so the rename itself hits the new entry and reports the collision.
    switch (kind) {
        .non_empty_dir => try makeSentinelBackupDir(&f, 1),
        .regular_file => try f.tmp.dir.writeFile(.{
            .sub_path = "backups/backup-19700101T000000Z-1",
            .data = "raced-file",
        }),
        .symlink => {
            try f.tmp.dir.writeFile(.{
                .sub_path = "backups/race-symlink-target",
                .data = "target-keep",
            });
            try f.tmp.dir.symLink(
                "race-symlink-target",
                "backups/backup-19700101T000000Z-1",
                .{},
            );
        },
    }
    f.control.release();

    const completion = try f.takeCompletion(5000);
    try testing.expectEqual(CompletionKind.ok, completion.kind);
    try f.waitNoActive(5000);
    try expectPublishedCounter(&f, &completion, 2);
    switch (kind) {
        .non_empty_dir => try expectSentinelBackupDir(&f, 1),
        .regular_file => {
            const kept = try f.tmp.dir.readFileAlloc(
                testing.allocator,
                "backups/backup-19700101T000000Z-1",
                64,
            );
            defer testing.allocator.free(kept);
            try testing.expectEqualStrings("raced-file", kept);
        },
        .symlink => {
            var link_buf: [128]u8 = undefined;
            try testing.expectEqualStrings(
                "race-symlink-target",
                try f.tmp.dir.readLink("backups/backup-19700101T000000Z-1", &link_buf),
            );
            const target = try f.tmp.dir.readFileAlloc(
                testing.allocator,
                "backups/race-symlink-target",
                64,
            );
            defer testing.allocator.free(target);
            try testing.expectEqualStrings("target-keep", target);
        },
    }
    try testing.expectEqual(@as(usize, 2), try countBackupEntries(f.backup_dir, "backup-"));
    try testing.expectEqual(@as(usize, 0), try countBackupEntries(f.backup_dir, ".tmp-"));
}

test "backup publish retries when candidate is claimed before rename" {
    for ([_]ClaimRaceEntry{ .non_empty_dir, .regular_file, .symlink }) |kind| {
        try checkClaimedBeforeRename(kind);
    }
}

test "backup NoSpaceLeft seams leave no published directory" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const stages = [_]backup_file.Stage{
        .prepare_mkdir,
        .prepare_dir_open,
        .prepare_data_open,
        .receive_write,
        .receive_after_eof,
        .hash_open,
        .data_fsync,
        .manifest_create,
        .manifest_write,
        .manifest_fsync,
        .staging_fsync,
        .rename,
    };
    for (stages, 0..) |stage, i| {
        f.control.reset();
        f.control.failAt(stage, error.NoSpaceLeft);
        const rid: u32 = @intCast(300 + i);
        try f.submit(rid);
        const completion = try f.takeCompletion(5000);
        try testing.expectEqual(rid, completion.request_id);
        try testing.expectEqual(CompletionKind.failed, completion.kind);
        try testing.expectEqualStrings("NoSpaceLeft", completion.detail());
        try f.waitNoActive(5000);
        var dir = try std.fs.cwd().openDir(f.backup_dir, .{ .iterate = true });
        defer dir.close();
        var it = dir.iterate();
        while (try it.next()) |entry| {
            try testing.expect(!std.mem.startsWith(u8, entry.name, ".tmp-"));
            try testing.expect(!std.mem.startsWith(u8, entry.name, "backup-"));
        }
    }
}

test "backup service rejects a page-leak copy without publishing" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [256]u8 = undefined;
    var db_buf: [256]u8 = undefined;
    const backup_dir = try tmpPath(&tmp, &dir_buf, "backups");
    const db_path = try tmpPath(&tmp, &db_buf, "db");
    try makePrivateDir(&tmp, "backups");
    var db = try lmdb_backend.LmdbBackend.open(db_path, .{
        .map_size = 16 << 20,
        .map_reserve_size = 0,
        .create = true,
        .namespaces = &test_namespaces,
        .max_readers = 16,
    });
    const value = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(value);
    @memset(value, 'p');
    for (0..4) |i| {
        var key_buf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "large-{d}", .{i});
        try db.put("identities", key, value);
    }
    const stat = try db.env.stat();
    const psize: usize = stat.psize;
    db.close();
    var meta_buf: [320]u8 = undefined;
    const meta_path = try std.fmt.bufPrint(&meta_buf, "{s}/data.mdb", .{db_path});
    {
        const file = try std.fs.cwd().openFile(meta_path, .{ .mode = .read_write });
        defer file.close();
        var pages: [2][256]u8 = undefined;
        for (0..2) |i| _ = try file.preadAll(&pages[i], i * psize);
        const txnid_off = 16 + 128;
        const last_pg_off = 16 + 120;
        const txn0 = std.mem.readInt(u64, pages[0][txnid_off..][0..8], .little);
        const txn1 = std.mem.readInt(u64, pages[1][txnid_off..][0..8], .little);
        const active: usize = if (txn0 >= txn1) 0 else 1;
        const last_pg = std.mem.readInt(u64, pages[active][last_pg_off..][0..8], .little);
        const raised = last_pg + 5;
        for (0..2) |i| {
            const found = std.mem.readInt(u64, pages[i][last_pg_off..][0..8], .little);
            if (found == last_pg) {
                try file.pwriteAll(std.mem.asBytes(&raised), i * psize + last_pg_off);
            }
        }
        try file.setEndPos((raised + 1) * psize);
    }
    db = try lmdb_backend.LmdbBackend.open(db_path, .{
        .map_size = 16 << 20,
        .map_reserve_size = 0,
        .namespaces = &test_namespaces,
        .max_readers = 16,
    });
    defer db.close();
    var service = try Service.create(.{
        .directory = backup_dir,
        .database_path = db_path,
    });
    defer {
        service.close();
        service.stopCoordinator();
        service.detachOwner();
    }
    service.setLmdbDatabase(&db);
    var ep = try born.EvPort.init(testing.allocator);
    defer ep.deinit();
    const loop = try service.registerLoop(&ep);
    try service.startCoordinator();
    try service.submit(loop, 0, 1, 5);
    const deadline = try deadlineAfterMs(5000);
    var completion: Completion = undefined;
    while (true) {
        if (service.popCompletion(loop, &completion)) break;
        if (try monotonicNs() >= deadline) return error.Timeout;
        var events: [8]born.Event = undefined;
        _ = ep.wait(&events, 10) catch 0;
    }
    try testing.expectEqual(CompletionKind.failed, completion.kind);
    try testing.expectEqualStrings("MDB_INCOMPATIBLE", completion.detail());
    const idle_deadline = try deadlineAfterMs(5000);
    while (service.hasActiveJob()) {
        if (try monotonicNs() >= idle_deadline) return error.Timeout;
        std.Thread.yield() catch {};
    }
    try testing.expectEqual(@as(usize, 0), try countBackupEntries(backup_dir, "backup-"));
    try testing.expectEqual(@as(usize, 0), try countBackupEntries(backup_dir, ".tmp-"));
}

const ServiceShutdownCtx = struct {
    service: *Service,
    done: *std.atomic.Value(bool),

    fn run(self: *ServiceShutdownCtx) void {
        self.service.close();
        self.service.stopCoordinator();
        self.service.detachOwner();
        self.done.store(true, .release);
    }
};

fn runShutdownWithDeadline(service: *Service, timeout_ms: u64) !void {
    var done = std.atomic.Value(bool).init(false);
    var ctx = ServiceShutdownCtx{ .service = service, .done = &done };
    const thread = try std.Thread.spawn(.{}, ServiceShutdownCtx.run, .{&ctx});
    const deadline = try deadlineAfterMs(timeout_ms);
    while (!done.load(.acquire)) {
        if (try monotonicNs() >= deadline) return error.Timeout;
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
    thread.join();
}

test "service keeps a pinned job alive through normal completion" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.putLarge(64, 64 << 10);
    const held = try f.startPinnedBackup(1);
    try testing.expectEqual(@as(u64, 0), f.service.freedTotal());

    f.control.release();
    const completion = try f.takeCompletion(5000);
    try testing.expectEqual(CompletionKind.ok, completion.kind);
    try f.waitReadyForFree(5000);
    try testing.expectEqual(@as(u64, 0), f.service.freedTotal());
    try testing.expect(f.service.hasActiveJob());
    try testing.expect(f.service.manager.growth_pin_job == held);

    f.service.manager.endGrowth();
    try f.waitFreed(1, 5000);
    try f.waitNoActive(5000);
    try testing.expectEqual(@as(u64, 1), f.service.freedTotal());
}

test "service keeps a pinned job alive through failure" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.putLarge(64, 64 << 10);
    const held = try f.startPinnedBackup(1);
    f.control.failAt(.receive_write, error.InputOutput);
    try testing.expectEqual(@as(u64, 0), f.service.freedTotal());

    f.control.release();
    const completion = try f.takeCompletion(5000);
    try testing.expectEqual(CompletionKind.failed, completion.kind);
    try f.waitReadyForFree(5000);
    try testing.expectEqual(@as(u64, 0), f.service.freedTotal());
    try testing.expect(f.service.manager.growth_pin_job == held);

    f.service.manager.endGrowth();
    try f.waitFreed(1, 5000);
    try f.waitNoActive(5000);
    try testing.expectEqual(@as(u64, 1), f.service.freedTotal());
}

test "service keeps a pinned job alive through cancel" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.putLarge(64, 64 << 10);
    const held = try f.startPinnedBackup(1);
    f.service.manager.cancelActive(.shutdown);
    const completion = try f.takeCompletion(5000);
    try testing.expectEqual(CompletionKind.canceled, completion.kind);
    f.control.release();
    try f.waitReadyForFree(5000);
    try testing.expectEqual(@as(u64, 0), f.service.freedTotal());
    try testing.expect(f.service.manager.growth_pin_job == held);

    f.service.manager.endGrowth();
    try f.waitFreed(1, 5000);
    try f.waitNoActive(5000);
    try testing.expectEqual(@as(u64, 1), f.service.freedTotal());
}

test "shutdown does not wait for a blocked sink while a job is pinned" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.putLarge(64, 64 << 10);
    const held = try f.startPinnedBackup(1);

    runShutdownWithDeadline(f.service, 5000) catch |err| {
        f.control.release();
        f.service.manager.endGrowth();
        return err;
    };
    try testing.expectEqual(@as(u64, 0), f.service.freedTotal());
    try testing.expect(f.service.hasActiveJob());
    try testing.expect(f.service.manager.growth_pin_job == held);

    f.control.release();
    try f.waitReadyForFree(5000);
    try testing.expectEqual(@as(u64, 0), f.service.freedTotal());
    try testing.expect(f.service.hasActiveJob());

    f.service.manager.endGrowth();
    try f.waitFreed(1, 5000);
    try f.waitNoActive(5000);
    try testing.expectEqual(@as(u64, 1), f.service.freedTotal());
}

test "abandoned sink retains a pinned job until it returns" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.putLarge(64, 64 << 10);
    const held = try f.startPinnedBackup(1);

    runShutdownWithDeadline(f.service, 5000) catch |err| {
        f.control.release();
        f.service.manager.endGrowth();
        return err;
    };
    try testing.expect(f.service.manager.growth_pin_job == held);
    f.service.manager.endGrowth();
    try testing.expectEqual(@as(u64, 0), f.service.freedTotal());
    try testing.expect(f.service.hasActiveJob());
    try testing.expect(f.service.manager.growth_pin_job == null);
    try testing.expect(f.service.lock_fd >= 0);

    f.control.release();
    try f.waitFreed(1, 5000);
    try f.waitNoActive(5000);
    try testing.expectEqual(@as(u64, 1), f.service.freedTotal());
    try testing.expectEqual(@as(posix.fd_t, -1), f.service.lock_fd);
    try testing.expectEqual(@as(posix.fd_t, -1), f.service.dir_fd);
}

test "backup directory startup checks reject bad modes, overlap and key containment" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [256]u8 = undefined;
    var db_buf: [256]u8 = undefined;
    const backup_dir = try tmpPath(&tmp, &dir_buf, "backups");
    const db_path = try tmpPath(&tmp, &db_buf, "db");
    try makePrivateDir(&tmp, "backups");
    var d = try tmp.dir.openDir("backups", .{ .iterate = true });
    defer d.close();
    try d.chmod(0o755);
    try testing.expectError(error.InvalidMode, Service.create(.{
        .directory = backup_dir,
        .database_path = db_path,
    }));
    try d.chmod(0o700);

    try tmp.dir.makeDir("db");
    {
        var dbdir = try tmp.dir.openDir("db", .{ .iterate = true });
        defer dbdir.close();
        try dbdir.chmod(0o700);
    }
    try tmp.dir.makeDir("db/backups");
    {
        var dbdir = try tmp.dir.openDir("db/backups", .{ .iterate = true });
        defer dbdir.close();
        try dbdir.chmod(0o700);
    }
    var inside_buf: [320]u8 = undefined;
    const inside = try std.fmt.bufPrint(&inside_buf, "{s}/backups", .{db_path});
    try testing.expectError(error.BackupInsideDatabase, Service.create(.{
        .directory = inside,
        .database_path = db_path,
    }));
    var key_inside_buf: [320]u8 = undefined;
    const key_inside = try std.fmt.bufPrint(&key_inside_buf, "{s}/key", .{backup_dir});
    try testing.expectError(error.KeyInsideBackupDirectory, Service.create(.{
        .directory = backup_dir,
        .key_file_path = key_inside,
    }));

    var missing_buf: [256]u8 = undefined;
    const missing = try tmpPath(&tmp, &missing_buf, "missing");
    try testing.expectError(error.FileNotFound, Service.create(.{ .directory = missing }));

    try tmp.dir.writeFile(.{ .sub_path = "not-a-directory", .data = "x" });
    var not_dir_buf: [256]u8 = undefined;
    const not_dir = try tmpPath(&tmp, &not_dir_buf, "not-a-directory");
    try testing.expectError(error.NotDir, Service.create(.{ .directory = not_dir }));

    try tmp.dir.symLink("backups", "backup-link", .{ .is_directory = true });
    var link_buf: [256]u8 = undefined;
    const link_path = try tmpPath(&tmp, &link_buf, "backup-link");
    if (Service.create(.{ .directory = link_path })) |_| {
        return error.SymlinkAccepted;
    } else |err| {
        try testing.expect(err == error.LinkQuotaExceeded or
            err == error.SymLinkLoop or err == error.NotDir or err == error.Unexpected);
    }

    var disabled = try Service.create(.{});
    defer {
        disabled.stopCoordinator();
        disabled.detachOwner();
    }
    try testing.expect(!disabled.isEnabled());
    try testing.expect(disabled.directoryPath() == null);
}

test "backup lock contention starts disabled and preserves temp entries" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [256]u8 = undefined;
    const backup_dir = try tmpPath(&tmp, &dir_buf, "backups");
    try makePrivateDir(&tmp, "backups");
    try tmp.dir.makeDir("backups/.tmp-4242-1");
    try tmp.dir.writeFile(.{
        .sub_path = "backups/.tmp-4242-1/data.mdb",
        .data = "partial",
    });
    const ready = try posix.pipe();
    const done = try posix.pipe();
    const pid = try posix.fork();
    if (pid == 0) {
        posix.close(ready[0]);
        posix.close(done[1]);
        const fd = posix.openat(
            posix.AT.FDCWD,
            backup_dir,
            .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true },
            0,
        ) catch posix.exit(71);
        const lock_name = ".identityd-backup.lock";
        const lock_fd = posix.openat(fd, lock_name, .{
            .ACCMODE = .RDWR,
            .CREAT = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        }, 0o600) catch posix.exit(72);
        var fl = std.c.Flock{
            .start = 0,
            .len = 0,
            .pid = 0,
            .type = std.c.F.WRLCK,
            .whence = 0,
            .sysid = 0,
        };
        _ = posix.fcntl(lock_fd, std.c.F.SETLK, @intFromPtr(&fl)) catch posix.exit(73);
        _ = posix.write(ready[1], "R") catch posix.exit(74);
        var byte: [1]u8 = undefined;
        _ = posix.read(done[0], &byte) catch 0;
        posix.exit(0);
    }
    posix.close(ready[1]);
    posix.close(done[0]);
    var done_w: posix.fd_t = done[1];
    var child_waited = false;
    defer {
        if (done_w >= 0) posix.close(done_w);
        if (!child_waited) _ = posix.waitpid(pid, 0);
        posix.close(ready[0]);
    }
    var ready_byte: [1]u8 = undefined;
    const n = try posix.read(ready[0], &ready_byte);
    try testing.expectEqual(@as(usize, 1), n);

    var blocked = try Service.create(.{ .directory = backup_dir });
    defer {
        blocked.stopCoordinator();
        blocked.detachOwner();
    }
    try testing.expect(!blocked.isEnabled());
    _ = try tmp.dir.openDir("backups/.tmp-4242-1", .{});
    posix.close(done_w);
    done_w = -1;
    _ = posix.waitpid(pid, 0);
    child_waited = true;
}

test "backup startup removes only .tmp entries under the lock" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [256]u8 = undefined;
    const backup_dir = try tmpPath(&tmp, &dir_buf, "backups");
    try makePrivateDir(&tmp, "backups");
    try tmp.dir.makeDir("backups/.tmp-999-1");
    try tmp.dir.writeFile(.{
        .sub_path = "backups/.tmp-999-1/data.mdb",
        .data = "partial",
    });
    try tmp.dir.makeDir("backups/backup-keep");
    try tmp.dir.writeFile(.{ .sub_path = "backups/backup-keep/manifest", .data = "x" });
    var service = try Service.create(.{ .directory = backup_dir });
    defer {
        service.stopCoordinator();
        service.detachOwner();
    }
    try testing.expect(service.isEnabled());
    try testing.expectError(error.FileNotFound, tmp.dir.openDir("backups/.tmp-999-1", .{}));
    var d = try tmp.dir.openDir("backups", .{ .iterate = true });
    defer d.close();
    var kept = try d.openFile("backup-keep/manifest", .{});
    kept.close();
    var lock = try d.openFile(".identityd-backup.lock", .{});
    lock.close();
    const lock_stat = try d.statFile(".identityd-backup.lock");
    try testing.expectEqual(@as(u32, 0o600), lock_stat.mode & 0o7777);
}
