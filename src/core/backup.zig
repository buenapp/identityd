//! # Backup job plumbing
//!
//! Copy/growth gate, job state machine and the compacting LMDB copy into a
//! local socketpair. The file sink is a callback interface: its storage
//! operations belong to the backup implementation that plugs in here. Tests
//! provide in-memory sinks that drain the socket, block on chosen phases or
//! fail a phase.
//!
//! ## Threads and ownership
//!
//! - Coordinator (`backup_service.Service` in the daemon; test callers in
//!   unit tests): owns slot allocation and the `starting -> copying`
//!   transition through `Job.start` and `Job.coordinatorStartCopy`.
//! - Writer thread: `Manager.beginGrowth` and `Manager.endGrowth` wrap map
//!   growth; growth cancels an active copy and waits only for the copy thread.
//! - Copy thread: runs `LmdbBackend.copyFd` into `copy_fd`, stores the result
//!   under the job mutex before closing `copy_fd`, then releases the copy gate,
//!   sets `copy_finished` and moves the job out of `copying` in one critical
//!   section.
//! - File-sink thread: runs the `Sink` callbacks. It moves the sink phases and
//!   owns `sink_fd` until `copy_finished` is true (or no copy ever started).
//!   It continues after the starting wait for both `copying` and `copied`,
//!   and `finishSink` asserts a terminal state. A blocked sink is never
//!   joined by cancellation or shutdown.
//!
//! ## State machine
//!
//! States and allowed transitions match section 5.1 of
//! `doc/design/backup-restore.md`. Every transition asserts the state pair;
//! terminal states have no outgoing transitions. The publish commit point is
//! the single `hashing -> publishing` transition under the job mutex.
//!
//! ## Lifetime and locks
//!
//! A job pointer handed out by the manager is pinned until the user is done
//! with it: `beginGrowth` pins under the manager mutex and holds the pin until
//! the matching `endGrowth`; `cancelActive` and `close` pin the active job
//! under the manager mutex and release the pin after `Job.cancel` returns,
//! including its condition wait and mutex unlock. `Job.deinit` waits on the
//! manager condition until its pin count is zero before returning, so no
//! thread touches a freed job. The service calls `Job.deinit` only on the
//! sink thread after the coordinator has released the job, so a job with a
//! manager pin is never freed and cancellation/shutdown never wait for a
//! blocked sink or for pins. Pins and the close flag are protected by the
//! manager mutex; the manager never calls a job while holding its mutex. When
//! both mutexes are needed the order is job mutex then manager mutex.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const lmdb_backend = @import("lmdb_backend");

const log = std.log.scoped(.backup);
const assert = std.debug.assert;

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

/// The sink may leave `copied` for `hashing` only after the copy returned 0,
/// the job is still in `copied`, and no cancel won the handoff.
fn handoffAllowsHash(state: State, copy_rc: c_int, cancel_requested: bool) bool {
    return state == .copied and copy_rc == 0 and !cancel_requested;
}

pub const State = enum {
    starting,
    copying,
    copied,
    hashing,
    publishing,
    done,
    failed,
    cancelled,
};

pub const CancelSource = enum { growth, shutdown };

/// Copy/growth gate states. `grow_waiting` covers both waiting for a
/// cancelled copy and growing the map; the writer releases it with
/// `endGrowth`.
pub const GateState = enum { idle, copying, grow_waiting };

/// Snapshot of a job under its mutex, for coordination and tests.
pub const Snapshot = struct {
    state: State,
    cancel_requested: bool,
    cancel_source: ?CancelSource,
    sink_ready: bool,
    copy_started: bool,
    copy_finished: bool,
    copy_rc: c_int,
    sink_failed: bool,
    failure: ?anyerror,
    sink_exited: bool,
    sink_fd_closed: bool,
};

/// Sink callbacks run on the job's sink thread. A callback returns an error
/// to fail the job; `cleanup` always runs after the phase callbacks and must
/// remove staging files when it has any. No callback runs while holding the
/// job mutex.
///
/// `receive` must read the socket until end of file (read returns 0) and must
/// not return success while bytes remain or before the copy endpoint closes.
/// The job peeks the socket after a successful receive; an early return fails
/// the job with `SinkReceiveIncomplete` instead of hashing or publishing.
pub const Sink = struct {
    ctx: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        prepare: *const fn (ctx: *anyopaque, job: *Job) anyerror!void,
        receive: *const fn (ctx: *anyopaque, job: *Job, sink_fd: posix.fd_t) anyerror!void,
        hash: *const fn (ctx: *anyopaque, job: *Job) anyerror!void,
        publish: *const fn (ctx: *anyopaque, job: *Job) anyerror!void,
        cleanup: *const fn (ctx: *anyopaque, job: *Job) void,
    };

    pub fn prepare(self: Sink, job: *Job) anyerror!void {
        return self.vtable.prepare(self.ctx, job);
    }

    pub fn receive(self: Sink, job: *Job, sink_fd: posix.fd_t) anyerror!void {
        return self.vtable.receive(self.ctx, job, sink_fd);
    }

    pub fn hash(self: Sink, job: *Job) anyerror!void {
        return self.vtable.hash(self.ctx, job);
    }

    pub fn publish(self: Sink, job: *Job) anyerror!void {
        return self.vtable.publish(self.ctx, job);
    }

    pub fn cleanup(self: Sink, job: *Job) void {
        self.vtable.cleanup(self.ctx, job);
    }
};

/// Job transition notification. Set once before jobs start; invoked after
/// the job mutex is released.
pub const Observer = struct {
    ctx: *anyopaque,
    func: *const fn (ctx: *anyopaque, job: *Job) void,
};

/// Tests only: pauses a thread at a hook until released. Callers do not
/// hold any mutex around `enter`, so another thread can change state while
/// the paused thread waits.
pub const TestPause = struct {
    mu: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    entered: bool = false,
    released: bool = false,

    pub fn enter(self: *TestPause) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.entered = true;
        self.cond.broadcast();
        while (!self.released) self.cond.wait(&self.mu);
    }

    pub fn releaseWait(self: *TestPause) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.released = true;
        self.cond.broadcast();
    }

    pub fn waitEntered(self: *TestPause, timeout_ms: u64) error{Timeout}!void {
        const deadline = try deadlineAfterMs(timeout_ms);
        self.mu.lock();
        defer self.mu.unlock();
        while (!self.entered) {
            const now = try monotonicNs();
            if (now >= deadline) return error.Timeout;
            self.cond.timedWait(&self.mu, deadline - now) catch |err| switch (err) {
                error.Timeout => {},
            };
        }
    }
};

/// Shared copy/growth gate, active job slot, shutdown close flag and job pin
/// counts. The mutex is only held for bounded field updates and condition
/// broadcasts, never across storage calls. Lock order when both are needed
/// is job mutex then manager mutex; manager methods never call into a job
/// while holding the manager mutex.
pub const Manager = struct {
    mutex: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    gate_state: GateState = .idle,
    copy_job: ?*Job = null,
    growth_pin_job: ?*Job = null,
    active_job: ?*Job = null,
    closed: bool = false,
    observer: ?Observer = null,
    /// Tests only: pauses a cancelActive caller after it pinned the job.
    test_after_cancel_pin: if (builtin.is_test) ?*TestPause else void =
        if (builtin.is_test) null else {},

    pub fn setObserver(self: *Manager, observer: Observer) void {
        self.observer = observer;
    }

    fn notify(self: *Manager, job: *Job) void {
        if (self.observer) |observer| observer.func(observer.ctx, job);
    }

    pub fn gateState(self: *Manager) GateState {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.gate_state;
    }

    pub fn hasActiveJob(self: *Manager) bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.active_job != null;
    }

    pub fn isClosed(self: *Manager) bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.closed;
    }

    /// Coordinator takes the gate before creating and starting the copy
    /// thread. Returns ManagerClosed after shutdown closed the manager and
    /// BackupBusy while the gate is copying or growing.
    pub fn acquireCopy(self: *Manager, job: *Job) error{ BackupBusy, ManagerClosed }!void {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.closed) return error.ManagerClosed;
        if (self.gate_state != .idle) return error.BackupBusy;
        assert(self.copy_job == null);
        self.gate_state = .copying;
        self.copy_job = job;
        self.cond.broadcast();
    }

    fn pinLocked(job: *Job) void {
        job.pins += 1;
    }

    fn unpinLocked(self: *Manager, job: *Job) void {
        assert(job.pins > 0);
        job.pins -= 1;
        if (job.pins == 0) self.cond.broadcast();
    }

    fn waitPins(self: *Manager, job: *Job) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        while (job.pins != 0) self.cond.wait(&self.mutex);
    }

    /// Copy thread releases the gate after the read transaction ended. When
    /// a growth is waiting, the gate stays in grow_waiting until the writer
    /// calls endGrowth.
    fn releaseCopy(self: *Manager, job: *Job) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        assert(self.copy_job == job);
        assert(self.gate_state == .copying or self.gate_state == .grow_waiting);
        self.copy_job = null;
        if (self.gate_state == .copying) self.gate_state = .idle;
        self.cond.broadcast();
    }

    /// Writer takes the gate before raising the quiesce barrier. Returns the
    /// job holding the copy gate when a copy is active, pinned until the
    /// matching `endGrowth`, so the writer can safely cancel it and wait only
    /// for the copy thread. Returns null when the gate was idle (the writer
    /// still holds the gate while growing).
    pub fn beginGrowth(self: *Manager) ?*Job {
        self.mutex.lock();
        defer self.mutex.unlock();
        switch (self.gate_state) {
            .idle => {
                self.gate_state = .grow_waiting;
                self.copy_job = null;
                self.growth_pin_job = null;
                return null;
            },
            .copying => {
                const job = self.copy_job.?;
                pinLocked(job);
                self.growth_pin_job = job;
                self.gate_state = .grow_waiting;
                return job;
            },
            .grow_waiting => unreachable,
        }
    }

    /// Writer releases the gate after growing or failing to grow, and after
    /// releasing the quiesce barrier. Releases the growth pin, if any.
    pub fn endGrowth(self: *Manager) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        assert(self.gate_state == .grow_waiting);
        assert(self.copy_job == null);
        if (self.growth_pin_job) |job| {
            self.unpinLocked(job);
            self.growth_pin_job = null;
        }
        self.gate_state = .idle;
        self.cond.broadcast();
    }

    fn claimSlot(self: *Manager, job: *Job) error{ BackupBusy, ManagerClosed }!void {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.closed) return error.ManagerClosed;
        if (self.active_job != null) return error.BackupBusy;
        self.active_job = job;
        self.cond.broadcast();
    }

    fn releaseSlot(self: *Manager, job: *Job) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.active_job == job) self.active_job = null;
        self.cond.broadcast();
    }

    /// Cancel the active job, pinning it under the manager mutex until
    /// `Job.cancel` has returned (including its condition wait and mutex
    /// unlock). Cancel waits only for a copy thread and never for the sink.
    pub fn cancelActive(self: *Manager, source: CancelSource) void {
        self.mutex.lock();
        const job = self.active_job orelse {
            self.mutex.unlock();
            return;
        };
        pinLocked(job);
        self.mutex.unlock();
        if (builtin.is_test) {
            if (self.test_after_cancel_pin) |pause| pause.enter();
        }
        job.cancel(source);
        self.mutex.lock();
        self.unpinLocked(job);
        self.mutex.unlock();
    }

    /// Shutdown closes the manager under its mutex: later `Job.start` and
    /// `Job.coordinatorStartCopy` fail with `ManagerClosed`, and a job that
    /// already claimed the slot is pinned and cancelled. The close waits only
    /// for an active copy thread, never for a blocked sink.
    pub fn close(self: *Manager) void {
        self.mutex.lock();
        if (self.closed) {
            self.mutex.unlock();
            return;
        }
        self.closed = true;
        const job = self.active_job;
        if (job) |active| pinLocked(active);
        self.cond.broadcast();
        self.mutex.unlock();
        if (job) |active| {
            active.cancel(.shutdown);
            self.mutex.lock();
            self.unpinLocked(active);
            self.mutex.unlock();
        }
    }
};

pub const Job = struct {
    manager: *Manager,
    db: *lmdb_backend.LmdbBackend,
    sink: Sink,

    mu: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},

    state: State = .starting,
    cancel_requested: bool = false,
    cancel_source: ?CancelSource = null,
    sink_ready: bool = false,
    copy_started: bool = false,
    copy_finished: bool = false,
    copy_rc: c_int = -1,
    sink_failed: bool = false,
    sink_failure: ?anyerror = null,
    failure: ?anyerror = null,

    copy_fd: posix.fd_t = -1,
    sink_fd: posix.fd_t = -1,
    sink_fd_closed: bool = false,
    copy_thread: ?std.Thread = null,
    sink_thread: ?std.Thread = null,
    started: bool = false,
    sink_exited: bool = false,
    /// Detach the sink thread instead of storing a join handle; the caller
    /// that attaches `on_sink_exit` owns the job until that callback runs.
    detach_sink: bool = false,
    on_sink_exit: ?*const fn (*Job) void = null,
    /// Caller-owned pointer not touched by backup code.
    user_data: ?*anyopaque = null,
    copy_ns: u64 = 0,
    source_bytes_before: u64 = 0,
    source_bytes_after: u64 = 0,
    /// Manager-pinned users of this job; protected by `manager.mutex`.
    pins: u32 = 0,
    /// Tests only: pauses start before and after claiming the manager slot.
    test_before_claim_slot: if (builtin.is_test) ?*TestPause else void =
        if (builtin.is_test) null else {},
    test_after_claim_slot: if (builtin.is_test) ?*TestPause else void =
        if (builtin.is_test) null else {},
    /// Tests only: pauses the copy thread before the copy call.
    test_before_copy: if (builtin.is_test) ?*TestPause else void =
        if (builtin.is_test) null else {},
    /// Tests only: pauses the copy thread after storing copy_rc and before
    /// closing copy_fd, so a cancel can race a completed copy result.
    test_after_copy_result: if (builtin.is_test) ?*TestPause else void =
        if (builtin.is_test) null else {},
    /// Tests only: pauses the sink thread once in its starting wait.
    test_sink_wait_pause: if (builtin.is_test) ?*TestPause else void =
        if (builtin.is_test) null else {},

    /// Initialize in place and create the socketpair. The job must not move
    /// after this call; `start` claims the manager slot and spawns the sink.
    pub fn init(self: *Job, manager: *Manager, db: *lmdb_backend.LmdbBackend, sink: Sink) !void {
        var fds: [2]posix.fd_t = undefined;
        const rc = std.c.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &fds);
        if (rc != 0) return error.SocketPairFailed;
        errdefer {
            posix.close(fds[0]);
            posix.close(fds[1]);
        }
        self.* = .{
            .manager = manager,
            .db = db,
            .sink = sink,
            .copy_fd = fds[0],
            .sink_fd = fds[1],
        };
    }

    pub const StartError = error{ BackupBusy, ManagerClosed, ThreadSpawnFailed };

    /// Coordinator claims the one job slot and starts the sink thread. The
    /// job remains in `starting` until `coordinatorStartCopy`.
    pub fn start(self: *Job) StartError!void {
        self.mu.lock();
        assert(!self.started);
        assert(self.state == .starting);
        self.started = true;
        self.mu.unlock();
        errdefer {
            self.mu.lock();
            self.started = false;
            self.mu.unlock();
            self.manager.releaseSlot(self);
        }
        if (builtin.is_test) {
            if (self.test_before_claim_slot) |pause| pause.enter();
        }
        try self.manager.claimSlot(self);
        if (builtin.is_test) {
            if (self.test_after_claim_slot) |pause| pause.enter();
        }
        const thread = std.Thread.spawn(.{}, sinkMain, .{self}) catch return error.ThreadSpawnFailed;
        if (self.detach_sink) {
            thread.detach();
        } else {
            self.sink_thread = thread;
        }
    }

    pub const StartCopyError = error{
        BackupBusy,
        Cancelled,
        Failed,
        ManagerClosed,
        NotStarted,
        ThreadSpawnFailed,
    };

    /// Coordinator transition after the sink is ready: wait for sink
    /// prepare, take the copy gate, move `starting -> copying` and create the
    /// copy thread while holding the job mutex. While the gate is
    /// grow-waiting/growing this returns `error.BackupBusy` and leaves the
    /// job in `starting` for the caller to retry or cancel.
    pub fn coordinatorStartCopy(self: *Job) StartCopyError!void {
        self.mu.lock();
        defer self.mu.unlock();
        while (!self.manager.isClosed() and
            self.started and
            self.state == .starting and
            !self.sink_ready and
            !self.cancel_requested)
        {
            self.cond.wait(&self.mu);
        }
        if (self.manager.isClosed()) return error.ManagerClosed;
        if (!self.started) return error.NotStarted;
        switch (self.state) {
            .starting => {},
            .cancelled => return error.Cancelled,
            .failed => return error.Failed,
            else => assert(false),
        }
        self.manager.acquireCopy(self) catch |err| return err;
        self.transitionLocked(.copying);
        self.copy_started = true;
        self.copy_thread = std.Thread.spawn(.{}, copyMain, .{self}) catch |err| {
            self.manager.releaseCopy(self);
            self.copy_started = false;
            self.failure = err;
            self.transitionLocked(.failed);
            self.cond.broadcast();
            return error.ThreadSpawnFailed;
        };
        self.cond.broadcast();
    }

    /// Cancel routine for growth and shutdown. Growth only cancels an active
    /// copy; shutdown cancels every pre-publish state. Both wait only for the
    /// copy thread's `copy_finished`, never for the sink.
    pub fn cancel(self: *Job, source: CancelSource) void {
        var wait_copy = false;
        self.mu.lock();
        switch (source) {
            .growth => {
                if (self.state == .copying) {
                    self.recordCancelLocked(.growth);
                    if (!self.copy_finished) {
                        self.shutdownSinkFdLocked();
                        wait_copy = true;
                    }
                }
            },
            .shutdown => switch (self.state) {
                .starting => {
                    self.recordCancelLocked(.shutdown);
                    self.transitionLocked(.cancelled);
                },
                .copying => {
                    self.recordCancelLocked(.shutdown);
                    if (!self.copy_finished) {
                        self.shutdownSinkFdLocked();
                        wait_copy = true;
                    }
                },
                .copied => {
                    self.recordCancelLocked(.shutdown);
                    self.transitionLocked(.cancelled);
                },
                .hashing => {
                    self.recordCancelLocked(.shutdown);
                    self.transitionLocked(.cancelled);
                },
                .publishing => {
                    // The publish commit point has passed; the sink finishes
                    // the complete publication or reports its failure.
                    self.recordCancelLocked(.shutdown);
                },
                .done, .failed, .cancelled => {},
            },
        }
        self.cond.broadcast();
        self.mu.unlock();
        if (wait_copy) {
            self.mu.lock();
            while (!self.copy_finished) self.cond.wait(&self.mu);
            self.mu.unlock();
        }
        self.notify();
    }

    pub const CopyStats = struct {
        copy_ns: u64,
        source_bytes_before: u64,
        source_bytes_after: u64,
    };

    pub fn copyStats(self: *Job) CopyStats {
        self.mu.lock();
        defer self.mu.unlock();
        return .{
            .copy_ns = self.copy_ns,
            .source_bytes_before = self.source_bytes_before,
            .source_bytes_after = self.source_bytes_after,
        };
    }

    pub fn awaitPacingDeadline(self: *Job, deadline_ns: u64) bool {
        self.mu.lock();
        defer self.mu.unlock();
        while (!self.cancel_requested) {
            const now = monotonicNs() catch return true;
            if (now >= deadline_ns) return true;
            self.cond.timedWait(&self.mu, deadline_ns - now) catch |err| switch (err) {
                error.Timeout => {},
            };
        }
        return false;
    }

    pub fn cancelRequested(self: *Job) bool {
        self.mu.lock();
        defer self.mu.unlock();
        return self.cancel_requested;
    }

    pub fn snapshot(self: *Job) Snapshot {
        self.mu.lock();
        defer self.mu.unlock();
        return .{
            .state = self.state,
            .cancel_requested = self.cancel_requested,
            .cancel_source = self.cancel_source,
            .sink_ready = self.sink_ready,
            .copy_started = self.copy_started,
            .copy_finished = self.copy_finished,
            .copy_rc = self.copy_rc,
            .sink_failed = self.sink_failed,
            .failure = self.failure,
            .sink_exited = self.sink_exited,
            .sink_fd_closed = self.sink_fd_closed,
        };
    }

    pub fn waitState(self: *Job, wanted: State, timeout_ms: u64) error{Timeout}!void {
        self.mu.lock();
        defer self.mu.unlock();
        const deadline = try deadlineAfterMs(timeout_ms);
        while (self.state != wanted) {
            const now = try monotonicNs();
            if (now >= deadline) return error.Timeout;
            self.cond.timedWait(&self.mu, deadline - now) catch |err| switch (err) {
                error.Timeout => {},
            };
        }
    }

    pub fn waitTerminal(self: *Job, timeout_ms: u64) error{Timeout}!void {
        self.mu.lock();
        defer self.mu.unlock();
        const deadline = try deadlineAfterMs(timeout_ms);
        while (!isTerminal(self.state)) {
            const now = try monotonicNs();
            if (now >= deadline) return error.Timeout;
            self.cond.timedWait(&self.mu, deadline - now) catch |err| switch (err) {
                error.Timeout => {},
            };
        }
    }

    pub fn waitCopyFinished(self: *Job, timeout_ms: u64) error{Timeout}!void {
        self.mu.lock();
        defer self.mu.unlock();
        const deadline = try deadlineAfterMs(timeout_ms);
        while (!self.copy_finished) {
            const now = try monotonicNs();
            if (now >= deadline) return error.Timeout;
            self.cond.timedWait(&self.mu, deadline - now) catch |err| switch (err) {
                error.Timeout => {},
            };
        }
    }

    pub fn waitSinkExit(self: *Job, timeout_ms: u64) error{Timeout}!void {
        self.mu.lock();
        defer self.mu.unlock();
        const deadline = try deadlineAfterMs(timeout_ms);
        while (!self.sink_exited) {
            const now = try monotonicNs();
            if (now >= deadline) return error.Timeout;
            self.cond.timedWait(&self.mu, deadline - now) catch |err| switch (err) {
                error.Timeout => {},
            };
        }
    }

    /// Join the copy thread.
    pub fn joinCopyThread(self: *Job) void {
        self.mu.lock();
        const thread = self.copy_thread;
        self.copy_thread = null;
        self.mu.unlock();
        if (thread) |t| t.join();
    }

    /// Join the attached sink thread, if any, join the copy thread, close any
    /// descriptors they left open, release the manager slot and wait for all
    /// manager pins on this job to drop. The caller must unblock a blocked
    /// sink first; cancellation and shutdown never call this.
    pub fn deinit(self: *Job) void {
        if (self.sink_thread) |thread| {
            thread.join();
            self.sink_thread = null;
        }
        self.joinCopyThread();
        self.mu.lock();
        if (self.copy_fd >= 0) {
            posix.close(self.copy_fd);
            self.copy_fd = -1;
        }
        if (self.sink_fd >= 0) {
            posix.close(self.sink_fd);
            self.sink_fd = -1;
            self.sink_fd_closed = true;
        }
        self.mu.unlock();
        self.manager.releaseSlot(self);
        self.manager.waitPins(self);
    }

    fn isTerminal(state: State) bool {
        return switch (state) {
            .done, .failed, .cancelled => true,
            else => false,
        };
    }

    fn transitionAllowed(from: State, to: State) bool {
        return switch (from) {
            .starting => to == .copying or to == .failed or to == .cancelled,
            .copying => to == .copied or to == .failed or to == .cancelled,
            .copied => to == .hashing or to == .failed or to == .cancelled,
            .hashing => to == .publishing or to == .failed or to == .cancelled,
            .publishing => to == .done or to == .failed,
            .done, .failed, .cancelled => false,
        };
    }

    fn transitionLocked(self: *Job, to: State) void {
        assert(self.state != to);
        assert(transitionAllowed(self.state, to));
        self.state = to;
    }

    fn recordCancelLocked(self: *Job, source: CancelSource) void {
        if (!self.cancel_requested) {
            self.cancel_requested = true;
            self.cancel_source = source;
        }
    }

    fn notify(self: *Job) void {
        self.manager.notify(self);
    }

    fn shutdownSinkFdLocked(self: *Job) void {
        assert(self.copy_started);
        assert(!self.copy_finished);
        assert(!self.sink_fd_closed);
        assert(self.sink_fd >= 0);
        posix.shutdown(self.sink_fd, .both) catch |err| switch (err) {
            // The copy endpoint may have just closed; copy_finished follows.
            error.SocketNotConnected => {},
            else => log.warn("backup cancel shutdown failed: {s}", .{@errorName(err)}),
        };
    }

    // -- Copy thread --

    fn copyMain(self: *Job) void {
        if (builtin.is_test) {
            if (self.test_before_copy) |pause| pause.enter();
        }
        const before_ns = monotonicNs() catch 0;
        const source_before = self.db.dataFileSize() orelse 0;
        const rc = self.db.copyFd(self.copy_fd);
        const after_ns = monotonicNs() catch before_ns;
        const source_after = self.db.dataFileSize() orelse source_before;
        self.mu.lock();
        self.copy_rc = rc;
        self.copy_ns = after_ns -| before_ns;
        self.source_bytes_before = source_before;
        self.source_bytes_after = source_after;
        self.mu.unlock();
        if (builtin.is_test) {
            if (self.test_after_copy_result) |pause| pause.enter();
        }
        posix.close(self.copy_fd);
        self.mu.lock();
        self.copy_fd = -1;
        self.manager.releaseCopy(self);
        self.copy_finished = true;
        assert(self.state == .copying);
        if (self.cancel_requested) {
            self.transitionLocked(.cancelled);
        } else if (self.sink_failed or rc != 0) {
            self.failure = if (self.sink_failure) |err| err else error.CopyFailed;
            self.transitionLocked(.failed);
        } else {
            self.transitionLocked(.copied);
        }
        self.cond.broadcast();
        self.mu.unlock();
        self.notify();
    }

    // -- Sink thread --

    fn sinkMain(self: *Job) void {
        self.sink.prepare(self) catch |err| {
            self.sinkFailStart(err);
            self.notify();
            self.sink.cleanup(self);
            self.finishSink();
            return;
        };

        self.mu.lock();
        self.sink_ready = true;
        self.cond.broadcast();
        self.mu.unlock();
        self.notify();
        self.mu.lock();
        while (self.state == .starting and !self.cancel_requested) {
            if (builtin.is_test) {
                if (self.test_sink_wait_pause) |pause| {
                    self.test_sink_wait_pause = null;
                    self.mu.unlock();
                    pause.enter();
                    self.mu.lock();
                    continue;
                }
            }
            self.cond.wait(&self.mu);
        }
        const proceed = self.state == .copying or self.state == .copied;
        self.mu.unlock();
        if (!proceed) {
            self.sink.cleanup(self);
            self.finishSink();
            return;
        }

        self.sink.receive(self, self.sink_fd) catch |err| {
            self.sinkReceiveFailed(err);
            self.notify();
            self.sink.cleanup(self);
            self.finishSink();
            return;
        };
        if (!self.sinkVerifyReceiveEof()) {
            self.notify();
            self.sink.cleanup(self);
            self.finishSink();
            return;
        }
        if (!self.sinkBeginHash()) {
            self.notify();
            self.sink.cleanup(self);
            self.finishSink();
            return;
        }

        self.sink.hash(self) catch |err| {
            self.sinkHashFailed(err);
            self.notify();
            self.sink.cleanup(self);
            self.finishSink();
            return;
        };
        if (!self.sinkCommitPublish()) {
            self.notify();
            self.sink.cleanup(self);
            self.finishSink();
            return;
        }

        self.sink.publish(self) catch |err| {
            self.sinkPublishFailed(err);
            self.notify();
            self.sink.cleanup(self);
            self.finishSink();
            return;
        };
        self.sinkPublishDone();
        self.notify();
        self.sink.cleanup(self);
        self.finishSink();
    }

    fn sinkFailStart(self: *Job, err: anyerror) void {
        self.mu.lock();
        defer self.mu.unlock();
        switch (self.state) {
            .starting => {
                self.failure = err;
                self.transitionLocked(.failed);
            },
            .cancelled => {},
            else => assert(false),
        }
        self.cond.broadcast();
    }

    fn sinkReceiveFailed(self: *Job, err: anyerror) void {
        self.mu.lock();
        defer self.mu.unlock();
        switch (self.state) {
            .copying => {
                self.sink_failed = true;
                if (self.sink_failure == null) self.sink_failure = err;
                if (!self.copy_finished) {
                    if (self.sink_fd_closed) assert(false);
                    posix.shutdown(self.sink_fd, .both) catch |shutdown_err| switch (shutdown_err) {
                        error.SocketNotConnected => {},
                        else => log.warn("backup sink failure shutdown failed: {s}", .{
                            @errorName(shutdown_err),
                        }),
                    };
                    while (!self.copy_finished) self.cond.wait(&self.mu);
                }
            },
            .copied => {
                self.failure = err;
                self.transitionLocked(.failed);
            },
            .failed, .cancelled => {},
            else => assert(false),
        }
        self.cond.broadcast();
    }

    fn sinkVerifyReceiveEof(self: *Job) bool {
        var byte: [1]u8 = undefined;
        const n = posix.recv(self.sink_fd, &byte, posix.MSG.PEEK | posix.MSG.DONTWAIT) catch |err| switch (err) {
            error.WouldBlock => {
                self.sinkReceiveFailed(error.SinkReceiveIncomplete);
                return false;
            },
            else => {
                self.sinkReceiveFailed(err);
                return false;
            },
        };
        if (n != 0) {
            self.sinkReceiveFailed(error.SinkReceiveIncomplete);
            return false;
        }
        return true;
    }

    fn sinkBeginHash(self: *Job) bool {
        self.mu.lock();
        defer self.mu.unlock();
        while (!self.copy_finished) self.cond.wait(&self.mu);
        if (handoffAllowsHash(self.state, self.copy_rc, self.cancel_requested)) {
            self.transitionLocked(.hashing);
            self.cond.broadcast();
            return true;
        }
        switch (self.state) {
            .copied => {
                if (self.cancel_requested) {
                    self.transitionLocked(.cancelled);
                } else {
                    self.failure = error.CopyResultMismatch;
                    self.transitionLocked(.failed);
                }
            },
            .failed, .cancelled => {},
            else => assert(false),
        }
        self.cond.broadcast();
        return false;
    }

    fn sinkHashFailed(self: *Job, err: anyerror) void {
        self.mu.lock();
        defer self.mu.unlock();
        switch (self.state) {
            .hashing => {
                self.failure = err;
                self.transitionLocked(.failed);
            },
            .failed, .cancelled => {},
            else => assert(false),
        }
        self.cond.broadcast();
    }

    fn sinkCommitPublish(self: *Job) bool {
        self.mu.lock();
        defer self.mu.unlock();
        switch (self.state) {
            .hashing => {
                if (self.cancel_requested) {
                    self.transitionLocked(.cancelled);
                    self.cond.broadcast();
                    return false;
                }
                self.transitionLocked(.publishing);
                self.cond.broadcast();
                return true;
            },
            .cancelled, .failed => return false,
            else => {
                assert(false);
                return false;
            },
        }
    }

    fn sinkPublishFailed(self: *Job, err: anyerror) void {
        self.mu.lock();
        defer self.mu.unlock();
        assert(self.state == .publishing);
        self.failure = err;
        self.transitionLocked(.failed);
        self.cond.broadcast();
    }

    fn sinkPublishDone(self: *Job) void {
        self.mu.lock();
        defer self.mu.unlock();
        assert(self.state == .publishing);
        self.transitionLocked(.done);
        self.cond.broadcast();
    }

    fn finishSink(self: *Job) void {
        self.joinCopyThread();
        self.mu.lock();
        assert(isTerminal(self.state));
        assert(self.copy_finished or !self.copy_started);
        if (!self.sink_fd_closed) {
            if (self.sink_fd >= 0) posix.close(self.sink_fd);
            self.sink_fd = -1;
            self.sink_fd_closed = true;
        }
        if (!self.copy_started and self.copy_fd >= 0) {
            posix.close(self.copy_fd);
            self.copy_fd = -1;
        }
        self.sink_exited = true;
        self.cond.broadcast();
        self.mu.unlock();
        self.manager.releaseSlot(self);
        self.notify();
        if (self.on_sink_exit) |callback| callback(self);
    }
};

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;

test "copy result handoff predicate requires success and no cancel" {
    try testing.expect(handoffAllowsHash(.copied, 0, false));
    try testing.expect(!handoffAllowsHash(.copied, -30784, false));
    try testing.expect(!handoffAllowsHash(.copied, 32, false));
    try testing.expect(!handoffAllowsHash(.copied, 0, true));
    try testing.expect(!handoffAllowsHash(.failed, 0, false));
    try testing.expect(!handoffAllowsHash(.cancelled, 0, false));
    try testing.expect(!handoffAllowsHash(.starting, 0, false));
}

test "job transition table allows exactly the design edges" {
    const states = [_]State{
        .starting, .copying, .copied, .hashing, .publishing, .done, .failed, .cancelled,
    };
    const allowed = [_][8]bool{
        // from starting: copying, failed, cancelled
        .{ false, true, false, false, false, false, true, true },
        // from copying: copied, failed, cancelled
        .{ false, false, true, false, false, false, true, true },
        // from copied: hashing, failed, cancelled
        .{ false, false, false, true, false, false, true, true },
        // from hashing: publishing, failed, cancelled
        .{ false, false, false, false, true, false, true, true },
        // from publishing: done, failed
        .{ false, false, false, false, false, true, true, false },
        // terminal states: none
        .{ false, false, false, false, false, false, false, false },
        .{ false, false, false, false, false, false, false, false },
        .{ false, false, false, false, false, false, false, false },
    };
    for (states, 0..) |from, i| {
        for (states, 0..) |to, j| {
            try testing.expectEqual(allowed[i][j], Job.transitionAllowed(from, to));
        }
    }
}

fn backupTestEmptyPipeHandler(_: i32) callconv(.c) void {}

fn installBackupTestSignals() void {
    const sa = std.posix.Sigaction{
        .handler = .{ .handler = backupTestEmptyPipeHandler },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.PIPE, &sa, null);
}

const test_namespaces = [_][]const u8{"identities"};

fn makeTmpPath(tmp: *testing.TmpDir, buf: []u8, name: []const u8) ![]const u8 {
    const root = try tmp.dir.realpath(".", buf);
    if (root.len + 1 + name.len > buf.len) return error.NameTooLong;
    buf[root.len] = std.fs.path.sep;
    @memcpy(buf[root.len + 1 ..][0..name.len], name);
    return buf[0 .. root.len + 1 + name.len];
}

fn countOpenFds() usize {
    var count: usize = 0;
    var fd: posix.fd_t = 0;
    while (fd < 4096) : (fd += 1) {
        if (std.c.fcntl(fd, posix.F.GETFD, @as(c_int, 0)) >= 0) count += 1;
    }
    return count;
}

fn countThreads() !usize {
    var buf: [64]u8 = undefined;
    const pid = try std.fmt.bufPrint(&buf, "{d}", .{std.c.getpid()});
    const child = try std.process.Child.run(.{
        .allocator = testing.allocator,
        .argv = &.{ "procstat", "-t", pid },
    });
    defer testing.allocator.free(child.stdout);
    defer testing.allocator.free(child.stderr);
    switch (child.term) {
        .Exited => |code| if (code != 0) return error.ProcstatFailed,
        else => return error.ProcstatFailed,
    }
    var lines: usize = 0;
    var it = std.mem.splitScalar(u8, child.stdout, '\n');
    while (it.next()) |line| if (line.len > 0) {
        lines += 1;
    };
    // Header line plus one line per thread.
    return if (lines > 0) lines - 1 else 0;
}

fn waitActiveCopies(db: *lmdb_backend.LmdbBackend, want: u32, timeout_ms: u64) error{Timeout}!void {
    const deadline = try deadlineAfterMs(timeout_ms);
    while (db.active_copies.load(.seq_cst) != want) {
        if (try monotonicNs() >= deadline) return error.Timeout;
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
}

const TestDb = struct {
    tmp: testing.TmpDir,
    path_buf: [256]u8,
    path: []const u8,
    db: lmdb_backend.LmdbBackend,
    map_size: usize,

    fn init(self: *TestDb, map_size: usize) !void {
        installBackupTestSignals();
        self.tmp = testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        self.path = try makeTmpPath(&self.tmp, &self.path_buf, "db");
        self.map_size = map_size;
        self.db = try lmdb_backend.LmdbBackend.open(self.path, .{
            .map_size = map_size,
            .map_reserve_size = 0,
            .namespaces = &test_namespaces,
            .max_readers = 16,
        });
    }

    fn deinit(self: *TestDb) void {
        self.db.close();
        self.tmp.cleanup();
    }

    fn putLarge(self: *TestDb, count: usize, value_len: usize) !void {
        const value = try testing.allocator.alloc(u8, value_len);
        defer testing.allocator.free(value);
        @memset(value, 'x');
        for (0..count) |i| {
            var key_buf: [32]u8 = undefined;
            const key = try std.fmt.bufPrint(&key_buf, "large-{d}", .{i});
            try self.db.put("identities", key, value);
        }
    }

    fn corruptPageLeak(self: *TestDb) !void {
        const stat = try self.db.env.stat();
        const psize: usize = stat.psize;
        self.db.close();
        var meta_buf: [320]u8 = undefined;
        const meta_path = try std.fmt.bufPrint(&meta_buf, "{s}/data.mdb", .{self.path});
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
        self.db = try lmdb_backend.LmdbBackend.open(self.path, .{
            .map_size = self.map_size,
            .map_reserve_size = 0,
            .namespaces = &test_namespaces,
            .max_readers = 16,
        });
    }
};

const Phase = enum(usize) { prepare, receive, hash, publish };

const TestSink = struct {
    mu: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    blocked: [4]bool = .{ false, false, false, false },
    entered: [4]u32 = .{ 0, 0, 0, 0 },
    errors: [4]?anyerror = .{ null, null, null, null },
    drain: bool = true,
    pause_after_eof: bool = false,
    allow_after_eof: bool = false,
    bytes: usize = 0,
    saw_eof: bool = false,
    sink_fd: posix.fd_t = -1,
    cleanup_count: u32 = 0,

    const vtable = Sink.VTable{
        .prepare = prepareFn,
        .receive = receiveFn,
        .hash = hashFn,
        .publish = publishFn,
        .cleanup = cleanupFn,
    };

    fn interface(self: *TestSink) Sink {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn block(self: *TestSink, phase: Phase) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.blocked[@intFromEnum(phase)] = true;
    }

    fn release(self: *TestSink, phase: Phase) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.blocked[@intFromEnum(phase)] = false;
        self.cond.broadcast();
    }

    fn setError(self: *TestSink, phase: Phase, err: ?anyerror) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.errors[@intFromEnum(phase)] = err;
    }

    fn waitEntered(self: *TestSink, phase: Phase, timeout_ms: u64) error{Timeout}!void {
        const idx = @intFromEnum(phase);
        const deadline = try deadlineAfterMs(timeout_ms);
        self.mu.lock();
        defer self.mu.unlock();
        while (self.entered[idx] == 0) {
            const now = try monotonicNs();
            if (now >= deadline) return error.Timeout;
            self.cond.timedWait(&self.mu, deadline - now) catch |err| switch (err) {
                error.Timeout => {},
            };
        }
    }

    fn waitCleanup(self: *TestSink, timeout_ms: u64) error{Timeout}!void {
        const deadline = try deadlineAfterMs(timeout_ms);
        self.mu.lock();
        defer self.mu.unlock();
        while (self.cleanup_count == 0) {
            const now = try monotonicNs();
            if (now >= deadline) return error.Timeout;
            self.cond.timedWait(&self.mu, deadline - now) catch |err| switch (err) {
                error.Timeout => {},
            };
        }
    }

    fn waitAfterEofGate(self: *TestSink, timeout_ms: u64) error{Timeout}!void {
        const deadline = try deadlineAfterMs(timeout_ms);
        self.mu.lock();
        defer self.mu.unlock();
        while (!self.saw_eof) {
            const now = try monotonicNs();
            if (now >= deadline) return error.Timeout;
            self.cond.timedWait(&self.mu, deadline - now) catch |err| switch (err) {
                error.Timeout => {},
            };
        }
    }

    fn releaseAfterEof(self: *TestSink) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.allow_after_eof = true;
        self.cond.broadcast();
    }

    fn enter(self: *TestSink, phase: Phase) anyerror!void {
        const idx = @intFromEnum(phase);
        self.mu.lock();
        self.entered[idx] += 1;
        self.cond.broadcast();
        while (self.blocked[idx]) self.cond.wait(&self.mu);
        const err = self.errors[idx];
        self.mu.unlock();
        if (err) |e| return e;
    }

    fn prepareFn(ctx: *anyopaque, job: *Job) anyerror!void {
        _ = job;
        const self: *TestSink = @ptrCast(@alignCast(ctx));
        return self.enter(.prepare);
    }

    fn receiveFn(ctx: *anyopaque, job: *Job, fd: posix.fd_t) anyerror!void {
        _ = job;
        const self: *TestSink = @ptrCast(@alignCast(ctx));
        const idx = @intFromEnum(Phase.receive);
        self.mu.lock();
        self.sink_fd = fd;
        self.entered[idx] += 1;
        self.cond.broadcast();
        while (self.blocked[idx]) self.cond.wait(&self.mu);
        const err = self.errors[idx];
        const drain = self.drain;
        self.mu.unlock();
        if (err) |e| return e;
        if (!drain) return;
        var total: usize = 0;
        var buf: [64 * 1024]u8 = undefined;
        while (true) {
            const n = posix.read(fd, &buf) catch |read_err| return read_err;
            if (n == 0) break;
            total += n;
            self.mu.lock();
            self.bytes = total;
            self.cond.broadcast();
            self.mu.unlock();
        }
        self.mu.lock();
        self.saw_eof = true;
        self.cond.broadcast();
        while (self.pause_after_eof and !self.allow_after_eof) self.cond.wait(&self.mu);
        self.mu.unlock();
    }

    fn hashFn(ctx: *anyopaque, job: *Job) anyerror!void {
        _ = job;
        const self: *TestSink = @ptrCast(@alignCast(ctx));
        return self.enter(.hash);
    }

    fn publishFn(ctx: *anyopaque, job: *Job) anyerror!void {
        _ = job;
        const self: *TestSink = @ptrCast(@alignCast(ctx));
        return self.enter(.publish);
    }

    fn cleanupFn(ctx: *anyopaque, job: *Job) void {
        _ = job;
        const self: *TestSink = @ptrCast(@alignCast(ctx));
        self.mu.lock();
        self.cleanup_count += 1;
        self.cond.broadcast();
        self.mu.unlock();
    }
};

test "successful copy reaches hashing and done after copy_rc zero" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(4, 64 << 10);

    var manager: Manager = .{};
    var sink = TestSink{};
    var job: Job = undefined;
    try job.init(&manager, &db.db, sink.interface());
    try job.start();
    try job.coordinatorStartCopy();
    try job.waitTerminal(5000);

    const snap = job.snapshot();
    try testing.expectEqual(State.done, snap.state);
    try testing.expectEqual(@as(c_int, 0), snap.copy_rc);
    try testing.expect(snap.copy_finished);
    try testing.expectEqual(@as(u32, 1), sink.entered[@intFromEnum(Phase.hash)]);
    try testing.expectEqual(@as(u32, 1), sink.entered[@intFromEnum(Phase.publish)]);
    try sink.waitCleanup(5000);
    try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
    try testing.expect(sink.bytes > 0);
    try job.waitSinkExit(5000);
    job.deinit();
    try testing.expectEqual(GateState.idle, manager.gateState());
    try testing.expect(!manager.hasActiveJob());
}

test "sink wait continues when copy finishes as copied" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(1, 4096);

    var manager: Manager = .{};
    var sink = TestSink{};
    var pause = TestPause{};
    var job: Job = undefined;
    try job.init(&manager, &db.db, sink.interface());
    var cleaned = false;
    defer if (!cleaned) {
        pause.releaseWait();
        job.cancel(.shutdown);
        job.waitSinkExit(1000) catch {};
        job.deinit();
    };
    job.test_sink_wait_pause = &pause;
    try job.start();
    try pause.waitEntered(5000);
    try job.coordinatorStartCopy();
    try job.waitState(.copied, 5000);
    try testing.expectEqual(State.copied, job.snapshot().state);

    pause.releaseWait();
    try job.waitTerminal(5000);
    try testing.expectEqual(State.done, job.snapshot().state);
    try job.waitSinkExit(5000);
    try sink.waitCleanup(5000);
    try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
    job.deinit();
    cleaned = true;
    try testing.expectEqual(GateState.idle, manager.gateState());
    try testing.expect(!manager.hasActiveJob());
}

test "sink wait cleans up when a failed copy finishes first" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(1, 4096);
    try db.corruptPageLeak();

    var manager: Manager = .{};
    var sink = TestSink{};
    var pause = TestPause{};
    var job: Job = undefined;
    try job.init(&manager, &db.db, sink.interface());
    var cleaned = false;
    defer if (!cleaned) {
        pause.releaseWait();
        job.cancel(.shutdown);
        job.waitSinkExit(1000) catch {};
        job.deinit();
    };
    job.test_sink_wait_pause = &pause;
    try job.start();
    try pause.waitEntered(5000);
    try job.coordinatorStartCopy();
    try job.waitState(.failed, 5000);
    const snap = job.snapshot();
    try testing.expectEqual(State.failed, snap.state);
    try testing.expectEqual(@as(c_int, -30784), snap.copy_rc);
    try testing.expect(snap.copy_finished);

    pause.releaseWait();
    try job.waitSinkExit(5000);
    try sink.waitCleanup(5000);
    try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.hash)]);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.publish)]);
    try testing.expectEqual(State.failed, job.snapshot().state);
    job.deinit();
    cleaned = true;
    try testing.expectEqual(GateState.idle, manager.gateState());
    try testing.expect(!manager.hasActiveJob());
}

test "sink wait cleans up when a cancelled copy finishes first" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(1, 4096);

    var manager: Manager = .{};
    var sink = TestSink{};
    var pause = TestPause{};
    var copy_pause = TestPause{};
    var job: Job = undefined;
    try job.init(&manager, &db.db, sink.interface());
    var cleaned = false;
    defer if (!cleaned) {
        pause.releaseWait();
        copy_pause.releaseWait();
        job.cancel(.shutdown);
        job.waitSinkExit(1000) catch {};
        job.deinit();
    };
    job.test_sink_wait_pause = &pause;
    job.test_after_copy_result = &copy_pause;
    defer job.test_after_copy_result = null;
    try job.start();
    try pause.waitEntered(5000);
    try job.coordinatorStartCopy();
    try copy_pause.waitEntered(5000);

    var cancel_ctx = CancelJobCtx{ .job = &job };
    const cancel_thread = try std.Thread.spawn(.{}, CancelJobCtx.run, .{&cancel_ctx});
    var cancel_joined = false;
    errdefer if (!cancel_joined) {
        copy_pause.releaseWait();
        cancel_thread.join();
    };
    try waitCancelRequested(&job, 5000);
    copy_pause.releaseWait();
    cancel_thread.join();
    cancel_joined = true;
    try job.waitTerminal(5000);
    const cancelled = job.snapshot();
    try testing.expectEqual(State.cancelled, cancelled.state);
    try testing.expectEqual(@as(c_int, 0), cancelled.copy_rc);

    pause.releaseWait();
    try job.waitSinkExit(5000);
    try sink.waitCleanup(5000);
    try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.hash)]);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.publish)]);
    try testing.expectEqual(State.cancelled, job.snapshot().state);
    job.deinit();
    cleaned = true;
    try testing.expectEqual(GateState.idle, manager.gateState());
    try testing.expect(!manager.hasActiveJob());
}

test "cancel during copying ends data with EPIPE and never reaches hashing" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(6, 64 << 10);

    var manager: Manager = .{};
    var sink = TestSink{};
    sink.block(.receive);
    var job: Job = undefined;
    try job.init(&manager, &db.db, sink.interface());
    try job.start();
    try job.coordinatorStartCopy();
    try job.waitState(.copying, 5000);
    try sink.waitEntered(.receive, 5000);
    job.cancel(.shutdown);

    const during = job.snapshot();
    try testing.expectEqual(State.cancelled, during.state);
    try testing.expectEqual(@as(c_int, 32), during.copy_rc);
    try testing.expect(during.copy_finished);
    try testing.expect(!during.sink_exited);
    try testing.expect(!during.sink_fd_closed);
    // sink_fd stays open until the sink thread returns.
    try testing.expect(std.c.fcntl(sink.sink_fd, posix.F.GETFD, @as(c_int, 0)) >= 0);

    sink.release(.receive);
    try sink.waitCleanup(5000);
    try job.waitSinkExit(5000);
    const after = job.snapshot();
    try testing.expectEqual(State.cancelled, after.state);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.hash)]);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.publish)]);
    try testing.expectEqual(@as(c_int, -1), std.c.fcntl(sink.sink_fd, posix.F.GETFD, @as(c_int, 0)));
    job.deinit();
}

test "page-leak copy returns MDB_INCOMPATIBLE after EOF and never reaches hashing" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(4, 64 << 10);
    try db.corruptPageLeak();

    var manager: Manager = .{};
    var sink = TestSink{};
    var job: Job = undefined;
    try job.init(&manager, &db.db, sink.interface());
    try job.start();
    try job.coordinatorStartCopy();
    try job.waitTerminal(5000);

    const snap = job.snapshot();
    try testing.expectEqual(State.failed, snap.state);
    try testing.expectEqual(@as(c_int, -30784), snap.copy_rc);
    try testing.expectEqual(@as(?anyerror, error.CopyFailed), snap.failure);
    try testing.expect(snap.copy_finished);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.hash)]);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.publish)]);
    try sink.waitCleanup(5000);
    try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
    try job.waitSinkExit(5000);
    job.deinit();
}

test "cancel during starting leaves no copy transaction or publication" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();

    var manager: Manager = .{};
    var sink = TestSink{};
    sink.block(.prepare);
    var job: Job = undefined;
    try job.init(&manager, &db.db, sink.interface());
    try job.start();
    try sink.waitEntered(.prepare, 5000);
    try testing.expectEqual(State.starting, job.snapshot().state);
    job.cancel(.shutdown);
    try testing.expectEqual(State.cancelled, job.snapshot().state);
    try testing.expect(!job.snapshot().copy_started);

    sink.release(.prepare);
    try job.waitSinkExit(5000);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.hash)]);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.publish)]);
    try sink.waitCleanup(5000);
    try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
    job.deinit();
    try testing.expectEqual(GateState.idle, manager.gateState());
}

test "cancel in copied never hashes or publishes" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(2, 64 << 10);

    var manager: Manager = .{};
    var sink = TestSink{ .pause_after_eof = true };
    var job: Job = undefined;
    try job.init(&manager, &db.db, sink.interface());
    try job.start();
    try job.coordinatorStartCopy();
    try sink.waitAfterEofGate(5000);
    try job.waitState(.copied, 5000);
    job.cancel(.shutdown);
    try testing.expectEqual(State.cancelled, job.snapshot().state);

    sink.releaseAfterEof();
    try job.waitSinkExit(5000);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.hash)]);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.publish)]);
    try sink.waitCleanup(5000);
    try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
    job.deinit();
}

test "cancel in hashing prevents the publish commit" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(2, 64 << 10);

    var manager: Manager = .{};
    var sink = TestSink{};
    sink.block(.hash);
    var job: Job = undefined;
    try job.init(&manager, &db.db, sink.interface());
    try job.start();
    try job.coordinatorStartCopy();
    try sink.waitEntered(.hash, 5000);
    try job.waitState(.hashing, 5000);
    job.cancel(.shutdown);
    try testing.expectEqual(State.cancelled, job.snapshot().state);

    sink.release(.hash);
    try job.waitSinkExit(5000);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.publish)]);
    try sink.waitCleanup(5000);
    try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
    job.deinit();
}

test "publish commit refuses a cancel flag set while hashing" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(2, 64 << 10);

    var manager: Manager = .{};
    var sink = TestSink{};
    sink.block(.hash);
    var job: Job = undefined;
    try job.init(&manager, &db.db, sink.interface());
    try job.start();
    try job.coordinatorStartCopy();
    try sink.waitEntered(.hash, 5000);
    try job.waitState(.hashing, 5000);
    job.mu.lock();
    job.cancel_requested = true;
    job.cancel_source = .shutdown;
    job.mu.unlock();
    sink.release(.hash);
    try job.waitSinkExit(5000);
    const snap = job.snapshot();
    try testing.expectEqual(State.cancelled, snap.state);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.publish)]);
    try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
    job.deinit();
}

test "cancel in publishing cannot undo the commit and finishes done or failed" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(2, 64 << 10);

    var manager: Manager = .{};
    var sink = TestSink{};
    sink.block(.publish);
    var job: Job = undefined;
    try job.init(&manager, &db.db, sink.interface());
    try job.start();
    try job.coordinatorStartCopy();
    try sink.waitEntered(.publish, 5000);
    try job.waitState(.publishing, 5000);
    job.cancel(.shutdown);
    const during = job.snapshot();
    try testing.expectEqual(State.publishing, during.state);
    try testing.expect(during.cancel_requested);
    try testing.expectEqual(CancelSource.shutdown, during.cancel_source.?);

    sink.release(.publish);
    try job.waitTerminal(5000);
    const done = job.snapshot();
    try testing.expectEqual(State.done, done.state);
    try testing.expectEqual(@as(u32, 1), sink.entered[@intFromEnum(Phase.publish)]);
    try sink.waitCleanup(5000);
    try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
    try job.waitSinkExit(5000);
    job.deinit();
}

test "cancel in publishing failure finishes failed" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(1, 16 << 10);

    var manager: Manager = .{};
    var sink = TestSink{};
    sink.block(.publish);
    var job: Job = undefined;
    try job.init(&manager, &db.db, sink.interface());
    try job.start();
    try job.coordinatorStartCopy();
    try sink.waitEntered(.publish, 5000);
    try job.waitState(.publishing, 5000);
    job.cancel(.shutdown);
    sink.setError(.publish, error.PublishFailed);
    sink.release(.publish);
    try job.waitTerminal(5000);
    const snap = job.snapshot();
    try testing.expectEqual(State.failed, snap.state);
    try sink.waitCleanup(5000);
    try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
    try job.waitSinkExit(5000);
    job.deinit();
}

test "cancel in done, failed and cancelled is a no-op" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();

    var manager: Manager = .{};
    {
        var sink = TestSink{};
        var job: Job = undefined;
        try job.init(&manager, &db.db, sink.interface());
        try job.start();
        try job.coordinatorStartCopy();
        try job.waitTerminal(5000);
        try testing.expectEqual(State.done, job.snapshot().state);
        job.cancel(.shutdown);
        job.cancel(.growth);
        try testing.expectEqual(State.done, job.snapshot().state);
        try job.waitSinkExit(5000);
        job.deinit();
    }
    {
        var sink = TestSink{};
        sink.setError(.prepare, error.PrepareFailed);
        var job: Job = undefined;
        try job.init(&manager, &db.db, sink.interface());
        try job.start();
        try job.waitTerminal(5000);
        try testing.expectEqual(State.failed, job.snapshot().state);
        job.cancel(.shutdown);
        job.cancel(.growth);
        try testing.expectEqual(State.failed, job.snapshot().state);
        try job.waitSinkExit(5000);
        job.deinit();
    }
    {
        var sink = TestSink{};
        sink.block(.prepare);
        var job: Job = undefined;
        try job.init(&manager, &db.db, sink.interface());
        try job.start();
        try sink.waitEntered(.prepare, 5000);
        job.cancel(.shutdown);
        try testing.expectEqual(State.cancelled, job.snapshot().state);
        job.cancel(.shutdown);
        job.cancel(.growth);
        try testing.expectEqual(State.cancelled, job.snapshot().state);
        sink.release(.prepare);
        try job.waitSinkExit(5000);
        job.deinit();
    }
}

test "growth cancel only affects copying; it does not cancel starting, copied, hashing or publishing" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(4, 64 << 10);

    var manager: Manager = .{};
    // starting: growth does not cancel before the copy gate is held.
    {
        var sink = TestSink{};
        sink.block(.prepare);
        var job: Job = undefined;
        try job.init(&manager, &db.db, sink.interface());
        try job.start();
        try sink.waitEntered(.prepare, 5000);
        job.cancel(.growth);
        const snap = job.snapshot();
        try testing.expectEqual(State.starting, snap.state);
        try testing.expect(!snap.cancel_requested);
        sink.release(.prepare);
        try job.coordinatorStartCopy();
        try job.waitTerminal(5000);
        try testing.expectEqual(State.done, job.snapshot().state);
        try job.waitSinkExit(5000);
        job.deinit();
    }
    // copied: copy gate released; growth leaves the sink to hash/publish.
    {
        var sink = TestSink{ .pause_after_eof = true };
        var job: Job = undefined;
        try job.init(&manager, &db.db, sink.interface());
        try job.start();
        try job.coordinatorStartCopy();
        try sink.waitAfterEofGate(5000);
        try job.waitState(.copied, 5000);
        job.cancel(.growth);
        try testing.expectEqual(State.copied, job.snapshot().state);
        try testing.expect(!job.snapshot().cancel_requested);
        sink.releaseAfterEof();
        try job.waitTerminal(5000);
        try testing.expectEqual(State.done, job.snapshot().state);
        try job.waitSinkExit(5000);
        job.deinit();
    }
    // hashing: growth leaves the publish commit to complete.
    {
        var sink = TestSink{};
        sink.block(.hash);
        var job: Job = undefined;
        try job.init(&manager, &db.db, sink.interface());
        try job.start();
        try job.coordinatorStartCopy();
        try sink.waitEntered(.hash, 5000);
        try job.waitState(.hashing, 5000);
        job.cancel(.growth);
        try testing.expectEqual(State.hashing, job.snapshot().state);
        try testing.expect(!job.snapshot().cancel_requested);
        sink.release(.hash);
        try job.waitTerminal(5000);
        try testing.expectEqual(State.done, job.snapshot().state);
        try job.waitSinkExit(5000);
        job.deinit();
    }
    // publishing: growth leaves the publish to finish.
    {
        var sink = TestSink{};
        sink.block(.publish);
        var job: Job = undefined;
        try job.init(&manager, &db.db, sink.interface());
        try job.start();
        try job.coordinatorStartCopy();
        try sink.waitEntered(.publish, 5000);
        try job.waitState(.publishing, 5000);
        job.cancel(.growth);
        try testing.expectEqual(State.publishing, job.snapshot().state);
        try testing.expect(!job.snapshot().cancel_requested);
        sink.release(.publish);
        try job.waitTerminal(5000);
        try testing.expectEqual(State.done, job.snapshot().state);
        try job.waitSinkExit(5000);
        job.deinit();
    }
}

test "growth cancel during copying cancels the copy and waits only for the copy thread" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(6, 64 << 10);

    var manager: Manager = .{};
    var sink = TestSink{};
    sink.block(.receive);
    var job: Job = undefined;
    try job.init(&manager, &db.db, sink.interface());
    try job.start();
    try job.coordinatorStartCopy();
    try job.waitState(.copying, 5000);
    try sink.waitEntered(.receive, 5000);
    try testing.expectEqual(GateState.copying, manager.gateState());

    const growth_job = manager.beginGrowth();
    try testing.expect(growth_job == &job);
    try testing.expectEqual(GateState.grow_waiting, manager.gateState());
    // New copies are busy while growth waits or grows.
    var busy_sink = TestSink{};
    var busy_job: Job = undefined;
    try busy_job.init(&manager, &db.db, busy_sink.interface());
    try testing.expectError(error.BackupBusy, busy_job.start());
    busy_job.deinit();

    job.cancel(.growth);
    try testing.expectEqual(State.cancelled, job.snapshot().state);
    try testing.expectEqual(@as(c_int, 32), job.snapshot().copy_rc);
    try testing.expect(!job.snapshot().sink_exited);
    try testing.expectEqual(GateState.grow_waiting, manager.gateState());
    manager.endGrowth();
    try testing.expectEqual(GateState.idle, manager.gateState());

    sink.release(.receive);
    try job.waitSinkExit(5000);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.hash)]);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.publish)]);
    job.deinit();
}

test "cancel races the end of the copy and both orders occur" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(8, 64 << 10);

    // Copy returns 0 first: cancel is requested after copy_rc is stored and
    // before copy_fd closes, so the handoff sees the cancel flag.
    {
        var manager: Manager = .{};
        var sink = TestSink{};
        sink.block(.hash);
        var job: Job = undefined;
        var copy_pause = TestPause{};
        try job.init(&manager, &db.db, sink.interface());
        var cleaned = false;
        defer if (!cleaned) {
            copy_pause.releaseWait();
            job.cancel(.shutdown);
            job.waitSinkExit(1000) catch {};
            job.deinit();
        };
        job.test_after_copy_result = &copy_pause;
        defer job.test_after_copy_result = null;
        try job.start();
        try job.coordinatorStartCopy();
        try copy_pause.waitEntered(5000);
        const before = job.snapshot();
        try testing.expectEqual(State.copying, before.state);
        try testing.expectEqual(@as(c_int, 0), before.copy_rc);
        try testing.expect(!before.copy_finished);

        var cancel_ctx = CancelJobCtx{ .job = &job };
        const cancel_thread = try std.Thread.spawn(.{}, CancelJobCtx.run, .{&cancel_ctx});
        var cancel_joined = false;
        errdefer if (!cancel_joined) {
            copy_pause.releaseWait();
            cancel_thread.join();
        };
        try waitCancelRequested(&job, 5000);
        const waiting = job.snapshot();
        try testing.expectEqual(State.copying, waiting.state);
        try testing.expectEqual(@as(c_int, 0), waiting.copy_rc);
        try testing.expect(!waiting.copy_finished);

        copy_pause.releaseWait();
        cancel_thread.join();
        cancel_joined = true;
        try job.waitTerminal(5000);
        const snap = job.snapshot();
        try testing.expectEqual(State.cancelled, snap.state);
        try testing.expectEqual(@as(c_int, 0), snap.copy_rc);
        try testing.expect(snap.copy_finished);
        try testing.expect(snap.failure == null);
        sink.release(.hash);
        try job.waitSinkExit(5000);
        try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.hash)]);
        try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.publish)]);
        try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
        job.deinit();
        cleaned = true;
        try testing.expectEqual(GateState.idle, manager.gateState());
        try testing.expect(!manager.hasActiveJob());
    }

    // Cancel wins first: the copy thread is paused before the copy call, the
    // cancel shuts the sink descriptor, and the copy returns EPIPE.
    {
        var manager: Manager = .{};
        var sink = TestSink{};
        sink.block(.receive);
        var job: Job = undefined;
        var copy_pause = TestPause{};
        try job.init(&manager, &db.db, sink.interface());
        var cleaned = false;
        defer if (!cleaned) {
            copy_pause.releaseWait();
            job.cancel(.shutdown);
            sink.release(.receive);
            job.waitSinkExit(1000) catch {};
            job.deinit();
        };
        job.test_before_copy = &copy_pause;
        defer job.test_before_copy = null;
        try job.start();
        try job.coordinatorStartCopy();
        try copy_pause.waitEntered(5000);
        const before = job.snapshot();
        try testing.expectEqual(State.copying, before.state);
        try testing.expect(before.copy_started);
        try testing.expectEqual(@as(c_int, -1), before.copy_rc);
        try testing.expect(!before.copy_finished);

        var cancel_ctx = CancelJobCtx{ .job = &job };
        const cancel_thread = try std.Thread.spawn(.{}, CancelJobCtx.run, .{&cancel_ctx});
        var cancel_joined = false;
        errdefer if (!cancel_joined) {
            copy_pause.releaseWait();
            cancel_thread.join();
        };
        try waitCancelRequested(&job, 5000);
        const waiting = job.snapshot();
        try testing.expectEqual(State.copying, waiting.state);
        try testing.expect(!waiting.copy_finished);

        copy_pause.releaseWait();
        cancel_thread.join();
        cancel_joined = true;
        try job.waitTerminal(5000);
        const snap = job.snapshot();
        try testing.expectEqual(State.cancelled, snap.state);
        try testing.expectEqual(@as(c_int, 32), snap.copy_rc);
        try testing.expect(snap.copy_finished);
        try testing.expect(snap.failure == null);
        sink.release(.receive);
        try job.waitSinkExit(5000);
        try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.hash)]);
        try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.publish)]);
        try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
        job.deinit();
        cleaned = true;
        try testing.expectEqual(GateState.idle, manager.gateState());
        try testing.expect(!manager.hasActiveJob());
    }
}

test "cancel races the end of the copy independent of order" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(8, 64 << 10);

    var manager: Manager = .{};
    var sink = TestSink{};
    sink.block(.hash);
    var job: Job = undefined;
    try job.init(&manager, &db.db, sink.interface());
    var cleaned = false;
    defer if (!cleaned) {
        job.cancel(.shutdown);
        sink.release(.hash);
        job.waitSinkExit(1000) catch {};
        job.deinit();
    };
    try job.start();
    try job.coordinatorStartCopy();
    var cancel_ctx = CancelJobCtx{ .job = &job };
    const cancel_thread = try std.Thread.spawn(.{}, CancelJobCtx.run, .{&cancel_ctx});
    cancel_thread.join();
    try job.waitTerminal(5000);
    const snap = job.snapshot();
    try testing.expectEqual(State.cancelled, snap.state);
    try testing.expect(snap.copy_finished);
    try testing.expect(snap.copy_rc == 0 or snap.copy_rc == 32);
    try testing.expect(snap.failure == null);
    sink.release(.hash);
    try job.waitSinkExit(5000);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.publish)]);
    try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
    job.deinit();
    cleaned = true;
    try testing.expectEqual(GateState.idle, manager.gateState());
    try testing.expect(!manager.hasActiveJob());
}

test "sink errors fail the job in each phase without publishing" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(2, 64 << 10);
    var manager: Manager = .{};

    // prepare error in starting
    {
        var sink = TestSink{};
        sink.setError(.prepare, error.PrepareFailed);
        var job: Job = undefined;
        try job.init(&manager, &db.db, sink.interface());
        try job.start();
        try job.waitTerminal(5000);
        try testing.expectEqual(State.failed, job.snapshot().state);
        try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.hash)]);
        try sink.waitCleanup(5000);
        try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
        try job.waitSinkExit(5000);
        job.deinit();
    }
    // receive error while copying shuts down and waits for the copy thread
    {
        var sink = TestSink{};
        sink.block(.receive);
        var job: Job = undefined;
        try job.init(&manager, &db.db, sink.interface());
        try job.start();
        try job.coordinatorStartCopy();
        try job.waitState(.copying, 5000);
        try sink.waitEntered(.receive, 5000);
        sink.setError(.receive, error.ReceiveFailed);
        sink.release(.receive);
        try job.waitTerminal(5000);
        const snap = job.snapshot();
        try testing.expectEqual(State.failed, snap.state);
        try testing.expect(snap.copy_finished);
        try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.hash)]);
        try sink.waitCleanup(5000);
        try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
        try job.waitSinkExit(5000);
        job.deinit();
    }
    // hash error after copied
    {
        var sink = TestSink{};
        sink.setError(.hash, error.HashFailed);
        var job: Job = undefined;
        try job.init(&manager, &db.db, sink.interface());
        try job.start();
        try job.coordinatorStartCopy();
        try job.waitTerminal(5000);
        try testing.expectEqual(State.failed, job.snapshot().state);
        try testing.expectEqual(@as(u32, 1), sink.entered[@intFromEnum(Phase.hash)]);
        try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.publish)]);
        try sink.waitCleanup(5000);
        try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
        try job.waitSinkExit(5000);
        job.deinit();
    }
    // publish error after commit
    {
        var sink = TestSink{};
        sink.setError(.publish, error.PublishFailed);
        var job: Job = undefined;
        try job.init(&manager, &db.db, sink.interface());
        try job.start();
        try job.coordinatorStartCopy();
        try job.waitTerminal(5000);
        try testing.expectEqual(State.failed, job.snapshot().state);
        try testing.expectEqual(@as(u32, 1), sink.entered[@intFromEnum(Phase.publish)]);
        try sink.waitCleanup(5000);
        try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
        try job.waitSinkExit(5000);
        job.deinit();
    }
}

test "copy gate states and busy slot" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    var manager: Manager = .{};
    try testing.expectEqual(GateState.idle, manager.gateState());

    var sink = TestSink{};
    sink.block(.receive);
    var job: Job = undefined;
    try job.init(&manager, &db.db, sink.interface());
    try job.start();
    try job.coordinatorStartCopy();
    try job.waitState(.copying, 5000);
    try testing.expectEqual(GateState.copying, manager.gateState());

    var second_sink = TestSink{};
    var second: Job = undefined;
    try second.init(&manager, &db.db, second_sink.interface());
    try testing.expectError(error.BackupBusy, second.start());
    second.deinit();

    job.cancel(.shutdown);
    try job.waitState(.cancelled, 5000);
    try testing.expectEqual(GateState.idle, manager.gateState());
    sink.release(.receive);
    try job.waitSinkExit(5000);
    job.deinit();
    try testing.expectEqual(GateState.idle, manager.gateState());
}

test "LmdbBackend.growMap returns CopyActive while a copy is active" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(6, 64 << 10);
    var manager: Manager = .{};
    var sink = TestSink{};
    sink.block(.receive);
    var job: Job = undefined;
    try job.init(&manager, &db.db, sink.interface());
    var cleaned = false;
    defer if (!cleaned) {
        job.cancel(.shutdown);
        sink.release(.receive);
        job.waitSinkExit(1000) catch {};
        job.deinit();
    };
    try job.start();
    try job.coordinatorStartCopy();
    try job.waitState(.copying, 5000);
    try waitActiveCopies(&db.db, 1, 5000);
    try testing.expectEqual(@as(u32, 1), db.db.active_copies.load(.seq_cst));
    try testing.expectError(error.CopyActive, db.db.growMap());
    // The map is untouched.
    try testing.expectEqual(@as(usize, 16 << 20), db.db.map_size);
    job.cancel(.shutdown);
    sink.release(.receive);
    try job.waitSinkExit(5000);
    try testing.expectEqual(@as(u32, 0), db.db.active_copies.load(.seq_cst));
    job.deinit();
    cleaned = true;
}

test "1000 cancelled jobs leave no descriptor or thread leaks" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(1, 16 << 10);

    var manager: Manager = .{};
    // Warm up one job so lazily created thread/runtime descriptors settle.
    {
        var sink = TestSink{};
        sink.block(.hash);
        var job: Job = undefined;
        try job.init(&manager, &db.db, sink.interface());
        try job.start();
        try job.coordinatorStartCopy();
        job.cancel(.shutdown);
        try job.waitTerminal(5000);
        sink.release(.hash);
        try job.waitSinkExit(5000);
        job.deinit();
    }
    const fds_before = countOpenFds();
    const threads_before = try countThreads();
    const jobs = 1000;
    for (0..jobs) |_| {
        var sink = TestSink{};
        sink.block(.hash);
        var job: Job = undefined;
        try job.init(&manager, &db.db, sink.interface());
        try job.start();
        try job.coordinatorStartCopy();
        job.cancel(.shutdown);
        try job.waitTerminal(5000);
        const snap = job.snapshot();
        try testing.expectEqual(State.cancelled, snap.state);
        sink.release(.hash);
        try job.waitSinkExit(5000);
        job.deinit();
    }
    try testing.expectEqual(fds_before, countOpenFds());
    try testing.expectEqual(threads_before, try countThreads());
}

fn waitBoolFlag(
    flag: *std.atomic.Value(bool),
    wanted: bool,
    timeout_ms: u64,
) error{Timeout}!void {
    const deadline = try deadlineAfterMs(timeout_ms);
    while (flag.load(.acquire) != wanted) {
        if (try monotonicNs() >= deadline) return error.Timeout;
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
}

const FreeJobCtx = struct {
    job: *Job,
    started: *std.atomic.Value(bool),
    done: *std.atomic.Value(bool),

    fn run(self: *FreeJobCtx) void {
        self.started.store(true, .release);
        self.job.deinit();
        testing.allocator.destroy(self.job);
        self.done.store(true, .release);
    }
};

const CancelActiveCtx = struct {
    manager: *Manager,
    done: *std.atomic.Value(bool),

    fn run(self: *CancelActiveCtx) void {
        self.manager.cancelActive(.shutdown);
        self.done.store(true, .release);
    }
};

test "beginGrowth pins the job until endGrowth across deinit and free" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(32, 64 << 10);

    var manager: Manager = .{};
    var sink = TestSink{};
    sink.block(.receive);
    const job = try testing.allocator.create(Job);
    try job.init(&manager, &db.db, sink.interface());
    try job.start();
    try job.coordinatorStartCopy();
    try job.waitState(.copying, 5000);
    try sink.waitEntered(.receive, 5000);
    const pinned = manager.beginGrowth();
    try testing.expect(pinned == job);
    try testing.expectEqual(GateState.grow_waiting, manager.gateState());

    sink.release(.receive);
    try job.waitSinkExit(5000);
    try testing.expectEqual(State.done, job.snapshot().state);

    var started = std.atomic.Value(bool).init(false);
    var done = std.atomic.Value(bool).init(false);
    var free_ctx = FreeJobCtx{ .job = job, .started = &started, .done = &done };
    const free_thread = try std.Thread.spawn(.{}, FreeJobCtx.run, .{&free_ctx});
    var joined = false;
    errdefer if (!joined) {
        if (!done.load(.acquire)) {
            job.cancel(.growth);
            manager.endGrowth();
        }
        free_thread.join();
    };
    try waitBoolFlag(&started, true, 5000);
    // The pin from beginGrowth keeps deinit blocked until endGrowth.
    if (waitBoolFlag(&done, true, 500)) |_| {
        free_thread.join();
        joined = true;
        return error.DeinitCompletedBeforeCanceller;
    } else |err| switch (err) {
        error.Timeout => {},
    }
    job.cancel(.growth);
    manager.endGrowth();
    try waitBoolFlag(&done, true, 5000);
    free_thread.join();
    joined = true;
    try testing.expectEqual(GateState.idle, manager.gateState());
    try testing.expect(!manager.hasActiveJob());
}

test "cancelActive pins the job until cancel returns across deinit and free" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(32, 64 << 10);

    var manager: Manager = .{};
    var pin_pause = TestPause{};
    manager.test_after_cancel_pin = &pin_pause;
    defer manager.test_after_cancel_pin = null;
    defer pin_pause.releaseWait();

    var sink = TestSink{};
    sink.block(.receive);
    const job = try testing.allocator.create(Job);
    try job.init(&manager, &db.db, sink.interface());
    try job.start();
    try job.coordinatorStartCopy();
    try job.waitState(.copying, 5000);
    try sink.waitEntered(.receive, 5000);

    var cancel_done = std.atomic.Value(bool).init(false);
    var cancel_ctx = CancelActiveCtx{ .manager = &manager, .done = &cancel_done };
    const cancel_thread = try std.Thread.spawn(.{}, CancelActiveCtx.run, .{&cancel_ctx});
    try pin_pause.waitEntered(5000);

    sink.release(.receive);
    try job.waitSinkExit(5000);
    try testing.expectEqual(State.done, job.snapshot().state);

    var started = std.atomic.Value(bool).init(false);
    var done = std.atomic.Value(bool).init(false);
    var free_ctx = FreeJobCtx{ .job = job, .started = &started, .done = &done };
    const free_thread = try std.Thread.spawn(.{}, FreeJobCtx.run, .{&free_ctx});
    var cancel_joined = false;
    var free_joined = false;
    errdefer {
        pin_pause.releaseWait();
        if (!cancel_joined) cancel_thread.join();
        if (!free_joined) free_thread.join();
    }
    try waitBoolFlag(&started, true, 5000);
    if (waitBoolFlag(&done, true, 500)) |_| {
        pin_pause.releaseWait();
        cancel_thread.join();
        cancel_joined = true;
        free_thread.join();
        free_joined = true;
        return error.DeinitCompletedBeforeCanceller;
    } else |err| switch (err) {
        error.Timeout => {},
    }

    pin_pause.releaseWait();
    try waitBoolFlag(&cancel_done, true, 5000);
    cancel_thread.join();
    cancel_joined = true;
    try waitBoolFlag(&done, true, 5000);
    free_thread.join();
    free_joined = true;
    try testing.expectEqual(GateState.idle, manager.gateState());
    try testing.expect(!manager.hasActiveJob());
}

const GrowthRaceCtx = struct {
    manager: *Manager,
    job: *Job,
    go: *std.atomic.Value(bool),
    done: *std.atomic.Value(bool),

    fn run(self: *GrowthRaceCtx) void {
        while (!self.go.load(.acquire)) {
            std.Thread.yield() catch |err| switch (err) {
                error.SystemCannotYield => {},
            };
        }
        // The caller obtained `job` from beginGrowth before setting go.
        self.job.cancel(.growth);
        self.manager.endGrowth();
        self.done.store(true, .release);
    }
};

test "beginGrowth and cancelActive race deinit and free repeatedly" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(4, 64 << 10);

    const iterations = 100;
    for (0..iterations) |_| {
        var manager: Manager = .{};
        var sink = TestSink{};
        sink.block(.receive);
        const job = try testing.allocator.create(Job);
        try job.init(&manager, &db.db, sink.interface());
        try job.start();
        try job.coordinatorStartCopy();
        try job.waitState(.copying, 5000);
        try sink.waitEntered(.receive, 5000);
        const pinned = manager.beginGrowth();
        try testing.expect(pinned == job);
        sink.release(.receive);
        try job.waitSinkExit(5000);

        var go = std.atomic.Value(bool).init(false);
        var cancel_done = std.atomic.Value(bool).init(false);
        var free_started = std.atomic.Value(bool).init(false);
        var free_done = std.atomic.Value(bool).init(false);
        var race_ctx = GrowthRaceCtx{ .manager = &manager, .job = job, .go = &go, .done = &cancel_done };
        var free_ctx = FreeJobCtx{ .job = job, .started = &free_started, .done = &free_done };
        const cancel_thread = try std.Thread.spawn(.{}, GrowthRaceCtx.run, .{&race_ctx});
        const free_thread = try std.Thread.spawn(.{}, FreeJobCtx.run, .{&free_ctx});
        go.store(true, .release);
        try waitBoolFlag(&cancel_done, true, 5000);
        try waitBoolFlag(&free_done, true, 5000);
        cancel_thread.join();
        free_thread.join();
        try testing.expectEqual(GateState.idle, manager.gateState());
    }
}

test "cancelActive races deinit and free repeatedly" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(4, 64 << 10);

    const iterations = 100;
    for (0..iterations) |_| {
        var manager: Manager = .{};
        var sink = TestSink{};
        sink.block(.receive);
        const job = try testing.allocator.create(Job);
        try job.init(&manager, &db.db, sink.interface());
        try job.start();
        try job.coordinatorStartCopy();
        try job.waitState(.copying, 5000);
        try sink.waitEntered(.receive, 5000);
        sink.release(.receive);

        var cancel_done = std.atomic.Value(bool).init(false);
        var free_started = std.atomic.Value(bool).init(false);
        var free_done = std.atomic.Value(bool).init(false);
        var cancel_ctx = CancelActiveCtx{ .manager = &manager, .done = &cancel_done };
        var free_ctx = FreeJobCtx{ .job = job, .started = &free_started, .done = &free_done };
        const cancel_thread = try std.Thread.spawn(.{}, CancelActiveCtx.run, .{&cancel_ctx});
        const free_thread = try std.Thread.spawn(.{}, FreeJobCtx.run, .{&free_ctx});
        try waitBoolFlag(&cancel_done, true, 5000);
        try waitBoolFlag(&free_done, true, 5000);
        cancel_thread.join();
        free_thread.join();
    }
}

const CancelJobCtx = struct {
    job: *Job,

    fn run(self: *CancelJobCtx) void {
        self.job.cancel(.shutdown);
    }
};

fn waitCancelRequested(job: *Job, timeout_ms: u64) error{Timeout}!void {
    const deadline = try deadlineAfterMs(timeout_ms);
    job.mu.lock();
    defer job.mu.unlock();
    while (!job.cancel_requested) {
        const now = try monotonicNs();
        if (now >= deadline) return error.Timeout;
        job.cond.timedWait(&job.mu, deadline - now) catch |err| switch (err) {
            error.Timeout => {},
        };
    }
}

test "sink receive returning before end of stream fails the job" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(4, 64 << 10);

    var manager: Manager = .{};
    var sink = TestSink{};
    sink.drain = false;
    var job: Job = undefined;
    var cleaned = false;
    defer if (!cleaned) {
        job.cancel(.shutdown);
        job.waitSinkExit(1000) catch {};
        job.deinit();
    };
    try job.init(&manager, &db.db, sink.interface());
    try job.start();
    try job.coordinatorStartCopy();
    try job.waitTerminal(5000);
    const snap = job.snapshot();
    try testing.expectEqual(State.failed, snap.state);
    try testing.expectEqual(@as(?anyerror, error.SinkReceiveIncomplete), snap.failure);
    try testing.expect(snap.copy_finished);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.hash)]);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.publish)]);
    try sink.waitCleanup(5000);
    try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
    try job.waitSinkExit(5000);
    job.deinit();
    cleaned = true;
}

test "cancel after copy returns 0 ends cancelled and never hashes" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(4, 64 << 10);

    var manager: Manager = .{};
    var sink = TestSink{};
    var job: Job = undefined;
    var copy_pause = TestPause{};
    var cleaned = false;
    defer if (!cleaned) {
        copy_pause.releaseWait();
        job.cancel(.shutdown);
        job.waitSinkExit(1000) catch {};
        job.deinit();
    };
    try job.init(&manager, &db.db, sink.interface());
    job.test_after_copy_result = &copy_pause;
    defer job.test_after_copy_result = null;
    try job.start();
    try job.coordinatorStartCopy();
    try copy_pause.waitEntered(5000);

    const before = job.snapshot();
    try testing.expectEqual(State.copying, before.state);
    try testing.expectEqual(@as(c_int, 0), before.copy_rc);
    try testing.expect(!before.copy_finished);
    try testing.expect(!before.cancel_requested);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.hash)]);

    var cancel_ctx = CancelJobCtx{ .job = &job };
    const cancel_thread = try std.Thread.spawn(.{}, CancelJobCtx.run, .{&cancel_ctx});
    var cancel_joined = false;
    errdefer if (!cancel_joined) {
        copy_pause.releaseWait();
        cancel_thread.join();
    };
    try waitCancelRequested(&job, 5000);
    const waiting = job.snapshot();
    try testing.expectEqual(State.copying, waiting.state);
    try testing.expectEqual(@as(c_int, 0), waiting.copy_rc);
    try testing.expect(!waiting.copy_finished);

    copy_pause.releaseWait();
    cancel_thread.join();
    cancel_joined = true;
    try job.waitTerminal(5000);
    try sink.waitCleanup(5000);
    try job.waitSinkExit(5000);

    const after = job.snapshot();
    try testing.expectEqual(State.cancelled, after.state);
    try testing.expectEqual(@as(c_int, 0), after.copy_rc);
    try testing.expect(after.copy_finished);
    try testing.expect(after.failure == null);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.hash)]);
    try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.publish)]);
    try testing.expectEqual(@as(u32, 1), sink.cleanup_count);

    job.deinit();
    cleaned = true;
    try testing.expectEqual(GateState.idle, manager.gateState());
    try testing.expect(!manager.hasActiveJob());
}

test "manager close rejects start and coordinatorStartCopy with ManagerClosed" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();

    // Close before start: start fails with the distinct error and spawns
    // no thread.
    {
        var manager: Manager = .{};
        var sink = TestSink{};
        var job: Job = undefined;
        try job.init(&manager, &db.db, sink.interface());
        manager.close();
        try testing.expect(manager.isClosed());
        try testing.expectError(error.ManagerClosed, job.start());
        try testing.expectError(error.ManagerClosed, job.coordinatorStartCopy());
        try testing.expectError(error.ManagerClosed, manager.acquireCopy(&job));
        const snap = job.snapshot();
        try testing.expectEqual(State.starting, snap.state);
        try testing.expect(!snap.sink_ready);
        try testing.expect(!snap.copy_started);
        try testing.expectEqual(GateState.idle, manager.gateState());
        try testing.expect(!manager.hasActiveJob());
        try testing.expectEqual(@as(u32, 0), db.db.active_copies.load(.seq_cst));
        job.deinit();
        try testing.expectEqual(@as(u32, 0), db.db.active_copies.load(.seq_cst));
    }

    // A job that claimed the slot first is cancelled by close; a later
    // coordinatorStartCopy gets the distinct closed error and starts no
    // copy thread.
    {
        var manager: Manager = .{};
        var sink = TestSink{};
        var job: Job = undefined;
        try job.init(&manager, &db.db, sink.interface());
        try job.start();
        manager.close();
        try testing.expect(manager.isClosed());
        try testing.expectEqual(State.cancelled, job.snapshot().state);
        try testing.expectError(error.ManagerClosed, job.coordinatorStartCopy());
        const snap = job.snapshot();
        try testing.expectEqual(State.cancelled, snap.state);
        try testing.expect(!snap.copy_started);
        try testing.expect(!snap.copy_finished);
        try testing.expectEqual(@as(c_int, -1), snap.copy_rc);
        try testing.expectEqual(@as(u32, 0), db.db.active_copies.load(.seq_cst));
        try job.waitSinkExit(5000);
        job.deinit();
        try testing.expectEqual(GateState.idle, manager.gateState());
        try testing.expect(!manager.hasActiveJob());
    }
}

test "manager close cancels an active copy without waiting for a blocked sink" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();
    try db.putLarge(32, 64 << 10);

    var manager: Manager = .{};
    var sink = TestSink{};
    sink.block(.receive);
    var job: Job = undefined;
    var cleaned = false;
    defer if (!cleaned) {
        sink.release(.receive);
        job.waitSinkExit(1000) catch {};
        job.deinit();
    };
    try job.init(&manager, &db.db, sink.interface());
    try job.start();
    try job.coordinatorStartCopy();
    try job.waitState(.copying, 5000);
    try sink.waitEntered(.receive, 5000);
    try waitActiveCopies(&db.db, 1, 5000);

    manager.close();
    const snap = job.snapshot();
    try testing.expectEqual(State.cancelled, snap.state);
    try testing.expect(snap.copy_finished);
    try testing.expect(!snap.sink_exited);
    try testing.expectEqual(@as(u32, 0), db.db.active_copies.load(.seq_cst));
    try testing.expect(manager.isClosed());

    sink.release(.receive);
    try job.waitSinkExit(5000);
    job.deinit();
    cleaned = true;
    try testing.expectEqual(GateState.idle, manager.gateState());
    try testing.expect(!manager.hasActiveJob());
}

const StartResult = enum(u8) { ok, manager_closed, other };

const StartCopyResult = enum(u8) {
    ok,
    manager_closed,
    cancelled,
    failed,
    busy,
    not_started,
    thread_spawn_failed,
};

const StartWorkerCtx = struct {
    job: *Job,
    start_result: StartResult = .other,
    copy_result: ?StartCopyResult = null,

    fn run(self: *StartWorkerCtx) void {
        self.job.start() catch |err| {
            self.start_result = if (err == error.ManagerClosed) .manager_closed else .other;
            return;
        };
        self.start_result = .ok;
        self.job.coordinatorStartCopy() catch |err| {
            self.copy_result = switch (err) {
                error.ManagerClosed => .manager_closed,
                error.Cancelled => .cancelled,
                error.Failed => .failed,
                error.BackupBusy => .busy,
                error.NotStarted => .not_started,
                error.ThreadSpawnFailed => .thread_spawn_failed,
            };
            return;
        };
        self.copy_result = .ok;
    }
};

const CloseManagerCtx = struct {
    manager: *Manager,

    fn run(self: *CloseManagerCtx) void {
        self.manager.close();
    }
};

test "manager close races start and coordinatorStartCopy and both orders occur" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();

    // Close wins before Job.start claims the slot: start fails with
    // ManagerClosed and no sink thread is created.
    {
        var manager: Manager = .{};
        var sink = TestSink{};
        var job: Job = undefined;
        var pause = TestPause{};
        try job.init(&manager, &db.db, sink.interface());
        var ctx = StartWorkerCtx{ .job = &job };
        job.test_before_claim_slot = &pause;
        const worker = try std.Thread.spawn(.{}, StartWorkerCtx.run, .{&ctx});
        var joined = false;
        defer if (!joined) {
            pause.releaseWait();
            worker.join();
        };
        try pause.waitEntered(5000);
        manager.close();
        pause.releaseWait();
        worker.join();
        joined = true;

        try testing.expectEqual(StartResult.manager_closed, ctx.start_result);
        try testing.expect(ctx.copy_result == null);
        try testing.expect(manager.isClosed());
        try testing.expectError(error.ManagerClosed, job.coordinatorStartCopy());
        const snap = job.snapshot();
        try testing.expectEqual(State.starting, snap.state);
        try testing.expect(!snap.sink_ready);
        try testing.expect(!snap.copy_started);
        try testing.expect(!snap.cancel_requested);
        try testing.expectEqual(@as(u32, 0), db.db.active_copies.load(.seq_cst));
        try testing.expectEqual(GateState.idle, manager.gateState());
        try testing.expect(!manager.hasActiveJob());
        try testing.expectEqual(@as(u32, 0), sink.cleanup_count);
        job.deinit();
    }

    // Start claims the slot, then close cancels the job before the sink
    // thread is created: start succeeds and the coordinator gets
    // ManagerClosed.
    {
        var manager: Manager = .{};
        var sink = TestSink{};
        var job: Job = undefined;
        var pause = TestPause{};
        try job.init(&manager, &db.db, sink.interface());
        var cleaned = false;
        defer if (!cleaned) {
            pause.releaseWait();
            job.waitSinkExit(1000) catch {};
            job.deinit();
        };
        var ctx = StartWorkerCtx{ .job = &job };
        job.test_after_claim_slot = &pause;
        const worker = try std.Thread.spawn(.{}, StartWorkerCtx.run, .{&ctx});
        var joined = false;
        defer if (!joined) {
            pause.releaseWait();
            worker.join();
        };
        try pause.waitEntered(5000);
        manager.close();
        pause.releaseWait();
        worker.join();
        joined = true;

        try testing.expectEqual(StartResult.ok, ctx.start_result);
        try testing.expectEqual(StartCopyResult.manager_closed, ctx.copy_result.?);
        try testing.expect(manager.isClosed());
        try job.waitTerminal(5000);
        const snap = job.snapshot();
        try testing.expectEqual(State.cancelled, snap.state);
        try testing.expect(snap.cancel_requested);
        try testing.expectEqual(CancelSource.shutdown, snap.cancel_source.?);
        try testing.expect(!snap.copy_started);
        try testing.expect(!snap.copy_finished);
        try testing.expectEqual(@as(c_int, -1), snap.copy_rc);
        try sink.waitCleanup(5000);
        try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
        try job.waitSinkExit(5000);
        try testing.expectEqual(@as(u32, 0), db.db.active_copies.load(.seq_cst));
        try testing.expectEqual(GateState.idle, manager.gateState());
        job.deinit();
        cleaned = true;
        try testing.expect(!manager.hasActiveJob());
    }

    // The coordinator starts the copy first, then close cancels the active
    // copy without waiting for a blocked sink.
    {
        var manager: Manager = .{};
        var sink = TestSink{};
        sink.block(.receive);
        var job: Job = undefined;
        var copy_pause = TestPause{};
        try job.init(&manager, &db.db, sink.interface());
        var cleaned = false;
        defer if (!cleaned) {
            copy_pause.releaseWait();
            job.cancel(.shutdown);
            sink.release(.receive);
            job.waitSinkExit(1000) catch {};
            job.deinit();
        };
        job.test_before_copy = &copy_pause;
        try job.start();
        try job.coordinatorStartCopy();
        try copy_pause.waitEntered(5000);
        const before = job.snapshot();
        try testing.expectEqual(State.copying, before.state);
        try testing.expect(before.copy_started);
        try testing.expectEqual(@as(c_int, -1), before.copy_rc);
        try testing.expect(!before.copy_finished);

        var close_ctx = CloseManagerCtx{ .manager = &manager };
        const close_thread = try std.Thread.spawn(.{}, CloseManagerCtx.run, .{&close_ctx});
        var close_joined = false;
        errdefer if (!close_joined) {
            copy_pause.releaseWait();
            close_thread.join();
        };
        try waitCancelRequested(&job, 5000);
        const waiting = job.snapshot();
        try testing.expectEqual(State.copying, waiting.state);
        try testing.expect(waiting.cancel_requested);
        try testing.expectEqual(CancelSource.shutdown, waiting.cancel_source.?);
        try testing.expect(!waiting.copy_finished);

        copy_pause.releaseWait();
        close_thread.join();
        close_joined = true;
        try job.waitTerminal(5000);
        const snap = job.snapshot();
        try testing.expectEqual(State.cancelled, snap.state);
        try testing.expect(snap.copy_started);
        try testing.expect(snap.copy_finished);
        try testing.expectEqual(@as(c_int, 32), snap.copy_rc);
        try testing.expect(snap.failure == null);
        sink.release(.receive);
        try sink.waitCleanup(5000);
        try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
        try job.waitSinkExit(5000);
        try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.hash)]);
        try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.publish)]);
        try testing.expectEqual(@as(u32, 0), db.db.active_copies.load(.seq_cst));
        try testing.expectEqual(GateState.idle, manager.gateState());
        job.deinit();
        cleaned = true;
        try testing.expect(manager.isClosed());
        try testing.expect(!manager.hasActiveJob());
    }
}

test "manager close races start and coordinatorStartCopy independent of order" {
    var db: TestDb = undefined;
    try db.init(16 << 20);
    defer db.deinit();

    var manager: Manager = .{};
    var sink = TestSink{};
    sink.block(.hash);
    var job: Job = undefined;
    try job.init(&manager, &db.db, sink.interface());
    var ctx = StartWorkerCtx{ .job = &job };
    var close_ctx = CloseManagerCtx{ .manager = &manager };

    var cleaned = false;
    defer if (!cleaned) {
        sink.release(.hash);
        if (ctx.start_result == .ok) job.waitSinkExit(1000) catch {};
        job.deinit();
    };
    const worker_thread = try std.Thread.spawn(.{}, StartWorkerCtx.run, .{&ctx});
    var worker_joined = false;
    var closer_thread: ?std.Thread = null;
    var closer_joined = false;
    errdefer {
        if (closer_thread) |thread| {
            if (!closer_joined) {
                thread.join();
                closer_joined = true;
            }
        }
        if (!worker_joined) {
            worker_thread.join();
            worker_joined = true;
        }
    }
    closer_thread = try std.Thread.spawn(.{}, CloseManagerCtx.run, .{&close_ctx});
    worker_thread.join();
    worker_joined = true;
    closer_thread.?.join();
    closer_joined = true;

    try testing.expect(manager.isClosed());
    try testing.expect(ctx.start_result == .ok or ctx.start_result == .manager_closed);
    if (ctx.start_result == .manager_closed) {
        try testing.expect(ctx.copy_result == null);
        const snap = job.snapshot();
        try testing.expectEqual(State.starting, snap.state);
        try testing.expect(!snap.sink_ready);
        try testing.expect(!snap.cancel_requested);
        try testing.expect(!snap.copy_started);
        try testing.expect(!snap.copy_finished);
        try testing.expectEqual(@as(c_int, -1), snap.copy_rc);
        try testing.expectEqual(@as(u32, 0), db.db.active_copies.load(.seq_cst));
        try testing.expectEqual(GateState.idle, manager.gateState());
        try testing.expect(!manager.hasActiveJob());
        try testing.expectEqual(@as(u32, 0), sink.cleanup_count);
        job.deinit();
        cleaned = true;
    } else {
        const copy_result = ctx.copy_result.?;
        try testing.expect(copy_result == .ok or copy_result == .manager_closed);
        try job.waitTerminal(5000);
        const snap = job.snapshot();
        try testing.expectEqual(State.cancelled, snap.state);
        try testing.expect(snap.cancel_requested);
        try testing.expectEqual(CancelSource.shutdown, snap.cancel_source.?);
        const copy_started = copy_result == .ok;
        try testing.expectEqual(copy_started, snap.copy_started);
        try testing.expectEqual(copy_started, snap.copy_finished);
        try testing.expect(snap.failure == null);
        if (copy_started) {
            try testing.expect(snap.copy_rc == 0 or snap.copy_rc == 32);
        } else {
            try testing.expectEqual(@as(c_int, -1), snap.copy_rc);
        }
        sink.release(.hash);
        try sink.waitCleanup(5000);
        try testing.expectEqual(@as(u32, 1), sink.cleanup_count);
        try job.waitSinkExit(5000);
        try testing.expectEqual(@as(u32, 0), sink.entered[@intFromEnum(Phase.publish)]);
        try testing.expectEqual(@as(u32, 0), db.db.active_copies.load(.seq_cst));
        try testing.expectEqual(GateState.idle, manager.gateState());
        job.deinit();
        cleaned = true;
        try testing.expect(!manager.hasActiveJob());
    }
}
