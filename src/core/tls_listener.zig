//! # TLS listener and handshake pool
//!
//! The TCP side of the mTLS listener. Each handshake thread owns one balanced
//! TCP listener (`SO_REUSEPORT_LB`) and does the accept, the non-blocking
//! TLS handshake and the client authorization there, off the worker event
//! loops. Before they bind, `Pool.init` claims the address with a `SO_REUSEADDR`
//! guard socket (then given `SO_REUSEPORT_LB` after bind) so two pools cannot
//! share a port across processes; the guard closes once all listeners are bound.
//! An authorized connection is handed to a worker through the
//! completion ring; workers never accept TCP connections.
//!
//! ## Event model
//!
//! Every handshake thread runs its own born event port:
//!
//! - The listener carries persistent, edge-triggered read interest. On a read
//!   event the thread accepts until `EAGAIN` (born `.want_accept`). `ECONNABORTED`
//!   and `EPROTO` are skipped inside born. `EMFILE`, `ENFILE`, `ENOBUFS` and
//!   `ENOMEM` surface as `error.ResourceExhausted`: the listener pauses
//!   (read interest removed) instead of spinning.
//! - Each accepted descriptor is driven non-blocking through the TLS handshake
//!   on the same port. `WANT_READ` keeps read interest; `WANT_WRITE` arms
//!   one-shot write interest. Pending handshakes are kept in accept order and
//!   one born timer per thread is armed for the oldest deadline; a timer is a
//!   deadline, never an I/O driver.
//! - On handshake success the thread authorizes the client (chain, purpose,
//!   EKU, exactly one URI SAN matching a configured client, kTLS policy) and
//!   hands the connection to a worker through the `Handover` sink. If no
//!   worker accepts it, the thread frees the connection and closes the
//!   descriptor itself.
//!
//! The handshake thread owns the descriptor and the `SSL` object until the
//! handover; after a successful handover the worker owns both and the thread
//! never touches them again. Global TLS and total connection slots are
//! reserved at accept and released on whichever side closes the connection.

const std = @import("std");
const builtin = @import("builtin");
const born = @import("born");
const tls = @import("tls");
const posix = std.posix;

const log = std.log.scoped(.tls_listener);
const failure_log = if (builtin.is_test) log.warn else log.err;

/// Failed-handshake warnings logged individually per handshake thread in
/// each 60-second window; later failures only increment the suppressed count.
const HANDSHAKE_FAILURE_LOG_LIMIT: u32 = 16;
const HANDSHAKE_FAILURE_LOG_WINDOW_NS: u64 = 60 * std.time.ns_per_s;

pub const PoolError = error{
    InvalidThreads,
    InvalidHandshakeQueue,
    InvalidListen,
    OutOfMemory,
    AddressInUse,
    AddressNotAvailable,
    AccessDenied,
    Unsupported,
    NameTooLong,
    PathNotASocket,
    SocketError,
    SystemResources,
};

const WaitError = @typeInfo(@typeInfo(@TypeOf(born.EvPort.wait)).@"fn".return_type.?)
    .error_union.error_set;
const StepError = WaitError || error{
    ListenerError,
    DrainError,
    EventError,
    TestStepFailed,
};

/// Receives an authorized TLS connection from a handshake thread. The sink
/// owns the connection from `push` returning true on: the descriptor and the
/// `SSL` object belong to the worker until it closes them. Returns false when
/// no worker accepted the connection (a worker stopped accepting or is full),
/// in which case the handshake thread frees the connection and closes the
/// descriptor.
pub const Handover = struct {
    push: *const fn (ctx: *anyopaque, conn: *tls.ServerConn) bool,
    ctx: *anyopaque,
};

pub const Options = struct {
    /// `host:port` the listeners bind: an IPv4 literal, a bracketed IPv6
    /// literal or `localhost`. Borrowed; must outlive the pool.
    listen: []const u8,
    /// Shared TLS configurations; the pool borrows it and must outlive it.
    tls_configs: *tls.SharedConfig,
    /// Handshake threads, 1..64. Each owns one balanced listener.
    threads: u16,
    /// Accepted, unfinished handshakes across all threads. Each thread holds
    /// `ceil(handshake_queue / threads)` slots.
    handshake_queue: u32,
    /// Handshake deadline in milliseconds, measured from accept.
    handshake_timeout_ms: u32,
    /// Daemon-wide connection cap (Unix and TLS together).
    max_connections: u32,
    /// Unfinished handshakes plus established TLS connections cap.
    max_tls_connections: u32,
    /// Shared counters owned by the daemon and workers.
    tls_connections: *std.atomic.Value(u32),
    total_connections: *std.atomic.Value(u32),
    all_closes: *std.atomic.Value(u64),
    paused_listeners: *std.atomic.Value(u32),
    /// Daemon port woken when any listener is paused and a close happened.
    daemon_ep: *born.EvPort,
    /// Read end of the daemon drain pipe; EOF stops the threads.
    drain_fd: ?posix.fd_t = null,
    handover: Handover,
    /// Test seam: make each handshake thread fail its first step.
    fail_step_for_test: bool = false,
};

// Event udata values of a handshake thread's port. Slot i uses
// UD_CONN_BASE + i for its descriptor. The single thread deadline timer uses
// UD_TIMER_BASE plus a generation so stale timer events are ignored.
const UD_LISTENER: usize = 1;
const UD_DRAIN: usize = 2;
const UD_CONN_BASE: usize = 16;
const UD_TIMER_BASE: usize = 1 << 20;
const TIMER_GENERATION_MASK: usize = UD_TIMER_BASE - 1;
const TIMER_GENERATION_MASK_U32: u32 = @intCast(TIMER_GENERATION_MASK);
const DEADLINE_TIMER_ID: u32 = 1;

fn udata(value: usize) ?*anyopaque {
    return @ptrFromInt(value);
}

fn timerUdata(generation: u32) ?*anyopaque {
    return @ptrFromInt(UD_TIMER_BASE | @as(usize, generation & TIMER_GENERATION_MASK_U32));
}

fn timerEventGeneration(raw: usize) ?u32 {
    if ((raw & ~TIMER_GENERATION_MASK) != UD_TIMER_BASE) return null;
    return @intCast(raw & TIMER_GENERATION_MASK);
}

fn monotonicNs() u64 {
    const ts = posix.clock_gettime(posix.CLOCK.MONOTONIC) catch |err| {
        log.err("clock_gettime(MONOTONIC) failed: {s}", .{@errorName(err)});
        return 0;
    };
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

/// Reserve one unit of a bounded counter. Monotonic CAS; the counter carries
/// no protected data, so no ordering beyond the RMW itself is needed.
fn tryAcquire(counter: *std.atomic.Value(u32), limit: u32) bool {
    var current = counter.load(.monotonic);
    while (true) {
        if (current >= limit) return false;
        if (counter.cmpxchgWeak(current, current + 1, .monotonic, .monotonic)) |actual| {
            current = actual;
        } else {
            return true;
        }
    }
}

/// One in-flight handshake slot. `conn` is non-null while the thread owns the
/// connection; the slot is in the thread's deadline order while active.
const Pending = struct {
    conn: ?*tls.ServerConn = null,
    deadline_ns: u64 = 0,
    order_prev: ?u32 = null,
    order_next: ?u32 = null,
    in_order: bool = false,
};

const FailureWarningAction = struct {
    report_suppressed: u64 = 0,
    log_failure: bool = false,
};

/// Per-thread failed-handshake warning window. Time is passed in by the
/// caller so tests need no clock wait. Totals stay exact in Stats.
const FailureWarningWindow = struct {
    active: bool = false,
    start_ns: u64 = 0,
    logged: u32 = 0,
    suppressed: u64 = 0,

    fn note(self: *FailureWarningWindow, now_ns: u64, stats: *Stats) FailureWarningAction {
        var report: u64 = 0;
        if (!self.active or now_ns -| self.start_ns >= HANDSHAKE_FAILURE_LOG_WINDOW_NS) {
            if (self.active and self.suppressed > 0) report = self.suppressed;
            self.active = true;
            self.start_ns = now_ns;
            self.logged = 0;
            self.suppressed = 0;
        }
        if (self.logged < HANDSHAKE_FAILURE_LOG_LIMIT) {
            self.logged += 1;
            stats.failure_warnings += 1;
            return .{ .report_suppressed = report, .log_failure = true };
        }
        self.suppressed += 1;
        stats.suppressed_failure_warnings += 1;
        return .{ .report_suppressed = report };
    }
};

/// Counters of one handshake thread, written only by its thread.
pub const Stats = struct {
    accepted: u64 = 0,
    handshakes: u64 = 0,
    refusals: u64 = 0,
    timeouts: u64 = 0,
    verify_failures: u64 = 0,
    crl_failures: u64 = 0,
    offload_failures: u64 = 0,
    handovers: u64 = 0,
    handover_failures: u64 = 0,
    failure_warnings: u64 = 0,
    suppressed_failure_warnings: u64 = 0,
    pauses: u64 = 0,
    rejected_queue: u64 = 0,
    rejected_max_tls: u64 = 0,
    rejected_max_connections: u64 = 0,
    ktls: u64 = 0,
    ktls_tx: u64 = 0,
    ktls_rx: u64 = 0,
    sw: u64 = 0,
};

/// State shared by the pool, its handshake threads and the daemon.
const Shared = struct {
    threads: []HandshakeThread = &.{},
    tls_connections: *std.atomic.Value(u32),
    total_connections: *std.atomic.Value(u32),
    all_closes: *std.atomic.Value(u64),
    paused_listeners: *std.atomic.Value(u32),
    daemon_ep: *born.EvPort,
    stopping: std.atomic.Value(bool) = .init(false),
    failed: std.atomic.Value(bool) = .init(false),

    fn fail(self: *Shared) void {
        self.failed.store(true, .release);
        self.daemon_ep.wake();
    }

    /// Wake every paused handshake thread through its born port.
    fn wakePaused(self: *Shared) void {
        for (self.threads) |*t| {
            if (t.paused.load(.seq_cst)) t.ep.wake();
        }
    }
};

/// TCP address claim held while the pool's balanced listeners bind. Bound
/// with `SO_REUSEADDR` only so a restart succeeds while old connections are
/// closing, then given `SO_REUSEPORT_LB` after `bind`; it never listens.
/// A second guard on the same address fails `bind` with `AddressInUse`, and
/// after the guard closes the bound thread listeners keep holding the port.
const PortClaim = struct {
    fd: posix.fd_t,
    addr: born.socket.Address,

    pub fn init(addr: born.socket.Address) PoolError!PortClaim {
        const fd = posix.socket(addr.any.family, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0) catch |err|
            return mapClaimSocketError(err);
        errdefer posix.close(fd);
        const one: c_int = 1;
        posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.REUSEADDR, std.mem.asBytes(&one)) catch |err|
            return mapClaimSockOptError(err);
        posix.bind(fd, @ptrCast(&addr.any), addr.getOsSockLen()) catch |err|
            return mapClaimBindError(err);
        posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.REUSEPORT_LB, std.mem.asBytes(&one)) catch |err|
            return mapClaimSockOptError(err);
        var bound: born.socket.Address = undefined;
        var len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
        posix.getsockname(fd, @ptrCast(&bound.any), &len) catch |err|
            return mapClaimSockNameError(err);
        return .{ .fd = fd, .addr = bound };
    }

    pub fn close(self: *PortClaim) void {
        if (self.fd >= 0) posix.close(self.fd);
        self.fd = -1;
    }
};

fn mapClaimSocketError(err: posix.SocketError) PoolError {
    return switch (err) {
        error.AccessDenied => error.AccessDenied,
        error.SystemResources, error.ProcessFdQuotaExceeded, error.SystemFdQuotaExceeded => error.SystemResources,
        error.AddressFamilyNotSupported, error.ProtocolFamilyNotAvailable, error.ProtocolNotSupported, error.SocketTypeNotSupported => error.Unsupported,
        error.Unexpected => error.SocketError,
    };
}

fn mapClaimSockOptError(err: posix.SetSockOptError) PoolError {
    return switch (err) {
        error.SystemResources => error.SystemResources,
        error.PermissionDenied => error.AccessDenied,
        error.InvalidProtocolOption, error.OperationNotSupported, error.NoDevice => error.Unsupported,
        error.AlreadyConnected, error.TimeoutTooBig, error.NetworkSubsystemFailed, error.FileDescriptorNotASocket, error.SocketNotBound, error.Unexpected => error.SocketError,
    };
}

fn mapClaimBindError(err: posix.BindError) PoolError {
    return switch (err) {
        error.AddressInUse => error.AddressInUse,
        error.AddressNotAvailable => error.AddressNotAvailable,
        error.AccessDenied => error.AccessDenied,
        error.NameTooLong => error.NameTooLong,
        error.SystemResources => error.SystemResources,
        error.AddressFamilyNotSupported => error.Unsupported,
        error.SymLinkLoop, error.FileNotFound, error.NotDir, error.ReadOnlyFileSystem, error.NetworkSubsystemFailed, error.FileDescriptorNotASocket, error.AlreadyBound, error.Unexpected => error.SocketError,
    };
}

fn mapClaimSockNameError(err: posix.GetSockNameError) PoolError {
    return switch (err) {
        error.SystemResources => error.SystemResources,
        error.NetworkSubsystemFailed, error.SocketNotBound, error.FileDescriptorNotASocket, error.Unexpected => error.SocketError,
    };
}

pub const Pool = struct {
    alloc: std.mem.Allocator,
    shared: *Shared,
    threads: []HandshakeThread,
    threads_started: usize = 0,
    os_threads: []std.Thread,

    pub fn init(allocator: std.mem.Allocator, options: Options) PoolError!Pool {
        if (options.threads == 0 or options.threads > 64) return error.InvalidThreads;
        if (options.handshake_queue == 0) return error.InvalidHandshakeQueue;
        const parsed_addr = parseListen(options.listen) orelse return error.InvalidListen;
        // Claim the address before any listener binds and close the guard
        // only after every listener is bound (and on every error path).
        // For port 0 the guard's bound address fixes one port for all threads.
        var claim = try PortClaim.init(parsed_addr);
        defer claim.close();
        const addr = claim.addr;

        const threads = try allocator.alloc(HandshakeThread, options.threads);
        errdefer allocator.free(threads);
        const os_threads = try allocator.alloc(std.Thread, options.threads);
        errdefer allocator.free(os_threads);
        const shared = try allocator.create(Shared);
        errdefer allocator.destroy(shared);
        shared.* = .{
            .threads = threads,
            .tls_connections = options.tls_connections,
            .total_connections = options.total_connections,
            .all_closes = options.all_closes,
            .paused_listeners = options.paused_listeners,
            .daemon_ep = options.daemon_ep,
        };

        // Each thread holds ceil(queue / threads) slots so the total never
        // exceeds the queue.
        const per_thread = (options.handshake_queue - 1) / options.threads + 1;
        var initialized: usize = 0;
        errdefer for (threads[0..initialized]) |*t| t.deinit();

        for (threads, 0..) |*t, i| {
            t.init(allocator, options, shared, addr, @intCast(i), per_thread) catch |err| switch (err) {
                error.AddressInUse => return error.AddressInUse,
                error.AccessDenied => return error.AccessDenied,
                error.SocketError => return error.SocketError,
                error.Unsupported => return error.Unsupported,
                error.NameTooLong => return error.NameTooLong,
                error.PathNotASocket => return error.PathNotASocket,
                error.SystemResources => return error.SystemResources,
                error.OutOfMemory => return error.OutOfMemory,
            };
            initialized += 1;
        }
        return .{
            .alloc = allocator,
            .shared = shared,
            .threads = threads,
            .os_threads = os_threads,
        };
    }

    pub fn deinit(self: *Pool) void {
        if (self.threads_started > 0) self.stop();
        for (self.threads) |*t| t.deinit();
        self.alloc.free(self.threads);
        self.alloc.free(self.os_threads);
        self.alloc.destroy(self.shared);
    }

    /// Start every handshake thread on its own OS thread.
    pub fn start(self: *Pool) PoolError!void {
        std.debug.assert(self.threads_started == 0);
        for (self.threads, 0..) |*t, i| {
            self.os_threads[i] = std.Thread.spawn(.{}, runThread, .{t}) catch {
                self.stop();
                return error.OutOfMemory;
            };
            self.threads_started = i + 1;
        }
    }

    /// Ask every handshake thread to stop and join them.
    pub fn stop(self: *Pool) void {
        self.shared.stopping.store(true, .release);
        for (self.threads) |*t| t.ep.wake();
        for (self.os_threads[0..self.threads_started]) |th| th.join();
        self.threads_started = 0;
    }

    /// A handshake thread stopped on an unrecoverable error.
    pub fn failed(self: *const Pool) bool {
        return self.shared.failed.load(.acquire);
    }

    /// The port the first listener bound (tests and logging).
    pub fn port(self: *const Pool) u16 {
        return self.threads[0].listenerPort();
    }

    /// Wake paused handshake threads after a connection close.
    pub fn wakePaused(self: *Pool) void {
        self.shared.wakePaused();
    }

    /// Sum of every thread's counters.
    pub fn aggregateStats(self: *const Pool) Stats {
        var total: Stats = .{};
        for (self.threads) |*t| {
            const s = t.stats;
            total.accepted += s.accepted;
            total.handshakes += s.handshakes;
            total.refusals += s.refusals;
            total.timeouts += s.timeouts;
            total.verify_failures += s.verify_failures;
            total.crl_failures += s.crl_failures;
            total.offload_failures += s.offload_failures;
            total.handovers += s.handovers;
            total.handover_failures += s.handover_failures;
            total.failure_warnings += s.failure_warnings;
            total.suppressed_failure_warnings += s.suppressed_failure_warnings;
            total.pauses += s.pauses;
            total.rejected_queue += s.rejected_queue;
            total.rejected_max_tls += s.rejected_max_tls;
            total.rejected_max_connections += s.rejected_max_connections;
            total.ktls += s.ktls;
            total.ktls_tx += s.ktls_tx;
            total.ktls_rx += s.ktls_rx;
            total.sw += s.sw;
        }
        return total;
    }

    fn runThread(t: *HandshakeThread) void {
        t.run();
    }
};

const HandshakeThread = struct {
    /// Immutable options, copied from the pool at init.
    options: Options,
    /// Pool allocator; frees the slot tables on deinit.
    alloc: std.mem.Allocator,
    /// Shared pool state, counters and wake helpers.
    shared: *Shared,
    index: u16,
    ep: born.EvPort,
    listener: born.socket.Listener,
    listener_open: bool = false,
    pending: []Pending,
    free_slots: []u32,
    free_count: usize,
    order_head: ?u32 = null,
    order_tail: ?u32 = null,
    timer_armed: bool = false,
    timer_slot: ?u32 = null,
    timer_generation: u32 = 0,
    timeout_ns: u64,
    warning_window: FailureWarningWindow = .{},
    /// Set while this listener is unmonitored after resource exhaustion.
    paused: std.atomic.Value(bool) = .init(false),
    paused_closes: u64 = 0,
    /// Slots handed over during the current event batch, freed after the
    /// batch so a stale event cannot reach a reused slot.
    deferred_free: [64]u16 = undefined,
    deferred_free_len: usize = 0,
    stats: Stats = .{},

    fn init(
        self: *HandshakeThread,
        alloc: std.mem.Allocator,
        options: Options,
        shared: *Shared,
        addr: born.socket.Address,
        index: u16,
        per_thread: usize,
    ) !void {
        var listener = try born.socket.Listener.openTcp(
            alloc,
            addr,
            .{ .reuse_port = .balanced },
        );
        errdefer listener.close();

        const pending = try alloc.alloc(Pending, per_thread);
        errdefer alloc.free(pending);
        @memset(pending, .{});
        const free_slots = try alloc.alloc(u32, per_thread);
        errdefer alloc.free(free_slots);
        // Pop order hands out slot 0 first.
        for (free_slots, 0..) |*s, i| s.* = @intCast(per_thread - 1 - i);

        self.* = .{
            .options = options,
            .alloc = alloc,
            .shared = shared,
            .index = index,
            .ep = undefined,
            .listener = listener,
            .listener_open = true,
            .pending = pending,
            .free_slots = free_slots,
            .free_count = per_thread,
            .timeout_ns = @as(u64, options.handshake_timeout_ms) * std.time.ns_per_ms,
        };
        self.ep = try born.EvPort.init(alloc);
        errdefer self.ep.deinit();
        try self.listener.register(&self.ep, udata(UD_LISTENER));
        if (options.drain_fd) |fd| self.ep.monitorRead(fd, udata(UD_DRAIN));
    }

    fn deinit(self: *HandshakeThread) void {
        self.disarmTimer();
        for (self.pending, 0..) |*p, slot| {
            if (p.conn != null) self.closeSlotRaw(slot);
        }
        if (self.listener_open) {
            self.ep.purgeFd(self.listener.handle());
            self.listener.close();
            self.listener_open = false;
        }
        self.ep.deinit();
        self.alloc.free(self.pending);
        self.alloc.free(self.free_slots);
    }

    fn listenerPort(self: *const HandshakeThread) u16 {
        const addr = self.listener.localAddress() catch return 0;
        return addressPort(addr);
    }

    fn run(self: *HandshakeThread) void {
        defer self.exitCleanup();
        while (true) {
            const more = self.step() catch |err| {
                failure_log("handshake {d}: {s}; shutting down", .{ self.index, @errorName(err) });
                self.shared.fail();
                return;
            };
            if (!more) return;
        }
    }

    /// Close the listener and abort every queued or active handshake on the
    /// thread, releasing the TLS and connection counters it held.
    fn exitCleanup(self: *HandshakeThread) void {
        self.disarmTimer();
        if (self.listener_open) {
            self.ep.purgeFd(self.listener.handle());
            self.listener.close();
            self.listener_open = false;
        }
        if (self.paused.load(.seq_cst)) {
            self.paused.store(false, .seq_cst);
            _ = self.options.paused_listeners.fetchSub(1, .seq_cst);
        }
        for (self.pending, 0..) |*p, slot| {
            if (p.conn != null) self.closeSlotRaw(slot);
        }
        if (self.warning_window.suppressed > 0) {
            log.warn("handshake {d}: suppressed {d} handshake failure warnings", .{
                self.index,
                self.warning_window.suppressed,
            });
        }
    }

    /// Wait for and handle one batch of events. Returns false once the pool
    /// is stopping or the drain pipe closed.
    fn step(self: *HandshakeThread) StepError!bool {
        if (self.shared.stopping.load(.acquire)) return false;
        if (builtin.is_test and self.options.fail_step_for_test) return error.TestStepFailed;
        defer self.freeDeferredSlots();
        var events: [64]born.Event = undefined;
        const n = try self.ep.wait(&events, null);
        for (events[0..n]) |ev| {
            if (self.shared.stopping.load(.acquire)) return false;
            if (ev.wake) {
                self.onWake();
                continue;
            }
            const ud = @intFromPtr(ev.udata orelse continue);
            if (ud == UD_DRAIN) {
                if (ev.err) return error.DrainError;
                return false;
            }
            if (ev.err) {
                if (ud == UD_LISTENER) return error.ListenerError;
                if (timerEventGeneration(ud) != null) {
                    self.onTimerRefused(ud);
                    continue;
                }
                if (ud >= UD_CONN_BASE and ud < UD_CONN_BASE + self.pending.len) {
                    const slot = ud - UD_CONN_BASE;
                    if (self.pending[slot].conn != null) self.closeFailedSlot(slot);
                    continue;
                }
                return error.EventError;
            }
            if (ev.timer) {
                self.onTimer(ev);
                continue;
            }
            if (ud == UD_LISTENER) {
                self.listener.hintReadable(ev);
                self.acceptAll();
            } else if (ud >= UD_CONN_BASE) {
                self.onConnEvent(ud - UD_CONN_BASE);
            }
        }
        return !self.shared.stopping.load(.acquire);
    }

    fn closeFailedSlot(self: *HandshakeThread, slot: usize) void {
        self.stats.refusals += 1;
        if (self.pending[slot].conn) |conn| {
            if (conn.verifyFailed()) self.stats.verify_failures += 1;
        }
        self.closeSlot(slot);
    }

    fn onWake(self: *HandshakeThread) void {
        if (!self.paused.load(.acquire)) return;
        const closes = self.options.all_closes.load(.seq_cst);
        if (closes == self.paused_closes) return;
        self.resumeListener();
    }

    fn onTimer(self: *HandshakeThread, ev: born.Event) void {
        const raw = @intFromPtr(ev.udata orelse return);
        const generation = timerEventGeneration(raw) orelse return;
        if (!self.timer_armed or generation !=
            (self.timer_generation & TIMER_GENERATION_MASK_U32)) return;
        self.timer_armed = false;
        self.timer_slot = null;
        self.expireDue(monotonicNs());
    }

    fn onTimerRefused(self: *HandshakeThread, raw: usize) void {
        const generation = timerEventGeneration(raw) orelse return;
        if (!self.timer_armed or generation !=
            (self.timer_generation & TIMER_GENERATION_MASK_U32)) return;
        self.timer_armed = false;
        self.timer_slot = null;
        self.failDeadlines(monotonicNs(), "kernel refused timer");
    }

    fn orderAppend(self: *HandshakeThread, slot: usize) void {
        const p = &self.pending[slot];
        std.debug.assert(!p.in_order);
        p.in_order = true;
        p.order_prev = self.order_tail;
        p.order_next = null;
        if (self.order_tail) |tail| {
            self.pending[tail].order_next = @intCast(slot);
        } else {
            self.order_head = @intCast(slot);
        }
        self.order_tail = @intCast(slot);
    }

    fn orderRemove(self: *HandshakeThread, slot: usize) void {
        const p = &self.pending[slot];
        if (!p.in_order) return;
        const prev = p.order_prev;
        const next = p.order_next;
        if (prev) |pv| {
            self.pending[pv].order_next = next;
        } else {
            self.order_head = next;
        }
        if (next) |nx| {
            self.pending[nx].order_prev = prev;
        } else {
            self.order_tail = prev;
        }
        p.in_order = false;
        p.order_prev = null;
        p.order_next = null;
    }

    fn disarmTimer(self: *HandshakeThread) void {
        self.ep.cancelTimer(DEADLINE_TIMER_ID);
        self.timer_armed = false;
        self.timer_slot = null;
    }

    fn updateTimer(self: *HandshakeThread, now_ns: u64) void {
        const head = self.order_head;
        if (self.timer_armed) {
            if (head != null and self.timer_slot == head) return;
            self.disarmTimer();
        }
        const slot = head orelse return;
        const p = &self.pending[slot];
        std.debug.assert(p.conn != null);
        if (p.deadline_ns <= now_ns) {
            self.expireDue(now_ns);
            return;
        }
        self.timer_generation +%= 1;
        if (self.timer_generation == 0) self.timer_generation = 1;
        self.ep.addTimer(
            DEADLINE_TIMER_ID,
            timerUdata(self.timer_generation),
            p.deadline_ns - now_ns,
            .once,
        ) catch |err| {
            self.failDeadlines(now_ns, @errorName(err));
            return;
        };
        self.timer_armed = true;
        self.timer_slot = slot;
    }

    fn expireDue(self: *HandshakeThread, now_ns: u64) void {
        std.debug.assert(!self.timer_armed);
        while (self.order_head) |slot| {
            if (self.pending[slot].deadline_ns > now_ns) break;
            self.stats.timeouts += 1;
            self.closeSlotRaw(slot);
        }
        self.updateTimer(now_ns);
    }

    fn failDeadlines(self: *HandshakeThread, now_ns: u64, reason: []const u8) void {
        self.disarmTimer();
        var closed: u64 = 0;
        while (self.order_head) |slot| {
            self.stats.refusals += 1;
            self.closeSlotRaw(slot);
            closed += 1;
        }
        if (closed > 0) {
            self.warnFailure(
                now_ns,
                "handshake {d}: deadline timer unavailable ({s}); closed {d} handshakes",
                .{ self.index, reason, closed },
            );
        }
    }

    fn onConnEvent(self: *HandshakeThread, slot: usize) void {
        if (slot >= self.pending.len) return;
        const p = &self.pending[slot];
        const conn = p.conn orelse return;
        const hstep = conn.handshake() catch {
            self.stats.refusals += 1;
            if (conn.verifyFailed()) {
                self.stats.verify_failures += 1;
                if (conn.isCrlVerifyFailure()) self.stats.crl_failures += 1;
            }
            self.logHandshakeFailure(conn);
            self.closeSlot(slot);
            return;
        };
        switch (hstep) {
            .done => {
                conn.authorize() catch |err| {
                    self.stats.refusals += 1;
                    switch (err) {
                        error.VerifyFailed => {
                            self.stats.verify_failures += 1;
                            if (conn.isCrlVerifyFailure()) self.stats.crl_failures += 1;
                        },
                        error.KtlsMissing => self.stats.offload_failures += 1,
                        else => {},
                    }
                    self.warnFailure(
                        monotonicNs(),
                        "handshake {d}: authorization refused: {s} verify={d}",
                        .{ self.index, @errorName(err), conn.verify_error },
                    );
                    self.closeSlot(slot);
                    return;
                };
                self.stats.handshakes += 1;
                self.noteOffload(conn);
                log.info("tls handshake {d}: {s} {s} {s} ktls_tx={} ktls_rx={} client={d}", .{
                    self.index,
                    conn.version(),
                    conn.cipherName(),
                    conn.offloadToken(),
                    conn.ktls_tx,
                    conn.ktls_rx,
                    conn.client.?,
                });
                self.handover(slot);
            },
            .want_read => {},
            .want_write => self.ep.wantWrite(conn.fd, udata(UD_CONN_BASE + slot)),
        }
    }

    fn logHandshakeFailure(self: *HandshakeThread, conn: *tls.ServerConn) void {
        const now_ns = monotonicNs();
        if (conn.last_failure) |f| {
            self.warnFailure(
                now_ns,
                "handshake {d}: handshake failed class={d} errno={s} reason={s}",
                .{ self.index, f.class, @tagName(f.errno), conn.failureReason() },
            );
        } else {
            self.warnFailure(now_ns, "handshake {d}: handshake failed", .{self.index});
        }
    }

    fn warnFailure(
        self: *HandshakeThread,
        now_ns: u64,
        comptime fmt: []const u8,
        args: anytype,
    ) void {
        const action = self.warning_window.note(now_ns, &self.stats);
        if (action.report_suppressed > 0) {
            log.warn(
                "handshake {d}: suppressed {d} handshake failure warnings in the previous window",
                .{ self.index, action.report_suppressed },
            );
        }
        if (action.log_failure) log.warn(fmt, args);
    }

    fn noteOffload(self: *HandshakeThread, conn: *const tls.ServerConn) void {
        if (conn.ktls_tx and conn.ktls_rx) {
            self.stats.ktls += 1;
        } else if (conn.ktls_tx) {
            self.stats.ktls_tx += 1;
        } else if (conn.ktls_rx) {
            self.stats.ktls_rx += 1;
        } else {
            self.stats.sw += 1;
        }
    }

    fn acceptAll(self: *HandshakeThread) void {
        while (true) {
            if (self.shared.stopping.load(.acquire)) return;
            const closes_before = self.options.all_closes.load(.seq_cst);
            var stream: born.socket.PlainNb = .{};
            const result = self.listener.acceptNb(&stream, null) catch |err| switch (err) {
                error.ResourceExhausted => {
                    if (self.pauseListener(closes_before)) continue;
                    return;
                },
                error.SocketError => {
                    self.warnFailure(monotonicNs(), "handshake {d}: accept failed", .{self.index});
                    return;
                },
            };
            if (result == .want_accept) return;
            const fd = stream.handle();
            // The connection owns the descriptor from here on.
            stream.sock = -1;
            self.acceptConn(fd);
        }
    }

    fn acceptConn(self: *HandshakeThread, fd: posix.fd_t) void {
        setTcpNoDelay(fd) catch |err| {
            self.stats.refusals += 1;
            self.warnFailure(monotonicNs(), "handshake {d}: setting TCP_NODELAY failed: {s}", .{
                self.index,
                @errorName(err),
            });
            posix.close(fd);
            self.noteClose();
            return;
        };
        const slot = self.allocSlot() orelse {
            // No free slot: the thread's handshake queue is full.
            self.stats.rejected_queue += 1;
            posix.close(fd);
            self.noteClose();
            return;
        };
        if (!tryAcquire(self.shared.tls_connections, self.options.max_tls_connections)) {
            self.stats.rejected_max_tls += 1;
            self.freeSlot(slot);
            posix.close(fd);
            self.noteClose();
            return;
        }
        if (!tryAcquire(self.shared.total_connections, self.options.max_connections)) {
            self.stats.rejected_max_connections += 1;
            _ = self.shared.tls_connections.fetchSub(1, .monotonic);
            self.freeSlot(slot);
            posix.close(fd);
            self.noteClose();
            return;
        }
        const accept_ns = monotonicNs();
        const config = self.options.tls_configs.acquire();
        defer self.options.tls_configs.release(config);
        const conn = config.newConn(fd) catch |err| {
            self.stats.refusals += 1;
            self.warnFailure(monotonicNs(), "handshake {d}: creating TLS connection failed: {s}", .{
                self.index,
                @errorName(err),
            });
            _ = self.shared.tls_connections.fetchSub(1, .monotonic);
            _ = self.shared.total_connections.fetchSub(1, .monotonic);
            self.freeSlot(slot);
            posix.close(fd);
            self.noteClose();
            return;
        };
        self.stats.accepted += 1;
        const p = &self.pending[slot];
        p.* = .{
            .conn = conn,
            .deadline_ns = accept_ns +| self.timeout_ns,
        };
        self.ep.monitorRead(fd, udata(UD_CONN_BASE + slot));
        self.orderAppend(slot);
        self.updateTimer(monotonicNs());
    }

    fn handover(self: *HandshakeThread, slot: usize) void {
        const p = &self.pending[slot];
        const conn = p.conn orelse return;
        // The descriptor stays open at the worker, so stage removal of this
        // port's read and write filters before the ownership transfer.
        self.ep.unmonitorRead(conn.fd);
        self.ep.cancelWrite(conn.fd);
        const ok = self.options.handover.push(self.options.handover.ctx, conn);
        if (ok) {
            // The worker owns the connection, its descriptor and its counters.
            self.orderRemove(slot);
            p.conn = null;
            std.debug.assert(self.deferred_free_len < self.deferred_free.len);
            self.deferred_free[self.deferred_free_len] = @intCast(slot);
            self.deferred_free_len += 1;
            self.stats.handovers += 1;
            self.updateTimer(monotonicNs());
        } else {
            self.stats.handover_failures += 1;
            self.closeSlot(slot);
        }
    }

    fn freeDeferredSlots(self: *HandshakeThread) void {
        for (self.deferred_free[0..self.deferred_free_len]) |slot| self.freeSlot(slot);
        self.deferred_free_len = 0;
    }

    fn closeSlot(self: *HandshakeThread, slot: usize) void {
        self.closeSlotRaw(slot);
        self.updateTimer(monotonicNs());
    }

    fn closeSlotRaw(self: *HandshakeThread, slot: usize) void {
        const p = &self.pending[slot];
        self.orderRemove(slot);
        if (p.conn) |conn| {
            // Read the descriptor before destroy frees the connection; another
            // thread may reuse the memory immediately.
            const fd = conn.fd;
            self.ep.purgeFd(fd);
            self.ep.cancelWrite(fd);
            p.conn = null;
            conn.destroy();
            posix.close(fd);
            _ = self.shared.tls_connections.fetchSub(1, .monotonic);
            _ = self.shared.total_connections.fetchSub(1, .monotonic);
            self.noteClose();
        }
        self.freeSlot(slot);
    }

    fn noteClose(self: *HandshakeThread) void {
        _ = self.options.all_closes.fetchAdd(1, .seq_cst);
        if (self.options.paused_listeners.load(.seq_cst) != 0) {
            self.shared.wakePaused();
            self.options.daemon_ep.wake();
        }
    }

    fn allocSlot(self: *HandshakeThread) ?usize {
        if (self.free_count == 0) return null;
        self.free_count -= 1;
        return self.free_slots[self.free_count];
    }

    fn freeSlot(self: *HandshakeThread, slot: usize) void {
        self.free_slots[self.free_count] = @intCast(slot);
        self.free_count += 1;
    }

    /// Pause this listener after `error.ResourceExhausted`. Returns true when
    /// a close happened since `closes_before`, so the caller retries at once.
    fn pauseListener(self: *HandshakeThread, closes_before: u64) bool {
        if (self.paused.load(.acquire)) return false;
        if (self.shared.stopping.load(.acquire)) return false;
        self.paused.store(true, .seq_cst);
        _ = self.options.paused_listeners.fetchAdd(1, .seq_cst);
        const closes = self.options.all_closes.load(.seq_cst);
        if (closes != closes_before) {
            self.paused.store(false, .seq_cst);
            _ = self.options.paused_listeners.fetchSub(1, .seq_cst);
            return true;
        }
        self.paused_closes = closes;
        self.stats.pauses += 1;
        self.warnFailure(
            monotonicNs(),
            "handshake {d}: listener paused (resource exhaustion)",
            .{self.index},
        );
        self.ep.unmonitorRead(self.listener.handle());
        return false;
    }

    fn resumeListener(self: *HandshakeThread) void {
        if (!self.paused.load(.acquire)) return;
        self.paused.store(false, .seq_cst);
        _ = self.options.paused_listeners.fetchSub(1, .seq_cst);
        self.listener.register(&self.ep, udata(UD_LISTENER)) catch |err| {
            self.warnFailure(monotonicNs(), "handshake {d}: listener resume failed: {s}", .{
                self.index,
                @errorName(err),
            });
            self.paused.store(true, .seq_cst);
            _ = self.options.paused_listeners.fetchAdd(1, .seq_cst);
            self.paused_closes = self.options.all_closes.load(.seq_cst);
            return;
        };
        self.acceptAll();
    }
};

/// TCP_NODELAY from `<netinet/tcp.h>`.
const TCP_NODELAY: u32 = 1;

fn setTcpNoDelay(fd: posix.fd_t) !void {
    const one: c_int = 1;
    try posix.setsockopt(fd, posix.IPPROTO.TCP, TCP_NODELAY, std.mem.asBytes(&one));
}

fn addressPort(addr: born.socket.Address) u16 {
    if (addr.any.family == posix.AF.INET) {
        return std.mem.bigToNative(u16, addr.in.port);
    }
    if (addr.any.family == posix.AF.INET6) {
        return std.mem.bigToNative(u16, addr.in6.port);
    }
    return 0;
}

/// Parse the `[server] listen` value into a born address. Accepts an IPv4
/// literal, a bracketed IPv6 literal or `localhost`, each with a port.
fn parseListen(listen: []const u8) ?born.socket.Address {
    if (listen.len == 0) return null;
    if (listen[0] == '[') {
        const close = std.mem.indexOfScalar(u8, listen, ']') orelse return null;
        if (close + 1 >= listen.len or listen[close + 1] != ':') return null;
        const port = std.fmt.parseInt(u16, listen[close + 2 ..], 10) catch return null;
        return born.socket.Address.parseIp6(listen[1..close], port) catch null;
    }
    const colon = std.mem.lastIndexOfScalar(u8, listen, ':') orelse return null;
    const host = listen[0..colon];
    const port = std.fmt.parseInt(u16, listen[colon + 1 ..], 10) catch return null;
    if (std.mem.eql(u8, host, "localhost")) {
        return born.socket.Address.parseIp4("127.0.0.1", port) catch null;
    }
    return born.socket.Address.parseIp4(host, port) catch null;
}

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;

/// Thread-safe test allocator that fills freed memory with 0xaa and keeps the
/// block until deinit, so a read after free sees poisoned bytes rather than
/// a live or reused block.
const PoisonAllocator = struct {
    const Block = struct {
        len: usize,
        alignment: std.mem.Alignment,
        freed: bool = false,
    };

    backing: std.mem.Allocator,
    mutex: std.Thread.Mutex = .{},
    blocks: std.AutoHashMapUnmanaged(usize, Block) = .empty,

    fn init(backing: std.mem.Allocator) PoisonAllocator {
        return .{ .backing = backing };
    }

    fn allocator(self: *PoisonAllocator) std.mem.Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = alloc,
                .resize = std.mem.Allocator.noResize,
                .remap = std.mem.Allocator.noRemap,
                .free = free,
            },
        };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *PoisonAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.backing.rawAlloc(len, alignment, ra) orelse return null;
        self.mutex.lock();
        defer self.mutex.unlock();
        self.blocks.put(std.heap.page_allocator, @intFromPtr(ptr), .{
            .len = len,
            .alignment = alignment,
        }) catch {
            self.backing.rawFree(ptr[0..len], alignment, ra);
            return null;
        };
        return ptr;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, _: usize) void {
        const self: *PoisonAllocator = @ptrCast(@alignCast(ctx));
        self.mutex.lock();
        defer self.mutex.unlock();
        const block = self.blocks.getPtr(@intFromPtr(memory.ptr)) orelse
            @panic("PoisonAllocator: free of untracked block");
        if (block.freed) @panic("PoisonAllocator: double free");
        if (block.len != memory.len or block.alignment != alignment) {
            @panic("PoisonAllocator: free size or alignment mismatch");
        }
        block.freed = true;
        @memset(memory, 0xaa);
    }

    fn deinit(self: *PoisonAllocator) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        var it = self.blocks.iterator();
        while (it.next()) |entry| {
            const ptr: [*]u8 = @ptrFromInt(entry.key_ptr.*);
            const block = entry.value_ptr.*;
            self.backing.rawFree(ptr[0..block.len], block.alignment, @returnAddress());
        }
        self.blocks.deinit(std.heap.page_allocator);
    }
};

/// TLS 1.3 is the only protocol the server accepts.
const TLS13: c_int = 0x0304;

/// Wall-clock bound for the interleaved client/handshake-thread waits. The
/// real exchange finishes in single-digit milliseconds; this only has to be
/// large enough to survive scheduler jitter on a loaded machine.
const wait_timeout_ms: i64 = 5_000;

fn setNonblocking(fd: posix.fd_t) !void {
    var flags = try posix.fcntl(fd, posix.F.GETFL, 0);
    flags |= @as(usize, 1) << @bitOffsetOf(posix.O, "NONBLOCK");
    _ = try posix.fcntl(fd, posix.F.SETFL, flags);
}

fn setBlocking(fd: posix.fd_t) !void {
    var flags = try posix.fcntl(fd, posix.F.GETFL, 0);
    flags &= ~(@as(usize, 1) << @bitOffsetOf(posix.O, "NONBLOCK"));
    _ = try posix.fcntl(fd, posix.F.SETFL, flags);
}

/// Generate the throwaway test PKI into `dir` with the checked-in script.
fn genPki(alloc: std.mem.Allocator, dir: []const u8) !void {
    const child = try std.process.Child.run(.{
        .allocator = alloc,
        .argv = &.{ "sh", "test/pki/gen.sh", dir, "test" },
    });
    defer alloc.free(child.stdout);
    defer alloc.free(child.stderr);
    switch (child.term) {
        .Exited => |code| {
            if (code != 0) return error.PkiGenFailed;
        },
        else => return error.PkiGenFailed,
    }
}

/// A handover sink that records the outcome of the single handover it sees.
/// The handshake thread fills `conn` and sets `accepted` or `refused` under the
/// mutex, then signals; `waitSink` blocks the test on that condition, so the
/// test reads `conn` only after the write is published.
const TestSink = struct {
    mutex: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    accepted: bool = false,
    refused: bool = false,
    conn: ?*tls.ServerConn = null,
};

fn sinkAccept(ctx: *anyopaque, conn: *tls.ServerConn) bool {
    const sink: *TestSink = @ptrCast(@alignCast(ctx));
    sink.mutex.lock();
    sink.conn = conn;
    sink.accepted = true;
    sink.cond.signal();
    sink.mutex.unlock();
    return true;
}

fn sinkRefuse(ctx: *anyopaque, conn: *tls.ServerConn) bool {
    _ = conn;
    const sink: *TestSink = @ptrCast(@alignCast(ctx));
    sink.mutex.lock();
    sink.refused = true;
    sink.cond.signal();
    sink.mutex.unlock();
    return false;
}

/// Block until the sink has accepted or refused, or `wait_timeout_ms` passes.
fn waitSink(sink: *TestSink) void {
    const end = std.time.milliTimestamp() + wait_timeout_ms;
    sink.mutex.lock();
    defer sink.mutex.unlock();
    while (!sink.accepted and !sink.refused) {
        const remaining_ms = end - std.time.milliTimestamp();
        if (remaining_ms <= 0) return;
        const timeout_ns: u64 = @intCast(remaining_ms * std.time.ns_per_ms);
        sink.cond.timedWait(&sink.mutex, timeout_ns) catch |err| switch (err) {
            error.Timeout => continue,
        };
    }
}

const TestCounters = struct {
    tls: std.atomic.Value(u32) = .init(0),
    total: std.atomic.Value(u32) = .init(0),
    closes: std.atomic.Value(u64) = .init(0),
    paused: std.atomic.Value(u32) = .init(0),
    daemon_ep: born.EvPort,

    fn init() !TestCounters {
        return .{ .daemon_ep = try born.EvPort.init(testing.allocator) };
    }

    fn deinit(self: *TestCounters) void {
        self.daemon_ep.deinit();
    }
};

fn startTestPool(
    alloc: std.mem.Allocator,
    configs: *tls.SharedConfig,
    counters: *TestCounters,
    options: struct {
        threads: u16 = 1,
        handshake_queue: u32 = 16,
        handshake_timeout_ms: u32 = 5000,
        max_connections: u32 = 16,
        max_tls_connections: u32 = 16,
        handover: Handover,
    },
) !Pool {
    var pool = try Pool.init(alloc, .{
        .listen = "127.0.0.1:0",
        .tls_configs = configs,
        .threads = options.threads,
        .handshake_queue = options.handshake_queue,
        .handshake_timeout_ms = options.handshake_timeout_ms,
        .max_connections = options.max_connections,
        .max_tls_connections = options.max_tls_connections,
        .tls_connections = &counters.tls,
        .total_connections = &counters.total,
        .all_closes = &counters.closes,
        .paused_listeners = &counters.paused,
        .daemon_ep = &counters.daemon_ep,
        .handover = options.handover,
    });
    errdefer pool.deinit();
    try pool.start();
    return pool;
}

fn waitUntil(cond: *const fn (ctx: *const anyopaque) bool, ctx: *const anyopaque) void {
    const end = std.time.milliTimestamp() + wait_timeout_ms;
    while (!cond(ctx)) {
        if (std.time.milliTimestamp() >= end) return;
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
}

const PoolWait = struct {
    pool: *Pool,
    want_accepted: u64 = 0,
    want_timeouts: u64 = 0,
    want_refusals: u64 = 0,
    want_rejected_queue: u64 = 0,
    want_rejected_max_tls: u64 = 0,
    want_rejected_max_connections: u64 = 0,

    fn doneAny(ctx: *const anyopaque) bool {
        const w: *const PoolWait = @ptrCast(@alignCast(ctx));
        const s = w.pool.aggregateStats();
        if (w.want_accepted > 0 and s.accepted >= w.want_accepted) return true;
        if (w.want_timeouts > 0 and s.timeouts >= w.want_timeouts) return true;
        if (w.want_refusals > 0 and s.refusals >= w.want_refusals) return true;
        if (w.want_rejected_queue > 0 and s.rejected_queue >= w.want_rejected_queue) return true;
        if (w.want_rejected_max_tls > 0 and s.rejected_max_tls >= w.want_rejected_max_tls) {
            return true;
        }
        if (w.want_rejected_max_connections > 0 and
            s.rejected_max_connections >= w.want_rejected_max_connections) return true;
        return false;
    }
};

fn waitPool(w: *const PoolWait) void {
    waitUntil(PoolWait.doneAny, w);
}

fn tcpConnect(port: u16) !posix.fd_t {
    const addr = try std.net.Address.parseIp4("127.0.0.1", port);
    const fd = try posix.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    errdefer posix.close(fd);
    try posix.connect(fd, &addr.any, addr.getOsSockLen());
    return fd;
}

/// A connection that sent nothing: send a TLS record byte shape? Raw stall.
fn rawConnect(port: u16) !posix.fd_t {
    return tcpConnect(port);
}

const listener_test_clients = [_]tls.ClientIdentity{
    .{ .name = "test", .cert_uri = "identityd:client/test", .index = 0 },
};

fn genTestConfig(alloc: std.mem.Allocator, tmp: *testing.TmpDir) !tls.TlsConfig {
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const pki_dir = try tmp.dir.realpath(".", &path_buf);
    try genPki(alloc, pki_dir);
    const server_cert = try std.fs.path.join(alloc, &.{ pki_dir, "server.pem" });
    defer alloc.free(server_cert);
    const server_key = try std.fs.path.join(alloc, &.{ pki_dir, "server.key" });
    defer alloc.free(server_key);
    const ca_bundle = try std.fs.path.join(alloc, &.{ pki_dir, "ca-issuing.pem" });
    defer alloc.free(ca_bundle);
    return tls.TlsConfig.init(alloc, .{
        .cert_file = server_cert,
        .cert_key = server_key,
        .ca_bundle = ca_bundle,
        .ktls = .prefer,
        .clients = &listener_test_clients,
    });
}

fn acceptRawConn(thread: *HandshakeThread) !posix.fd_t {
    var stream: born.socket.PlainNb = .{};
    const deadline = std.time.milliTimestamp() + wait_timeout_ms;
    while (try thread.listener.acceptNb(&stream, null) == .want_accept) {
        if (std.time.milliTimestamp() >= deadline) return error.AcceptTimedOut;
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
    const fd = stream.handle();
    stream.sock = -1;
    return fd;
}

test "handshake pool hands an authorized TCP client to the sink" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const pki_dir = try tmp.dir.realpath(".", &path_buf);
    try genPki(alloc, pki_dir);

    const server_cert = try std.fs.path.join(alloc, &.{ pki_dir, "server.pem" });
    const server_key = try std.fs.path.join(alloc, &.{ pki_dir, "server.key" });
    const ca_bundle = try std.fs.path.join(alloc, &.{ pki_dir, "ca-issuing.pem" });
    const client_cert = try std.fs.path.join(alloc, &.{ pki_dir, "client.pem" });
    const client_key = try std.fs.path.join(alloc, &.{ pki_dir, "client.key" });

    const clients = [_]tls.ClientIdentity{
        .{ .name = "test", .cert_uri = "identityd:client/test", .index = 0 },
    };
    var config = try tls.TlsConfig.init(alloc, .{
        .cert_file = server_cert,
        .cert_key = server_key,
        .ca_bundle = ca_bundle,
        .ktls = .prefer,
        .clients = &clients,
    });
    defer config.deinit();
    var configs = try tls.SharedConfig.initBorrowed(alloc, &config);
    defer configs.deinit();

    var counters = try TestCounters.init();
    defer counters.deinit();
    var sink = TestSink{};
    var pool = try startTestPool(alloc, &configs, &counters, .{
        .handover = .{ .push = sinkAccept, .ctx = &sink },
    });
    defer pool.deinit();
    defer pool.stop();

    const port = pool.port();
    try testing.expect(port != 0);

    // Connect a TLS 1.3 client with the test client certificate.
    const addr = try std.net.Address.parseIp4("127.0.0.1", port);
    const fd = try posix.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    var client: ?*tls.TestClient = null;
    defer {
        if (client) |c| c.destroy();
        posix.close(fd);
    }
    try posix.connect(fd, &addr.any, addr.getOsSockLen());
    try setNonblocking(fd);
    client = try tls.TestClient.init(
        alloc,
        fd,
        client_cert,
        client_key,
        TLS13,
        TLS13,
    );

    // Drive the client handshake; the pool's thread runs concurrently on its
    // own core, so this is bounded by a deadline, not an iteration count.
    const deadline = std.time.milliTimestamp() + wait_timeout_ms;
    while (!client.?.done and std.time.milliTimestamp() < deadline) {
        _ = try client.?.step();
    }
    try testing.expect(client.?.done);

    waitSink(&sink);
    try testing.expect(sink.accepted);

    const conn = sink.conn.?;
    try testing.expectEqual(@as(?u32, 0), conn.client);
    try testing.expectEqual(tls.State.open, conn.state);
    // Server-only kTLS works over loopback with a userland test client.
    try testing.expect(conn.ktls_tx);
    try testing.expect(conn.ktls_rx);
    try testing.expectEqual(@as(u32, 1), counters.tls.load(.monotonic));
    try testing.expectEqual(@as(u32, 1), counters.total.load(.monotonic));

    // The test owns the handed-off connection; close it and release the
    // counters a worker would release at reap.
    posix.close(conn.fd);
    conn.destroy();
    _ = counters.tls.fetchSub(1, .monotonic);
    _ = counters.total.fetchSub(1, .monotonic);
    pool.stop();
    const stats = pool.aggregateStats();
    try testing.expectEqual(@as(u64, 1), stats.handshakes);
    try testing.expectEqual(@as(u64, 1), stats.handovers);
    try testing.expectEqual(@as(u64, 1), stats.ktls);
    try testing.expectEqual(@as(u64, 0), stats.sw);
}

test "handshake pool closes a connection no worker accepts" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const pki_dir = try tmp.dir.realpath(".", &path_buf);
    try genPki(alloc, pki_dir);

    const server_cert = try std.fs.path.join(alloc, &.{ pki_dir, "server.pem" });
    const server_key = try std.fs.path.join(alloc, &.{ pki_dir, "server.key" });
    const ca_bundle = try std.fs.path.join(alloc, &.{ pki_dir, "ca-issuing.pem" });
    const client_cert = try std.fs.path.join(alloc, &.{ pki_dir, "client.pem" });
    const client_key = try std.fs.path.join(alloc, &.{ pki_dir, "client.key" });

    const clients = [_]tls.ClientIdentity{
        .{ .name = "test", .cert_uri = "identityd:client/test", .index = 0 },
    };
    var config = try tls.TlsConfig.init(alloc, .{
        .cert_file = server_cert,
        .cert_key = server_key,
        .ca_bundle = ca_bundle,
        .ktls = .prefer,
        .clients = &clients,
    });
    defer config.deinit();
    var configs = try tls.SharedConfig.initBorrowed(alloc, &config);
    defer configs.deinit();

    var counters = try TestCounters.init();
    defer counters.deinit();
    var sink = TestSink{};
    var pool = try startTestPool(alloc, &configs, &counters, .{
        .handover = .{ .push = sinkRefuse, .ctx = &sink },
    });
    defer pool.deinit();
    defer pool.stop();

    const port = pool.port();
    const addr = try std.net.Address.parseIp4("127.0.0.1", port);
    const fd = try posix.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    var client: ?*tls.TestClient = null;
    defer {
        if (client) |c| c.destroy();
        posix.close(fd);
    }
    try posix.connect(fd, &addr.any, addr.getOsSockLen());
    try setNonblocking(fd);
    client = try tls.TestClient.init(alloc, fd, client_cert, client_key, TLS13, TLS13);

    const deadline = std.time.milliTimestamp() + wait_timeout_ms;
    while (!client.?.done and std.time.milliTimestamp() < deadline) {
        _ = try client.?.step();
    }
    try testing.expect(client.?.done);

    // The sink refused, so the pool must close the connection itself and count
    // the refusal. Wait for the refusal, then stop the pool so the counter is
    // final and safe to read from this thread.
    waitSink(&sink);
    pool.stop();
    try testing.expect(sink.refused);
    try testing.expect(!sink.accepted);
    const stats = pool.aggregateStats();
    try testing.expectEqual(@as(u64, 1), stats.handover_failures);
    try testing.expectEqual(@as(u32, 0), counters.tls.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), counters.total.load(.monotonic));
    try testing.expectEqual(@as(u64, 1), counters.closes.load(.monotonic));
}

test "handshake pool closes a stalled handshake at the deadline" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const pki_dir = try tmp.dir.realpath(".", &path_buf);
    try genPki(alloc, pki_dir);
    const server_cert = try std.fs.path.join(alloc, &.{ pki_dir, "server.pem" });
    const server_key = try std.fs.path.join(alloc, &.{ pki_dir, "server.key" });
    const ca_bundle = try std.fs.path.join(alloc, &.{ pki_dir, "ca-issuing.pem" });
    const clients = [_]tls.ClientIdentity{
        .{ .name = "test", .cert_uri = "identityd:client/test", .index = 0 },
    };
    var config = try tls.TlsConfig.init(alloc, .{
        .cert_file = server_cert,
        .cert_key = server_key,
        .ca_bundle = ca_bundle,
        .ktls = .prefer,
        .clients = &clients,
    });
    defer config.deinit();
    var configs = try tls.SharedConfig.initBorrowed(alloc, &config);
    defer configs.deinit();
    var counters = try TestCounters.init();
    defer counters.deinit();
    var sink = TestSink{};
    var pool = try startTestPool(alloc, &configs, &counters, .{
        .handshake_timeout_ms = 100,
        .handover = .{ .push = sinkAccept, .ctx = &sink },
    });
    defer pool.deinit();
    defer pool.stop();

    // Server deadline starts at accept; start the test clock before connect
    // so post-connect scheduling delay cannot shorten the measured interval.
    const started = monotonicNs();
    const fd = try rawConnect(pool.port());
    defer posix.close(fd);
    var w = PoolWait{ .pool = &pool, .want_timeouts = 1 };
    waitPool(&w);
    const elapsed = monotonicNs() - started;
    pool.stop();
    const stats = pool.aggregateStats();
    try testing.expectEqual(@as(u64, 1), stats.timeouts);
    try testing.expectEqual(@as(u64, 0), stats.handshakes);
    try testing.expect(elapsed >= 100 * std.time.ns_per_ms);
    try testing.expect(elapsed < 2_000 * std.time.ns_per_ms);
    try testing.expectEqual(@as(u32, 0), counters.tls.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), counters.total.load(.monotonic));
}

test "handshake pool enforces the queue, TLS and total connection caps" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const pki_dir = try tmp.dir.realpath(".", &path_buf);
    try genPki(alloc, pki_dir);
    const server_cert = try std.fs.path.join(alloc, &.{ pki_dir, "server.pem" });
    const server_key = try std.fs.path.join(alloc, &.{ pki_dir, "server.key" });
    const ca_bundle = try std.fs.path.join(alloc, &.{ pki_dir, "ca-issuing.pem" });
    const clients = [_]tls.ClientIdentity{
        .{ .name = "test", .cert_uri = "identityd:client/test", .index = 0 },
    };
    var config = try tls.TlsConfig.init(alloc, .{
        .cert_file = server_cert,
        .cert_key = server_key,
        .ca_bundle = ca_bundle,
        .ktls = .prefer,
        .clients = &clients,
    });
    defer config.deinit();
    var configs = try tls.SharedConfig.initBorrowed(alloc, &config);
    defer configs.deinit();
    var counters = try TestCounters.init();
    defer counters.deinit();
    var sink = TestSink{};

    // Queue capacity: one unfinished handshake fills the single slot.
    {
        var pool = try startTestPool(alloc, &configs, &counters, .{
            .handshake_queue = 1,
            .handshake_timeout_ms = 1000,
            .max_connections = 4,
            .max_tls_connections = 4,
            .handover = .{ .push = sinkAccept, .ctx = &sink },
        });
        defer pool.deinit();
        const fd1 = try rawConnect(pool.port());
        defer posix.close(fd1);
        var w1 = PoolWait{ .pool = &pool, .want_accepted = 1 };
        waitPool(&w1);
        const fd2 = try rawConnect(pool.port());
        defer posix.close(fd2);
        var w2 = PoolWait{ .pool = &pool, .want_rejected_queue = 1 };
        waitPool(&w2);
        pool.stop();
        const stats = pool.aggregateStats();
        try testing.expectEqual(@as(u64, 1), stats.rejected_queue);
        try testing.expectEqual(@as(u32, 0), counters.tls.load(.monotonic));
        try testing.expectEqual(@as(u32, 0), counters.total.load(.monotonic));
    }

    // max_tls_connections refuses the second TLS accept.
    {
        var pool = try startTestPool(alloc, &configs, &counters, .{
            .handshake_queue = 4,
            .handshake_timeout_ms = 1000,
            .max_connections = 4,
            .max_tls_connections = 1,
            .handover = .{ .push = sinkAccept, .ctx = &sink },
        });
        defer pool.deinit();
        const fd1 = try rawConnect(pool.port());
        defer posix.close(fd1);
        var w1 = PoolWait{ .pool = &pool, .want_accepted = 1 };
        waitPool(&w1);
        const fd2 = try rawConnect(pool.port());
        defer posix.close(fd2);
        var w2 = PoolWait{ .pool = &pool, .want_rejected_max_tls = 1 };
        waitPool(&w2);
        pool.stop();
        const stats = pool.aggregateStats();
        try testing.expectEqual(@as(u64, 1), stats.rejected_max_tls);
        try testing.expectEqual(@as(u32, 0), counters.tls.load(.monotonic));
        try testing.expectEqual(@as(u32, 0), counters.total.load(.monotonic));
    }

    // The daemon-wide max_connections total refuses the second TLS accept.
    {
        var pool = try startTestPool(alloc, &configs, &counters, .{
            .handshake_queue = 4,
            .handshake_timeout_ms = 1000,
            .max_connections = 1,
            .max_tls_connections = 2,
            .handover = .{ .push = sinkAccept, .ctx = &sink },
        });
        defer pool.deinit();
        const fd1 = try rawConnect(pool.port());
        defer posix.close(fd1);
        var w1 = PoolWait{ .pool = &pool, .want_accepted = 1 };
        waitPool(&w1);
        const fd2 = try rawConnect(pool.port());
        defer posix.close(fd2);
        var w2 = PoolWait{ .pool = &pool, .want_rejected_max_connections = 1 };
        waitPool(&w2);
        pool.stop();
        const stats = pool.aggregateStats();
        try testing.expectEqual(@as(u64, 1), stats.rejected_max_connections);
        try testing.expectEqual(@as(u32, 0), counters.tls.load(.monotonic));
        try testing.expectEqual(@as(u32, 0), counters.total.load(.monotonic));
    }
}

// A paused listener resumes once a connection close advances the close
// counter; the close wakes the thread through its born port. Driven without
// starting the thread so the test owns all thread-local state.
test "a paused listener resumes after a close" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const pki_dir = try tmp.dir.realpath(".", &path_buf);
    try genPki(alloc, pki_dir);
    const server_cert = try std.fs.path.join(alloc, &.{ pki_dir, "server.pem" });
    const server_key = try std.fs.path.join(alloc, &.{ pki_dir, "server.key" });
    const ca_bundle = try std.fs.path.join(alloc, &.{ pki_dir, "ca-issuing.pem" });
    const clients = [_]tls.ClientIdentity{
        .{ .name = "test", .cert_uri = "identityd:client/test", .index = 0 },
    };
    var config = try tls.TlsConfig.init(alloc, .{
        .cert_file = server_cert,
        .cert_key = server_key,
        .ca_bundle = ca_bundle,
        .ktls = .prefer,
        .clients = &clients,
    });
    defer config.deinit();
    var configs = try tls.SharedConfig.initBorrowed(alloc, &config);
    defer configs.deinit();
    var counters = try TestCounters.init();
    defer counters.deinit();
    var sink = TestSink{};
    var pool = try Pool.init(alloc, .{
        .listen = "127.0.0.1:0",
        .tls_configs = &configs,
        .threads = 1,
        .handshake_queue = 16,
        .handshake_timeout_ms = 5000,
        .max_connections = 16,
        .max_tls_connections = 16,
        .tls_connections = &counters.tls,
        .total_connections = &counters.total,
        .all_closes = &counters.closes,
        .paused_listeners = &counters.paused,
        .daemon_ep = &counters.daemon_ep,
        .handover = .{ .push = sinkAccept, .ctx = &sink },
    });
    defer pool.deinit();
    const thread = &pool.threads[0];
    const before = counters.closes.load(.seq_cst);
    try testing.expect(!thread.pauseListener(before));
    try testing.expect(thread.paused.load(.seq_cst));
    try testing.expectEqual(@as(u32, 1), counters.paused.load(.seq_cst));
    _ = counters.closes.fetchAdd(1, .seq_cst);
    thread.onWake();
    try testing.expect(!thread.paused.load(.seq_cst));
    try testing.expectEqual(@as(u32, 0), counters.paused.load(.seq_cst));
}

test "accepted TCP connections have TCP_NODELAY set" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const pki_dir = try tmp.dir.realpath(".", &path_buf);
    try genPki(alloc, pki_dir);
    const server_cert = try std.fs.path.join(alloc, &.{ pki_dir, "server.pem" });
    const server_key = try std.fs.path.join(alloc, &.{ pki_dir, "server.key" });
    const ca_bundle = try std.fs.path.join(alloc, &.{ pki_dir, "ca-issuing.pem" });
    const clients = [_]tls.ClientIdentity{
        .{ .name = "test", .cert_uri = "identityd:client/test", .index = 0 },
    };
    var config = try tls.TlsConfig.init(alloc, .{
        .cert_file = server_cert,
        .cert_key = server_key,
        .ca_bundle = ca_bundle,
        .ktls = .prefer,
        .clients = &clients,
    });
    defer config.deinit();
    var configs = try tls.SharedConfig.initBorrowed(alloc, &config);
    defer configs.deinit();
    var counters = try TestCounters.init();
    defer counters.deinit();
    var sink = TestSink{};
    var pool = try Pool.init(alloc, .{
        .listen = "127.0.0.1:0",
        .tls_configs = &configs,
        .threads = 1,
        .handshake_queue = 16,
        .handshake_timeout_ms = 5000,
        .max_connections = 16,
        .max_tls_connections = 16,
        .tls_connections = &counters.tls,
        .total_connections = &counters.total,
        .all_closes = &counters.closes,
        .paused_listeners = &counters.paused,
        .daemon_ep = &counters.daemon_ep,
        .handover = .{ .push = sinkAccept, .ctx = &sink },
    });
    defer pool.deinit();
    const thread = &pool.threads[0];
    const client_fd = try tcpConnect(thread.listenerPort());
    defer posix.close(client_fd);
    var stream: born.socket.PlainNb = .{};
    const deadline = std.time.milliTimestamp() + wait_timeout_ms;
    while (try thread.listener.acceptNb(&stream, null) == .want_accept) {
        if (std.time.milliTimestamp() >= deadline) return error.AcceptTimedOut;
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
    const fd = stream.handle();
    stream.sock = -1;
    thread.acceptConn(fd);
    const conn = thread.pending[0].conn.?;
    var value: c_int = 0;
    try posix.getsockopt(conn.fd, posix.IPPROTO.TCP, TCP_NODELAY, std.mem.asBytes(&value));
    try testing.expect(value != 0);
}

test "failure warning limit uses 60 second windows with passed time" {
    var window = FailureWarningWindow{};
    var stats = Stats{};
    const limit = HANDSHAKE_FAILURE_LOG_LIMIT;
    for (0..limit) |_| {
        const action = window.note(0, &stats);
        try testing.expectEqual(@as(u64, 0), action.report_suppressed);
        try testing.expect(action.log_failure);
    }
    for (0..5) |_| {
        const action = window.note(0, &stats);
        try testing.expectEqual(@as(u64, 0), action.report_suppressed);
        try testing.expect(!action.log_failure);
    }
    const before_end = window.note(HANDSHAKE_FAILURE_LOG_WINDOW_NS - 1, &stats);
    try testing.expectEqual(@as(u64, 0), before_end.report_suppressed);
    try testing.expect(!before_end.log_failure);
    try testing.expectEqual(@as(u64, limit), stats.failure_warnings);
    try testing.expectEqual(@as(u64, 6), stats.suppressed_failure_warnings);

    const next = window.note(HANDSHAKE_FAILURE_LOG_WINDOW_NS, &stats);
    try testing.expectEqual(@as(u64, 6), next.report_suppressed);
    try testing.expect(next.log_failure);
    try testing.expectEqual(@as(u64, limit + 1), stats.failure_warnings);
    try testing.expectEqual(@as(u64, 6), stats.suppressed_failure_warnings);
    for (0..limit - 1) |_| {
        const action = window.note(HANDSHAKE_FAILURE_LOG_WINDOW_NS, &stats);
        try testing.expectEqual(@as(u64, 0), action.report_suppressed);
        try testing.expect(action.log_failure);
    }
    const suppressed = window.note(HANDSHAKE_FAILURE_LOG_WINDOW_NS, &stats);
    try testing.expectEqual(@as(u64, 0), suppressed.report_suppressed);
    try testing.expect(!suppressed.log_failure);
    try testing.expectEqual(@as(u64, 7), stats.suppressed_failure_warnings);

    const second_next = window.note(2 * HANDSHAKE_FAILURE_LOG_WINDOW_NS, &stats);
    try testing.expectEqual(@as(u64, 1), second_next.report_suppressed);
    try testing.expect(second_next.log_failure);
    try testing.expectEqual(@as(u64, limit * 2 + 1), stats.failure_warnings);
    try testing.expectEqual(@as(u64, 7), stats.suppressed_failure_warnings);
}

test "client resets after accept use the failure warning limiter" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var config = try genTestConfig(alloc, &tmp);
    defer config.deinit();
    var configs = try tls.SharedConfig.initBorrowed(alloc, &config);
    defer configs.deinit();
    var counters = try TestCounters.init();
    defer counters.deinit();
    var sink = TestSink{};
    var pool = try Pool.init(alloc, .{
        .listen = "127.0.0.1:0",
        .tls_configs = &configs,
        .threads = 1,
        .handshake_queue = 16,
        .handshake_timeout_ms = 5000,
        .max_connections = 16,
        .max_tls_connections = 16,
        .tls_connections = &counters.tls,
        .total_connections = &counters.total,
        .all_closes = &counters.closes,
        .paused_listeners = &counters.paused,
        .daemon_ep = &counters.daemon_ep,
        .handover = .{ .push = sinkAccept, .ctx = &sink },
    });
    defer pool.deinit();
    const thread = &pool.threads[0];
    const attempts = HANDSHAKE_FAILURE_LOG_LIMIT + 2;
    const linger = extern struct { on: c_int, secs: c_int }{ .on = 1, .secs = 0 };
    for (0..attempts) |_| {
        const client = try tcpConnect(thread.listenerPort());
        const fd = try acceptRawConn(thread);
        try setBlocking(fd);
        try posix.setsockopt(
            client,
            posix.SOL.SOCKET,
            posix.SO.LINGER,
            std.mem.asBytes(&linger),
        );
        posix.close(client);
        var buf: [1]u8 = undefined;
        try testing.expectError(error.ConnectionResetByPeer, posix.read(fd, &buf));
        thread.acceptConn(fd);
    }
    try testing.expectEqual(@as(u64, attempts), thread.stats.refusals);
    try testing.expectEqual(
        @as(u64, HANDSHAKE_FAILURE_LOG_LIMIT),
        thread.stats.failure_warnings,
    );
    try testing.expectEqual(
        @as(u64, attempts - HANDSHAKE_FAILURE_LOG_LIMIT),
        thread.stats.suppressed_failure_warnings,
    );
    try testing.expectEqual(@as(u32, 0), counters.tls.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), counters.total.load(.monotonic));
}

test "handshake failure warnings are limited per thread" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const pki_dir = try tmp.dir.realpath(".", &path_buf);
    try genPki(alloc, pki_dir);
    const server_cert = try std.fs.path.join(alloc, &.{ pki_dir, "server.pem" });
    const server_key = try std.fs.path.join(alloc, &.{ pki_dir, "server.key" });
    const ca_bundle = try std.fs.path.join(alloc, &.{ pki_dir, "ca-issuing.pem" });
    const clients = [_]tls.ClientIdentity{
        .{ .name = "test", .cert_uri = "identityd:client/test", .index = 0 },
    };
    var config = try tls.TlsConfig.init(alloc, .{
        .cert_file = server_cert,
        .cert_key = server_key,
        .ca_bundle = ca_bundle,
        .ktls = .prefer,
        .clients = &clients,
    });
    defer config.deinit();
    var configs = try tls.SharedConfig.initBorrowed(alloc, &config);
    defer configs.deinit();
    var counters = try TestCounters.init();
    defer counters.deinit();
    var sink = TestSink{};
    var pool = try startTestPool(alloc, &configs, &counters, .{
        .handshake_queue = 64,
        .max_connections = 64,
        .max_tls_connections = 64,
        .handover = .{ .push = sinkAccept, .ctx = &sink },
    });
    defer pool.deinit();
    defer pool.stop();
    const attempts = HANDSHAKE_FAILURE_LOG_LIMIT + 5;
    for (0..attempts) |_| {
        const fd = try rawConnect(pool.port());
        _ = try posix.send(fd, "x", posix.MSG.NOSIGNAL);
        posix.close(fd);
    }
    var w = PoolWait{ .pool = &pool, .want_refusals = attempts };
    waitPool(&w);
    pool.stop();
    const stats = pool.aggregateStats();
    try testing.expectEqual(@as(u64, attempts), stats.refusals);
    try testing.expectEqual(@as(u64, HANDSHAKE_FAILURE_LOG_LIMIT), stats.failure_warnings);
    try testing.expectEqual(
        @as(u64, attempts - HANDSHAKE_FAILURE_LOG_LIMIT),
        stats.suppressed_failure_warnings,
    );
}

test "one thread timer closes several stalled handshakes over TCP" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var config = try genTestConfig(alloc, &tmp);
    defer config.deinit();
    var configs = try tls.SharedConfig.initBorrowed(alloc, &config);
    defer configs.deinit();
    var counters = try TestCounters.init();
    defer counters.deinit();
    var sink = TestSink{};
    var pool = try startTestPool(alloc, &configs, &counters, .{
        .handshake_timeout_ms = 100,
        .handover = .{ .push = sinkAccept, .ctx = &sink },
    });
    defer pool.deinit();
    defer pool.stop();
    var clients: [3]posix.fd_t = undefined;
    var opened: usize = 0;
    defer for (clients[0..opened]) |fd| posix.close(fd);
    // Server deadline starts at accept; start the test clock before the
    // first connect so later connects cannot shorten the measured interval.
    const started = monotonicNs();
    for (&clients) |*client| {
        client.* = try rawConnect(pool.port());
        opened += 1;
    }
    var w = PoolWait{ .pool = &pool, .want_timeouts = 3 };
    waitPool(&w);
    const elapsed = monotonicNs() - started;
    for (clients[0..opened]) |fd| {
        var buf: [1]u8 = undefined;
        try testing.expectEqual(@as(usize, 0), try posix.read(fd, &buf));
    }
    pool.stop();
    const stats = pool.aggregateStats();
    try testing.expectEqual(@as(u64, 3), stats.timeouts);
    try testing.expectEqual(@as(u64, 0), stats.refusals);
    try testing.expect(elapsed >= 100 * std.time.ns_per_ms);
    try testing.expect(elapsed < 2_000 * std.time.ns_per_ms);
    try testing.expectEqual(@as(u32, 0), counters.tls.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), counters.total.load(.monotonic));
}

test "one deadline timer closes pending handshakes at their deadlines" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var config = try genTestConfig(alloc, &tmp);
    defer config.deinit();
    var configs = try tls.SharedConfig.initBorrowed(alloc, &config);
    defer configs.deinit();
    var counters = try TestCounters.init();
    defer counters.deinit();
    var sink = TestSink{};
    var pool = try Pool.init(alloc, .{
        .listen = "127.0.0.1:0",
        .tls_configs = &configs,
        .threads = 1,
        .handshake_queue = 16,
        .handshake_timeout_ms = 5000,
        .max_connections = 16,
        .max_tls_connections = 16,
        .tls_connections = &counters.tls,
        .total_connections = &counters.total,
        .all_closes = &counters.closes,
        .paused_listeners = &counters.paused,
        .daemon_ep = &counters.daemon_ep,
        .handover = .{ .push = sinkAccept, .ctx = &sink },
    });
    defer pool.deinit();
    const thread = &pool.threads[0];
    var clients: [3]posix.fd_t = undefined;
    var opened: usize = 0;
    defer for (clients[0..opened]) |fd| posix.close(fd);
    for (&clients) |*client| {
        client.* = try tcpConnect(thread.listenerPort());
        opened += 1;
        thread.acceptConn(try acceptRawConn(thread));
    }
    try testing.expectEqual(@as(usize, 1), thread.ep.timers.live.count());
    try testing.expect(thread.timer_armed);
    const s0 = thread.order_head.?;
    const s1 = thread.pending[s0].order_next.?;
    const s2 = thread.pending[s1].order_next.?;
    const base = monotonicNs() + 10 * std.time.ns_per_s;
    const ms = std.time.ns_per_ms;
    thread.pending[s0].deadline_ns = base + 100 * ms;
    thread.pending[s1].deadline_ns = base + 200 * ms;
    thread.pending[s2].deadline_ns = base + 300 * ms;
    thread.ep.timers.test_now = base;
    thread.disarmTimer();
    thread.updateTimer(base);
    try testing.expectEqual(@as(?u32, s0), thread.timer_slot);
    try testing.expectEqual(
        @as(u64, base + 100 * ms),
        thread.ep.timers.live.get(DEADLINE_TIMER_ID).?.deadline_ns,
    );
    var expect_timeouts: u64 = 0;
    for ([_]u64{ 100, 200, 300 }) |due_ms| {
        const due = base + due_ms * ms;
        thread.timer_armed = false;
        thread.timer_slot = null;
        thread.ep.timers.test_now = due;
        thread.expireDue(due);
        expect_timeouts += 1;
        try testing.expectEqual(expect_timeouts, thread.stats.timeouts);
        if (due_ms < 300) {
            const next = if (due_ms == 100) s1 else s2;
            try testing.expectEqual(@as(?u32, next), thread.order_head);
            try testing.expectEqual(@as(?u32, next), thread.timer_slot);
            try testing.expectEqual(
                @as(u64, base + (due_ms + 100) * ms),
                thread.ep.timers.live.get(DEADLINE_TIMER_ID).?.deadline_ns,
            );
        }
    }
    try testing.expect(thread.order_head == null);
    try testing.expect(!thread.timer_armed);
    try testing.expectEqual(@as(u32, 0), counters.tls.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), counters.total.load(.monotonic));
}

test "closing or handing over the oldest advances the deadline timer" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var config = try genTestConfig(alloc, &tmp);
    defer config.deinit();
    var configs = try tls.SharedConfig.initBorrowed(alloc, &config);
    defer configs.deinit();
    var counters = try TestCounters.init();
    defer counters.deinit();
    var sink = TestSink{};
    var pool = try Pool.init(alloc, .{
        .listen = "127.0.0.1:0",
        .tls_configs = &configs,
        .threads = 1,
        .handshake_queue = 16,
        .handshake_timeout_ms = 5000,
        .max_connections = 16,
        .max_tls_connections = 16,
        .tls_connections = &counters.tls,
        .total_connections = &counters.total,
        .all_closes = &counters.closes,
        .paused_listeners = &counters.paused,
        .daemon_ep = &counters.daemon_ep,
        .handover = .{ .push = sinkAccept, .ctx = &sink },
    });
    defer pool.deinit();
    const thread = &pool.threads[0];
    var clients: [3]posix.fd_t = undefined;
    var opened: usize = 0;
    defer for (clients[0..opened]) |fd| posix.close(fd);
    for (&clients) |*client| {
        client.* = try tcpConnect(thread.listenerPort());
        opened += 1;
        thread.acceptConn(try acceptRawConn(thread));
    }
    const s0 = thread.order_head.?;
    const s1 = thread.pending[s0].order_next.?;
    const s2 = thread.pending[s1].order_next.?;
    const base = monotonicNs();
    const sec = std.time.ns_per_s;
    thread.disarmTimer();
    thread.pending[s0].deadline_ns = base + 10 * sec;
    thread.pending[s1].deadline_ns = base + 20 * sec;
    thread.pending[s2].deadline_ns = base + 30 * sec;
    thread.updateTimer(base);
    try testing.expectEqual(@as(?u32, s0), thread.timer_slot);
    thread.closeSlot(s0);
    try testing.expectEqual(@as(?u32, s1), thread.order_head);
    try testing.expectEqual(@as(?u32, s1), thread.timer_slot);
    const live1 = thread.ep.timers.live.get(DEADLINE_TIMER_ID).?.deadline_ns;
    try testing.expect(live1 > base + 15 * sec and live1 < base + 25 * sec);
    thread.handover(s1);
    try testing.expect(sink.accepted);
    try testing.expectEqual(@as(?u32, s2), thread.order_head);
    try testing.expectEqual(@as(?u32, s2), thread.timer_slot);
    const live2 = thread.ep.timers.live.get(DEADLINE_TIMER_ID).?.deadline_ns;
    try testing.expect(live2 > base + 25 * sec and live2 < base + 35 * sec);
    const handed = sink.conn.?;
    posix.close(handed.fd);
    handed.destroy();
    _ = counters.tls.fetchSub(1, .monotonic);
    _ = counters.total.fetchSub(1, .monotonic);
    thread.freeDeferredSlots();
    thread.closeSlot(s2);
    try testing.expect(thread.order_head == null);
    try testing.expect(!thread.timer_armed);
    try testing.expectEqual(@as(u32, 0), counters.tls.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), counters.total.load(.monotonic));
}

test "a refused deadline timer closes pending handshakes and keeps the thread running" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var config = try genTestConfig(alloc, &tmp);
    defer config.deinit();
    var configs = try tls.SharedConfig.initBorrowed(alloc, &config);
    defer configs.deinit();
    var counters = try TestCounters.init();
    defer counters.deinit();
    var sink = TestSink{};
    var pool = try Pool.init(alloc, .{
        .listen = "127.0.0.1:0",
        .tls_configs = &configs,
        .threads = 1,
        .handshake_queue = 16,
        .handshake_timeout_ms = 5000,
        .max_connections = 16,
        .max_tls_connections = 16,
        .tls_connections = &counters.tls,
        .total_connections = &counters.total,
        .all_closes = &counters.closes,
        .paused_listeners = &counters.paused,
        .daemon_ep = &counters.daemon_ep,
        .handover = .{ .push = sinkAccept, .ctx = &sink },
    });
    defer pool.deinit();
    const thread = &pool.threads[0];
    const stalled_client = try tcpConnect(thread.listenerPort());
    defer posix.close(stalled_client);
    thread.acceptConn(try acceptRawConn(thread));
    var changed: u32 = 0;
    for (thread.ep.changes.items) |*kev| {
        if (kev.filter == std.c.EVFILT.TIMER) {
            kev.data = -1;
            changed += 1;
        }
    }
    try testing.expectEqual(@as(u32, 1), changed);
    try testing.expect(try thread.step());
    try testing.expectEqual(@as(u32, 0), counters.tls.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), counters.total.load(.monotonic));
    try pool.start();
    defer pool.stop();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const pki_dir = try tmp.dir.realpath(".", &path_buf);
    const client_cert = try std.fs.path.join(alloc, &.{ pki_dir, "client.pem" });
    const client_key = try std.fs.path.join(alloc, &.{ pki_dir, "client.key" });
    const addr = try std.net.Address.parseIp4("127.0.0.1", pool.port());
    const fd = try posix.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    var client: ?*tls.TestClient = null;
    defer {
        if (client) |c| c.destroy();
        posix.close(fd);
    }
    try posix.connect(fd, &addr.any, addr.getOsSockLen());
    try setNonblocking(fd);
    client = try tls.TestClient.init(alloc, fd, client_cert, client_key, TLS13, TLS13);
    const deadline = std.time.milliTimestamp() + wait_timeout_ms;
    while (!client.?.done and std.time.milliTimestamp() < deadline) {
        _ = try client.?.step();
    }
    try testing.expect(client.?.done);
    waitSink(&sink);
    try testing.expect(sink.accepted);
    const conn = sink.conn.?;
    posix.close(conn.fd);
    conn.destroy();
    _ = counters.tls.fetchSub(1, .monotonic);
    _ = counters.total.fetchSub(1, .monotonic);
    pool.stop();
    const stats = pool.aggregateStats();
    try testing.expectEqual(@as(u64, 1), stats.refusals);
    try testing.expectEqual(@as(u64, 1), stats.handshakes);
    try testing.expectEqual(@as(u64, 1), stats.handovers);
}

test "a listener event error fails the handshake step" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const pki_dir = try tmp.dir.realpath(".", &path_buf);
    try genPki(alloc, pki_dir);
    const server_cert = try std.fs.path.join(alloc, &.{ pki_dir, "server.pem" });
    const server_key = try std.fs.path.join(alloc, &.{ pki_dir, "server.key" });
    const ca_bundle = try std.fs.path.join(alloc, &.{ pki_dir, "ca-issuing.pem" });
    const clients = [_]tls.ClientIdentity{
        .{ .name = "test", .cert_uri = "identityd:client/test", .index = 0 },
    };
    var config = try tls.TlsConfig.init(alloc, .{
        .cert_file = server_cert,
        .cert_key = server_key,
        .ca_bundle = ca_bundle,
        .ktls = .prefer,
        .clients = &clients,
    });
    defer config.deinit();
    var configs = try tls.SharedConfig.initBorrowed(alloc, &config);
    defer configs.deinit();
    var counters = try TestCounters.init();
    defer counters.deinit();
    var sink = TestSink{};
    var pool = try Pool.init(alloc, .{
        .listen = "127.0.0.1:0",
        .tls_configs = &configs,
        .threads = 1,
        .handshake_queue = 16,
        .handshake_timeout_ms = 5000,
        .max_connections = 16,
        .max_tls_connections = 16,
        .tls_connections = &counters.tls,
        .total_connections = &counters.total,
        .all_closes = &counters.closes,
        .paused_listeners = &counters.paused,
        .daemon_ep = &counters.daemon_ep,
        .handover = .{ .push = sinkAccept, .ctx = &sink },
    });
    defer pool.deinit();
    const thread = &pool.threads[0];
    thread.listener.close();
    thread.listener_open = false;
    try testing.expectError(error.ListenerError, thread.step());
}

fn countOpenTestFds() usize {
    var count: usize = 0;
    var fd: posix.fd_t = 0;
    while (fd < 4096) : (fd += 1) {
        if (std.c.fcntl(fd, posix.F.GETFD, @as(c_int, 0)) >= 0) count += 1;
    }
    return count;
}

fn poolTestOptions(
    configs: *tls.SharedConfig,
    counters: *TestCounters,
    handover: Handover,
    listen: []const u8,
    threads: u16,
) Options {
    return .{
        .listen = listen,
        .tls_configs = configs,
        .threads = threads,
        .handshake_queue = 16,
        .handshake_timeout_ms = 5000,
        .max_connections = 128,
        .max_tls_connections = 128,
        .tls_connections = &counters.tls,
        .total_connections = &counters.total,
        .all_closes = &counters.closes,
        .paused_listeners = &counters.paused,
        .daemon_ep = &counters.daemon_ep,
        .handover = handover,
    };
}

const TestClientHandle = struct {
    fd: posix.fd_t,
    client: *tls.TestClient,

    fn close(self: *TestClientHandle) void {
        self.client.destroy();
        posix.close(self.fd);
        self.fd = -1;
    }
};

fn handshakeTestClient(
    alloc: std.mem.Allocator,
    target: std.net.Address,
    client_cert: []const u8,
    client_key: []const u8,
) !TestClientHandle {
    const fd = try posix.socket(target.any.family, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    errdefer posix.close(fd);
    try posix.connect(fd, &target.any, target.getOsSockLen());
    try setNonblocking(fd);
    const client = try tls.TestClient.init(alloc, fd, client_cert, client_key, TLS13, TLS13);
    errdefer client.destroy();
    const deadline = std.time.milliTimestamp() + wait_timeout_ms;
    while (!client.done and std.time.milliTimestamp() < deadline) {
        _ = try client.step();
    }
    if (!client.done) return error.HandshakeTimedOut;
    return .{ .fd = fd, .client = client };
}

fn waitPoolHandovers(pool: *const Pool, want: u64) bool {
    const end = std.time.milliTimestamp() + wait_timeout_ms;
    while (pool.aggregateStats().handovers < want) {
        if (std.time.milliTimestamp() >= end) return false;
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
    return true;
}

fn closeHandedConn(conn: *tls.ServerConn, counters: *TestCounters) void {
    posix.close(conn.fd);
    conn.destroy();
    _ = counters.tls.fetchSub(1, .monotonic);
    _ = counters.total.fetchSub(1, .monotonic);
}

const MultiSink = struct {
    mutex: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    conns: [128]?*tls.ServerConn = @splat(null),
    count: usize = 0,

    fn push(ctx: *anyopaque, conn: *tls.ServerConn) bool {
        const self: *MultiSink = @ptrCast(@alignCast(ctx));
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.count >= self.conns.len) return false;
        self.conns[self.count] = conn;
        self.count += 1;
        self.cond.broadcast();
        return true;
    }

    fn waitForCount(self: *MultiSink, want: usize) bool {
        const end = std.time.milliTimestamp() + wait_timeout_ms;
        self.mutex.lock();
        defer self.mutex.unlock();
        while (self.count < want) {
            const remaining_ms = end - std.time.milliTimestamp();
            if (remaining_ms <= 0) return false;
            const ns: u64 = @intCast(remaining_ms * std.time.ns_per_ms);
            self.cond.timedWait(&self.mutex, ns) catch |err| switch (err) {
                error.Timeout => continue,
            };
        }
        return true;
    }

    fn take(self: *MultiSink, index: usize) ?*tls.ServerConn {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (index >= self.count) return null;
        const conn = self.conns[index].?;
        self.count -= 1;
        self.conns[index] = self.conns[self.count];
        self.conns[self.count] = null;
        return conn;
    }

    fn releaseAll(self: *MultiSink, counters: *TestCounters) void {
        while (self.take(0)) |conn| closeHandedConn(conn, counters);
    }
};

fn testCertPaths(alloc: std.mem.Allocator, tmp: *testing.TmpDir) ![2][]u8 {
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const pki_dir = try tmp.dir.realpath(".", &path_buf);
    return .{
        try std.fs.path.join(alloc, &.{ pki_dir, "client.pem" }),
        try std.fs.path.join(alloc, &.{ pki_dir, "client.key" }),
    };
}

test "port claim refuses a second claim on the same address and releases cleanly" {
    const addr = born.socket.Address.parseIp4("127.0.0.1", 0) catch unreachable;
    var first = try PortClaim.init(addr);
    try testing.expect(addressPort(first.addr) != 0);

    const bound = first.addr;
    try testing.expectError(error.AddressInUse, PortClaim.init(bound));
    try testing.expectError(error.AddressNotAvailable, PortClaim.init(born.socket.Address.parseIp4("192.0.2.1", 0) catch unreachable));

    first.close();
    try testing.expectEqual(@as(posix.fd_t, -1), first.fd);
    var second = try PortClaim.init(bound);
    second.close();
}

test "second pool on a claimed TLS address fails address in use and starts after first stops" {
    const alloc = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var config = try genTestConfig(alloc, &tmp);
    defer config.deinit();
    var configs = try tls.SharedConfig.initBorrowed(alloc, &config);
    defer configs.deinit();
    const cert_paths = try testCertPaths(alloc, &tmp);
    defer alloc.free(cert_paths[0]);
    defer alloc.free(cert_paths[1]);

    var counters1 = try TestCounters.init();
    defer counters1.deinit();
    var counters2 = try TestCounters.init();
    defer counters2.deinit();
    var sink1 = MultiSink{};
    defer sink1.releaseAll(&counters1);
    var sink2 = MultiSink{};
    defer sink2.releaseAll(&counters2);

    const fds_before = countOpenTestFds();
    var pool1 = try Pool.init(alloc, poolTestOptions(&configs, &counters1, .{ .push = MultiSink.push, .ctx = &sink1 }, "127.0.0.1:0", 2));
    var pool1_live = true;
    defer if (pool1_live) pool1.deinit();
    for (pool1.threads) |*t| {
        try testing.expectEqual(pool1.port(), t.listenerPort());
    }
    try pool1.start();
    const port = pool1.port();

    var listen_buf: [32]u8 = undefined;
    const listen_str = try std.fmt.bufPrint(&listen_buf, "127.0.0.1:{d}", .{port});

    // With the first pool running, a second pool on its address fails at init
    // and leaves no descriptors behind.
    const fds_with_pool1 = countOpenTestFds();
    try testing.expectError(error.AddressInUse, Pool.init(alloc, poolTestOptions(&configs, &counters2, .{ .push = MultiSink.push, .ctx = &sink2 }, listen_str, 1)));
    try testing.expectEqual(fds_with_pool1, countOpenTestFds());

    // The first pool still accepts and completes TLS handshakes.
    const target = try std.net.Address.parseIp4("127.0.0.1", port);
    var hs1: [2]TestClientHandle = undefined;
    for (&hs1) |*h| h.* = try handshakeTestClient(alloc, target, cert_paths[0], cert_paths[1]);
    try testing.expect(sink1.waitForCount(2));
    try testing.expect(waitPoolHandovers(&pool1, 2));
    for (&hs1) |*h| h.close();
    sink1.releaseAll(&counters1);
    const s1 = pool1.aggregateStats();
    try testing.expectEqual(@as(u64, 2), s1.handshakes);
    try testing.expectEqual(@as(u64, 2), s1.handovers);

    // Once the first pool is stopped and deinitialized, the second starts on it.
    pool1.stop();
    pool1.deinit();
    pool1_live = false;
    try testing.expectEqual(fds_before, countOpenTestFds());

    var pool2 = try Pool.init(alloc, poolTestOptions(&configs, &counters2, .{ .push = MultiSink.push, .ctx = &sink2 }, listen_str, 1));
    defer pool2.deinit();
    try pool2.start();
    try testing.expectEqual(port, pool2.port());
    var h2 = try handshakeTestClient(alloc, target, cert_paths[0], cert_paths[1]);
    try testing.expect(sink2.waitForCount(1));
    try testing.expect(waitPoolHandovers(&pool2, 1));
    h2.close();
    sink2.releaseAll(&counters2);
    try testing.expectEqual(@as(u64, 1), pool2.aggregateStats().handovers);
}

const PoolRaceGate = struct {
    mutex: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    generation: usize = 0,
    arrived: usize = 0,

    fn barrier(self: *PoolRaceGate) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        const gen = self.generation;
        self.arrived += 1;
        if (self.arrived == 2) {
            self.arrived = 0;
            self.generation += 1;
            self.cond.broadcast();
        } else {
            while (self.generation == gen) self.cond.wait(&self.mutex);
        }
    }
};

fn raceDummyPush(_: *anyopaque, _: *tls.ServerConn) bool {
    return false;
}

const PoolRaceCtx = struct {
    gate: PoolRaceGate = .{},
    listen: []const u8,
    configs: *tls.SharedConfig,
    first_done: std.atomic.Value(u32) = .init(0),
};

const race_sim_rounds = 200;
const race_ordered_rounds = 100;
const race_total_rounds = race_sim_rounds + 2 * race_ordered_rounds;

fn racePoolThread(ctx: *PoolRaceCtx, worker_idx: usize, counters: *TestCounters, outcomes: []u8) void {
    const alloc = std.heap.page_allocator;
    for (0..race_total_rounds) |r| {
        const phase: u8 = if (r < race_sim_rounds) 0 else if (r < race_sim_rounds + race_ordered_rounds) 1 else 2;
        var pool: ?Pool = null;
        var outcome: u8 = 3;
        if (phase == 0) {
            ctx.gate.barrier();
            if (Pool.init(alloc, poolTestOptions(ctx.configs, counters, .{ .push = raceDummyPush, .ctx = ctx }, ctx.listen, 1))) |p| {
                pool = p;
                outcome = 1;
            } else |err| {
                outcome = if (err == error.AddressInUse) 2 else 3;
            }
        } else {
            ctx.gate.barrier();
            const am_first = if (phase == 1) worker_idx == 0 else worker_idx == 1;
            const ticket: u32 = @intCast(r + 1);
            if (am_first) {
                if (Pool.init(alloc, poolTestOptions(ctx.configs, counters, .{ .push = raceDummyPush, .ctx = ctx }, ctx.listen, 1))) |p| {
                    pool = p;
                    outcome = 1;
                } else |err| {
                    outcome = if (err == error.AddressInUse) 2 else 3;
                }
                ctx.first_done.store(ticket, .release);
            } else {
                while (ctx.first_done.load(.acquire) != ticket) {
                    std.Thread.yield() catch |err| switch (err) {
                        error.SystemCannotYield => {},
                    };
                }
                if (Pool.init(alloc, poolTestOptions(ctx.configs, counters, .{ .push = raceDummyPush, .ctx = ctx }, ctx.listen, 1))) |p| {
                    pool = p;
                    outcome = 1;
                } else |err| {
                    outcome = if (err == error.AddressInUse) 2 else 3;
                }
            }
        }
        // Both threads have finished Pool.init before either pool is closed.
        ctx.gate.barrier();
        if (pool) |*p| p.deinit();
        ctx.gate.barrier();
        outcomes[r * 2 + worker_idx] = outcome;
    }
}

test "two pools racing on one port never both succeed and leave no descriptors" {
    const alloc = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var config = try genTestConfig(alloc, &tmp);
    defer config.deinit();
    var configs = try tls.SharedConfig.initBorrowed(alloc, &config);
    defer configs.deinit();

    // Fixed port chosen from an ephemeral bind then released.
    var probe = born.socket.Address.parseIp4("127.0.0.1", 0) catch unreachable;
    const pfd = try posix.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    try posix.bind(pfd, @ptrCast(&probe.any), probe.getOsSockLen());
    var plen: posix.socklen_t = @sizeOf(born.socket.Address);
    try posix.getsockname(pfd, @ptrCast(&probe.any), &plen);
    posix.close(pfd);
    const port = std.mem.bigToNative(u16, probe.in.port);

    var listen_buf: [32]u8 = undefined;
    const listen_str = try std.fmt.bufPrint(&listen_buf, "127.0.0.1:{d}", .{port});
    var counters_a = try TestCounters.init();
    defer counters_a.deinit();
    var counters_b = try TestCounters.init();
    defer counters_b.deinit();
    var ctx = PoolRaceCtx{ .listen = listen_str, .configs = &configs };
    var outcomes: [race_total_rounds * 2]u8 = undefined;

    const fds_before = countOpenTestFds();
    const th_a = try std.Thread.spawn(.{}, racePoolThread, .{ &ctx, 0, &counters_a, &outcomes });
    const th_b = try std.Thread.spawn(.{}, racePoolThread, .{ &ctx, 1, &counters_b, &outcomes });
    th_a.join();
    th_b.join();
    try testing.expectEqual(fds_before, countOpenTestFds());

    const PhaseCounts = struct { both_ok: usize = 0, one_ok: usize = 0, both_fail: usize = 0, other_err: usize = 0 };
    var phases = [_]PhaseCounts{ .{}, .{}, .{} };
    for (0..race_total_rounds) |r| {
        const a = outcomes[r * 2];
        const b = outcomes[r * 2 + 1];
        const p: usize = if (r < race_sim_rounds) 0 else if (r < race_sim_rounds + race_ordered_rounds) 1 else 2;
        phases[p].other_err += @intFromBool(a == 3 or b == 3);
        const ok_a = a == 1;
        const ok_b = b == 1;
        if (ok_a and ok_b) phases[p].both_ok += 1;
        if (ok_a != ok_b) phases[p].one_ok += 1;
        if (!ok_a and !ok_b and a != 3 and b != 3) phases[p].both_fail += 1;
    }
    const labels = [_][]const u8{ "simultaneous", "thread0-first", "thread1-first" };
    for (phases, 0..) |pc, i| {
        std.debug.print("race {s}: both_ok={d} one_ok={d} both_fail={d} other_err={d}\n", .{ labels[i], pc.both_ok, pc.one_ok, pc.both_fail, pc.other_err });
        try testing.expectEqual(@as(usize, 0), pc.both_ok);
        try testing.expectEqual(@as(usize, 0), pc.other_err);
    }
}

test "multiple handshake threads share TLS connections across listeners" {
    const alloc = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var config = try genTestConfig(alloc, &tmp);
    defer config.deinit();
    var configs = try tls.SharedConfig.initBorrowed(alloc, &config);
    defer configs.deinit();
    const cert_paths = try testCertPaths(alloc, &tmp);
    defer alloc.free(cert_paths[0]);
    defer alloc.free(cert_paths[1]);

    var counters = try TestCounters.init();
    defer counters.deinit();
    var sink = MultiSink{};
    defer sink.releaseAll(&counters);

    var pool = try Pool.init(alloc, poolTestOptions(&configs, &counters, .{ .push = MultiSink.push, .ctx = &sink }, "127.0.0.1:0", 4));
    defer pool.deinit();
    try pool.start();
    for (pool.threads) |*t| try testing.expectEqual(pool.port(), t.listenerPort());

    const target = try std.net.Address.parseIp4("127.0.0.1", pool.port());
    const client_count = 32;
    var handles: [client_count]TestClientHandle = undefined;
    var opened: usize = 0;
    defer for (handles[0..opened]) |*h| h.close();
    for (0..client_count) |i| {
        handles[i] = try handshakeTestClient(alloc, target, cert_paths[0], cert_paths[1]);
        opened += 1;
    }
    try testing.expect(sink.waitForCount(client_count));
    try testing.expect(waitPoolHandovers(&pool, client_count));
    pool.stop();

    const stats = pool.aggregateStats();
    try testing.expectEqual(@as(u64, client_count), stats.accepted);
    try testing.expectEqual(@as(u64, client_count), stats.handovers);
    var accepting_threads: usize = 0;
    for (pool.threads) |*t| {
        if (t.stats.accepted > 0) accepting_threads += 1;
    }
    std.debug.print("sharing: {d} of {d} threads accepted connections\n", .{ accepting_threads, pool.threads.len });
    try testing.expect(accepting_threads > 1);

    for (handles[0..opened]) |*h| h.close();
    opened = 0;
    sink.releaseAll(&counters);
}

test "pool restarts at once on same port with established and closing connections left over" {
    const alloc = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var config = try genTestConfig(alloc, &tmp);
    defer config.deinit();
    var configs = try tls.SharedConfig.initBorrowed(alloc, &config);
    defer configs.deinit();
    const cert_paths = try testCertPaths(alloc, &tmp);
    defer alloc.free(cert_paths[0]);
    defer alloc.free(cert_paths[1]);

    var counters1 = try TestCounters.init();
    defer counters1.deinit();
    var counters2 = try TestCounters.init();
    defer counters2.deinit();
    var sink1 = MultiSink{};
    defer sink1.releaseAll(&counters1);
    var sink2 = MultiSink{};
    defer sink2.releaseAll(&counters2);

    var pool1 = try Pool.init(alloc, poolTestOptions(&configs, &counters1, .{ .push = MultiSink.push, .ctx = &sink1 }, "127.0.0.1:0", 2));
    var pool1_live = true;
    defer if (pool1_live) pool1.deinit();
    try pool1.start();
    const port = pool1.port();
    const target = try std.net.Address.parseIp4("127.0.0.1", port);

    // One client connection stays established; another is closed to leave a
    // closing/TIME_WAIT socket on the port.
    var held_client = try handshakeTestClient(alloc, target, cert_paths[0], cert_paths[1]);
    defer held_client.close();
    var closing_client = try handshakeTestClient(alloc, target, cert_paths[0], cert_paths[1]);
    try testing.expect(sink1.waitForCount(2));
    const conn_closing = sink1.take(0).?;
    closeHandedConn(conn_closing, &counters1);
    closing_client.close();

    var listen_buf: [32]u8 = undefined;
    const listen_str = try std.fmt.bufPrint(&listen_buf, "127.0.0.1:{d}", .{port});
    pool1.stop();
    pool1.deinit();
    pool1_live = false;

    var pool2 = try Pool.init(alloc, poolTestOptions(&configs, &counters2, .{ .push = MultiSink.push, .ctx = &sink2 }, listen_str, 2));
    defer pool2.deinit();
    try pool2.start();
    try testing.expectEqual(port, pool2.port());

    var new_client = try handshakeTestClient(alloc, target, cert_paths[0], cert_paths[1]);
    new_client.close();
    try testing.expect(sink2.waitForCount(1));
    sink2.releaseAll(&counters2);
}

test "IPv6 loopback pool claims port and completes handshakes and port 0 settles threads" {
    const alloc = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var config = try genTestConfig(alloc, &tmp);
    defer config.deinit();
    var configs = try tls.SharedConfig.initBorrowed(alloc, &config);
    defer configs.deinit();
    const cert_paths = try testCertPaths(alloc, &tmp);
    defer alloc.free(cert_paths[0]);
    defer alloc.free(cert_paths[1]);

    var counters1 = try TestCounters.init();
    defer counters1.deinit();
    var counters2 = try TestCounters.init();
    defer counters2.deinit();
    var sink1 = MultiSink{};
    defer sink1.releaseAll(&counters1);

    var pool = try Pool.init(alloc, poolTestOptions(&configs, &counters1, .{ .push = MultiSink.push, .ctx = &sink1 }, "[::1]:0", 3));
    defer pool.deinit();
    try pool.start();
    const port = pool.port();
    try testing.expect(port != 0);
    for (pool.threads) |*t| try testing.expectEqual(port, t.listenerPort());

    var listen_buf: [32]u8 = undefined;
    const listen_str = try std.fmt.bufPrint(&listen_buf, "[::1]:{d}", .{port});
    const fds_before = countOpenTestFds();
    try testing.expectError(error.AddressInUse, Pool.init(alloc, poolTestOptions(&configs, &counters2, .{ .push = raceDummyPush, .ctx = &counters2 }, listen_str, 1)));
    try testing.expectEqual(fds_before, countOpenTestFds());

    const target = try std.net.Address.parseIp6("::1", port);
    var h = try handshakeTestClient(alloc, target, cert_paths[0], cert_paths[1]);
    try testing.expect(sink1.waitForCount(1));
    try testing.expect(waitPoolHandovers(&pool, 1));
    h.close();
    sink1.releaseAll(&counters1);
    try testing.expectEqual(@as(u64, 1), pool.aggregateStats().handovers);
}

test "pool reports AddressNotAvailable for non-local address without leaking descriptors" {
    const alloc = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var config = try genTestConfig(alloc, &tmp);
    defer config.deinit();
    var configs = try tls.SharedConfig.initBorrowed(alloc, &config);
    defer configs.deinit();
    var counters = try TestCounters.init();
    defer counters.deinit();

    const fds_before = countOpenTestFds();
    try testing.expectError(error.AddressNotAvailable, Pool.init(alloc, poolTestOptions(&configs, &counters, .{ .push = raceDummyPush, .ctx = &counters }, "192.0.2.1:0", 2)));
    try testing.expectEqual(fds_before, countOpenTestFds());
}
