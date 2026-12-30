//! # TLS configuration reload and CRL expiry schedule
//!
//! A dedicated reload thread owns the reload event port and the CRL timer.
//! SIGHUP is watched on the daemon port; the daemon only wakes this thread.
//! Every reload reads the startup cert, key, client CA and CRL files, builds
//! a new `TlsConfig` without holding the configuration mutex, then swaps it
//! into the shared configuration. Failed reloads keep the old configuration.
//!
//! CRL `nextUpdate` values are wall-clock time while born timers are
//! monotonic. The timer is armed for the next warning or expiry boundary and
//! every firing rechecks the wall clock, re-arming when it fires early.

const std = @import("std");
const builtin = @import("builtin");
const born = @import("born");
const tls = @import("tls");

const log = std.log.scoped(.tls_reload);
const failure_log = if (builtin.is_test) log.warn else log.err;

/// Time before nextUpdate at which a CRL expiry warning is logged.
pub const CRL_WARNING_SECS: i64 = 7 * 24 * 60 * 60;

const CRL_TIMER_ID: u32 = 1;
const UD_CRL_TIMER_BASE: usize = 1 << 20;
const TIMER_GENERATION_MASK: usize = UD_CRL_TIMER_BASE - 1;
const TIMER_GENERATION_MASK_U32: u32 = @intCast(TIMER_GENERATION_MASK);

pub const InitError = error{ OutOfMemory, SystemResources };

fn timerUdata(generation: u32) ?*anyopaque {
    return @ptrFromInt(UD_CRL_TIMER_BASE | @as(usize, generation & TIMER_GENERATION_MASK_U32));
}

fn timerEventGeneration(raw: usize) ?u32 {
    if ((raw & ~TIMER_GENERATION_MASK) != UD_CRL_TIMER_BASE) return null;
    return @intCast(raw & TIMER_GENERATION_MASK);
}

/// Owned startup paths and reload parameters. Client identities are borrowed
/// startup data that outlives the runtime.
pub const Source = struct {
    cert_file: []u8,
    cert_key: []u8,
    ca_bundle: []u8,
    crl_file: ?[]u8,
    ktls: tls.KtlsPolicy,
    clients: []const tls.ClientIdentity,
    drain_threshold: usize,
    ktls_platform: ?bool,
    read_want_write_once: bool,

    fn clone(alloc: std.mem.Allocator, src: *const tls.ReloadSource) !Source {
        const cert_file = try alloc.dupe(u8, src.cert_file);
        errdefer alloc.free(cert_file);
        const cert_key = try alloc.dupe(u8, src.cert_key);
        errdefer alloc.free(cert_key);
        const ca_bundle = try alloc.dupe(u8, src.ca_bundle);
        errdefer alloc.free(ca_bundle);
        const crl_file: ?[]u8 = if (src.crl_file) |path|
            try alloc.dupe(u8, path)
        else
            null;
        errdefer if (crl_file) |path| alloc.free(path);
        return .{
            .cert_file = cert_file,
            .cert_key = cert_key,
            .ca_bundle = ca_bundle,
            .crl_file = crl_file,
            .ktls = src.ktls,
            .clients = src.clients,
            .drain_threshold = src.drain_threshold,
            .ktls_platform = src.ktls_platform,
            .read_want_write_once = src.read_want_write_once,
        };
    }

    fn deinit(self: *Source, alloc: std.mem.Allocator) void {
        if (self.cert_file.len != 0) alloc.free(self.cert_file);
        if (self.cert_key.len != 0) alloc.free(self.cert_key);
        if (self.ca_bundle.len != 0) alloc.free(self.ca_bundle);
        if (self.crl_file) |path| alloc.free(path);
        self.* = undefined;
    }

    fn reloadSource(self: *const Source) tls.ReloadSource {
        return .{
            .cert_file = self.cert_file,
            .cert_key = self.cert_key,
            .ca_bundle = self.ca_bundle,
            .crl_file = if (self.crl_file) |path| path else null,
            .ktls = self.ktls,
            .clients = self.clients,
            .drain_threshold = self.drain_threshold,
            .ktls_platform = self.ktls_platform,
            .read_want_write_once = self.read_want_write_once,
        };
    }
};

/// The next CRL timer target.
pub const CrlTimerKind = enum { warn, expire };

/// A pending timer arm, measured from now on the monotonic clock.
pub const CrlArm = struct {
    kind: CrlTimerKind,
    after_ns: u64,
};

/// Effect of installing or evaluating a CRL schedule.
pub const CrlAction = struct {
    warning: bool = false,
    expired: bool = false,
    arm: ?CrlArm = null,
};

/// Event details for a warning or expiry log line.
pub const CrlEvent = struct {
    issuer: []const u8,
    next_update_text: []const u8,
    next_update: i64,
    remaining_secs: i64,
};

/// Pure CRL expiry state machine. Time is passed in by the caller so tests
/// need no sleeps; the runtime supplies the wall clock and born timer.
pub const CrlSchedule = struct {
    active: bool = false,
    earliest_next_update: i64 = 0,
    next_update_text: [20]u8 = undefined,
    issuer_buf: [tls.MAX_CRL_ISSUER_LEN]u8 = undefined,
    issuer_len: usize = 0,
    warned: bool = false,
    expired: bool = false,
    generation: u32 = 0,

    /// Replace the schedule with the configured CRLs. Chooses the earliest
    /// nextUpdate for the warning and expiry boundaries.
    pub fn install(
        self: *CrlSchedule,
        crls: []const tls.CrlInfo,
        now_wall: i64,
    ) CrlAction {
        self.active = false;
        self.earliest_next_update = 0;
        self.issuer_len = 0;
        self.warned = false;
        self.expired = false;
        self.generation = (self.generation +% 1) & TIMER_GENERATION_MASK_U32;
        if (self.generation == 0) self.generation = 1;
        if (crls.len == 0) return .{};

        var earliest = &crls[0];
        for (crls[1..]) |*info| {
            if (info.next_update < earliest.next_update) earliest = info;
        }
        self.active = true;
        self.earliest_next_update = earliest.next_update;
        self.next_update_text = earliest.next_update_text;
        self.issuer_len = @min(earliest.issuer.len, self.issuer_buf.len);
        @memcpy(self.issuer_buf[0..self.issuer_len], earliest.issuer[0..self.issuer_len]);

        if (now_wall >= earliest.next_update) {
            self.warned = true;
            self.expired = true;
            return .{ .expired = true };
        }
        if (now_wall >= earliest.next_update - CRL_WARNING_SECS) {
            self.warned = true;
            return .{
                .warning = true,
                .arm = .{
                    .kind = .expire,
                    .after_ns = armDelayNs(earliest.next_update - now_wall),
                },
            };
        }
        return .{
            .arm = .{
                .kind = .warn,
                .after_ns = armDelayNs(earliest.next_update - CRL_WARNING_SECS - now_wall),
            },
        };
    }

    /// A timer fired for `generation`. Compares the wall clock against the
    /// schedule boundary, re-arms when early and returns warning/expiry once.
    pub fn onTimer(self: *CrlSchedule, generation: u32, now_wall: i64) CrlAction {
        if (!self.active or generation != self.generation or self.expired) return .{};
        const next = self.earliest_next_update;
        if (now_wall >= next) {
            self.expired = true;
            return .{ .expired = true };
        }
        if (!self.warned) {
            const warn_at = next - CRL_WARNING_SECS;
            if (now_wall < warn_at) {
                return .{
                    .arm = .{
                        .kind = .warn,
                        .after_ns = armDelayNs(warn_at - now_wall),
                    },
                };
            }
            self.warned = true;
            return .{
                .warning = true,
                .arm = .{
                    .kind = .expire,
                    .after_ns = armDelayNs(next - now_wall),
                },
            };
        }
        return .{
            .arm = .{
                .kind = .expire,
                .after_ns = armDelayNs(next - now_wall),
            },
        };
    }

    pub fn eventInfo(self: *const CrlSchedule, now_wall: i64) CrlEvent {
        return .{
            .issuer = self.issuer_buf[0..self.issuer_len],
            .next_update_text = self.next_update_text[0..],
            .next_update = self.earliest_next_update,
            .remaining_secs = self.earliest_next_update - now_wall,
        };
    }
};

/// Convert a positive remaining interval in seconds to a born timer arm,
/// clamped to born's maximum single arm. A later firing re-arms any remain.
pub fn armDelayNs(remaining_secs: i64) u64 {
    if (remaining_secs <= 0) return 1;
    const secs: u128 = @intCast(remaining_secs);
    const ns: u128 = secs * std.time.ns_per_s;
    if (ns > born.timer_after_ns_max) return born.timer_after_ns_max;
    return @intCast(ns);
}

fn formatRemaining(buf: []u8, remaining_secs: i64) []const u8 {
    if (remaining_secs <= 0) return "expired";
    const secs: u64 = @intCast(remaining_secs);
    const days = secs / 86400;
    const hours = (secs % 86400) / 3600;
    const mins = (secs % 3600) / 60;
    const rem = secs % 60;
    if (days > 0) {
        return std.fmt.bufPrint(buf, "{d}d {d}h {d}m {d}s", .{ days, hours, mins, rem }) catch "?";
    }
    if (hours > 0) {
        return std.fmt.bufPrint(buf, "{d}h {d}m {d}s", .{ hours, mins, rem }) catch "?";
    }
    if (mins > 0) return std.fmt.bufPrint(buf, "{d}m {d}s", .{ mins, rem }) catch "?";
    return std.fmt.bufPrint(buf, "{d}s", .{rem}) catch "?";
}

/// Reload runtime: shared TLS configurations, the reload thread, its born
/// port and the current CRL schedule.
pub const Runtime = struct {
    alloc: std.mem.Allocator,
    configs: tls.SharedConfig,
    source: Source,
    ep: born.EvPort,
    ep_live: bool = true,
    thread: ?std.Thread = null,
    started: bool = false,
    reload_requested: std.atomic.Value(bool) = .init(false),
    stopping: std.atomic.Value(bool) = .init(false),
    failed_flag: std.atomic.Value(bool) = .init(false),
    reload_requests: std.atomic.Value(u64) = .init(0),
    reload_attempts: std.atomic.Value(u64) = .init(0),
    reload_successes: std.atomic.Value(u64) = .init(0),
    reload_failures: std.atomic.Value(u64) = .init(0),
    failure_ep: ?*born.EvPort = null,
    schedule: CrlSchedule = .{},
    /// Test seams: fail the reload thread's wait, or hold a reload inside
    /// reloadOnce until released.
    fail_wait_for_test: bool = false,
    hold_reload_for_test: std.atomic.Value(bool) = .init(false),
    reload_entered_for_test: std.atomic.Value(bool) = .init(false),

    /// Take ownership of `initial`: on success the runtime frees it when the
    /// configuration is replaced or the runtime is deinitialized; on error
    /// this function frees it before returning.
    pub fn initOwned(alloc: std.mem.Allocator, initial: tls.TlsConfig) InitError!Runtime {
        var owned = initial;
        var consumed = false;
        errdefer if (!consumed) owned.deinit();
        const source_view = owned.reloadSource();
        var source = Source.clone(alloc, &source_view) catch return error.OutOfMemory;
        errdefer source.deinit(alloc);
        var configs = tls.SharedConfig.initOwned(alloc, owned) catch return error.OutOfMemory;
        consumed = true;
        errdefer configs.deinit();
        const ep = born.EvPort.init(alloc) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.SystemResources => return error.SystemResources,
        };
        return .{ .alloc = alloc, .configs = configs, .source = source, .ep = ep };
    }

    /// Wrap a caller-owned configuration. The configuration must outlive the
    /// runtime; the runtime starts a reload thread from the configuration's
    /// startup paths like the owned form.
    pub fn initBorrowed(alloc: std.mem.Allocator, config: *tls.TlsConfig) InitError!Runtime {
        const source_view = config.reloadSource();
        var source = Source.clone(alloc, &source_view) catch return error.OutOfMemory;
        errdefer source.deinit(alloc);
        var configs = tls.SharedConfig.initBorrowed(alloc, config) catch return error.OutOfMemory;
        errdefer configs.deinit();
        const ep = born.EvPort.init(alloc) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.SystemResources => return error.SystemResources,
        };
        return .{ .alloc = alloc, .configs = configs, .source = source, .ep = ep };
    }

    pub fn deinit(self: *Runtime) void {
        self.stop();
        self.configs.deinit();
        self.source.deinit(self.alloc);
    }

    /// Log the initial CRLs, install their schedule and start the reload
    /// thread. `failure_ep` is woken if the reload thread fails.
    pub fn start(self: *Runtime, failure_ep: ?*born.EvPort) std.Thread.SpawnError!void {
        std.debug.assert(!self.started);
        self.failure_ep = failure_ep;
        const current = self.configs.acquire();
        self.installConfig(current, std.time.timestamp());
        self.configs.release(current);
        self.thread = try std.Thread.spawn(.{}, runThread, .{self});
        self.started = true;
    }

    /// Ask the reload thread for another complete reload. Safe from the
    /// daemon thread; multiple requests coalesce into at least one reload.
    pub fn requestReload(self: *Runtime) void {
        if (self.stopping.load(.acquire)) return;
        _ = self.reload_requests.fetchAdd(1, .monotonic);
        self.reload_requested.store(true, .release);
        if (self.ep_live) self.ep.wake();
    }

    /// Ask the reload thread to stop without joining or closing its port.
    pub fn requestStop(self: *Runtime) void {
        self.stopping.store(true, .release);
        if (self.ep_live) self.ep.wake();
    }

    /// Stop and join the reload thread and close its event port. Idempotent.
    pub fn stop(self: *Runtime) void {
        self.requestStop();
        if (self.thread) |thread| {
            thread.join();
            self.thread = null;
        }
        if (self.ep_live) {
            self.ep.deinit();
            self.ep_live = false;
        }
        self.started = false;
    }

    pub fn failed(self: *const Runtime) bool {
        return self.failed_flag.load(.acquire);
    }

    pub fn reloadRequests(self: *const Runtime) u64 {
        return self.reload_requests.load(.monotonic);
    }

    pub fn reloadAttempts(self: *const Runtime) u64 {
        return self.reload_attempts.load(.monotonic);
    }

    pub fn reloadSuccesses(self: *const Runtime) u64 {
        return self.reload_successes.load(.monotonic);
    }

    pub fn reloadFailures(self: *const Runtime) u64 {
        return self.reload_failures.load(.monotonic);
    }

    fn waitForReloadHold(self: *Runtime) void {
        if (!builtin.is_test) return;
        if (!self.hold_reload_for_test.load(.acquire)) return;
        self.reload_entered_for_test.store(true, .release);
        while (self.hold_reload_for_test.load(.acquire) and
            !self.stopping.load(.acquire))
        {
            std.Thread.yield() catch |err| switch (err) {
                error.SystemCannotYield => {},
            };
        }
    }

    fn runThread(self: *Runtime) void {
        self.run() catch |err| {
            if (self.stopping.load(.acquire)) return;
            failure_log("TLS reload thread failed: {s}; shutting down", .{@errorName(err)});
            self.failed_flag.store(true, .release);
            if (self.failure_ep) |ep| ep.wake();
        };
    }

    fn run(self: *Runtime) !void {
        var events: [16]born.Event = undefined;
        while (true) {
            if (self.stopping.load(.acquire)) return;
            if (self.reload_requested.swap(false, .acq_rel)) {
                self.reloadOnce();
                continue;
            }
            if (builtin.is_test and self.fail_wait_for_test) return error.TestWaitFailed;
            const n = try self.ep.wait(&events, null);
            for (events[0..n]) |ev| {
                if (self.stopping.load(.acquire)) return;
                if (ev.wake) continue;
                const raw = if (ev.udata) |ptr| @intFromPtr(ptr) else 0;
                if (timerEventGeneration(raw)) |generation| {
                    self.onTimerEvent(ev, generation);
                    continue;
                }
                if (ev.err) return error.EventError;
            }
        }
    }

    fn reloadOnce(self: *Runtime) void {
        if (self.stopping.load(.acquire)) return;
        _ = self.reload_attempts.fetchAdd(1, .monotonic);
        self.waitForReloadHold();
        if (self.stopping.load(.acquire)) return;
        const source_view = self.source.reloadSource();
        const opts = source_view.initOptions();
        var new_config = tls.TlsConfig.init(self.alloc, opts) catch |err| {
            self.logReloadFailure(err);
            _ = self.reload_failures.fetchAdd(1, .monotonic);
            return;
        };
        if (self.stopping.load(.acquire)) {
            new_config.deinit();
            return;
        }
        const current = self.configs.replace(new_config) catch {
            new_config.deinit();
            self.logReloadFailure(error.OutOfMemory);
            _ = self.reload_failures.fetchAdd(1, .monotonic);
            return;
        };
        log.info("TLS configuration reloaded: cert={s} key={s} client_ca={s} crl={s}", .{
            self.source.cert_file,
            self.source.cert_key,
            self.source.ca_bundle,
            self.source.crl_file orelse "(none)",
        });
        self.installConfig(current, std.time.timestamp());
        _ = self.reload_successes.fetchAdd(1, .monotonic);
    }

    fn logReloadFailure(self: *Runtime, err: tls.ConfigError) void {
        const source_view = self.source.reloadSource();
        const msg = tls.configErrorMessage(self.alloc, &source_view, err) catch {
            failure_log("TLS reload failed: {s}; keeping current TLS configuration", .{
                @errorName(err),
            });
            return;
        };
        defer self.alloc.free(msg);
        failure_log("TLS reload failed: {s}; keeping current TLS configuration", .{msg});
    }

    fn installConfig(self: *Runtime, config: *const tls.TlsConfig, now_wall: i64) void {
        installSchedule(
            &self.ep,
            &self.schedule,
            config.crls,
            config.crl_file orelse "(none)",
            now_wall,
        );
    }

    fn onTimerEvent(self: *Runtime, ev: born.Event, generation: u32) void {
        if (generation != self.schedule.generation) return;
        if (ev.err) {
            failure_log("TLS CRL timer rejected: errno {d}; continuing without the expiry timer", .{
                ev.err_no,
            });
            return;
        }
        if (!ev.timer) return;
        const now_wall = std.time.timestamp();
        const action = self.schedule.onTimer(generation, now_wall);
        applyAction(&self.ep, &self.schedule, action, now_wall);
    }
};

/// Log each CRL, replace the previous CRL timer and arm the new schedule.
fn installSchedule(
    ep: *born.EvPort,
    schedule: *CrlSchedule,
    crls: []const tls.CrlInfo,
    path: []const u8,
    now_wall: i64,
) void {
    ep.cancelTimer(CRL_TIMER_ID);
    for (crls) |*info| {
        var remaining_buf: [64]u8 = undefined;
        const remaining = formatRemaining(&remaining_buf, info.next_update - now_wall);
        log.info("TLS CRL {s}: issuer={s} nextUpdate={s} remaining={s}", .{
            path,
            info.issuerSlice(),
            info.nextUpdateText(),
            remaining,
        });
    }
    const action = schedule.install(crls, now_wall);
    applyAction(ep, schedule, action, now_wall);
}

fn applyAction(
    ep: *born.EvPort,
    schedule: *CrlSchedule,
    action: CrlAction,
    now_wall: i64,
) void {
    const event = schedule.eventInfo(now_wall);
    if (action.expired) {
        failure_log("TLS CRL expired: issuer={s} nextUpdate={s}", .{
            event.issuer,
            event.next_update_text,
        });
    } else if (action.warning) {
        var remaining_buf: [64]u8 = undefined;
        const remaining = formatRemaining(&remaining_buf, event.remaining_secs);
        log.warn("TLS CRL expiry warning: issuer={s} nextUpdate={s} remaining={s}", .{
            event.issuer,
            event.next_update_text,
            remaining,
        });
    }
    if (action.arm) |arm| armCrlTimer(ep, schedule.generation, arm.after_ns);
}

fn armCrlTimer(ep: *born.EvPort, generation: u32, after_ns: u64) void {
    ep.addTimer(
        CRL_TIMER_ID,
        timerUdata(generation),
        after_ns,
        .once,
    ) catch |err| {
        failure_log("TLS CRL timer arm failed: {s}; continuing without the expiry timer", .{
            @errorName(err),
        });
    };
}

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;
const day_secs: i64 = 24 * 60 * 60;

fn makeCrlInfo(
    issuer: []u8,
    next_update: i64,
    text: *const [20]u8,
) tls.CrlInfo {
    return .{
        .issuer = issuer,
        .next_update = next_update,
        .next_update_text = text.*,
    };
}

test "CRL schedule warns at seven days and expires at nextUpdate" {
    var issuer = "CN=acme client CA".*;
    const text = "2099-12-31T23:59:59Z".*;
    const next: i64 = 1_000_000;
    const info = makeCrlInfo(issuer[0..], next, &text);
    const crls = [_]tls.CrlInfo{info};

    var schedule = CrlSchedule{};
    const installed = schedule.install(&crls, next - 10 * day_secs);
    try testing.expect(!installed.warning);
    try testing.expect(!installed.expired);
    try testing.expect(installed.arm != null);
    try testing.expectEqual(CrlTimerKind.warn, installed.arm.?.kind);
    try testing.expectEqual(
        @as(u64, @intCast(3 * day_secs)) * std.time.ns_per_s,
        installed.arm.?.after_ns,
    );
    const generation = schedule.generation;
    const event = schedule.eventInfo(next - 10 * day_secs);
    try testing.expectEqualStrings("CN=acme client CA", event.issuer);
    try testing.expectEqualStrings("2099-12-31T23:59:59Z", event.next_update_text);
    try testing.expectEqual(next, event.next_update);
    try testing.expectEqual(@as(i64, 10 * day_secs), event.remaining_secs);

    const early = schedule.onTimer(generation, next - 8 * day_secs);
    try testing.expect(!early.warning and !early.expired);
    try testing.expectEqual(CrlTimerKind.warn, early.arm.?.kind);
    try testing.expectEqual(
        @as(u64, @intCast(day_secs)) * std.time.ns_per_s,
        early.arm.?.after_ns,
    );

    const warned = schedule.onTimer(generation, next - 7 * day_secs);
    try testing.expect(warned.warning and !warned.expired);
    try testing.expectEqual(CrlTimerKind.expire, warned.arm.?.kind);
    try testing.expectEqual(
        @as(u64, @intCast(7 * day_secs)) * std.time.ns_per_s,
        warned.arm.?.after_ns,
    );

    const expiry_early = schedule.onTimer(generation, next - 2 * day_secs);
    try testing.expect(!expiry_early.warning and !expiry_early.expired);
    try testing.expectEqual(CrlTimerKind.expire, expiry_early.arm.?.kind);
    try testing.expectEqual(
        @as(u64, @intCast(2 * day_secs)) * std.time.ns_per_s,
        expiry_early.arm.?.after_ns,
    );

    const expired = schedule.onTimer(generation, next);
    try testing.expect(!expired.warning and expired.expired);
    try testing.expect(expired.arm == null);
    const later = schedule.onTimer(generation, next + day_secs);
    try testing.expect(!later.warning and !later.expired and later.arm == null);
    var remaining_buf: [64]u8 = undefined;
    try testing.expectEqualStrings("expired", formatRemaining(&remaining_buf, -1));
}

test "CRL schedule warns immediately within seven days" {
    var issuer = "CN=acme client CA".*;
    const text = "2099-12-31T23:59:59Z".*;
    const next: i64 = 2_000_000;
    const info = makeCrlInfo(issuer[0..], next, &text);
    const crls = [_]tls.CrlInfo{info};

    var schedule = CrlSchedule{};
    const boundary = schedule.install(&crls, next - 7 * day_secs);
    try testing.expect(boundary.warning and !boundary.expired);
    try testing.expectEqual(CrlTimerKind.expire, boundary.arm.?.kind);
    try testing.expectEqual(
        @as(u64, @intCast(7 * day_secs)) * std.time.ns_per_s,
        boundary.arm.?.after_ns,
    );

    const before = schedule.install(&crls, next - 7 * day_secs - 1);
    try testing.expect(!before.warning and !before.expired);
    try testing.expectEqual(CrlTimerKind.warn, before.arm.?.kind);
    try testing.expectEqual(@as(u64, std.time.ns_per_s), before.arm.?.after_ns);

    const immediate = schedule.install(&crls, next - 3 * day_secs);
    try testing.expect(immediate.warning and !immediate.expired);
    try testing.expectEqual(CrlTimerKind.expire, immediate.arm.?.kind);
    try testing.expectEqual(
        @as(u64, @intCast(3 * day_secs)) * std.time.ns_per_s,
        immediate.arm.?.after_ns,
    );

    const already = schedule.install(&crls, next);
    try testing.expect(!already.warning and already.expired);
    try testing.expect(already.arm == null);
}

test "CRL schedule picks the earliest nextUpdate and reload replaces it" {
    var issuer_late = "CN=late".*;
    var issuer_early = "CN=early".*;
    const text_late = "2099-12-31T23:59:59Z".*;
    const text_early = "2098-01-01T00:00:00Z".*;
    const now: i64 = 1_000_000;
    const next_early: i64 = now + 10 * day_secs;
    const next_late: i64 = now + 20 * day_secs;
    const first = [_]tls.CrlInfo{
        makeCrlInfo(issuer_late[0..], next_late, &text_late),
        makeCrlInfo(issuer_early[0..], next_early, &text_early),
    };

    var schedule = CrlSchedule{};
    const installed = schedule.install(&first, now);
    const first_generation = schedule.generation;
    try testing.expectEqualStrings("CN=early", schedule.eventInfo(now).issuer);
    try testing.expectEqual(@as(i64, 10 * day_secs), schedule.eventInfo(now).remaining_secs);
    try testing.expectEqual(CrlTimerKind.warn, installed.arm.?.kind);

    var issuer_new = "CN=new".*;
    const text_new = "2099-01-01T00:00:00Z".*;
    const newer = [_]tls.CrlInfo{
        makeCrlInfo(issuer_new[0..], next_late, &text_new),
    };
    const replaced = schedule.install(&newer, now);
    try testing.expect(schedule.generation != first_generation);
    try testing.expectEqualStrings("CN=new", schedule.eventInfo(now).issuer);
    try testing.expect(replaced.arm != null);
    const stale = schedule.onTimer(first_generation, next_early);
    try testing.expect(!stale.warning and !stale.expired and stale.arm == null);

    const empty = [_]tls.CrlInfo{};
    const cleared = schedule.install(&empty, now);
    try testing.expect(cleared.arm == null and !cleared.warning and !cleared.expired);
    try testing.expect(!schedule.active);
    const ignored = schedule.onTimer(schedule.generation -% 1, now);
    try testing.expect(ignored.arm == null);
}

test "reload replaces and cancels the born CRL timer without sleeps" {
    var ep = try born.EvPort.init(testing.allocator);
    defer ep.deinit();
    var schedule = CrlSchedule{};
    var issuer_one = "CN=one".*;
    var issuer_two = "CN=two".*;
    const text_one = "2099-12-31T23:59:59Z".*;
    const text_two = "2099-12-31T23:59:59Z".*;
    const now: i64 = 1_000_000;
    const crls_one = [_]tls.CrlInfo{
        makeCrlInfo(issuer_one[0..], now + 10 * day_secs, &text_one),
    };
    installSchedule(&ep, &schedule, &crls_one, "one.crl", now);
    const first_generation = schedule.generation;
    try testing.expectEqual(@as(usize, 1), ep.timers.live.count());
    const first_udata = ep.timers.live.get(CRL_TIMER_ID).?.udata;
    try testing.expectEqual(first_generation, timerEventGeneration(@intFromPtr(first_udata.?)));

    const crls_two = [_]tls.CrlInfo{
        makeCrlInfo(issuer_two[0..], now + 20 * day_secs, &text_two),
    };
    installSchedule(&ep, &schedule, &crls_two, "two.crl", now);
    try testing.expect(schedule.generation != first_generation);
    try testing.expectEqual(@as(usize, 1), ep.timers.live.count());
    const second_udata = ep.timers.live.get(CRL_TIMER_ID).?.udata;
    try testing.expectEqual(schedule.generation, timerEventGeneration(@intFromPtr(second_udata.?)));

    const empty = [_]tls.CrlInfo{};
    installSchedule(&ep, &schedule, &empty, "(none)", now);
    try testing.expectEqual(@as(usize, 0), ep.timers.live.count());
    try testing.expect(!schedule.active);
}

test "CRL timer generation wraps inside the udata mask and skips zero" {
    var issuer = "CN=acme client CA".*;
    const text = "2099-12-31T23:59:59Z".*;
    const now: i64 = 1_000_000;
    const next_late = now + 20 * day_secs;
    const crls = [_]tls.CrlInfo{
        makeCrlInfo(issuer[0..], next_late, &text),
    };

    var schedule = CrlSchedule{ .generation = TIMER_GENERATION_MASK_U32 - 1 };
    const at_mask = schedule.install(&crls, now);
    try testing.expectEqual(TIMER_GENERATION_MASK_U32, schedule.generation);
    try testing.expect(at_mask.arm != null);
    const udata = timerUdata(schedule.generation).?;
    try testing.expectEqual(schedule.generation, timerEventGeneration(@intFromPtr(udata)).?);
    const warned = schedule.onTimer(schedule.generation, next_late - 7 * day_secs);
    try testing.expect(warned.warning);

    const wrapped = schedule.install(&crls, now);
    try testing.expectEqual(@as(u32, 1), schedule.generation);
    try testing.expect(wrapped.arm != null);
    const wrapped_udata = timerUdata(schedule.generation).?;
    try testing.expectEqual(
        @as(u32, 1),
        timerEventGeneration(@intFromPtr(wrapped_udata)).?,
    );
    const stale = schedule.onTimer(TIMER_GENERATION_MASK_U32, next_late - 7 * day_secs);
    try testing.expect(!stale.warning and !stale.expired and stale.arm == null);
    const fresh = schedule.onTimer(schedule.generation, next_late - 7 * day_secs);
    try testing.expect(fresh.warning);
}

test "CRL schedule clamps multi-year arms and re-arms early" {
    try testing.expectEqual(@as(u64, 1), armDelayNs(0));
    try testing.expectEqual(@as(u64, 1), armDelayNs(-5));
    const fifty_years: i64 = 50 * 365 * day_secs;
    try testing.expectEqual(
        @as(u64, @intCast(fifty_years)) * std.time.ns_per_s,
        armDelayNs(fifty_years),
    );
    const thousand_years: i64 = 1000 * 365 * day_secs;
    try testing.expectEqual(born.timer_after_ns_max, armDelayNs(thousand_years));

    var issuer = "CN=long lived CA".*;
    const text = "9999-12-31T23:59:59Z".*;
    const next: i64 = 10_000_000_000;
    const info = makeCrlInfo(issuer[0..], next, &text);
    const crls = [_]tls.CrlInfo{info};
    var schedule = CrlSchedule{};
    const installed = schedule.install(&crls, 0);
    try testing.expect(!installed.warning and !installed.expired);
    try testing.expectEqual(born.timer_after_ns_max, installed.arm.?.after_ns);
    const generation = schedule.generation;
    const early = schedule.onTimer(generation, 5_000_000_000);
    try testing.expect(!early.warning and !early.expired);
    try testing.expect(early.arm != null);
    try testing.expect(early.arm.?.after_ns <= born.timer_after_ns_max);
    try testing.expect(early.arm.?.after_ns > 0);
}
