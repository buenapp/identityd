//! Pure retention rules shared by the writer and read path: guard clock,
//! eligibility, bounded removed-range history, filter due timing and disk
//! space thresholds. Also holds the writer-published disk snapshot read by
//! workers without filesystem calls.

const std = @import("std");
const audit_store = @import("audit_store");
const protocol = @import("protocol");
const config = @import("config");

pub const GUARD_PERSIST_INTERVAL_NS: u64 = 60 * std.time.ns_per_s;
pub const IDLE_CHECK_INTERVAL_NS: u64 = 60 * std.time.ns_per_s;
pub const BUSY_CHECK_INTERVAL_NS: u64 = 1 * std.time.ns_per_s;

pub const CLEANUP_TXNS_PER_PASS_MAX: u16 = 16;
pub const CLEANUP_RECORDS_PER_TXN_MAX: usize = 256;
pub const CLEANUP_BYTES_PER_TXN_MAX: u64 = 64 * 1024;
/// Logical records examined (removed or skipped) in one cleanup step before
/// returning to the writer loop. Steps within a pass continue immediately on
/// the next loop turn; a pass that exhausts its examine budget resumes after
/// the 1 s busy timer. Idle checks start a fresh sweep at the oldest present
/// record (cursor 0) and wrap the cursor to 0 when a sweep ends.
pub const CLEANUP_EXAMINED_PER_STEP_MAX: u64 = 1024;
pub const CLEANUP_EXAMINED_PER_PASS_MAX: u64 = 65_536;
/// Upper bound on record guard time regression across an unclean restart:
/// stored prune guard can lag pre-crash in-memory guard by at most one guard
/// persist interval (60 s) of monotonic elapsed at the 24x catch-up cap.
pub const MAX_UNCLEAN_GUARD_LAG_SEC: u64 = 24 * 60;
/// Filter rebuild interval in guard seconds (24 guard hours).
pub const FILTER_REBUILD_INTERVAL_SEC: u64 = 24 * 3600;
/// Closed-block states inspected per pass for dirty rebuild due work.
pub const FILTER_DIRTY_CHECK_MAX_PER_PASS: usize = 256;
/// Maximum audit records decoded in one maintenance rebuild step (cleanup
/// block scan, open-block accumulator rebuild or expunge planner scan).
pub const FILTER_REBUILD_STEP_MAX: u64 = 1024;

/// Expunge schedule bounds per writer step and write-transaction rate limit.
pub const EXPUNGE_EXAMINED_STEP_MAX: u64 = 1024;
pub const EXPUNGE_FILTERS_STEP_MAX: u64 = 16;
pub const EXPUNGE_REWRITE_RECORDS_STEP_MAX: usize = 256;
pub const EXPUNGE_REWRITE_BYTES_STEP_MAX: u64 = 64 * 1024;
pub const EXPUNGE_TXNS_PER_SEC_MAX: u32 = 16;
pub const EXPUNGE_RETRY_INTERVAL_NS: u64 = 1 * std.time.ns_per_s;
pub const EXPUNGE_BLOCKED_RETRY_INTERVAL_NS: u64 = 60 * std.time.ns_per_s;

pub const DISK_CHECK_INTERVAL_NS: u64 = 60 * std.time.ns_per_s;
pub const WARNING_MIN_THRESHOLD_BYTES: u64 = 1024 * 1024 * 1024;
pub const WARNING_REPEAT_INTERVAL_NS: u64 = 3600 * std.time.ns_per_s;
pub const WALL_GUARD_GAP_LOG_SEC: u64 = 300;

comptime {
    std.debug.assert(CLEANUP_TXNS_PER_PASS_MAX * CLEANUP_RECORDS_PER_TXN_MAX == 4096);
    std.debug.assert(CLEANUP_EXAMINED_PER_STEP_MAX >= CLEANUP_RECORDS_PER_TXN_MAX);
    std.debug.assert(CLEANUP_EXAMINED_PER_PASS_MAX >= CLEANUP_EXAMINED_PER_STEP_MAX);
    std.debug.assert(CLEANUP_EXAMINED_PER_PASS_MAX % CLEANUP_EXAMINED_PER_STEP_MAX == 0);
    std.debug.assert(MAX_UNCLEAN_GUARD_LAG_SEC == 24 * 60);
    std.debug.assert(FILTER_DIRTY_CHECK_MAX_PER_PASS > 0);
    std.debug.assert(FILTER_REBUILD_STEP_MAX == 1024);
    std.debug.assert(FILTER_REBUILD_STEP_MAX == EXPUNGE_EXAMINED_STEP_MAX);
    std.debug.assert(FILTER_REBUILD_STEP_MAX <= CLEANUP_EXAMINED_PER_STEP_MAX);
}

pub const Time = struct { sec: u64, nsec: u32 = 0 };

pub fn toProtocolRetention(days: ?u64) protocol.AuditRetention {
    if (days) |d| return .{ .days = d };
    return .forever;
}

const NS: u128 = std.time.ns_per_s;

/// Advance guard by 1..24 times monotonic elapsed time: 1x elapsed plus up to
/// 23x catch-up per second only while guard < wall. Never moves backward and
/// backward wall steps neither lower nor accelerate it.
pub fn advanceGuard(
    guard: Time,
    last_mono_ns: u64,
    now_mono_ns: u64,
    wall: Time,
) struct { guard: Time, mono_ns: u64 } {
    const elapsed: u128 = if (now_mono_ns > last_mono_ns) now_mono_ns - last_mono_ns else 0;
    const ns_per_s: u128 = NS;
    const base = @as(u128, guard.sec) * ns_per_s + @as(u128, guard.nsec) + elapsed;
    const wall_ns = @as(u128, wall.sec) * ns_per_s + @as(u128, wall.nsec);
    var total = base;
    if (wall_ns > base) {
        total = base + @min(elapsed * 23, wall_ns - base);
    }
    const sec = total / ns_per_s;
    return .{
        .guard = .{
            .sec = @intCast(@min(sec, std.math.maxInt(u64))),
            .nsec = @intCast(total % ns_per_s),
        },
        .mono_ns = if (now_mono_ns > last_mono_ns) now_mono_ns else last_mono_ns,
    };
}

pub fn wallGuardGapOverLimit(wall: Time, guard: Time) bool {
    const ns: u128 = NS;
    const w = @as(u128, wall.sec) * ns + @as(u128, wall.nsec);
    const g = @as(u128, guard.sec) * ns + @as(u128, guard.nsec);
    const gap = if (w > g) w - g else g - w;
    return gap > @as(u128, WALL_GUARD_GAP_LOG_SEC) * ns;
}

/// True when a record's guard timestamp is still inside retention relative to
/// current guard (`record.guard + retention > guard`). Because record guard
/// timestamps do not decrease in sequence order except for a bounded step after
/// an unclean stop, the first such record ends a sweep: later records are young
/// too (with at most the unclean step delay, never early removal).
pub fn recordGuardInsideRetention(
    rguard_sec: u64,
    rguard_nsec: u32,
    guard_sec: u64,
    guard_nsec: u32,
    retention_days: ?u64,
) bool {
    const days = retention_days orelse return true;
    const ns: u128 = NS;
    const ret_ns = @as(u128, days) * 86_400 * ns;
    const g = @as(u128, guard_sec) * ns + @as(u128, guard_nsec);
    const rg = @as(u128, rguard_sec) * ns + @as(u128, rguard_nsec);
    return rg + ret_ns > g;
}

/// Record eligible only when both record wall and record guard plus retention
/// are at or before guard time. `retention_days == null` is `forever`.
pub fn recordEligible(
    wall_sec: u64,
    wall_nsec: u32,
    rguard_sec: u64,
    rguard_nsec: u32,
    guard_sec: u64,
    guard_nsec: u32,
    retention_days: ?u64,
) bool {
    const days = retention_days orelse return false;
    const ns: u128 = NS;
    const ret_ns = @as(u128, days) * 86_400 * ns;
    const g = @as(u128, guard_sec) * ns + @as(u128, guard_nsec);
    const w = @as(u128, wall_sec) * ns + @as(u128, wall_nsec);
    const rg = @as(u128, rguard_sec) * ns + @as(u128, rguard_nsec);
    return (w + ret_ns <= g) and (rg + ret_ns <= g);
}

pub fn filterRebuildDue(
    bs: *const audit_store.BlockState,
    guard_sec: u64,
    guard_nsec: u32,
) bool {
    const ns: u128 = NS;
    const last = @as(u128, bs.last_rebuild_sec) * ns + @as(u128, bs.last_rebuild_nsec);
    const g = @as(u128, guard_sec) * ns + @as(u128, guard_nsec);
    return last + @as(u128, FILTER_REBUILD_INTERVAL_SEC) * ns <= g;
}

/// Insert a removed `[first_seq, last_seq]` range, merging adjacent or
/// overlapping ranges so entries stay sorted, disjoint and non-adjacent.
/// Overflow past 64 entries evicts the lowest sequence ranges and increments
/// `ranges_evicted`; callers update cumulative counts separately.
pub fn addRemovedRange(
    prune: *audit_store.PruneState,
    first_seq: u64,
    last_seq: u64,
) void {
    std.debug.assert(first_seq >= 1 and last_seq >= first_seq);
    const max = audit_store.MAX_REMOVED_RANGES;
    var tmp: [max + 1]audit_store.RemovedRange = undefined;
    const n: usize = prune.ranges_len;
    std.debug.assert(n <= max);
    for (prune.ranges[0..n], 0..) |r, i| tmp[i] = r;
    tmp[n] = .{ .first_seq = first_seq, .last_seq = last_seq };

    var pos: usize = n;
    while (pos > 0 and tmp[pos - 1].first_seq > tmp[pos].first_seq) : (pos -= 1) {
        std.mem.swap(audit_store.RemovedRange, &tmp[pos - 1], &tmp[pos]);
    }

    var merged: [max + 1]audit_store.RemovedRange = undefined;
    var m: usize = 0;
    for (tmp[0 .. n + 1]) |r| {
        if (m == 0) {
            merged[0] = r;
            m = 1;
            continue;
        }
        const prev_last = merged[m - 1].last_seq;
        const touches = r.first_seq <= prev_last or
            (prev_last != std.math.maxInt(u64) and r.first_seq == prev_last + 1);
        if (touches) {
            if (r.last_seq > merged[m - 1].last_seq) merged[m - 1].last_seq = r.last_seq;
        } else {
            merged[m] = r;
            m += 1;
        }
    }

    const evict: usize = if (m > max) m - max else 0;
    const keep = m - evict;
    prune.ranges_evicted +|= @intCast(evict);
    for (0..keep) |i| prune.ranges[i] = merged[evict + i];
    prune.ranges_len = @intCast(keep);
}

pub fn seqInListedRange(prune: *const audit_store.PruneState, seq: u64) bool {
    for (prune.ranges[0..prune.ranges_len]) |r| {
        if (seq < r.first_seq) return false;
        if (seq <= r.last_seq) return true;
    }
    return false;
}

/// Warning threshold max(1 GiB, 10% of data.mdb file size).
pub fn warningThreshold(file_size_bytes: u64) u64 {
    const pct = (@as(u128, file_size_bytes) * 10) / 100;
    const threshold = @max(@as(u128, WARNING_MIN_THRESHOLD_BYTES), pct);
    return @intCast(@min(threshold, std.math.maxInt(u64)));
}

pub fn percentOf(part: u64, total: u64) u64 {
    if (total == 0) return 0;
    return @intCast((@as(u128, part) * 100) / @as(u128, total));
}

/// FreeBSD statvfs leaves a negative signed f_bavail/f_bfree wrapped in its
/// unsigned field once reserved blocks are exhausted. Clamp negative counts
/// to zero so bytes and percentages never wrap to 2^64.
pub fn nonNegativeStatBlocks(blocks_u: u64) u64 {
    const signed: i64 = @bitCast(blocks_u);
    return if (signed > 0) @intCast(signed) else 0;
}

pub const WarnDecision = struct {
    below: bool,
    log_now: bool,
    last_log_mono_ns: u64,
};

/// Log when free space crosses below threshold and at most hourly after;
/// reset crossing state once free space reaches or exceeds threshold.
pub fn decideDiskWarning(
    prev_below: bool,
    last_log_mono_ns: u64,
    now_mono_ns: u64,
    below: bool,
) WarnDecision {
    if (!below) {
        return .{ .below = false, .log_now = false, .last_log_mono_ns = last_log_mono_ns };
    }
    if (!prev_below) {
        return .{ .below = true, .log_now = true, .last_log_mono_ns = now_mono_ns };
    }
    if (now_mono_ns > last_log_mono_ns and
        now_mono_ns - last_log_mono_ns >= WARNING_REPEAT_INTERVAL_NS)
    {
        return .{ .below = true, .log_now = true, .last_log_mono_ns = now_mono_ns };
    }
    return .{ .below = true, .log_now = false, .last_log_mono_ns = last_log_mono_ns };
}

/// Writer-published disk values. Individual atomic fields are read once per
/// status request; `present` is released after the first complete write and
/// workers never call the filesystem.
pub const PublishedDiskStats = struct {
    present: std.atomic.Value(u8) = .init(0),
    file_size_bytes: std.atomic.Value(u64) = .init(0),
    fs_total_bytes: std.atomic.Value(u64) = .init(0),
    fs_free_bytes: std.atomic.Value(u64) = .init(0),
    fs_available_bytes: std.atomic.Value(u64) = .init(0),
    warning_threshold_bytes: std.atomic.Value(u64) = .init(0),
    warning_below: std.atomic.Value(u8) = .init(0),

    pub fn store(
        self: *PublishedDiskStats,
        file_size_bytes: u64,
        fs_total_bytes: u64,
        fs_free_bytes: u64,
        fs_available_bytes: u64,
        threshold_bytes: u64,
        below: bool,
    ) void {
        self.file_size_bytes.store(file_size_bytes, .monotonic);
        self.fs_total_bytes.store(fs_total_bytes, .monotonic);
        self.fs_free_bytes.store(fs_free_bytes, .monotonic);
        self.fs_available_bytes.store(fs_available_bytes, .monotonic);
        self.warning_threshold_bytes.store(threshold_bytes, .monotonic);
        self.warning_below.store(@intFromBool(below), .monotonic);
        self.present.store(1, .release);
    }

    pub const Snapshot = struct {
        valid: bool = false,
        file_size_bytes: u64 = 0,
        fs_total_bytes: u64 = 0,
        fs_free_bytes: u64 = 0,
        fs_available_bytes: u64 = 0,
        warning_threshold_bytes: u64 = 0,
        warning_below: bool = false,
    };

    pub fn load(self: *const PublishedDiskStats) Snapshot {
        if (self.present.load(.acquire) == 0) return .{};
        return .{
            .valid = true,
            .file_size_bytes = self.file_size_bytes.load(.monotonic),
            .fs_total_bytes = self.fs_total_bytes.load(.monotonic),
            .fs_free_bytes = self.fs_free_bytes.load(.monotonic),
            .fs_available_bytes = self.fs_available_bytes.load(.monotonic),
            .warning_threshold_bytes = self.warning_threshold_bytes.load(.monotonic),
            .warning_below = self.warning_below.load(.monotonic) != 0,
        };
    }
};

const testing = std.testing;

test "guard advances 1..24x elapsed, never backward, backward wall not accelerated" {
    var guard = Time{ .sec = 1000, .nsec = 0 };
    var last_mono: u64 = 10 * std.time.ns_per_s;

    // Normal 1x advance with no catch-up when guard >= wall.
    const s1 = advanceGuard(guard, last_mono, 13 * std.time.ns_per_s, .{ .sec = 900 });
    guard = s1.guard;
    last_mono = s1.mono_ns;
    try testing.expectEqual(Time{ .sec = 1003, .nsec = 0 }, guard);

    // Guard is 1003 and 2 s monotonic elapsed brings base to 1005 while wall
    // 1102 is 97 s ahead: catch-up adds min(23*2, 97) = 46 s, so guard advances
    // by 2 + 46 = 48 s (24x the 2 s elapsed) from 1003 to 1051.
    const s2 = advanceGuard(guard, last_mono, 15 * std.time.ns_per_s, .{ .sec = 1102 });
    guard = s2.guard;
    last_mono = s2.mono_ns;
    try testing.expectEqual(Time{ .sec = 1051, .nsec = 0 }, guard);

    // Backward wall step: advances only 1x monotonic elapsed, never lowered.
    const s3 = advanceGuard(guard, last_mono, 20 * std.time.ns_per_s, .{ .sec = 500 });
    guard = s3.guard;
    last_mono = s3.mono_ns;
    try testing.expectEqual(Time{ .sec = 1056, .nsec = 0 }, guard);

    // Monotonic backward guard: no negative elapsed, never moves backward.
    const s4 = advanceGuard(guard, last_mono, 5 * std.time.ns_per_s, .{ .sec = 2000 });
    guard = s4.guard;
    last_mono = s4.mono_ns;
    try testing.expectEqual(Time{ .sec = 1056, .nsec = 0 }, guard);
    try testing.expectEqual(@as(u64, 20 * std.time.ns_per_s), last_mono);
}

test "guard wall gap over 300 seconds detection" {
    try testing.expect(!wallGuardGapOverLimit(.{ .sec = 1400 }, .{ .sec = 1100 }));
    try testing.expect(wallGuardGapOverLimit(.{ .sec = 1401 }, .{ .sec = 1100 }));
    try testing.expect(wallGuardGapOverLimit(.{ .sec = 1100 }, .{ .sec = 1401 }));
}

test "eligibility requires both record wall and record guard plus retention" {
    const day_sec: u64 = 86_400;
    const guard_sec: u64 = 1_000_000;
    const days: ?u64 = 1;
    // Both old enough: eligible.
    try testing.expect(recordEligible(guard_sec - day_sec, 0, guard_sec - day_sec, 0, guard_sec, 0, days));
    // Wall old, record guard newer: not eligible.
    try testing.expect(!recordEligible(guard_sec - day_sec, 0, guard_sec - day_sec + 1, 0, guard_sec, 0, days));
    // Record guard old, wall newer (future-stamped): not eligible.
    try testing.expect(!recordEligible(guard_sec - day_sec + 1, 0, guard_sec - day_sec, 0, guard_sec, 0, days));
    // forever never eligible.
    try testing.expect(!recordEligible(0, 0, 0, 0, guard_sec, 0, null));
}

test "removed range merge adjacency, bridge and 65th eviction" {
    var p: audit_store.PruneState = .{};
    addRemovedRange(&p, 10, 20);
    addRemovedRange(&p, 5, 9); // adjacent left
    try testing.expectEqual(@as(u8, 1), p.ranges_len);
    try testing.expectEqual(@as(u64, 5), p.ranges[0].first_seq);
    try testing.expectEqual(@as(u64, 20), p.ranges[0].last_seq);

    addRemovedRange(&p, 21, 30); // adjacent right
    try testing.expectEqual(@as(u8, 1), p.ranges_len);
    addRemovedRange(&p, 40, 50);
    addRemovedRange(&p, 31, 39); // bridges [5..30] and [40..50]
    try testing.expectEqual(@as(u8, 1), p.ranges_len);
    try testing.expectEqual(@as(u64, 5), p.ranges[0].first_seq);
    try testing.expectEqual(@as(u64, 50), p.ranges[0].last_seq);
    try testing.expect(seqInListedRange(&p, 37));
    try testing.expect(!seqInListedRange(&p, 51));

    // Non-adjacent additions keep entries separate until 65th evicts oldest.
    var p2: audit_store.PruneState = .{};
    for (0..64) |i| {
        const base: u64 = 1000 + @as(u64, @intCast(i)) * 10;
        addRemovedRange(&p2, base, base + 4);
    }
    try testing.expectEqual(@as(u8, 64), p2.ranges_len);
    try testing.expectEqual(@as(u64, 0), p2.ranges_evicted);
    addRemovedRange(&p2, 2000, 2004);
    try testing.expectEqual(@as(u8, 64), p2.ranges_len);
    try testing.expectEqual(@as(u64, 1), p2.ranges_evicted);
    try testing.expectEqual(@as(u64, 1010), p2.ranges[0].first_seq);
    for (1..p2.ranges_len) |i| {
        try testing.expect(p2.ranges[i].first_seq > p2.ranges[i - 1].last_seq + 1);
    }
}

test "record guard inside retention boundary and forever" {
    const day: u64 = 86_400;
    const g: u64 = 1_000_000;
    // Guard age exactly retention is not inside retention (eligible by guard).
    try testing.expect(!recordGuardInsideRetention(g - day, 0, g, 0, 1));
    // Record guard 1 ns newer than (g - day) has age day - 1 ns: still inside.
    try testing.expect(recordGuardInsideRetention(g - day, 1, g, 0, 1));
    // Current guard 1 ns past g gives age day + 1 ns: no longer inside.
    try testing.expect(!recordGuardInsideRetention(g - day, 0, g, 1, 1));
    try testing.expect(!recordGuardInsideRetention(g - day - 1, 0, g, 0, 1));
}

test "filter rebuild due after 24 guard hours only" {
    const bs = audit_store.BlockState{ .last_rebuild_sec = 10_000, .last_rebuild_nsec = 500 };
    try testing.expect(!filterRebuildDue(&bs, 10_000 + 86_399, 500));
    try testing.expect(!filterRebuildDue(&bs, 10_000 + 86_400, 499));
    try testing.expect(filterRebuildDue(&bs, 10_000 + 86_400, 500));
}

test "threshold and rate-limited warning decisions and percent math" {
    try testing.expectEqual(WARNING_MIN_THRESHOLD_BYTES, warningThreshold(100 * 1024 * 1024));
    try testing.expectEqual(WARNING_MIN_THRESHOLD_BYTES, warningThreshold(10 * WARNING_MIN_THRESHOLD_BYTES));
    try testing.expectEqual(@as(u64, 15 * 1024 * 1024 * 1024), warningThreshold(150 * 1024 * 1024 * 1024));
    try testing.expectEqual(@as(u64, 50), percentOf(1, 2));
    try testing.expectEqual(@as(u64, 0), percentOf(5, 0));
    try testing.expectEqual(@as(u64, 123), nonNegativeStatBlocks(123));
    try testing.expectEqual(@as(u64, 0), nonNegativeStatBlocks(@bitCast(@as(i64, -30462))));
    try testing.expectEqual(@as(u64, 0), nonNegativeStatBlocks(@bitCast(@as(i64, -1))));

    const s = std.time.ns_per_s;
    var d = decideDiskWarning(false, 0, 10 * s, true); // cross below
    try testing.expect(d.log_now and d.below);
    d = decideDiskWarning(d.below, d.last_log_mono_ns, 40 * 60 * s, true); // 30 min later
    try testing.expect(!d.log_now);
    d = decideDiskWarning(d.below, d.last_log_mono_ns, 10 * s + 3600 * s, true); // exactly 1 hour
    try testing.expect(d.log_now);
    d = decideDiskWarning(d.below, d.last_log_mono_ns, 100 * s, false); // recovered
    try testing.expect(!d.log_now and !d.below);
    d = decideDiskWarning(d.below, d.last_log_mono_ns, 101 * s, true); // new cross logs at once
    try testing.expect(d.log_now and d.below);
}

test "PublishedDiskStats atomic store and load" {
    var pub_stats: PublishedDiskStats = .{};
    try testing.expect(!pub_stats.load().valid);
    pub_stats.store(1000, 5000, 2000, 1800, 500, false);
    const snap = pub_stats.load();
    try testing.expect(snap.valid and !snap.warning_below);
    try testing.expectEqual(@as(u64, 1000), snap.file_size_bytes);
    try testing.expectEqual(@as(u64, 1800), snap.fs_available_bytes);
    try testing.expect(std.meta.eql(protocol.AuditRetention.forever, toProtocolRetention(null)));
    try testing.expect(std.meta.eql(protocol.AuditRetention{ .days = 30 }, toProtocolRetention(30)));
}
