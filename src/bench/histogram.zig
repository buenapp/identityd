//! # Latency histogram
//!
//! Fixed-size histogram of latencies in microseconds. Buckets are
//! log-linear with two significant digits: each decade [10^k, 10^(k+1))
//! is split into steps of 10^(k-1), so the bucket holding a value is at
//! most about 10 percent wide. The range is 1 us to 10 s; values outside
//! it are clamped into the edge buckets and counted separately.
//!
//! One histogram per bench thread; merged once the run ends. Recording
//! and merging do no allocation.

const std = @import("std");

pub const MIN_US: u64 = 1;
pub const MAX_US: u64 = 10_000_000; // 10 s

/// Buckets: 9 single-value buckets for 1..9 us, then 90 buckets per
/// decade from 10 us to 9,999,999 us, plus the 10,000,000 us bucket.
pub const BUCKETS: usize = 9 + 6 * 90 + 1;

pub const Histogram = struct {
    buckets: [BUCKETS]u64 = @splat(0),
    /// Values below MIN_US, clamped into bucket 0.
    under: u64 = 0,
    /// Values above MAX_US, clamped into the last bucket.
    over: u64 = 0,
    /// Total recorded samples, under/over included.
    count: u64 = 0,
    /// Largest raw value seen, unclamped.
    max_us: u64 = 0,

    /// Map a clamped value in [MIN_US, MAX_US] to a bucket index.
    fn indexOf(v: u64) usize {
        std.debug.assert(v >= MIN_US and v <= MAX_US);
        if (v < 10) return @intCast(v - 1);
        var d: u6 = 0;
        var p: u64 = 1;
        while (p * 10 <= v) : (d += 1) p *= 10;
        // p = 10^d, the largest power of ten <= v; d >= 1 here.
        const step = p / 10;
        return 9 + (@as(usize, d) - 1) * 90 + @as(usize, @intCast(v / step)) - 10;
    }

    /// Upper edge of bucket `i`, the conservative value percentiles
    /// report for it.
    fn upperEdge(i: usize) u64 {
        if (i < 9) return @intCast(i + 1);
        if (i == BUCKETS - 1) return MAX_US;
        const rem = i - 9;
        const d = rem / 90 + 1;
        const s = rem % 90 + 10; // 10..99
        var step: u64 = 1;
        for (0..d - 1) |_| step *= 10;
        return @as(u64, @intCast(s)) * step + step - 1;
    }

    /// Record one latency in microseconds.
    pub fn record(self: *Histogram, us: u64) void {
        self.count += 1;
        if (us > self.max_us) self.max_us = us;
        if (us < MIN_US) {
            self.under += 1;
            self.buckets[0] += 1;
        } else if (us > MAX_US) {
            self.over += 1;
            self.buckets[BUCKETS - 1] += 1;
        } else {
            self.buckets[indexOf(us)] += 1;
        }
    }

    /// Add every bucket of `other` into this histogram.
    pub fn merge(self: *Histogram, other: *const Histogram) void {
        for (&self.buckets, other.buckets) |*b, o| b.* += o;
        self.under += other.under;
        self.over += other.over;
        self.count += other.count;
        if (other.max_us > self.max_us) self.max_us = other.max_us;
    }

    /// Smallest bucket upper edge whose cumulative count reaches the
    /// `percentile` rank (0..100). Returns 0 for an empty histogram.
    pub fn percentile(self: *const Histogram, pct: f64) u64 {
        if (self.count == 0) return 0;
        const rank = pct / 100.0 * @as(f64, @floatFromInt(self.count));
        const nearest = @round(rank);
        const want_f = if (@abs(rank - nearest) < 1e-9) nearest else @ceil(rank);
        const want: u64 = @intFromFloat(want_f);
        var seen: u64 = 0;
        for (self.buckets, 0..) |b, i| {
            seen += b;
            if (seen >= want) return @min(upperEdge(i), self.max_us);
        }
        return @min(MAX_US, self.max_us);
    }
};

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;

test "indexOf covers the range without gaps or overlaps" {
    // Walk representative values and check they land in their own bucket.
    try testing.expectEqual(@as(usize, 0), Histogram.indexOf(1));
    try testing.expectEqual(@as(usize, 8), Histogram.indexOf(9));
    try testing.expectEqual(@as(usize, 9), Histogram.indexOf(10));
    try testing.expectEqual(@as(usize, 10), Histogram.indexOf(11));
    try testing.expectEqual(@as(usize, 98), Histogram.indexOf(99));
    try testing.expectEqual(@as(usize, 99), Histogram.indexOf(100));
    try testing.expectEqual(@as(usize, 100), Histogram.indexOf(110));
    try testing.expectEqual(@as(usize, BUCKETS - 1), Histogram.indexOf(10_000_000));
    try testing.expectEqual(@as(usize, BUCKETS - 2), Histogram.indexOf(9_900_000));
}

test "bucket upper edges bound their values" {
    // Every in-range value must map to a bucket whose upper edge is at
    // least the value, and the previous bucket's edge is below it.
    var v: u64 = 1;
    while (v <= 10_000_000) : (v += @max(1, v / 3)) {
        const i = Histogram.indexOf(v);
        try testing.expect(Histogram.upperEdge(i) >= v);
        if (i > 0) try testing.expect(Histogram.upperEdge(i - 1) < v);
    }
}

test "percentiles of a known distribution are exact within bucket error" {
    var h = Histogram{};
    // 100 samples: 1..100 us, one each.
    var v: u64 = 1;
    while (v <= 100) : (v += 1) h.record(v);
    try testing.expectEqual(@as(u64, 100), h.count);

    // p50: rank 50, value 50 us sits in the bucket [50, 50] (step 1).
    try testing.expectEqual(@as(u64, 50), h.percentile(50));
    // p99: rank 99 -> 99 us.
    try testing.expectEqual(@as(u64, 99), h.percentile(99));
    // p99.9 rounds up to the last sample; capped at the observed max.
    try testing.expectEqual(@as(u64, 100), h.percentile(99.9));
    // Max is the raw value.
    try testing.expectEqual(@as(u64, 100), h.max_us);
}

test "percentiles on a skewed distribution land in the right bucket" {
    var h = Histogram{};
    // 999 samples at 100 us, one at 10 ms.
    for (0..999) |_| h.record(100);
    h.record(10_000);
    // p99.9 of 1000 samples is rank 999: still the 100..109 us bucket.
    try testing.expectEqual(@as(u64, 109), h.percentile(99.9));
    try testing.expectEqual(@as(u64, 109), h.percentile(99));
    // p100 is the lone sample, reported as the observed max.
    try testing.expectEqual(@as(u64, 10_000), h.percentile(100));
}

test "values outside the range are clamped and counted" {
    var h = Histogram{};
    h.record(0);
    h.record(20_000_000);
    h.record(50);
    try testing.expectEqual(@as(u64, 3), h.count);
    try testing.expectEqual(@as(u64, 1), h.under);
    try testing.expectEqual(@as(u64, 1), h.over);
    try testing.expectEqual(@as(u64, 20_000_000), h.max_us);
    // The clamped extremes still show up in percentiles.
    try testing.expectEqual(@as(u64, MAX_US), h.percentile(99));
    try testing.expectEqual(@as(u64, 1), h.percentile(33));
    try testing.expectEqual(@as(u64, 50), h.percentile(34));
}

test "merge combines buckets, extremes and max" {
    var a = Histogram{};
    var b = Histogram{};
    a.record(5);
    a.record(0);
    b.record(500);
    b.record(20_000_000);
    a.merge(&b);
    try testing.expectEqual(@as(u64, 4), a.count);
    try testing.expectEqual(@as(u64, 1), a.under);
    try testing.expectEqual(@as(u64, 1), a.over);
    try testing.expectEqual(@as(u64, 20_000_000), a.max_us);
    try testing.expectEqual(@as(u64, 1), a.percentile(25));
    try testing.expectEqual(@as(u64, 5), a.percentile(50));
    try testing.expectEqual(@as(u64, 509), a.percentile(75));
}

test "percentile never exceeds the observed max" {
    var h = Histogram{};
    // A bucket's upper edge can exceed the true max; percentiles must
    // not report a value above what was recorded.
    for (0..999) |_| h.record(160_000);
    h.record(160_659);
    try testing.expectEqual(h.max_us, h.percentile(99.9));
    try testing.expectEqual(h.max_us, h.percentile(100));
    try testing.expectEqual(@as(u64, 160_659), h.max_us);
}

test "empty histogram reports zero" {
    const h = Histogram{};
    try testing.expectEqual(@as(u64, 0), h.percentile(50));
    try testing.expectEqual(@as(u64, 0), h.percentile(99.9));
}
