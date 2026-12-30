//! Backup manifest format 1 and backup directory timestamp names.
//!
//! The manifest is strict ASCII with LF line endings and at most 256 bytes:
//! a header, format number, decimal data size and 64 lowercase hex SHA-256
//! digits. Parsing reports a named error and a diagnostic line and reason.

const std = @import("std");

pub const MAX_MANIFEST_LEN: usize = 256;
pub const HEADER = "identityd-backup-v1";
pub const FORMAT_LINE = "format 1";
pub const SIZE_PREFIX = "data-size ";
pub const DIGEST_PREFIX = "data-sha256 ";
pub const NAME_PREFIX = "backup-";
pub const NAME_TIME_LEN: usize = 16;

pub const Manifest = struct {
    data_size: u64,
    digest: [32]u8,
};

pub const ParseError = error{
    ManifestTooLarge,
    ManifestEmpty,
    ManifestNotAscii,
    ManifestMissingNewline,
    ManifestBadHeader,
    ManifestBadFormat,
    ManifestBadSize,
    ManifestBadDigest,
    ManifestExtraLine,
};

pub const Diagnostic = struct {
    line: u16 = 0,
    reason: []const u8 = "",
};

/// Format one manifest into `out` and return its exact bytes.
pub fn format(out: *[MAX_MANIFEST_LEN]u8, data_size: u64, digest: *const [32]u8) []const u8 {
    const hex = std.fmt.bytesToHex(digest.*, .lower);
    return std.fmt.bufPrint(
        out,
        HEADER ++ "\n" ++ FORMAT_LINE ++ "\n" ++ SIZE_PREFIX ++ "{d}\n" ++
            DIGEST_PREFIX ++ "{s}\n",
        .{ data_size, hex[0..] },
    ) catch unreachable;
}

fn isLowerHex(c: u8) bool {
    return (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
}

fn hexValue(c: u8) u8 {
    return if (c <= '9') c - '0' else c - 'a' + 10;
}

fn parseSize(line: []const u8, diag: *Diagnostic) ParseError!u64 {
    if (!std.mem.startsWith(u8, line, SIZE_PREFIX)) {
        diag.* = .{ .line = 3, .reason = "missing data-size line" };
        return error.ManifestBadSize;
    }
    const raw = line[SIZE_PREFIX.len..];
    if (raw.len == 0 or raw.len > 20) {
        diag.* = .{ .line = 3, .reason = "data-size is not a decimal u64" };
        return error.ManifestBadSize;
    }
    if (raw.len > 1 and raw[0] == '0') {
        diag.* = .{ .line = 3, .reason = "data-size has a leading zero" };
        return error.ManifestBadSize;
    }
    for (raw) |c| {
        if (c < '0' or c > '9') {
            diag.* = .{ .line = 3, .reason = "data-size is not decimal digits" };
            return error.ManifestBadSize;
        }
    }
    return std.fmt.parseInt(u64, raw, 10) catch {
        diag.* = .{ .line = 3, .reason = "data-size overflows u64" };
        return error.ManifestBadSize;
    };
}

fn parseDigest(line: []const u8, diag: *Diagnostic) ParseError![32]u8 {
    if (!std.mem.startsWith(u8, line, DIGEST_PREFIX)) {
        diag.* = .{ .line = 4, .reason = "missing data-sha256 line" };
        return error.ManifestBadDigest;
    }
    const raw = line[DIGEST_PREFIX.len..];
    if (raw.len != 64) {
        diag.* = .{ .line = 4, .reason = "data-sha256 must be 64 hex digits" };
        return error.ManifestBadDigest;
    }
    for (raw) |c| {
        if (!isLowerHex(c)) {
            diag.* = .{ .line = 4, .reason = "data-sha256 must be lowercase hex" };
            return error.ManifestBadDigest;
        }
    }
    var digest: [32]u8 = undefined;
    for (0..32) |i| {
        digest[i] = (hexValue(raw[i * 2]) << 4) | hexValue(raw[i * 2 + 1]);
    }
    return digest;
}

/// Parse one manifest. The caller enforces the file-size limit before this
/// call when reading from disk; parse also checks it for direct callers.
pub fn parse(text: []const u8, diag: *Diagnostic) ParseError!Manifest {
    diag.* = .{};
    if (text.len == 0) {
        diag.reason = "empty manifest";
        return error.ManifestEmpty;
    }
    if (text.len > MAX_MANIFEST_LEN) {
        diag.reason = "manifest is larger than 256 bytes";
        return error.ManifestTooLarge;
    }
    var line_no: u16 = 1;
    for (text) |c| {
        if (c == '\n') {
            line_no += 1;
            continue;
        }
        if (c < 0x20 or c > 0x7e) {
            diag.* = .{ .line = line_no, .reason = "manifest contains a non-ASCII byte" };
            return error.ManifestNotAscii;
        }
    }
    if (text[text.len - 1] != '\n') {
        diag.* = .{ .line = line_no, .reason = "manifest does not end with LF" };
        return error.ManifestMissingNewline;
    }

    var it = std.mem.splitScalar(u8, text[0 .. text.len - 1], '\n');
    var line_index: u16 = 0;
    var data_size: u64 = 0;
    var digest: [32]u8 = undefined;
    while (it.next()) |line| {
        line_index += 1;
        switch (line_index) {
            1 => if (!std.mem.eql(u8, line, HEADER)) {
                diag.* = .{ .line = 1, .reason = "bad manifest header" };
                return error.ManifestBadHeader;
            },
            2 => if (!std.mem.eql(u8, line, FORMAT_LINE)) {
                diag.* = .{ .line = 2, .reason = "unsupported manifest format" };
                return error.ManifestBadFormat;
            },
            3 => data_size = try parseSize(line, diag),
            4 => digest = try parseDigest(line, diag),
            else => {
                diag.* = .{ .line = line_index, .reason = "extra manifest line" };
                return error.ManifestExtraLine;
            },
        }
    }
    if (line_index < 4) {
        diag.line = line_index + 1;
        diag.reason = "manifest has too few lines";
        return switch (line_index) {
            1 => error.ManifestBadFormat,
            2 => error.ManifestBadSize,
            3 => error.ManifestBadDigest,
            else => error.ManifestEmpty,
        };
    }
    return .{ .data_size = data_size, .digest = digest };
}

pub const BackupTime = struct {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
};

fn parseTwoDigits(text: []const u8) ?u8 {
    if (text.len != 2) return null;
    if (text[0] < '0' or text[0] > '9' or text[1] < '0' or text[1] > '9') return null;
    return (text[0] - '0') * 10 + (text[1] - '0');
}

/// Parse the UTC timestamp in `backup-YYYYMMDDTHHMMSSZ-<counter>`.
pub fn parseBackupNameTime(name: []const u8) ?BackupTime {
    if (!std.mem.startsWith(u8, name, NAME_PREFIX)) return null;
    const rest = name[NAME_PREFIX.len..];
    if (rest.len <= NAME_TIME_LEN or rest[NAME_TIME_LEN] != '-') return null;
    const stamp = rest[0..NAME_TIME_LEN];
    if (stamp[8] != 'T' or stamp[15] != 'Z') return null;
    const year = parseTwoDigit10(stamp[0..4]) orelse return null;
    const month = parseTwoDigits(stamp[4..6]) orelse return null;
    const day = parseTwoDigits(stamp[6..8]) orelse return null;
    const hour = parseTwoDigits(stamp[9..11]) orelse return null;
    const minute = parseTwoDigits(stamp[11..13]) orelse return null;
    const second = parseTwoDigits(stamp[13..15]) orelse return null;
    if (year == 0 or month < 1 or month > 12 or day < 1 or day > 31 or
        hour > 23 or minute > 59 or second > 59) return null;
    const counter = rest[NAME_TIME_LEN + 1 ..];
    if (counter.len == 0) return null;
    for (counter) |c| if (c < '0' or c > '9') return null;
    return .{
        .year = year,
        .month = month,
        .day = day,
        .hour = hour,
        .minute = minute,
        .second = second,
    };
}

fn parseTwoDigit10(text: []const u8) ?u16 {
    if (text.len != 4) return null;
    var value: u16 = 0;
    for (text) |c| {
        if (c < '0' or c > '9') return null;
        value = value * 10 + (c - '0');
    }
    return value;
}

pub fn formatBackupNameTime(buf: *[20]u8, t: BackupTime) []const u8 {
    return std.fmt.bufPrint(buf, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{
        t.year,
        t.month,
        t.day,
        t.hour,
        t.minute,
        t.second,
    }) catch unreachable;
}

const testing = std.testing;

test "manifest format and parse round trip" {
    const digest = [_]u8{0xab} ** 32;
    var buf: [MAX_MANIFEST_LEN]u8 = undefined;
    const text = format(&buf, 123456, &digest);
    try testing.expectEqualStrings(
        "identityd-backup-v1\nformat 1\ndata-size 123456\ndata-sha256 " ++
            "abababababababababababababababababababababababababababababababab\n",
        text,
    );
    var diag: Diagnostic = .{};
    const manifest = try parse(text, &diag);
    try testing.expectEqual(@as(u64, 123456), manifest.data_size);
    try testing.expectEqualSlices(u8, &digest, &manifest.digest);
}

test "manifest parse reports every named grammar error" {
    const good_digest = "abababababababababababababababababababababababababababababababab";
    const Case = struct { text: []const u8, err: ParseError, line: u16 };
    const big = [_]u8{'x'} ** 257;
    const cases = [_]Case{
        .{ .text = "", .err = error.ManifestEmpty, .line = 0 },
        .{ .text = big[0..], .err = error.ManifestTooLarge, .line = 0 },
        .{ .text = "identityd-backup-v1\nformat 1\ndata-size 123\ndata-sha256 " ++ good_digest ++ "\x80\n", .err = error.ManifestNotAscii, .line = 4 },
        .{ .text = "identityd-backup-v1\nformat 1\ndata-size 123\ndata-sha256 " ++ good_digest, .err = error.ManifestMissingNewline, .line = 4 },
        .{ .text = "wrong\nformat 1\ndata-size 123\ndata-sha256 " ++ good_digest ++ "\n", .err = error.ManifestBadHeader, .line = 1 },
        .{ .text = "identityd-backup-v1\nformat 2\ndata-size 123\ndata-sha256 " ++ good_digest ++ "\n", .err = error.ManifestBadFormat, .line = 2 },
        .{ .text = "identityd-backup-v1\n", .err = error.ManifestBadFormat, .line = 2 },
        .{ .text = "identityd-backup-v1\nformat 1\ndata-size -1\ndata-sha256 " ++ good_digest ++ "\n", .err = error.ManifestBadSize, .line = 3 },
        .{ .text = "identityd-backup-v1\nformat 1\ndata-size 01\ndata-sha256 " ++ good_digest ++ "\n", .err = error.ManifestBadSize, .line = 3 },
        .{ .text = "identityd-backup-v1\nformat 1\ndata-size 18446744073709551616\ndata-sha256 " ++ good_digest ++ "\n", .err = error.ManifestBadSize, .line = 3 },
        .{ .text = "identityd-backup-v1\nformat 1\nsize 123\ndata-sha256 " ++ good_digest ++ "\n", .err = error.ManifestBadSize, .line = 3 },
        .{ .text = "identityd-backup-v1\nformat 1\ndata-size 123\ndata-sha256 " ++ ("AB" ** 32) ++ "\n", .err = error.ManifestBadDigest, .line = 4 },
        .{ .text = "identityd-backup-v1\nformat 1\ndata-size 123\ndata-sha256 abc\n", .err = error.ManifestBadDigest, .line = 4 },
        .{ .text = "identityd-backup-v1\nformat 1\ndata-size 123\ndata-sha256 " ++ good_digest ++ "\nextra\n", .err = error.ManifestExtraLine, .line = 5 },
        .{ .text = "identityd-backup-v1\nformat 1\ndata-size 123\ndata-sha256 " ++ good_digest ++ "\n\n", .err = error.ManifestExtraLine, .line = 5 },
    };
    for (cases) |case| {
        var diag: Diagnostic = .{};
        try testing.expectError(case.err, parse(case.text, &diag));
        if (case.line != 0) try testing.expectEqual(case.line, diag.line);
        try testing.expect(diag.reason.len > 0);
    }
}

test "backup name timestamp parse and format" {
    const tb = parseBackupNameTime("backup-20261223T051530Z-7").?;
    try testing.expectEqual(@as(u16, 2026), tb.year);
    try testing.expectEqual(@as(u8, 12), tb.month);
    try testing.expectEqual(@as(u8, 23), tb.day);
    try testing.expectEqual(@as(u8, 5), tb.hour);
    try testing.expectEqual(@as(u8, 15), tb.minute);
    try testing.expectEqual(@as(u8, 30), tb.second);
    var buf: [20]u8 = undefined;
    try testing.expectEqualStrings("2026-12-23T05:15:30Z", formatBackupNameTime(&buf, tb));
    try testing.expect(parseBackupNameTime("backup-20261323T051530Z-1") == null);
    try testing.expect(parseBackupNameTime("backup-20261223T051530Z-") == null);
    try testing.expect(parseBackupNameTime(".tmp-1-2") == null);
}
