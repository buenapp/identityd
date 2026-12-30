//! # Backup verification (read-only)
//!
//! Validates a completed backup directory (or an open staging directory)
//! without modifying it or touching a restore target. The caller opens the
//! directory; this module checks its metadata, manifest, digest and the
//! database records. Manifest and digest are verified before any LMDB open.
//! The LMDB open, length check, namespace set and record scan run in a
//! child process so hostile page contents end as a named failure instead of
//! a crash or hang in the operator's process. Every failure names the
//! problem, file, namespace and record kind; credential plaintext and key
//! bytes never appear in output and are wiped on every path.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const born = @import("born");
const lmdb = @import("lmdb");
const lmdb_mod = @import("lmdb_backend");
const LmdbBackend = lmdb_mod.LmdbBackend;
const identity_store = @import("identity_store");
const group_store = @import("group_store");
const edge_store = @import("edge_store");
const credential_store = @import("credential_store");
const CredentialStore = credential_store.CredentialStore(LmdbBackend);
const credential_key = @import("credential_key");
const credential_crypto = @import("credential_crypto");
const crypto = @import("crypto");
const validate = @import("validate");
const audit_store = @import("audit_store");
const backup_manifest = @import("backup_manifest");
const openssl = @import("openssl");
const build_options = @import("build_options");

const assert = std.debug.assert;

/// Namespaces in server_mod.NAMESPACES order.
pub const NAMESPACES = identity_store.NAMESPACES ++ group_store.NAMESPACES ++
    credential_store.NAMESPACES ++
    [_][]const u8{ edge_store.NS_EDGES, edge_store.NS_EDGES_REV } ++
    audit_store.NAMESPACES;

/// Pre-audit backups have exactly the first seven namespaces and no schema
/// marker or audit state.
pub const OLD_NAMESPACES = NAMESPACES[0..7];

pub const MAX_NAME = 48;
pub const MAX_FILE = 128;
pub const MAX_NS = 64;
pub const MAX_KIND = 64;
pub const MAX_DETAIL = 512;

/// Minimum verification throughput used to derive the child deadline: about
/// seven times slower than the slowest measured 1,000,000 identity check,
/// with a 60 second floor for small backups.
pub const DEADLINE_MIN_RATE_BYTES_PER_SEC: u64 = 5 * 1024 * 1024;
pub const DEADLINE_FLOOR_MS: u64 = 60_000;

/// Deadline for a data file of `data_size` bytes at the minimum rate. The
/// multiplication saturates so very large sizes cannot overflow.
pub fn deadlineForSize(data_size: u64) u64 {
    const scaled = std.math.mul(u64, data_size, 1000) catch return std.math.maxInt(u64);
    const derived = std.math.divCeil(u64, scaled, DEADLINE_MIN_RATE_BYTES_PER_SEC) catch
        return std.math.maxInt(u64);
    return @max(DEADLINE_FLOOR_MS, derived);
}

pub const Failure = struct {
    name_buf: [MAX_NAME]u8 = [_]u8{0} ** MAX_NAME,
    name_len: u8 = 0,
    file_buf: [MAX_FILE]u8 = [_]u8{0} ** MAX_FILE,
    file_len: u16 = 0,
    namespace_buf: [MAX_NS]u8 = [_]u8{0} ** MAX_NS,
    namespace_len: u8 = 0,
    record_buf: [MAX_KIND]u8 = [_]u8{0} ** MAX_KIND,
    record_len: u8 = 0,
    detail_buf: [MAX_DETAIL]u8 = [_]u8{0} ** MAX_DETAIL,
    detail_len: u16 = 0,

    pub fn clear(self: *Failure) void {
        self.* = .{};
    }

    pub fn name(self: *const Failure) []const u8 {
        return self.name_buf[0..self.name_len];
    }

    pub fn file(self: *const Failure) []const u8 {
        return self.file_buf[0..self.file_len];
    }

    pub fn namespace(self: *const Failure) []const u8 {
        return self.namespace_buf[0..self.namespace_len];
    }

    pub fn recordKind(self: *const Failure) []const u8 {
        return self.record_buf[0..self.record_len];
    }

    pub fn detail(self: *const Failure) []const u8 {
        return self.detail_buf[0..self.detail_len];
    }

    pub fn init(
        self: *Failure,
        error_name: []const u8,
        file_name: []const u8,
        ns_text: ?[]const u8,
        kind_text: ?[]const u8,
    ) void {
        self.* = .{};
        const n = @min(error_name.len, MAX_NAME);
        @memcpy(self.name_buf[0..n], error_name[0..n]);
        self.name_len = @intCast(n);
        const f = @min(file_name.len, MAX_FILE);
        @memcpy(self.file_buf[0..f], file_name[0..f]);
        self.file_len = @intCast(f);
        if (ns_text) |ns| {
            const m = @min(ns.len, MAX_NS);
            @memcpy(self.namespace_buf[0..m], ns[0..m]);
            self.namespace_len = @intCast(m);
        }
        if (kind_text) |kind| {
            const k = @min(kind.len, MAX_KIND);
            @memcpy(self.record_buf[0..k], kind[0..k]);
            self.record_len = @intCast(k);
        }
    }

    pub fn setDetail(self: *Failure, comptime fmt: []const u8, args: anytype) void {
        const text = std.fmt.bufPrint(&self.detail_buf, fmt, args) catch {
            const msg = "detail truncated";
            @memcpy(self.detail_buf[0..msg.len], msg);
            self.detail_len = msg.len;
            return;
        };
        self.detail_len = @intCast(text.len);
    }

    pub fn set(
        self: *Failure,
        error_name: []const u8,
        file_name: []const u8,
        ns_text: ?[]const u8,
        kind_text: ?[]const u8,
        comptime fmt: []const u8,
        args: anytype,
    ) void {
        self.init(error_name, file_name, ns_text, kind_text);
        self.setDetail(fmt, args);
    }
};

pub const Status = enum(u8) {
    verified = 0,
    credential_checks_not_run = 1,
};

pub const PartialReason = enum(u8) {
    none = 0,
    key_file_not_configured = 1,
    key_file_not_found = 2,
};

pub const GapRange = struct {
    first_seq: u64 = 0,
    last_seq: u64 = 0,
};

pub const CheckResult = struct {
    status: Status = .verified,
    partial_reason: PartialReason = .none,
    data_size: u64 = 0,
    digest: [32]u8 = [_]u8{0} ** 32,
    namespace_counts: [NAMESPACES.len]u64 = [_]u64{0} ** NAMESPACES.len,
    credential_count: u64 = 0,
    check_record_count: u8 = 0,
    key_ids: [credential_crypto.KEY_MAX]u32 = [_]u32{0} ** credential_crypto.KEY_MAX,
    key_ids_len: u8 = 0,
    map_size_configured: u64 = 0,
    map_size_backup: u64 = 0,
    map_size_mapped: u64 = 0,
    /// Working counters used only inside the validation child.
    identity_index_expected: u64 = 0,
    group_index_expected: u64 = 0,
    /// Unverified sequence gap ranges outside listed prune ranges when
    /// `ranges_evicted > 0`: listed count is capped at 64, range total is exact.
    unverified_gaps: [audit_store.MAX_REMOVED_RANGES]GapRange =
        [_]GapRange{.{}} ** audit_store.MAX_REMOVED_RANGES,
    unverified_gaps_len: u8 = 0,
    unverified_gaps_total: u64 = 0,
};

pub const Outcome = union(enum) {
    ok: CheckResult,
    failed: Failure,
};

/// A read-write LMDB environment stores its reserved map size in the
/// backup metadata; older backups store the configured size. Both match
/// the configured target map size.
pub fn mapSizeMatchesConfigured(stored_backup: u64, configured: u64) bool {
    if (stored_backup == configured) return true;
    const configured_usize = std.math.cast(usize, configured) orelse return false;
    return stored_backup == lmdb_mod.reservedMapSize(configured_usize);
}

pub const Options = struct {
    map_size: u64,
    key_file: ?[]const u8 = null,
    expected_uid: ?u32 = null,
    /// Null derives the deadline from the data size with deadlineForSize.
    deadline_ms: ?u64 = null,
    /// Optional non-blocking descriptor monitored with the child result
    /// pipe. Readable means the caller was interrupted.
    interrupt_fd: ?posix.fd_t = null,
    /// Test-only hook called in the parent after hashing and before the
    /// child opens LMDB; used to swap the path inode deterministically.
    test_after_hash_hook: if (builtin.is_test) ?*const fn (?*anyopaque) void else void =
        if (builtin.is_test) null else {},
    test_hook_ctx: if (builtin.is_test) ?*anyopaque else void =
        if (builtin.is_test) null else {},
    /// Test-only hook called in the validation child before scanning.
    test_child_hook: if (builtin.is_test) ?*const fn () void else void =
        if (builtin.is_test) null else {},
    /// Test-only hook called in the validation child with its encoded
    /// result message before it is written to the parent pipe.
    test_child_message_hook: if (builtin.is_test) ?*const fn ([]u8) void else void =
        if (builtin.is_test) null else {},
};

pub const Directory = struct {
    fd: posix.fd_t,
    path: []const u8,
};

pub fn disableCoreDumps() error{CoreDumpControlFailed}!void {
    posix.setrlimit(.CORE, .{ .cur = 0, .max = 0 }) catch
        return error.CoreDumpControlFailed;
}

fn resolveEuid(options: *const Options) u32 {
    return options.expected_uid orelse @intCast(posix.geteuid());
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

fn sameInode(a: posix.Stat, b: posix.Stat) bool {
    return a.dev == b.dev and a.ino == b.ino;
}

/// Open and check a backup or staging directory without following links.
/// Trailing slashes are trimmed first so a symlink to a directory cannot be
/// followed through a trailing slash. The caller owns the descriptor.
pub fn openDirectory(path: []const u8, expected_uid: u32, failure: *Failure) ?Directory {
    var trimmed = path;
    while (trimmed.len > 1 and trimmed[trimmed.len - 1] == '/') {
        trimmed = trimmed[0 .. trimmed.len - 1];
    }
    const before = posix.fstatat(
        posix.AT.FDCWD,
        trimmed,
        posix.AT.SYMLINK_NOFOLLOW,
    ) catch |err| switch (err) {
        error.FileNotFound => {
            failure.set("BackupDirectoryOpenFailed", trimmed, null, null, "directory does not exist", .{});
            return null;
        },
        else => {
            failure.set("BackupDirectoryOpenFailed", trimmed, null, null, "stat failed: {s}", .{@errorName(err)});
            return null;
        },
    };
    const before_kind = @as(u32, @intCast(before.mode)) & posix.S.IFMT;
    if (before_kind == posix.S.IFLNK) {
        failure.set("BackupDirectorySymlink", trimmed, null, null, "backup directory is a symlink", .{});
        return null;
    }
    if (before_kind != posix.S.IFDIR) {
        failure.set("BackupDirectoryNotDirectory", trimmed, null, null, "path is not a directory", .{});
        return null;
    }
    const flags: posix.O = .{
        .ACCMODE = .RDONLY,
        .DIRECTORY = true,
        .NOFOLLOW = true,
        .NONBLOCK = true,
        .CLOEXEC = true,
    };
    const fd = posix.open(trimmed, flags, 0) catch |err| {
        failure.set("BackupDirectoryOpenFailed", trimmed, null, null, "open failed: {s}", .{@errorName(err)});
        return null;
    };
    const st = posix.fstat(fd) catch |err| {
        posix.close(fd);
        failure.set("BackupDirectoryStatFailed", trimmed, null, null, "fstat failed: {s}", .{@errorName(err)});
        return null;
    };
    if ((@as(u32, @intCast(st.mode)) & posix.S.IFMT) != posix.S.IFDIR) {
        posix.close(fd);
        failure.set("BackupDirectoryNotDirectory", trimmed, null, null, "path is not a directory", .{});
        return null;
    }
    if (@as(u32, @intCast(st.uid)) != expected_uid) {
        const actual: u32 = @intCast(st.uid);
        posix.close(fd);
        failure.set("BackupDirectoryOwnerMismatch", trimmed, null, null, "owner {d}, expected {d}", .{ actual, expected_uid });
        return null;
    }
    const mode = @as(u32, @intCast(st.mode)) & 0o7777;
    if (mode != 0o700) {
        posix.close(fd);
        failure.set("BackupDirectoryInvalidMode", trimmed, null, null, "mode {o:0>4}, expected 0700", .{mode});
        return null;
    }
    if (!sameInode(before, st)) {
        posix.close(fd);
        failure.set("BackupDirectoryChanged", trimmed, null, null, "directory changed while opening", .{});
        return null;
    }
    return .{ .fd = fd, .path = trimmed };
}

fn monotonicNs() ?u64 {
    const ts = posix.clock_gettime(.MONOTONIC) catch return null;
    const sec: u64 = @intCast(@max(ts.sec, 0));
    const nsec: u64 = @intCast(@max(ts.nsec, 0));
    return std.math.add(u64, sec * std.time.ns_per_s, nsec) catch std.math.maxInt(u64);
}

const OpenedEntry = struct {
    fd: posix.fd_t,
    st: posix.Stat,
};

fn openEntry(directory: Directory, name: []const u8, expected_uid: u32, failure: *Failure) ?OpenedEntry {
    const lst = posix.fstatat(directory.fd, name, posix.AT.SYMLINK_NOFOLLOW) catch |err| switch (err) {
        error.FileNotFound => {
            failure.set("MissingEntry", name, null, null, "required file is missing", .{});
            return null;
        },
        else => {
            failure.set("EntryStatFailed", name, null, null, "stat failed: {s}", .{@errorName(err)});
            return null;
        },
    };
    const kind = @as(u32, @intCast(lst.mode)) & posix.S.IFMT;
    if (kind == posix.S.IFLNK) {
        failure.set("EntrySymlink", name, null, null, "entry is a symlink", .{});
        return null;
    }
    if (kind != posix.S.IFREG) {
        failure.set("EntryNotRegular", name, null, null, "entry is not a regular file", .{});
        return null;
    }
    const flags: posix.O = .{
        .ACCMODE = .RDONLY,
        .NOFOLLOW = true,
        .NONBLOCK = true,
        .CLOEXEC = true,
    };
    const fd = posix.openat(directory.fd, name, flags, 0) catch |err| {
        failure.set("EntryOpenFailed", name, null, null, "open failed: {s}", .{@errorName(err)});
        return null;
    };
    const st = posix.fstat(fd) catch |err| {
        posix.close(fd);
        failure.set("EntryStatFailed", name, null, null, "fstat failed: {s}", .{@errorName(err)});
        return null;
    };
    if ((@as(u32, @intCast(st.mode)) & posix.S.IFMT) != posix.S.IFREG) {
        posix.close(fd);
        failure.set("EntryNotRegular", name, null, null, "entry is not a regular file", .{});
        return null;
    }
    if (@as(u32, @intCast(st.uid)) != expected_uid) {
        const actual: u32 = @intCast(st.uid);
        posix.close(fd);
        failure.set("EntryOwnerMismatch", name, null, null, "owner {d}, expected {d}", .{ actual, expected_uid });
        return null;
    }
    const mode = @as(u32, @intCast(st.mode)) & 0o7777;
    if (mode != 0o600) {
        posix.close(fd);
        failure.set("EntryInvalidMode", name, null, null, "mode {o:0>4}, expected 0600", .{mode});
        return null;
    }
    if (st.nlink != 1) {
        const links: u64 = @intCast(st.nlink);
        posix.close(fd);
        failure.set("EntryMultipleLinks", name, null, null, "link count {d}, expected 1", .{links});
        return null;
    }
    if (!sameInode(lst, st)) {
        posix.close(fd);
        failure.set("EntryChanged", name, null, null, "entry changed while opening", .{});
        return null;
    }
    return .{ .fd = fd, .st = st };
}

fn readManifest(
    fd: posix.fd_t,
    initial: posix.Stat,
    manifest: *backup_manifest.Manifest,
    failure: *Failure,
) bool {
    if (initial.size < 0) {
        failure.set("EntryChanged", "manifest", null, null, "negative manifest size", .{});
        return false;
    }
    const size: usize = @intCast(initial.size);
    if (size > backup_manifest.MAX_MANIFEST_LEN) {
        failure.set("ManifestTooLarge", "manifest", null, null, "manifest is {d} bytes, limit is {d}", .{ size, backup_manifest.MAX_MANIFEST_LEN });
        return false;
    }
    var buf: [backup_manifest.MAX_MANIFEST_LEN]u8 = undefined;
    var filled: usize = 0;
    while (filled < size) {
        const n = posix.read(fd, buf[filled..size]) catch |err| {
            failure.set("ManifestReadFailed", "manifest", null, null, "read failed: {s}", .{@errorName(err)});
            return false;
        };
        if (n == 0) {
            failure.set("ManifestReadFailed", "manifest", null, null, "file ended early", .{});
            return false;
        }
        filled += n;
    }
    var extra: [1]u8 = undefined;
    const extra_n = posix.read(fd, &extra) catch |err| {
        failure.set("ManifestReadFailed", "manifest", null, null, "read failed: {s}", .{@errorName(err)});
        return false;
    };
    if (extra_n != 0) {
        failure.set("EntryChanged", "manifest", null, null, "manifest grew while reading", .{});
        return false;
    }
    const after = posix.fstat(fd) catch |err| {
        failure.set("EntryStatFailed", "manifest", null, null, "fstat failed: {s}", .{@errorName(err)});
        return false;
    };
    if (!statSame(initial, after)) {
        failure.set("EntryChanged", "manifest", null, null, "manifest changed while reading", .{});
        return false;
    }
    var diag: backup_manifest.Diagnostic = .{};
    manifest.* = backup_manifest.parse(buf[0..size], &diag) catch |err| {
        failure.set(@errorName(err), "manifest", null, null, "line {d}: {s}", .{ diag.line, diag.reason });
        return false;
    };
    return true;
}

/// Extra virtual address space beyond map_size required before the check
/// calls into OpenSSL or LMDB libc allocations.
const VALIDATE_OOM_HEADROOM: usize = 128 * 1024 * 1024;

/// Raw mmap preflight before any OpenSSL or LMDB C allocation: jemalloc can
/// dereference a NULL bin pointer when an arena mmap fails under a small
/// RLIMIT_AS. One helper serves both the hashing parent (before hashData) and
/// the validation scan child (before LMDB open).
fn checkAddressSpaceHeadroom(map_size_u64: u64, failure: *Failure) bool {
    const map_len = std.math.cast(usize, map_size_u64) orelse {
        failure.set("OutOfMemory", "data.mdb", null, "database", "out of memory: map size exceeds address space", .{});
        return false;
    };
    const probe_len = std.math.add(usize, map_len, VALIDATE_OOM_HEADROOM) catch {
        failure.set("OutOfMemory", "data.mdb", null, "database", "out of memory: map size exceeds address space", .{});
        return false;
    };
    const probe = posix.mmap(
        null,
        probe_len,
        posix.PROT.NONE,
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
        -1,
        0,
    ) catch {
        failure.set("OutOfMemory", "data.mdb", null, "database", "out of memory: not enough address space ({d} bytes needed with headroom)", .{probe_len});
        return false;
    };
    posix.munmap(probe);
    return true;
}

fn hashData(
    fd: posix.fd_t,
    initial: posix.Stat,
    manifest: *const backup_manifest.Manifest,
    failure: *Failure,
    out_digest: *[32]u8,
) bool {
    if (initial.size < 0 or @as(u64, @intCast(initial.size)) != manifest.data_size) {
        const actual = if (initial.size < 0) 0 else @as(u64, @intCast(initial.size));
        failure.set("SizeMismatch", "data.mdb", null, null, "manifest size {d}, file size {d}", .{ manifest.data_size, actual });
        return false;
    }
    var hasher = openssl.Sha256.init() catch |err| {
        if (isOutOfMemoryErr(err)) {
            failure.set("OutOfMemory", "data.mdb", null, null, "out of memory initializing SHA-256 ({s})", .{@errorName(err)});
        } else {
            failure.set("InternalError", "data.mdb", null, null, "SHA-256 init failed: {s}", .{@errorName(err)});
        }
        return false;
    };
    defer hasher.deinit();
    var remaining: u64 = manifest.data_size;
    var buf: [64 * 1024]u8 = undefined;
    while (remaining > 0) {
        const want: usize = @intCast(@min(remaining, buf.len));
        const n = posix.read(fd, buf[0..want]) catch |err| {
            failure.set("DataReadFailed", "data.mdb", null, null, "read failed: {s}", .{@errorName(err)});
            return false;
        };
        if (n == 0) {
            failure.set("SizeMismatch", "data.mdb", null, null, "file ended after {d} of {d} bytes", .{ manifest.data_size - remaining, manifest.data_size });
            return false;
        }
        hasher.update(buf[0..n]) catch |err| {
            if (isOutOfMemoryErr(err)) {
                failure.set("OutOfMemory", "data.mdb", null, null, "out of memory updating SHA-256 ({s})", .{@errorName(err)});
            } else {
                failure.set("InternalError", "data.mdb", null, null, "SHA-256 update failed: {s}", .{@errorName(err)});
            }
            return false;
        };
        remaining -= n;
    }
    var extra: [1]u8 = undefined;
    const extra_n = posix.read(fd, &extra) catch |err| {
        failure.set("DataReadFailed", "data.mdb", null, null, "read failed: {s}", .{@errorName(err)});
        return false;
    };
    if (extra_n != 0) {
        failure.set("SizeMismatch", "data.mdb", null, null, "file is larger than manifest size {d}", .{manifest.data_size});
        return false;
    }
    var digest: [32]u8 = undefined;
    hasher.final(&digest) catch |err| {
        if (isOutOfMemoryErr(err)) {
            failure.set("OutOfMemory", "data.mdb", null, null, "out of memory finishing SHA-256 ({s})", .{@errorName(err)});
        } else {
            failure.set("InternalError", "data.mdb", null, null, "SHA-256 final failed: {s}", .{@errorName(err)});
        }
        return false;
    };
    const after = posix.fstat(fd) catch |err| {
        failure.set("EntryStatFailed", "data.mdb", null, null, "fstat failed: {s}", .{@errorName(err)});
        return false;
    };
    if (!statSame(initial, after)) {
        failure.set("FileChanged", "data.mdb", null, null, "file changed while hashing", .{});
        return false;
    }
    if (!std.mem.eql(u8, &manifest.digest, &digest)) {
        const want_hex = std.fmt.bytesToHex(manifest.digest, .lower);
        const got_hex = std.fmt.bytesToHex(digest, .lower);
        failure.set("DigestMismatch", "data.mdb", null, null, "manifest {s}, computed {s}", .{ want_hex[0..], got_hex[0..] });
        return false;
    }
    out_digest.* = digest;
    return true;
}

const RawMdbDb = extern struct {
    md_pad: u32,
    md_flags: u16,
    md_depth: u16,
    md_branch_pages: u64,
    md_leaf_pages: u64,
    md_overflow_pages: u64,
    md_entries: usize,
    md_root: u64,
};

const RawMeta = extern struct {
    mm_magic: u32,
    mm_version: u32,
    mm_address: usize,
    mm_mapsize: usize,
    mm_dbs: [2]RawMdbDb,
    mm_last_pg: u64,
    mm_txnid: u64,
};

const RawMetaPage = extern struct {
    header: [16]u8,
    meta: RawMeta,
};

comptime {
    assert(@offsetOf(RawMetaPage, "meta") == 16);
    assert(@offsetOf(RawMeta, "mm_mapsize") == 16);
    assert(@sizeOf(RawMdbDb) == 48);
    assert(@sizeOf(RawMeta) == 136);
}

const StoredMeta = struct {
    page_size: u32,
    last_pg: u64,
    txnid: u64,
    map_size: u64,
};

fn readPagePrefix(fd: posix.fd_t, offset: u64, buf: *[16 + @sizeOf(RawMeta)]u8) bool {
    var filled: usize = 0;
    while (filled < buf.len) {
        const n = posix.pread(fd, buf[filled..], offset + filled) catch return false;
        if (n == 0) return false;
        filled += n;
    }
    return true;
}

fn parseMetaPage(buf: *const [16 + @sizeOf(RawMeta)]u8, out: *RawMetaPage) bool {
    @memcpy(std.mem.asBytes(out), buf);
    if ((std.mem.readInt(u16, out.header[10..12], builtin.cpu.arch.endian()) & 0x08) == 0) {
        return false;
    }
    if (out.meta.mm_magic != 0xBEEFC0DE or out.meta.mm_version != 1) return false;
    return true;
}

fn readStoredMeta(
    fd: posix.fd_t,
    file_size: u64,
    failure: *Failure,
    out: *StoredMeta,
) bool {
    if (file_size < @sizeOf(RawMetaPage)) {
        failure.set(
            "LengthMismatch",
            "data.mdb",
            null,
            "metadata",
            "file is {d} bytes, too short for an LMDB meta page ({d} bytes)",
            .{ file_size, @sizeOf(RawMetaPage) },
        );
        return false;
    }
    var buf: [16 + @sizeOf(RawMeta)]u8 = undefined;
    if (!readPagePrefix(fd, 0, &buf)) {
        failure.set("LengthMismatch", "data.mdb", null, "metadata", "cannot read the first LMDB meta page", .{});
        return false;
    }
    var page0: RawMetaPage = undefined;
    if (!parseMetaPage(&buf, &page0)) {
        failure.set("MetadataInvalid", "data.mdb", null, "metadata", "invalid first LMDB meta page", .{});
        return false;
    }
    const psize = page0.meta.mm_dbs[0].md_pad;
    if (psize < 512 or psize > 65536) {
        failure.set("MetadataInvalid", "data.mdb", null, "metadata", "page size {d} is out of range", .{psize});
        return false;
    }
    if (!readPagePrefix(fd, psize, &buf)) {
        failure.set("LengthMismatch", "data.mdb", null, "metadata", "file is too short for the second meta page (page size {d})", .{psize});
        return false;
    }
    var page1: RawMetaPage = undefined;
    if (!parseMetaPage(&buf, &page1)) {
        failure.set("MetadataInvalid", "data.mdb", null, "metadata", "invalid second LMDB meta page", .{});
        return false;
    }
    if (page1.meta.mm_dbs[0].md_pad != psize) {
        failure.set("MetadataInvalid", "data.mdb", null, "metadata", "meta pages disagree on page size", .{});
        return false;
    }
    const chosen = if (page1.meta.mm_txnid > page0.meta.mm_txnid) page1 else page0;
    if (chosen.meta.mm_last_pg < 1) {
        failure.set("MetadataInvalid", "data.mdb", null, "metadata", "last page {d} is invalid", .{chosen.meta.mm_last_pg});
        return false;
    }
    const pages = std.math.add(u64, chosen.meta.mm_last_pg, 1) catch {
        failure.set("MetadataInvalid", "data.mdb", null, "metadata", "page count overflows", .{});
        return false;
    };
    const expected = std.math.mul(u64, pages, psize) catch {
        failure.set("MetadataInvalid", "data.mdb", null, "metadata", "file length overflows", .{});
        return false;
    };
    if (expected != file_size) {
        failure.set("LengthMismatch", "data.mdb", null, "metadata", "file is {d} bytes, metadata requires {d} pages of {d} bytes ({d} bytes)", .{ file_size, pages, psize, expected });
        return false;
    }
    out.* = .{
        .page_size = psize,
        .last_pg = chosen.meta.mm_last_pg,
        .txnid = chosen.meta.mm_txnid,
        .map_size = @intCast(chosen.meta.mm_mapsize),
    };
    return true;
}

/// Walk every page header from the hashed descriptor and require the stored
/// page number to equal the page's file position. Overflow continuation pages
/// have no page header and are skipped using the first overflow page's count.
fn checkPageHeaders(
    fd: posix.fd_t,
    meta: StoredMeta,
    failure: *Failure,
) bool {
    var header: [16]u8 = undefined;
    var page: u64 = 0;
    while (page <= meta.last_pg) {
        const offset = std.math.mul(u64, page, meta.page_size) catch {
            failure.set("MetadataInvalid", "data.mdb", null, "metadata", "page offset overflows", .{});
            return false;
        };
        var filled: usize = 0;
        while (filled < header.len) {
            const n = posix.pread(fd, header[filled..], offset + filled) catch |err| {
                failure.set("DataReadFailed", "data.mdb", null, "page", "page header read failed: {s}", .{@errorName(err)});
                return false;
            };
            if (n == 0) {
                failure.set("PageHeaderInvalid", "data.mdb", null, "page", "page {d} header is truncated", .{page});
                return false;
            }
            filled += n;
        }
        const header_page = std.mem.readInt(u64, header[0..8], builtin.cpu.arch.endian());
        if (header_page != page) {
            failure.set(
                "PageNumberMismatch",
                "data.mdb",
                null,
                "page",
                "page {d} header names page {d}",
                .{ page, header_page },
            );
            return false;
        }
        const flags = std.mem.readInt(u16, header[10..12], builtin.cpu.arch.endian());
        var step: u64 = 1;
        if ((flags & 0x04) != 0) {
            const pages = std.mem.readInt(u32, header[12..16], builtin.cpu.arch.endian());
            if (pages == 0 or @as(u64, pages) > meta.last_pg - page + 1) {
                failure.set(
                    "PageHeaderInvalid",
                    "data.mdb",
                    null,
                    "page",
                    "overflow page {d} has invalid run length {d}",
                    .{ page, pages },
                );
                return false;
            }
            step = pages;
        }
        page += step;
    }
    return true;
}

const ChildTag = enum(u8) {
    verified = 0,
    credentials_not_run = 1,
    failed = 2,
};

const ChildMessage = struct {
    tag: ChildTag = .failed,
    result: CheckResult = .{},
    failure: Failure = .{},
};

const CHILD_MESSAGE_MAGIC = [_]u8{ 'I', 'D', 'C', 'V' };
const CHILD_MESSAGE_VERSION: u8 = 1;
const CHILD_MESSAGE_HEADER_LEN = 4 + 1 + 1;
const CHILD_RESULT_LEN = 1 + 1 + 8 + 32 + NAMESPACES.len * 8 + 8 + 1 + 1 +
    credential_crypto.KEY_MAX * 4 + 8 * 3 + 8 + 1 +
    audit_store.MAX_REMOVED_RANGES * 16;
const CHILD_FAILURE_LEN = (1 + MAX_NAME) + (2 + MAX_FILE) + (1 + MAX_NS) +
    (1 + MAX_KIND) + (2 + MAX_DETAIL);
pub const CHILD_MESSAGE_LEN = CHILD_MESSAGE_HEADER_LEN + CHILD_RESULT_LEN + CHILD_FAILURE_LEN;

const DecodeError = error{InvalidChildMessage};

const MessageEncoder = struct {
    out: []u8,
    pos: usize = 0,

    fn putU8(self: *MessageEncoder, value: u8) void {
        self.out[self.pos] = value;
        self.pos += 1;
    }

    fn putU16(self: *MessageEncoder, value: u16) void {
        std.mem.writeInt(u16, self.out[self.pos..][0..2], value, .little);
        self.pos += 2;
    }

    fn putU32(self: *MessageEncoder, value: u32) void {
        std.mem.writeInt(u32, self.out[self.pos..][0..4], value, .little);
        self.pos += 4;
    }

    fn putU64(self: *MessageEncoder, value: u64) void {
        std.mem.writeInt(u64, self.out[self.pos..][0..8], value, .little);
        self.pos += 8;
    }

    fn putBytes(self: *MessageEncoder, bytes: []const u8) void {
        @memcpy(self.out[self.pos..][0..bytes.len], bytes);
        self.pos += bytes.len;
    }
};

const MessageDecoder = struct {
    in: []const u8,
    pos: usize = 0,

    fn getBytes(self: *MessageDecoder, len: usize) DecodeError![]const u8 {
        if (len > self.in.len -| self.pos) return error.InvalidChildMessage;
        const bytes = self.in[self.pos..][0..len];
        self.pos += len;
        return bytes;
    }

    fn getU8(self: *MessageDecoder) DecodeError!u8 {
        return (try self.getBytes(1))[0];
    }

    fn getU16(self: *MessageDecoder) DecodeError!u16 {
        return std.mem.readInt(u16, (try self.getBytes(2))[0..2], .little);
    }

    fn getU32(self: *MessageDecoder) DecodeError!u32 {
        return std.mem.readInt(u32, (try self.getBytes(4))[0..4], .little);
    }

    fn getU64(self: *MessageDecoder) DecodeError!u64 {
        return std.mem.readInt(u64, (try self.getBytes(8))[0..8], .little);
    }
};

fn encodeChildMessage(msg: *const ChildMessage, out: []u8) []u8 {
    std.debug.assert(out.len == CHILD_MESSAGE_LEN);
    var enc = MessageEncoder{ .out = out };
    enc.putBytes(&CHILD_MESSAGE_MAGIC);
    enc.putU8(CHILD_MESSAGE_VERSION);
    enc.putU8(@intFromEnum(msg.tag));
    enc.putU8(@intFromEnum(msg.result.status));
    enc.putU8(@intFromEnum(msg.result.partial_reason));
    enc.putU64(msg.result.data_size);
    enc.putBytes(&msg.result.digest);
    for (msg.result.namespace_counts) |count| enc.putU64(count);
    enc.putU64(msg.result.credential_count);
    enc.putU8(msg.result.check_record_count);
    const key_ids_len = @min(msg.result.key_ids_len, msg.result.key_ids.len);
    enc.putU8(key_ids_len);
    for (msg.result.key_ids) |key_id| enc.putU32(key_id);
    enc.putU64(msg.result.map_size_configured);
    enc.putU64(msg.result.map_size_backup);
    enc.putU64(msg.result.map_size_mapped);
    enc.putU64(msg.result.unverified_gaps_total);
    const gaps_len = @min(msg.result.unverified_gaps_len, msg.result.unverified_gaps.len);
    enc.putU8(gaps_len);
    for (msg.result.unverified_gaps) |g| {
        enc.putU64(g.first_seq);
        enc.putU64(g.last_seq);
    }

    const failure = &msg.failure;
    const name_len = @min(failure.name_len, MAX_NAME);
    enc.putU8(name_len);
    enc.putBytes(&failure.name_buf);
    const file_len = @min(failure.file_len, MAX_FILE);
    enc.putU16(file_len);
    enc.putBytes(&failure.file_buf);
    const namespace_len = @min(failure.namespace_len, MAX_NS);
    enc.putU8(namespace_len);
    enc.putBytes(&failure.namespace_buf);
    const record_len = @min(failure.record_len, MAX_KIND);
    enc.putU8(record_len);
    enc.putBytes(&failure.record_buf);
    const detail_len = @min(failure.detail_len, MAX_DETAIL);
    enc.putU16(detail_len);
    enc.putBytes(&failure.detail_buf);
    std.debug.assert(enc.pos == CHILD_MESSAGE_LEN);
    return out;
}

fn decodeChildMessage(encoded: []const u8, out: *ChildMessage) DecodeError!void {
    if (encoded.len != CHILD_MESSAGE_LEN) return error.InvalidChildMessage;
    out.* = std.mem.zeroes(ChildMessage);
    var dec = MessageDecoder{ .in = encoded };
    if (!std.mem.eql(u8, try dec.getBytes(4), &CHILD_MESSAGE_MAGIC)) return error.InvalidChildMessage;
    if (try dec.getU8() != CHILD_MESSAGE_VERSION) return error.InvalidChildMessage;
    out.tag = std.meta.intToEnum(ChildTag, try dec.getU8()) catch return error.InvalidChildMessage;
    out.result.status = std.meta.intToEnum(Status, try dec.getU8()) catch return error.InvalidChildMessage;
    out.result.partial_reason = std.meta.intToEnum(PartialReason, try dec.getU8()) catch
        return error.InvalidChildMessage;
    out.result.data_size = try dec.getU64();
    @memcpy(&out.result.digest, try dec.getBytes(32));
    for (&out.result.namespace_counts) |*count| count.* = try dec.getU64();
    out.result.credential_count = try dec.getU64();
    out.result.check_record_count = try dec.getU8();
    const key_ids_len = try dec.getU8();
    if (key_ids_len > out.result.key_ids.len) return error.InvalidChildMessage;
    out.result.key_ids_len = key_ids_len;
    for (&out.result.key_ids) |*key_id| key_id.* = try dec.getU32();
    out.result.map_size_configured = try dec.getU64();
    out.result.map_size_backup = try dec.getU64();
    out.result.map_size_mapped = try dec.getU64();
    out.result.unverified_gaps_total = try dec.getU64();
    const gaps_len = try dec.getU8();
    if (gaps_len > out.result.unverified_gaps.len or
        out.result.unverified_gaps_total < gaps_len)
    {
        return error.InvalidChildMessage;
    }
    out.result.unverified_gaps_len = gaps_len;
    for (0..out.result.unverified_gaps.len) |i| {
        const gf = try dec.getU64();
        const gl = try dec.getU64();
        if (i < gaps_len and (gf < 1 or gl < gf)) return error.InvalidChildMessage;
        out.result.unverified_gaps[i] = .{ .first_seq = gf, .last_seq = gl };
    }

    const name_len = try dec.getU8();
    if (name_len > MAX_NAME) return error.InvalidChildMessage;
    out.failure.name_len = name_len;
    @memcpy(&out.failure.name_buf, try dec.getBytes(MAX_NAME));
    const file_len = try dec.getU16();
    if (file_len > MAX_FILE) return error.InvalidChildMessage;
    out.failure.file_len = file_len;
    @memcpy(&out.failure.file_buf, try dec.getBytes(MAX_FILE));
    const namespace_len = try dec.getU8();
    if (namespace_len > MAX_NS) return error.InvalidChildMessage;
    out.failure.namespace_len = namespace_len;
    @memcpy(&out.failure.namespace_buf, try dec.getBytes(MAX_NS));
    const record_len = try dec.getU8();
    if (record_len > MAX_KIND) return error.InvalidChildMessage;
    out.failure.record_len = record_len;
    @memcpy(&out.failure.record_buf, try dec.getBytes(MAX_KIND));
    const detail_len = try dec.getU16();
    if (detail_len > MAX_DETAIL) return error.InvalidChildMessage;
    out.failure.detail_len = detail_len;
    @memcpy(&out.failure.detail_buf, try dec.getBytes(MAX_DETAIL));

    if (dec.pos != encoded.len) return error.InvalidChildMessage;
    const has_failure = out.failure.name_len != 0 or out.failure.file_len != 0 or
        out.failure.namespace_len != 0 or out.failure.record_len != 0 or
        out.failure.detail_len != 0;
    switch (out.tag) {
        .failed => if (out.failure.name_len == 0) return error.InvalidChildMessage,
        .verified => {
            if (out.result.status != .verified or has_failure) return error.InvalidChildMessage;
        },
        .credentials_not_run => {
            if (out.result.status != .credential_checks_not_run or has_failure) return error.InvalidChildMessage;
        },
    }
}

fn writeAllFd(fd: posix.fd_t, bytes: []const u8) void {
    var off: usize = 0;
    while (off < bytes.len) {
        const n = posix.write(fd, bytes[off..]) catch return;
        if (n == 0) return;
        off += n;
    }
}

fn addKeyId(result: *CheckResult, key_id: u32) void {
    if (key_id == 0) return;
    var i: usize = 0;
    while (i < result.key_ids_len) : (i += 1) {
        if (result.key_ids[i] == key_id) return;
    }
    if (result.key_ids_len >= result.key_ids.len) return;
    result.key_ids[result.key_ids_len] = key_id;
    result.key_ids_len += 1;
}

fn sortKeyIds(result: *CheckResult) void {
    const ids = result.key_ids[0..result.key_ids_len];
    var i: usize = 1;
    while (i < ids.len) : (i += 1) {
        const value = ids[i];
        var j: usize = i;
        while (j > 0 and ids[j - 1] > value) : (j -= 1) {
            ids[j] = ids[j - 1];
        }
        ids[j] = value;
    }
}

fn isOutOfMemoryName(name: []const u8) bool {
    return std.mem.eql(u8, name, "NOMEM") or std.mem.eql(u8, name, "OutOfMemory");
}

fn isOutOfMemoryErr(err: anyerror) bool {
    return err == error.NOMEM or err == error.OutOfMemory;
}

fn scanFailure(
    failure: *Failure,
    namespace: []const u8,
    record_kind: []const u8,
    err_name: []const u8,
) void {
    if (isOutOfMemoryName(err_name)) {
        failure.set("OutOfMemory", "data.mdb", namespace, record_kind, "out of memory during LMDB scan ({s})", .{err_name});
    } else {
        failure.set("BackupDamaged", "data.mdb", namespace, record_kind, "LMDB scan failed: {s}", .{err_name});
    }
}

fn childLmdbError(
    failure: *Failure,
    namespace: ?[]const u8,
    kind: []const u8,
    context: []const u8,
    err_name: []const u8,
) void {
    if (isOutOfMemoryName(err_name)) {
        failure.set("OutOfMemory", "data.mdb", namespace, kind, "{s}: out of memory ({s})", .{ context, err_name });
    } else {
        failure.set("BackupDamaged", "data.mdb", namespace, kind, "{s}: {s}", .{ context, err_name });
    }
}

fn treeFailure(failure: *Failure, namespace: []const u8, detail: []const u8) void {
    failure.set("TreeInvalid", "data.mdb", namespace, "namespace tree", "{s}", .{detail});
}

fn referenceFailure(failure: *Failure, namespace: []const u8, record_kind: []const u8, detail: []const u8) void {
    failure.set("BrokenReference", "data.mdb", namespace, record_kind, "{s}", .{detail});
}

/// One lookup per index row against its named owner record, then compare the
/// exact row count against the rows the identity records demand.
fn checkIdentityIndexReferences(
    read_txn: *LmdbBackend.ReadTxn,
    result: *CheckResult,
    failure: *Failure,
) bool {
    var actual: u64 = 0;
    var iterator = read_txn.iterator(NAMESPACES[1], "") catch |err| {
        scanFailure(failure, NAMESPACES[1], "identity index", @errorName(err));
        return false;
    };
    defer iterator.deinit();
    while (true) {
        const maybe = iterator.next() catch |err| {
            scanFailure(failure, NAMESPACES[1], "identity index", @errorName(err));
            return false;
        };
        const entry = maybe orelse break;
        actual += 1;
        const parsed = identity_store.parseIndexKey(entry.key) catch {
            referenceFailure(failure, NAMESPACES[1], "identity index", "identity index key is invalid");
            return false;
        };
        const owner = switch (parsed) {
            .email, .handle => entry.value,
            .identity_type => |row| row.owner,
            .status => |row| row.owner,
        };
        const owner_data = read_txn.get(NAMESPACES[0], owner) catch |err| {
            scanFailure(failure, NAMESPACES[1], "identity index", @errorName(err));
            return false;
        };
        const raw = owner_data orelse {
            referenceFailure(failure, NAMESPACES[1], "identity index", "identity index row owner is missing");
            return false;
        };
        const view = identity_store.decodeIdentityView(raw) catch {
            referenceFailure(failure, NAMESPACES[1], "identity index", "identity index row owner is invalid");
            return false;
        };
        var matched = false;
        var rows = identity_store.IdentityIndexRows.fromView(owner, view);
        while (true) {
            const maybe_row = rows.next() catch {
                referenceFailure(failure, NAMESPACES[1], "identity index", "identity index row owner key is too long");
                return false;
            };
            const row = maybe_row orelse break;
            if (std.mem.eql(u8, row.key, entry.key) and std.mem.eql(u8, row.value, entry.value)) {
                matched = true;
                break;
            }
        }
        if (!matched) {
            referenceFailure(failure, NAMESPACES[1], "identity index", "identity index row does not match owner record");
            return false;
        }
    }
    if (actual != result.identity_index_expected) {
        referenceFailure(failure, NAMESPACES[1], "identity index", "identity index row count does not match identity records");
        return false;
    }
    return true;
}

/// One lookup per group index row against its named owner record, then
/// compare the exact row count against the rows the group records demand.
fn checkGroupIndexReferences(
    read_txn: *LmdbBackend.ReadTxn,
    result: *CheckResult,
    failure: *Failure,
) bool {
    var actual: u64 = 0;
    var iterator = read_txn.iterator(NAMESPACES[3], "") catch |err| {
        scanFailure(failure, NAMESPACES[3], "group index", @errorName(err));
        return false;
    };
    defer iterator.deinit();
    while (true) {
        const maybe = iterator.next() catch |err| {
            scanFailure(failure, NAMESPACES[3], "group index", @errorName(err));
            return false;
        };
        const entry = maybe orelse break;
        actual += 1;
        const parsed = group_store.parseIndexKey(entry.key) catch {
            referenceFailure(failure, NAMESPACES[3], "group index", "group index key is invalid");
            return false;
        };
        const owner = switch (parsed) {
            .name => entry.value,
            .group_type => |row| row.owner,
        };
        const owner_data = read_txn.get(NAMESPACES[2], owner) catch |err| {
            scanFailure(failure, NAMESPACES[3], "group index", @errorName(err));
            return false;
        };
        const raw = owner_data orelse {
            referenceFailure(failure, NAMESPACES[3], "group index", "group index row owner is missing");
            return false;
        };
        const view = group_store.decodeGroupView(raw) catch {
            referenceFailure(failure, NAMESPACES[3], "group index", "group index row owner is invalid");
            return false;
        };
        var matched = false;
        var rows = group_store.GroupIndexRows.fromView(owner, view);
        while (true) {
            const maybe_row = rows.next() catch {
                referenceFailure(failure, NAMESPACES[3], "group index", "group index row owner key is too long");
                return false;
            };
            const row = maybe_row orelse break;
            if (std.mem.eql(u8, row.key, entry.key) and std.mem.eql(u8, row.value, entry.value)) {
                matched = true;
                break;
            }
        }
        if (!matched) {
            referenceFailure(failure, NAMESPACES[3], "group index", "group index row does not match owner record");
            return false;
        }
    }
    if (actual != result.group_index_expected) {
        referenceFailure(failure, NAMESPACES[3], "group index", "group index row count does not match group records");
        return false;
    }
    return true;
}

/// One lookup per forward edge for its reverse edge and the same value; the
/// shared key bijection plus equal counts prove both namespaces match. Edge
/// endpoint records are not required because daemon writes accept any valid
/// edge key.
fn checkEdgeReferences(
    read_txn: *LmdbBackend.ReadTxn,
    result: *CheckResult,
    failure: *Failure,
) bool {
    var forward_count: u64 = 0;
    var iterator = read_txn.iterator(NAMESPACES[5], "") catch |err| {
        scanFailure(failure, NAMESPACES[5], "edge", @errorName(err));
        return false;
    };
    defer iterator.deinit();
    while (true) {
        const maybe = iterator.next() catch |err| {
            scanFailure(failure, NAMESPACES[5], "edge", @errorName(err));
            return false;
        };
        const entry = maybe orelse break;
        forward_count += 1;
        var reverse_buf: [lmdb_mod.MAX_KEY_LEN]u8 = undefined;
        const reverse_key = edge_store.reverseEdgeKey(entry.key, &reverse_buf) orelse {
            referenceFailure(failure, NAMESPACES[5], "edge", "edge key is invalid");
            return false;
        };
        const reverse = read_txn.get(NAMESPACES[6], reverse_key) catch |err| {
            scanFailure(failure, NAMESPACES[5], "edge", @errorName(err));
            return false;
        };
        const reverse_value = reverse orelse {
            referenceFailure(failure, NAMESPACES[5], "edge", "edge has no reverse edge");
            return false;
        };
        if (!std.mem.eql(u8, entry.value, reverse_value)) {
            referenceFailure(failure, NAMESPACES[5], "edge", "edge value differs from its reverse edge");
            return false;
        }
    }
    const reverse_count = result.namespace_counts[6];
    if (forward_count != reverse_count) {
        if (reverse_count > forward_count) {
            referenceFailure(failure, NAMESPACES[6], "reverse edge", "reverse edge has no forward edge");
        } else {
            referenceFailure(failure, NAMESPACES[5], "edge", "edge has no reverse edge");
        }
        return false;
    }
    return true;
}

fn namespaceIndex(namespace: []const u8) usize {
    for (NAMESPACES, 0..) |expected, i| {
        if (std.mem.eql(u8, expected, namespace)) return i;
    }
    unreachable;
}

fn checkIdentityRecord(key: []const u8, value: []const u8, result: *CheckResult) anyerror!void {
    const view = try identity_store.validateRecordView(key, value);
    result.identity_index_expected += try identity_store.indexRowCount(key, view);
}

fn checkIdentityIndexRecord(key: []const u8, value: []const u8, _: *CheckResult) anyerror!void {
    try identity_store.validateIndexRecord(key, value);
}

fn checkGroupRecord(key: []const u8, value: []const u8, result: *CheckResult) anyerror!void {
    const view = try group_store.validateRecordView(key, value);
    result.group_index_expected += try group_store.indexRowCount(key, view);
}

fn checkGroupIndexRecord(key: []const u8, value: []const u8, _: *CheckResult) anyerror!void {
    try group_store.validateIndexRecord(key, value);
}

fn checkEdgeRecord(key: []const u8, _: []const u8, _: *CheckResult) anyerror!void {
    try edge_store.validateRecord(key);
}

fn checkCredentialKeyRecord(
    key: []const u8,
    value: []const u8,
    result: *CheckResult,
) anyerror!void {
    if (std.mem.eql(u8, key, audit_store.SCHEMA_MARKER_KEY)) {
        if (!std.mem.eql(u8, value, audit_store.SCHEMA_MARKER_VALUE)) {
            return error.InvalidSchemaMarker;
        }
        return;
    }
    if (key.len > 0 and key[0] == 0) {
        result.check_record_count = result.check_record_count +| 1;
        return;
    }
    _ = CredentialStore.parseUserKey(key) catch return error.MalformedCredentialKey;
    result.credential_count += 1;
}

/// Walk one namespace, verify its tree is searchable (keys strictly
/// ascending, walked count equal to mdb_stat entries, and every lookup
/// returning the current mapped record), and call `on_record` for each
/// entry. `on_record` returns false after setting the failure. Memory is
/// constant: one previous-key buffer and no per-record state.
fn scanTree(
    read_txn: *LmdbBackend.ReadTxn,
    result: *CheckResult,
    failure: *Failure,
    namespace: []const u8,
    record_kind: []const u8,
    ctx: anytype,
    comptime on_record: anytype,
) bool {
    const expected = read_txn.entryCount(namespace) catch |err| {
        scanFailure(failure, namespace, record_kind, @errorName(err));
        return false;
    };
    var it = read_txn.iterator(namespace, "") catch |err| {
        scanFailure(failure, namespace, record_kind, @errorName(err));
        return false;
    };
    defer it.deinit();

    var previous: [lmdb_mod.MAX_KEY_LEN]u8 = undefined;
    var previous_len: usize = 0;
    var have_previous = false;
    var walked: u64 = 0;
    while (true) {
        const maybe = it.next() catch |err| {
            scanFailure(failure, namespace, record_kind, @errorName(err));
            return false;
        };
        const entry = maybe orelse break;
        if (entry.key.len > previous.len) {
            treeFailure(failure, namespace, "key exceeds the LMDB maximum size");
            return false;
        }
        if (have_previous and
            std.mem.order(u8, previous[0..previous_len], entry.key) != .lt)
        {
            treeFailure(failure, namespace, "keys are not strictly ascending");
            return false;
        }
        @memcpy(previous[0..entry.key.len], entry.key);
        previous_len = entry.key.len;
        have_previous = true;
        walked += 1;

        const lookup = read_txn.get(namespace, entry.key) catch |err| {
            scanFailure(failure, namespace, record_kind, @errorName(err));
            return false;
        };
        const found = lookup orelse {
            treeFailure(failure, namespace, "lookup did not find a walked key");
            return false;
        };
        if (found.len != entry.value.len or
            @intFromPtr(found.ptr) != @intFromPtr(entry.value.ptr))
        {
            treeFailure(failure, namespace, "lookup returned a different record");
            return false;
        }
        if (!on_record(ctx, entry.key, entry.value)) return false;
    }
    result.namespace_counts[namespaceIndex(namespace)] = walked;
    if (walked != @as(u64, @intCast(expected))) {
        treeFailure(failure, namespace, "walked record count does not match mdb_stat");
        return false;
    }
    return true;
}

const NamespaceScanContext = struct {
    result: *CheckResult,
    failure: *Failure,
    namespace: []const u8,
    record_kind: []const u8,
    failure_name: []const u8,
    check: *const fn ([]const u8, []const u8, *CheckResult) anyerror!void,

    fn onRecord(self: *const NamespaceScanContext, key: []const u8, value: []const u8) bool {
        self.check(key, value, self.result) catch |err| {
            self.failure.set(
                self.failure_name,
                "data.mdb",
                self.namespace,
                self.record_kind,
                "invalid {s} record: {s}",
                .{ self.record_kind, @errorName(err) },
            );
            return false;
        };
        return true;
    }
};

fn scanNamespace(
    read_txn: *LmdbBackend.ReadTxn,
    result: *CheckResult,
    failure: *Failure,
    namespace: []const u8,
    record_kind: []const u8,
    failure_name: []const u8,
    comptime check: fn ([]const u8, []const u8, *CheckResult) anyerror!void,
) bool {
    var ctx = NamespaceScanContext{
        .result = result,
        .failure = failure,
        .namespace = namespace,
        .record_kind = record_kind,
        .failure_name = failure_name,
        .check = check,
    };
    return scanTree(
        read_txn,
        result,
        failure,
        namespace,
        record_kind,
        &ctx,
        NamespaceScanContext.onRecord,
    );
}

const AuditRecordState = struct {
    seq: ?u64 = null,
    last_part: u16 = 0,
    expecting_more: bool = false,
    last_op: ?audit_store.OpCode = null,
    logical_count: u64 = 0,
};

const ExpungeSummaryInfo = struct {
    seq: u64,
    receipt_id: [16]u8,
    records_changed: u64,
    fields_redacted: u64,
    wall_sec: u64,
    wall_nsec: u32,
};

/// Allocator for expunge proof/marker maps. A package variable only so tests
/// (and forked validator children) can inject allocation failure; production
/// always uses page_allocator.
var expunge_map_allocator: std.mem.Allocator = std.heap.page_allocator;

const ExpungeAuditMaps = struct {
    redacted_digests: std.AutoHashMap(u128, [32]u8),
    covered_redacted: std.AutoHashMap(u128, void),
    marker_ids: std.AutoHashMap(u128, void),
    last_summary: ?ExpungeSummaryInfo = null,

    fn init() ExpungeAuditMaps {
        const a = expunge_map_allocator;
        return .{
            .redacted_digests = std.AutoHashMap(u128, [32]u8).init(a),
            .covered_redacted = std.AutoHashMap(u128, void).init(a),
            .marker_ids = std.AutoHashMap(u128, void).init(a),
        };
    }

    fn deinit(self: *ExpungeAuditMaps) void {
        self.redacted_digests.deinit();
        self.covered_redacted.deinit();
        self.marker_ids.deinit();
    }
};

fn recordPosKey(seq: u64, part: u16) u128 {
    return (@as(u128, seq) << 16) | part;
}

fn checkExpungeMarkerProofs(
    d: *const audit_store.DecodedRecord,
    seq: u64,
    read_txn: *LmdbBackend.ReadTxn,
    prune: *const audit_store.PruneState,
    maps: *ExpungeAuditMaps,
) !void {
    const mid_u128 = std.mem.readInt(u128, &d.marker_id.?, .big);
    const gop = try maps.marker_ids.getOrPut(mid_u128);
    if (gop.found_existing) return error.DuplicateExpungeMarkerId;

    for (d.proofs[0..d.proof_count]) |proof| {
        if (proof.seq == 0 or proof.seq >= seq) return error.MalformedExpungeProof;
        if (proof.part >= audit_store.MAX_DELETE_PARTS) return error.MalformedExpungeProof;
        const pkey = recordPosKey(proof.seq, proof.part);
        if (maps.redacted_digests.get(pkey)) |cur_digest| {
            // A later job may redact another id from the same record; at
            // least one marker's digest must match current bytes (checked
            // via covered_redacted at end of scan), stale digests are fine.
            if (std.mem.eql(u8, &cur_digest, &proof.digest)) {
                try maps.covered_redacted.put(pkey, {});
            }
        } else {
            var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            const pk = audit_store.recordKey(&kb, proof.seq, proof.part);
            if ((try read_txn.get(audit_store.NS_AUDIT, pk)) != null) {
                // Proof names a present record that is not redacted.
                return error.MalformedExpungeProof;
            }
            if (!listedRangeHas(prune, proof.seq) and prune.ranges_evicted == 0) {
                return error.MalformedExpungeProof;
            }
        }
    }
    if (!d.has_proofs_field) {
        maps.last_summary = .{
            .seq = seq,
            .receipt_id = d.marker_id.?,
            .records_changed = d.expunge_records_changed.?,
            .fields_redacted = d.expunge_fields_redacted.?,
            .wall_sec = d.wall_sec,
            .wall_nsec = d.wall_nsec,
        };
    }
}

const AuditBlockAccum = struct {
    block: u64 = 0,
    active: bool = false,
    filter: [audit_store.BLOOM_BYTES]u8 = [_]u8{0} ** audit_store.BLOOM_BYTES,
    has_time: bool = false,
    min_sec: u64 = 0,
    min_nsec: u32 = 0,
    max_sec: u64 = 0,
    max_nsec: u32 = 0,

    fn start(self: *AuditBlockAccum, block: u64) void {
        self.* = .{ .block = block, .active = true };
    }

    fn add(self: *AuditBlockAccum, d: *const audit_store.DecodedRecord) void {
        audit_store.addDecodedIdsToFilter(d, &self.filter);
        if (!self.has_time) {
            self.has_time = true;
            self.min_sec = d.wall_sec;
            self.min_nsec = d.wall_nsec;
            self.max_sec = d.wall_sec;
            self.max_nsec = d.wall_nsec;
        } else {
            const mn = audit_store.timeMin(
                self.min_sec,
                self.min_nsec,
                d.wall_sec,
                d.wall_nsec,
            );
            self.min_sec = mn.sec;
            self.min_nsec = mn.nsec;
            const mx = audit_store.timeMax(
                self.max_sec,
                self.max_nsec,
                d.wall_sec,
                d.wall_nsec,
            );
            self.max_sec = mx.sec;
            self.max_nsec = mx.nsec;
        }
    }

    fn finish(
        self: *const AuditBlockAccum,
        read_txn: *LmdbBackend.ReadTxn,
        next_seq: u64,
    ) !void {
        if (!self.active) return;
        if (audit_store.blockLastSeq(self.block) >= next_seq) return;
        var filter_key_buf: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        const filter_key = audit_store.blockKey(
            &filter_key_buf,
            audit_store.FILTER_PREFIX,
            self.block,
        );
        const stored_filter = (try read_txn.get(audit_store.NS_AUDIT_META, filter_key)) orelse
            return error.MissingAuditFilter;
        if (stored_filter.len != audit_store.BLOOM_BYTES) {
            return error.AuditFilterMismatch;
        }
        var state_key_buf: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        const state_key = audit_store.blockKey(
            &state_key_buf,
            audit_store.BLOCK_STATE_PREFIX,
            self.block,
        );
        const stored_state = (try read_txn.get(audit_store.NS_AUDIT_META, state_key)) orelse
            return error.MissingBlockState;
        const state = audit_store.decodeBlockState(stored_state) catch
            return error.MalformedBlockState;
        if (state.dirty) {
            // Partly cleaned block awaiting rebuild: stored filter may hold
            // extra bits for removed ids, but must keep every present bit and
            // its min/max range must bound the remaining records.
            for (0..audit_store.BLOOM_BYTES) |i| {
                if ((stored_filter[i] & self.filter[i]) != self.filter[i]) {
                    return error.AuditFilterMismatch;
                }
            }
            if (timeBefore(self.min_sec, self.min_nsec, state.min_wall_sec, state.min_wall_nsec) or
                timeBefore(state.max_wall_sec, state.max_wall_nsec, self.max_sec, self.max_nsec))
            {
                return error.AuditBlockStateMismatch;
            }
        } else {
            if (!std.mem.eql(u8, stored_filter, &self.filter)) {
                return error.AuditFilterMismatch;
            }
            if (state.min_wall_sec != self.min_sec or
                state.min_wall_nsec != self.min_nsec or
                state.max_wall_sec != self.max_sec or
                state.max_wall_nsec != self.max_nsec)
            {
                return error.AuditBlockStateMismatch;
            }
        }
    }
};

fn timeBefore(a_s: u64, a_n: u32, b_s: u64, b_n: u32) bool {
    return a_s < b_s or (a_s == b_s and a_n < b_n);
}

fn listedRangeHas(prune: *const audit_store.PruneState, seq: u64) bool {
    for (prune.ranges[0..prune.ranges_len]) |r| {
        if (seq < r.first_seq) return false;
        if (seq <= r.last_seq) return true;
    }
    return false;
}

fn handleGapSegment(
    result: *CheckResult,
    first: u64,
    last: u64,
    ranges_evicted: u64,
) !void {
    if (first > last) return;
    if (ranges_evicted == 0) return error.AuditSequenceGap;
    if (result.unverified_gaps_len < result.unverified_gaps.len) {
        result.unverified_gaps[result.unverified_gaps_len] = .{
            .first_seq = first,
            .last_seq = last,
        };
        result.unverified_gaps_len += 1;
    }
    result.unverified_gaps_total = std.math.add(
        u64,
        result.unverified_gaps_total,
        1,
    ) catch return error.AuditSequenceGap;
}

/// Listed prune ranges authorize their sequences. With `ranges_evicted == 0`
/// any other missing sequence fails validation; with overflow uncovered
/// missing segments are reported as `UnverifiedGap` warnings, never fatal.
fn validateSequenceGap(
    result: *CheckResult,
    first: u64,
    last: u64,
    prune: *const audit_store.PruneState,
) !void {
    if (first > last) return;
    var cur = first;
    for (prune.ranges[0..prune.ranges_len]) |r| {
        if (r.last_seq < cur) continue;
        if (r.first_seq > last) break;
        if (r.first_seq > cur) {
            try handleGapSegment(result, cur, @min(r.first_seq - 1, last), prune.ranges_evicted);
        }
        if (r.last_seq >= last) {
            cur = last +| 1;
            break;
        }
        if (r.last_seq >= cur) cur = r.last_seq + 1;
    }
    if (cur <= last) try handleGapSegment(result, cur, last, prune.ranges_evicted);
}

const RestoreTrack = struct {
    count: u64 = 0,
    max_seq: u64 = 0,
    consumed_restore_id: ?[16]u8 = null,
    state_log_id: [16]u8 = [_]u8{0} ** 16,
    consumed_match_found: bool = false,
    consumed_match_log_id_ok: bool = false,
    consumed_match_seq: u64 = 0,
};

fn processAuditRecord(
    key: []const u8,
    value: []const u8,
    record_state: *AuditRecordState,
    block_state: *AuditBlockAccum,
    read_txn: *LmdbBackend.ReadTxn,
    result: *CheckResult,
    next_seq: u64,
    prune: *const audit_store.PruneState,
    highest_seq: *u64,
    expunge_maps: *ExpungeAuditMaps,
    restore_track: *RestoreTrack,
) !void {
    if (key.len != audit_store.RECORD_KEY_LEN or key[0] != audit_store.RECORD_PREFIX) {
        return error.MalformedAuditRecordKey;
    }
    const seq = std.mem.readInt(u64, key[1..9], .big);
    const part = std.mem.readInt(u16, key[9..11], .big);
    if (seq == 0) return error.MalformedAuditRecordKey;
    const decoded = audit_store.decodeRecord(value) catch return error.MalformedAuditRecord;
    const rec_part = decoded.part orelse 0;
    if (rec_part != part) return error.PartMismatch;
    if (record_state.seq) |last_seq| {
        if (seq == last_seq) {
            if (!record_state.expecting_more) return error.UnexpectedPart;
            if (part != record_state.last_part + 1) return error.PartGap;
            if (record_state.last_op) |last_op| {
                if (last_op != decoded.op) return error.PartMismatch;
            }
        } else if (seq > last_seq) {
            if (record_state.expecting_more) return error.MissingPart;
            if (part != 0) return error.PartGap;
            try validateSequenceGap(result, last_seq + 1, seq - 1, prune);
        } else {
            return error.KeyOrder;
        }
    } else {
        if (part != 0) return error.PartGap;
        if (seq > 1) try validateSequenceGap(result, 1, seq - 1, prune);
    }
    if (decoded.part != null) {
        record_state.expecting_more = decoded.more.?;
        record_state.last_op = decoded.op;
    } else {
        if (part != 0) return error.PartMismatch;
        record_state.expecting_more = false;
        record_state.last_op = null;
    }
    if (record_state.seq == null or record_state.seq.? != seq) {
        if (listedRangeHas(prune, seq)) return error.PruneRangeCoversPresent;
        record_state.logical_count += 1;
    }
    record_state.seq = seq;
    record_state.last_part = part;
    if (seq > highest_seq.*) highest_seq.* = seq;
    const block = audit_store.blockNumberOfSeq(seq);
    if (!block_state.active) {
        block_state.start(block);
    } else if (block_state.block != block) {
        try block_state.finish(read_txn, next_seq);
        block_state.start(block);
    }
    block_state.add(&decoded);
    if (decoded.op == .restore) {
        restore_track.count += 1;
        if (seq > restore_track.max_seq) restore_track.max_seq = seq;
        if (restore_track.consumed_restore_id) |crid| {
            if (std.mem.eql(u8, &decoded.restore.?.restore_id, &crid)) {
                restore_track.consumed_match_found = true;
                restore_track.consumed_match_seq = seq;
                restore_track.consumed_match_log_id_ok = std.mem.eql(
                    u8,
                    &decoded.log_id,
                    &restore_track.state_log_id,
                );
            }
        }
    }
    if (decoded.op == .expunge_marker) {
        try checkExpungeMarkerProofs(
            &decoded,
            seq,
            read_txn,
            prune,
            expunge_maps,
        );
    } else if (decoded.redaction_count != null) {
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(value, &digest, .{});
        try expunge_maps.redacted_digests.put(recordPosKey(seq, part), digest);
    }
}

const AuditRecordsScanContext = struct {
    failure: *Failure,
    read_txn: *LmdbBackend.ReadTxn,
    result: *CheckResult,
    next_seq: u64,
    prune: *const audit_store.PruneState,
    record_state: *AuditRecordState,
    block_state: *AuditBlockAccum,
    highest_seq: *u64,
    expunge_maps: *ExpungeAuditMaps,
    restore_track: *RestoreTrack,

    fn onRecord(self: *AuditRecordsScanContext, key: []const u8, value: []const u8) bool {
        processAuditRecord(
            key,
            value,
            self.record_state,
            self.block_state,
            self.read_txn,
            self.result,
            self.next_seq,
            self.prune,
            self.highest_seq,
            self.expunge_maps,
            self.restore_track,
        ) catch |err| {
            const name: []const u8 = switch (err) {
                error.OutOfMemory => "OutOfMemory",
                error.PruneRangeCoversPresent => "MalformedPruneState",
                error.MissingAuditFilter => "MissingAuditFilter",
                error.AuditFilterMismatch => "AuditFilterMismatch",
                error.MissingBlockState => "MissingBlockState",
                error.MalformedBlockState => "MalformedBlockState",
                error.AuditBlockStateMismatch => "AuditBlockStateMismatch",
                error.MalformedAuditRecordKey => "MalformedAuditRecordKey",
                error.AuditSequenceGap => "AuditSequenceGap",
                error.DuplicateExpungeMarkerId => "DuplicateExpungeMarkerId",
                error.MalformedExpungeProof => "MalformedExpungeProof",
                else => "MalformedAuditRecord",
            };
            if (err == error.OutOfMemory) {
                self.failure.set(
                    "OutOfMemory",
                    "data.mdb",
                    audit_store.NS_AUDIT,
                    "audit record",
                    "out of memory while checking audit expunge maps",
                    .{},
                );
            } else {
                self.failure.set(
                    name,
                    "data.mdb",
                    audit_store.NS_AUDIT,
                    "audit record",
                    "invalid audit record: {s}",
                    .{@errorName(err)},
                );
            }
            return false;
        };
        return true;
    }
};

fn scanAuditRecords(
    read_txn: *LmdbBackend.ReadTxn,
    result: *CheckResult,
    failure: *Failure,
    state: *const audit_store.State,
    next_seq: u64,
    prune: *const audit_store.PruneState,
    last_expunge_summary: *?ExpungeSummaryInfo,
) bool {
    var highest_seq: u64 = 0;
    var record_state: AuditRecordState = .{};
    var block_state: AuditBlockAccum = .{};
    var expunge_maps = ExpungeAuditMaps.init();
    defer expunge_maps.deinit();
    var restore_track: RestoreTrack = .{
        .consumed_restore_id = state.consumed_restore_id,
        .state_log_id = state.log_id,
    };
    var ctx = AuditRecordsScanContext{
        .failure = failure,
        .read_txn = read_txn,
        .result = result,
        .next_seq = next_seq,
        .prune = prune,
        .record_state = &record_state,
        .block_state = &block_state,
        .highest_seq = &highest_seq,
        .expunge_maps = &expunge_maps,
        .restore_track = &restore_track,
    };
    if (!scanTree(
        read_txn,
        result,
        failure,
        audit_store.NS_AUDIT,
        "audit record",
        &ctx,
        AuditRecordsScanContext.onRecord,
    )) return false;
    if (record_state.expecting_more) {
        failure.set(
            "MalformedAuditRecord",
            "data.mdb",
            audit_store.NS_AUDIT,
            "audit record",
            "multi-part audit record has no final part",
            .{},
        );
        return false;
    }
    block_state.finish(read_txn, next_seq) catch |err| {
        const name: []const u8 = switch (err) {
            error.MissingAuditFilter => "MissingAuditFilter",
            error.AuditFilterMismatch => "AuditFilterMismatch",
            error.MissingBlockState => "MissingBlockState",
            error.MalformedBlockState => "MalformedBlockState",
            error.AuditBlockStateMismatch => "AuditBlockStateMismatch",
            else => "MalformedAuditMeta",
        };
        failure.set(
            name,
            "data.mdb",
            audit_store.NS_AUDIT_META,
            "audit block state",
            "audit block validation failed: {s}",
            .{@errorName(err)},
        );
        return false;
    };
    if (highest_seq >= next_seq) {
        failure.set(
            "AuditStateNotAboveHighest",
            "data.mdb",
            audit_store.NS_AUDIT_META,
            "audit state",
            "next_seq {d} is not above the highest record sequence {d}",
            .{ next_seq, highest_seq },
        );
        return false;
    }
    const last_present = record_state.seq orelse 0;
    if (next_seq > 0 and last_present < next_seq - 1) {
        validateSequenceGap(result, last_present + 1, next_seq - 1, prune) catch {
            failure.set(
                "AuditSequenceGap",
                "data.mdb",
                audit_store.NS_AUDIT,
                "audit record",
                "audit sequences {d}..{d} are missing",
                .{ last_present + 1, next_seq - 1 },
            );
            return false;
        };
    }
    if (next_seq == 0 or record_state.logical_count > next_seq - 1) {
        failure.set(
            "MalformedPruneState",
            "data.mdb",
            audit_store.NS_AUDIT_META,
            "audit prune state",
            "present sequence count {d} exceeds assigned sequences",
            .{record_state.logical_count},
        );
        return false;
    }
    const missing_count = (next_seq - 1) - record_state.logical_count;
    if (prune.removed_records != missing_count or
        ((prune.removed_records == 0) != (prune.removed_bytes == 0)))
    {
        failure.set(
            "MalformedPruneState",
            "data.mdb",
            audit_store.NS_AUDIT_META,
            "audit prune state",
            "prune removed_records {d} bytes {d} do not match missing sequence count {d}",
            .{ prune.removed_records, prune.removed_bytes, missing_count },
        );
        return false;
    }
    var rit = expunge_maps.redacted_digests.keyIterator();
    while (rit.next()) |k| {
        if (!expunge_maps.covered_redacted.contains(k.*)) {
            failure.set(
                "UnprovenRedactedRecord",
                "data.mdb",
                audit_store.NS_AUDIT,
                "audit record",
                "redacted audit record lacks a matching marker proof",
                .{},
            );
            return false;
        }
    }
    // Restore record / 0x00state link: a restore record implies a consumed id;
    // when the consumed record is present its log id matches 0x00state.log_id
    // and no later restore record exists. Consumed record pruned away is fine
    // (sequence gap checks above account for pruned sequences).
    if (restore_track.count > 0 and restore_track.consumed_restore_id == null) {
        failure.set(
            "AuditRestoreStateMismatch",
            "data.mdb",
            audit_store.NS_AUDIT_META,
            "audit state",
            "restore record present but 0x00state has no consumed restore id",
            .{},
        );
        return false;
    }
    if (restore_track.consumed_restore_id != null and restore_track.consumed_match_found) {
        if (!restore_track.consumed_match_log_id_ok or
            restore_track.consumed_match_seq != restore_track.max_seq)
        {
            failure.set(
                "AuditRestoreStateMismatch",
                "data.mdb",
                audit_store.NS_AUDIT_META,
                "audit state",
                "consumed restore record log_id or order does not match 0x00state",
                .{},
            );
            return false;
        }
    }
    last_expunge_summary.* = expunge_maps.last_summary;
    return true;
}

fn blockHasRecordsInRead(
    read_txn: *LmdbBackend.ReadTxn,
    block: u64,
    next_seq: u64,
) !bool {
    var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
    const start_key = audit_store.recordKey(&kb, audit_store.blockFirstSeq(block), 0);
    var it = try read_txn.iteratorFrom(
        audit_store.NS_AUDIT,
        &[_]u8{audit_store.RECORD_PREFIX},
        start_key,
    );
    defer it.deinit();
    const entry = (try it.next()) orelse return false;
    const seq = audit_store.keySeq(entry.key) orelse return error.MalformedAuditRecordKey;
    return audit_store.blockNumberOfSeq(seq) == block and seq < next_seq;
}

fn validatePruneMeta(
    value: []const u8,
    next_seq: u64,
) !void {
    const prune = audit_store.decodePrune(value) catch return error.MalformedPruneState;
    for (prune.ranges[0..prune.ranges_len], 0..) |r, i| {
        if (r.first_seq < 1 or r.last_seq < r.first_seq or r.last_seq >= next_seq) {
            return error.MalformedPruneState;
        }
        if (i > 0 and r.first_seq <= prune.ranges[i - 1].last_seq + 1) {
            return error.MalformedPruneState;
        }
    }
}

fn checkExpungeSummaryLink(
    read_txn: *LmdbBackend.ReadTxn,
    prune: *const audit_store.PruneState,
    last_summary: ?ExpungeSummaryInfo,
    failure: *Failure,
) bool {
    const last_raw = read_txn.get(
        audit_store.NS_AUDIT_META,
        audit_store.KEY_EXPUNGE_LAST,
    ) catch {
        failure.set(
            "MalformedExpungeLast",
            "data.mdb",
            audit_store.NS_AUDIT_META,
            "audit expunge summary",
            "last expunge summary metadata read failed",
            .{},
        );
        return false;
    };
    const last_opt = if (last_raw) |raw|
        audit_store.decodeExpungeLast(raw) catch {
            failure.set(
                "MalformedExpungeLast",
                "data.mdb",
                audit_store.NS_AUDIT_META,
                "audit expunge summary",
                "last expunge summary metadata failed decode",
                .{},
            );
            return false;
        }
    else
        null;
    if (last_opt) |last| {
        var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
        const key = audit_store.recordKey(&kb, last.summary_seq, 0);
        const raw = read_txn.get(audit_store.NS_AUDIT, key) catch {
            failure.set(
                "MalformedExpungeLast",
                "data.mdb",
                audit_store.NS_AUDIT,
                "audit record",
                "summary marker lookup failed",
                .{},
            );
            return false;
        };
        if (raw) |bytes| {
            const d = audit_store.decodeRecord(bytes) catch {
                failure.set(
                    "MalformedExpungeLast",
                    "data.mdb",
                    audit_store.NS_AUDIT,
                    "audit record",
                    "summary marker failed decode",
                    .{},
                );
                return false;
            };
            var ok = d.op == .expunge_marker and !d.has_proofs_field and
                d.expunge_records_changed != null and
                d.expunge_records_changed.? == last.records_changed and
                d.expunge_fields_redacted != null and
                d.expunge_fields_redacted.? == last.fields_redacted and
                d.wall_sec == last.wall_sec and d.wall_nsec == last.wall_nsec;
            if (d.marker_id) |mid| {
                ok = ok and std.mem.eql(u8, &mid, &last.receipt_id);
            } else ok = false;
            if (!ok or last_summary == null or last_summary.?.seq != last.summary_seq) {
                failure.set(
                    "MalformedExpungeLast",
                    "data.mdb",
                    audit_store.NS_AUDIT,
                    "audit record",
                    "summary marker does not match last expunge summary metadata",
                    .{},
                );
                return false;
            }
        } else if (!listedRangeHas(prune, last.summary_seq) and prune.ranges_evicted == 0) {
            failure.set(
                "MalformedExpungeLast",
                "data.mdb",
                audit_store.NS_AUDIT_META,
                "audit expunge summary",
                "summary marker sequence missing outside prune ranges",
                .{},
            );
            return false;
        }
        return true;
    }
    if (last_summary != null) {
        failure.set(
            "MalformedExpungeLast",
            "data.mdb",
            audit_store.NS_AUDIT_META,
            "audit expunge summary",
            "summary marker present without last expunge summary metadata",
            .{},
        );
        return false;
    }
    return true;
}

fn validateAuditMetaRecord(
    key: []const u8,
    value: []const u8,
    read_txn: *LmdbBackend.ReadTxn,
    next_seq: u64,
) !void {
    if (std.mem.eql(u8, key, audit_store.KEY_STATE)) {
        const state = audit_store.decodeState(value) catch return error.MalformedAuditState;
        if (state.next_seq != next_seq) return error.MalformedAuditState;
        return;
    }
    if (std.mem.eql(u8, key, audit_store.KEY_PRUNE)) {
        try validatePruneMeta(value, next_seq);
        return;
    }
    if (std.mem.eql(u8, key, audit_store.KEY_EXPUNGE)) {
        const job = audit_store.decodeExpungeJob(value) catch
            return error.MalformedExpungeJob;
        if (job.pos_seq < 1 or job.pos_seq > next_seq) return error.MalformedExpungeJob;
        return;
    }
    if (std.mem.eql(u8, key, audit_store.KEY_EXPUNGE_LAST)) {
        const last = audit_store.decodeExpungeLast(value) catch
            return error.MalformedExpungeLast;
        if (last.summary_seq == 0 or last.summary_seq >= next_seq) {
            return error.MalformedExpungeLast;
        }
        return;
    }
    if (key.len == audit_store.BLOCK_KEY_LEN and key[0] == audit_store.FILTER_PREFIX) {
        const block = std.mem.readInt(u64, key[1..9], .big);
        if (audit_store.blockLastSeq(block) >= next_seq) return error.FilterForOpenBlock;
        if (!try blockHasRecordsInRead(read_txn, block, next_seq)) {
            return error.OrphanAuditMeta;
        }
        if (value.len != audit_store.BLOOM_BYTES) return error.MalformedAuditFilter;
        var state_key_buf: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        const state_key = audit_store.blockKey(
            &state_key_buf,
            audit_store.BLOCK_STATE_PREFIX,
            block,
        );
        const state = (try read_txn.get(audit_store.NS_AUDIT_META, state_key)) orelse
            return error.MissingBlockState;
        _ = audit_store.decodeBlockState(state) catch return error.MalformedBlockState;
        return;
    }
    if (key.len == audit_store.BLOCK_KEY_LEN and key[0] == audit_store.BLOCK_STATE_PREFIX) {
        const block = std.mem.readInt(u64, key[1..9], .big);
        if (audit_store.blockLastSeq(block) >= next_seq) return error.BlockStateForOpenBlock;
        if (!try blockHasRecordsInRead(read_txn, block, next_seq)) {
            return error.OrphanAuditMeta;
        }
        _ = audit_store.decodeBlockState(value) catch return error.MalformedBlockState;
        var filter_key_buf: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        const filter_key = audit_store.blockKey(
            &filter_key_buf,
            audit_store.FILTER_PREFIX,
            block,
        );
        const filter = (try read_txn.get(audit_store.NS_AUDIT_META, filter_key)) orelse
            return error.MissingAuditFilter;
        if (filter.len != audit_store.BLOOM_BYTES) return error.MalformedAuditFilter;
        return;
    }
    return error.UnknownAuditMetaKey;
}

const AuditMetaScanContext = struct {
    failure: *Failure,
    read_txn: *LmdbBackend.ReadTxn,
    next_seq: u64,

    fn onRecord(self: *AuditMetaScanContext, key: []const u8, value: []const u8) bool {
        validateAuditMetaRecord(key, value, self.read_txn, self.next_seq) catch |err| {
            const name: []const u8 = switch (err) {
                error.OrphanAuditMeta => "OrphanAuditMeta",
                error.MalformedAuditState => "MalformedAuditState",
                error.MalformedPruneState => "MalformedPruneState",
                error.MalformedExpungeJob => "MalformedExpungeJob",
                error.MalformedExpungeLast => "MalformedExpungeLast",
                error.MalformedAuditFilter => "MalformedAuditFilter",
                error.MissingAuditFilter => "MissingAuditFilter",
                error.FilterForOpenBlock => "MalformedAuditFilter",
                error.MalformedBlockState => "MalformedBlockState",
                error.MissingBlockState => "MissingBlockState",
                error.BlockStateForOpenBlock => "MalformedBlockState",
                error.UnknownAuditMetaKey => "UnknownAuditMetaKey",
                else => "MalformedAuditMeta",
            };
            self.failure.set(
                name,
                "data.mdb",
                audit_store.NS_AUDIT_META,
                "audit metadata",
                "invalid audit metadata record: {s}",
                .{@errorName(err)},
            );
            return false;
        };
        return true;
    }
};

fn scanAuditMeta(
    read_txn: *LmdbBackend.ReadTxn,
    result: *CheckResult,
    failure: *Failure,
    next_seq: u64,
) bool {
    var ctx = AuditMetaScanContext{
        .failure = failure,
        .read_txn = read_txn,
        .next_seq = next_seq,
    };
    return scanTree(
        read_txn,
        result,
        failure,
        audit_store.NS_AUDIT_META,
        "audit metadata",
        &ctx,
        AuditMetaScanContext.onRecord,
    );
}

fn childScan(
    data_fd: posix.fd_t,
    initial_data: posix.Stat,
    dir_path: []const u8,
    key_file: ?[]const u8,
    expected_uid: u32,
    options: *const Options,
    result: *CheckResult,
    failure: *Failure,
) ChildTag {
    var stored_meta: StoredMeta = undefined;
    if (!readStoredMeta(data_fd, @intCast(initial_data.size), failure, &stored_meta)) {
        return .failed;
    }
    if (!checkPageHeaders(data_fd, stored_meta, failure)) return .failed;
    if (!checkAddressSpaceHeadroom(options.map_size, failure)) return .failed;

    var db = LmdbBackend.open(dir_path, .{
        .max_namespaces = 16,
        .map_size = @intCast(options.map_size),
        .create = false,
        .read_only = true,
        .no_lock = true,
        .namespaces = &.{},
        .max_readers = 1,
    }) catch |err| {
        childLmdbError(failure, null, "database", "LMDB open failed", @errorName(err));
        return .failed;
    };
    defer db.close();

    const env_stat = db.dataFileStat() orelse {
        failure.set("BackupDamaged", "data.mdb", null, "file", "cannot stat LMDB data descriptor", .{});
        return .failed;
    };
    if (!sameInode(initial_data, env_stat)) {
        failure.set("InodeMismatch", "data.mdb", null, "file", "LMDB opened dev/ino {d}/{d}, hashed file is {d}/{d}", .{
            env_stat.dev, env_stat.ino, initial_data.dev, initial_data.ino,
        });
        return .failed;
    }
    if (!statSame(initial_data, env_stat)) {
        failure.set("FileChanged", "data.mdb", null, "file", "LMDB descriptor changed after hashing", .{});
        return .failed;
    }
    const info = db.envInfo() catch |err| {
        childLmdbError(failure, null, "metadata", "LMDB env info failed", @errorName(err));
        return .failed;
    };
    const env_stat_info = db.env.stat() catch |err| {
        childLmdbError(failure, null, "metadata", "LMDB stat failed", @errorName(err));
        return .failed;
    };
    if (info.last_pg != stored_meta.last_pg or info.txnid != stored_meta.txnid or
        env_stat_info.psize != stored_meta.page_size)
    {
        failure.set("FileChanged", "data.mdb", null, "metadata", "LMDB metadata changed after the length check", .{});
        return .failed;
    }
    result.map_size_configured = options.map_size;
    result.map_size_backup = stored_meta.map_size;
    result.map_size_mapped = info.map_size;

    // Exact namespace set from the unnamed main DB before opening any
    // application namespace. Accept either the pre-audit seven or the
    // nine-namespace schema.
    var new_schema = false;
    {
        var txn = lmdb.Transaction.init(db.env, .{ .mode = .ReadOnly }) catch |err| {
            childLmdbError(failure, null, "namespace", "cannot start namespace scan", @errorName(err));
            return .failed;
        };
        defer txn.abort();
        const main_db = lmdb.Database.open(txn, null, .{}) catch |err| {
            childLmdbError(failure, null, "namespace", "cannot open main database", @errorName(err));
            return .failed;
        };
        var cursor = main_db.cursor() catch |err| {
            childLmdbError(failure, null, "namespace", "cannot open namespace cursor", @errorName(err));
            return .failed;
        };
        defer cursor.deinit();
        var seen = [_]bool{false} ** NAMESPACES.len;
        var first = true;
        while (true) {
            const maybe = if (first)
                cursor.goToFirst() catch |err| {
                    childLmdbError(failure, null, "namespace", "namespace scan failed", @errorName(err));
                    return .failed;
                }
            else
                cursor.goToNext() catch |err| {
                    childLmdbError(failure, null, "namespace", "namespace scan failed", @errorName(err));
                    return .failed;
                };
            first = false;
            const name = maybe orelse break;
            var ns_buf: [MAX_NS]u8 = undefined;
            const n = @min(name.len, ns_buf.len);
            @memcpy(ns_buf[0..n], name[0..n]);
            const value = cursor.getCurrentValue() catch |err| {
                childLmdbError(failure, ns_buf[0..n], "namespace", "namespace value read failed", @errorName(err));
                return .failed;
            };
            if (value.len != @sizeOf(RawMdbDb)) {
                failure.set(
                    "NamespaceEntryInvalid",
                    "data.mdb",
                    ns_buf[0..n],
                    "namespace",
                    "namespace entry is {d} bytes, expected {d}",
                    .{ value.len, @sizeOf(RawMdbDb) },
                );
                return .failed;
            }
            var known: ?usize = null;
            for (NAMESPACES, 0..) |expected, i| {
                if (std.mem.eql(u8, name, expected)) {
                    known = i;
                    break;
                }
            }
            if (known) |i| {
                seen[i] = true;
            } else {
                failure.set("NamespaceExtra", "data.mdb", ns_buf[0..n], "namespace", "unexpected namespace in database", .{});
                return .failed;
            }
        }
        var all_old = true;
        for (0..OLD_NAMESPACES.len) |i| {
            if (!seen[i]) all_old = false;
        }
        var all_new = true;
        for (NAMESPACES, 0..) |_, i| {
            if (!seen[i]) all_new = false;
        }
        if (all_new) {
            new_schema = true;
        } else if (!(all_old and !seen[7] and !seen[8])) {
            for (NAMESPACES, 0..) |expected, i| {
                if (!seen[i]) {
                    failure.set(
                        "NamespaceMissing",
                        "data.mdb",
                        expected,
                        "namespace",
                        "required namespace is missing",
                        .{},
                    );
                    return .failed;
                }
            }
            unreachable;
        }
    }
    const schema_names: []const []const u8 = if (new_schema) NAMESPACES[0..] else OLD_NAMESPACES;
    db.openNamespaces(schema_names) catch |err| {
        childLmdbError(failure, null, "namespace", "cannot open required namespaces", @errorName(err));
        return .failed;
    };

    var read_txn = db.readTxn() catch |err| {
        childLmdbError(failure, null, "database", "cannot start read transaction", @errorName(err));
        return .failed;
    };
    defer read_txn.abort();

    const marker = read_txn.get(
        credential_store.NS_CREDENTIALS,
        audit_store.SCHEMA_MARKER_KEY,
    ) catch |err| {
        scanFailure(failure, credential_store.NS_CREDENTIALS, "schema marker", @errorName(err));
        return .failed;
    };
    if (new_schema) {
        const marker_value = marker orelse {
            failure.set(
                "MissingSchemaMarker",
                "data.mdb",
                credential_store.NS_CREDENTIALS,
                "schema marker",
                "credential schema marker is missing",
                .{},
            );
            return .failed;
        };
        if (!std.mem.eql(u8, marker_value, audit_store.SCHEMA_MARKER_VALUE)) {
            failure.set(
                "InvalidSchemaMarker",
                "data.mdb",
                credential_store.NS_CREDENTIALS,
                "schema marker",
                "credential schema marker has an invalid value",
                .{},
            );
            return .failed;
        }
    } else if (marker != null) {
        failure.set(
            "InvalidSchemaMarker",
            "data.mdb",
            credential_store.NS_CREDENTIALS,
            "schema marker",
            "pre-audit backup contains a schema marker",
            .{},
        );
        return .failed;
    }

    var audit_next_seq: u64 = 0;
    var audit_state: audit_store.State = .{};
    var audit_prune: audit_store.PruneState = .{};
    if (new_schema) {
        const state_raw = read_txn.get(
            audit_store.NS_AUDIT_META,
            audit_store.KEY_STATE,
        ) catch |err| {
            scanFailure(failure, audit_store.NS_AUDIT_META, "audit state", @errorName(err));
            return .failed;
        };
        const state_value = state_raw orelse {
            failure.set(
                "MissingAuditState",
                "data.mdb",
                audit_store.NS_AUDIT_META,
                "audit state",
                "audit state record is missing",
                .{},
            );
            return .failed;
        };
        const state = audit_store.decodeState(state_value) catch |err| {
            failure.set(
                "MalformedAuditState",
                "data.mdb",
                audit_store.NS_AUDIT_META,
                "audit state",
                "invalid audit state record: {s}",
                .{@errorName(err)},
            );
            return .failed;
        };
        audit_next_seq = state.next_seq;
        audit_state = state;
        const prune_raw = read_txn.get(
            audit_store.NS_AUDIT_META,
            audit_store.KEY_PRUNE,
        ) catch |err| {
            scanFailure(failure, audit_store.NS_AUDIT_META, "audit prune state", @errorName(err));
            return .failed;
        };
        const prune_value = prune_raw orelse {
            failure.set(
                "MissingPruneState",
                "data.mdb",
                audit_store.NS_AUDIT_META,
                "audit prune state",
                "audit prune record is missing",
                .{},
            );
            return .failed;
        };
        audit_prune = audit_store.decodePrune(prune_value) catch |err| {
            failure.set(
                "MalformedPruneState",
                "data.mdb",
                audit_store.NS_AUDIT_META,
                "audit prune state",
                "invalid audit prune record: {s}",
                .{@errorName(err)},
            );
            return .failed;
        };
    }

    // Structure, schema and searchability scan of every namespace.
    if (!scanNamespace(&read_txn, result, failure, NAMESPACES[0], "identity", "MalformedIdentity", checkIdentityRecord))
        return .failed;
    if (!scanNamespace(&read_txn, result, failure, NAMESPACES[1], "identity index", "MalformedIdentityIndex", checkIdentityIndexRecord))
        return .failed;
    if (!scanNamespace(&read_txn, result, failure, NAMESPACES[2], "group", "MalformedGroup", checkGroupRecord))
        return .failed;
    if (!scanNamespace(&read_txn, result, failure, NAMESPACES[3], "group index", "MalformedGroupIndex", checkGroupIndexRecord))
        return .failed;
    if (!scanNamespace(&read_txn, result, failure, NAMESPACES[4], "credential key", "MalformedCredentialKey", checkCredentialKeyRecord))
        return .failed;
    if (!scanNamespace(&read_txn, result, failure, NAMESPACES[5], "edge", "MalformedEdge", checkEdgeRecord))
        return .failed;
    if (!scanNamespace(&read_txn, result, failure, NAMESPACES[6], "reverse edge", "MalformedReverseEdge", checkEdgeRecord))
        return .failed;
    if (new_schema) {
        var last_expunge_summary: ?ExpungeSummaryInfo = null;
        if (!scanAuditRecords(
            &read_txn,
            result,
            failure,
            &audit_state,
            audit_next_seq,
            &audit_prune,
            &last_expunge_summary,
        )) {
            return .failed;
        }
        if (!scanAuditMeta(&read_txn, result, failure, audit_next_seq)) return .failed;
        if (!checkExpungeSummaryLink(
            &read_txn,
            &audit_prune,
            last_expunge_summary,
            failure,
        )) return .failed;
    }
    if (!checkIdentityIndexReferences(&read_txn, result, failure)) return .failed;
    if (!checkGroupIndexReferences(&read_txn, result, failure)) return .failed;
    if (!checkEdgeReferences(&read_txn, result, failure)) return .failed;

    if (key_file) |path| {
        var file_ring: credential_crypto.KeyRing = .{};
        defer file_ring.wipe();
        var key_diag: credential_key.Diagnostic = .{};
        credential_key.loadKeyFile(
            std.heap.page_allocator,
            path,
            expected_uid,
            &file_ring,
            &key_diag,
        ) catch |err| {
            if (isOutOfMemoryErr(err)) {
                failure.set("OutOfMemory", path, "credentials", "credential check record", "out of memory while reading key file", .{});
                return .failed;
            }
            if (err == error.OpenFailed and std.mem.eql(u8, key_diag.reason, "NOENT")) {
                result.status = .credential_checks_not_run;
                result.partial_reason = .key_file_not_found;
                result.key_ids_len = 0;
                return finishChildScan(data_fd, initial_data, &db, result, failure);
            }
            failure.set("KeyFileLoadFailed", path, "credentials", "credential check record", "{s} (line {d}: {s})", .{
                @errorName(err), key_diag.line, key_diag.reason,
            });
            return .failed;
        };

        var startup: credential_store.Startup = .{};
        var startup_diag: credential_store.StartupDiagnostic = .{};
        const have_checks = CredentialStore.verifyChecksIn(
            &read_txn,
            &file_ring,
            &startup,
            &startup_diag,
        ) catch |err| {
            switch (err) {
                error.CredentialHeaderCorrupt => failure.set("CredentialHeaderCorrupt", "data.mdb", NAMESPACES[4], "credential check record", "key id {x:0>8}: {s}", .{
                    startup_diag.key_id, startup_diag.reason,
                }),
                error.MissingDatabaseKey => failure.set("MissingDatabaseKey", path, NAMESPACES[4], "credential check record", "database lists key id {x:0>8} missing from key file", .{
                    startup_diag.key_id,
                }),
                error.CredentialCheckFailed => failure.set("CredentialCheckFailed", path, NAMESPACES[4], "credential check record", "key id {x:0>8}: {s}", .{
                    startup_diag.key_id, startup_diag.reason,
                }),
                error.ActiveKeyNotInDatabase => failure.set("ActiveKeyNotInDatabase", path, NAMESPACES[4], "credential check record", "active key id {x:0>8} is not listed by the database", .{
                    file_ring.active_key_id,
                }),
                error.PlaintextDatabase => failure.set("PlaintextDatabase", "data.mdb", NAMESPACES[4], "credential check record", "user records exist but no credential check records exist", .{}),
                else => scanFailure(failure, NAMESPACES[4], "credential check record", @errorName(err)),
            }
            return .failed;
        };
        if (!have_checks) {
            const user_records = CredentialStore.hasUserRecordsIn(&read_txn) catch |err| {
                scanFailure(failure, NAMESPACES[4], "credential check record", @errorName(err));
                return .failed;
            };
            if (user_records) {
                failure.set("PlaintextDatabase", "data.mdb", NAMESPACES[4], "credential check record", "user records exist but no credential check records exist", .{});
            } else {
                failure.set("MissingCheckRecord", "data.mdb", NAMESPACES[4], "credential check record", "database has no credential check records", .{});
            }
            return .failed;
        }
        result.check_record_count = startup.count;
        for (startup.idsSlice()) |key_id| addKeyId(result, key_id);

        var ring_failure: credential_key.SyscallFailure = .{};
        const process_ring = credential_key.initLocked(&ring_failure) catch |err| {
            failure.set("KeyRingLockFailed", path, null, null, "{s} ({s}, errno {d})", .{
                @errorName(err), ring_failure.call, @intFromEnum(ring_failure.errno),
            });
            return .failed;
        };
        defer credential_key.wipeAndUnlock(process_ring);
        process_ring.active_key_id = startup.active_key_id;
        for (startup.idsSlice()) |key_id| {
            const key = file_ring.lookup(key_id) orelse {
                failure.set("MissingDatabaseKey", path, NAMESPACES[4], "credential check record", "key id {x:0>8} missing from key file", .{key_id});
                return .failed;
            };
            process_ring.add(key_id, key) catch |err| {
                failure.set("CredentialHeaderCorrupt", path, NAMESPACES[4], "credential check record", "cannot build key ring for key id {x:0>8}: {s}", .{ key_id, @errorName(err) });
                return .failed;
            };
        }
        file_ring.wipe();

        result.credential_count = 0;
        {
            var it = read_txn.iterator(NAMESPACES[4], "") catch |err| {
                scanFailure(failure, NAMESPACES[4], "credential", @errorName(err));
                return .failed;
            };
            defer it.deinit();
            while (true) {
                const maybe = it.next() catch |err| {
                    scanFailure(failure, NAMESPACES[4], "credential", @errorName(err));
                    return .failed;
                };
                const entry = maybe orelse break;
                if (entry.key.len > 0 and entry.key[0] == 0) continue;
                {
                    var plain: credential_crypto.PlaintextBuf = .{};
                    defer plain.wipe();
                    const validated = CredentialStore.validateUserRecord(
                        process_ring,
                        entry.key,
                        entry.value,
                        &plain,
                    ) catch |err| {
                        if (err == error.MalformedCredentialKey) {
                            failure.set("MalformedCredentialKey", "data.mdb", NAMESPACES[4], "credential key", "credential key is not identity NUL type", .{});
                        } else {
                            const damage = credential_store.lastDamage();
                            var kind_buf: [MAX_KIND]u8 = undefined;
                            const type_name = if (damage.type_name.len > 0) damage.type_name else "user";
                            const kind = std.fmt.bufPrint(&kind_buf, "{s} credential", .{type_name}) catch "credential";
                            failure.set(
                                "CredentialDamaged",
                                "data.mdb",
                                NAMESPACES[4],
                                kind,
                                "identity {s}: {s} (key id {x:0>8}, version {d})",
                                .{
                                    damage.identity(),
                                    if (damage.reason.len > 0) damage.reason else "Invalid",
                                    damage.key_id,
                                    damage.version,
                                },
                            );
                        }
                        return .failed;
                    };
                    // Writer paths guarantee every credential names an existing
                    // identity that is not deleted; deleted identities have no
                    // credentials in the same write batch.
                    const identity_data = read_txn.get(NAMESPACES[0], validated.parsed.identity_id) catch |err| {
                        scanFailure(failure, NAMESPACES[4], "credential", @errorName(err));
                        return .failed;
                    };
                    const raw_identity = identity_data orelse {
                        referenceFailure(failure, NAMESPACES[4], "credential", "credential identity is missing");
                        return .failed;
                    };
                    const identity_view = identity_store.decodeIdentityView(raw_identity) catch {
                        referenceFailure(failure, NAMESPACES[4], "credential", "credential identity is invalid");
                        return .failed;
                    };
                    if (identity_view.status == .deleted) {
                        referenceFailure(failure, NAMESPACES[4], "credential", "credential identity is deleted");
                        return .failed;
                    }
                    result.credential_count += 1;
                    addKeyId(result, validated.key_id);
                }
            }
        }
        sortKeyIds(result);
    } else {
        result.status = .credential_checks_not_run;
        result.partial_reason = .key_file_not_configured;
        result.key_ids_len = 0;
        return finishChildScan(data_fd, initial_data, &db, result, failure);
    }

    return finishChildScan(data_fd, initial_data, &db, result, failure);
}

fn finishChildScan(
    data_fd: posix.fd_t,
    initial_data: posix.Stat,
    db: *const LmdbBackend,
    result: *CheckResult,
    failure: *Failure,
) ChildTag {
    const final_data = posix.fstat(data_fd) catch |err| {
        failure.set("FileChanged", "data.mdb", null, "file", "hashed descriptor stat failed: {s}", .{@errorName(err)});
        return .failed;
    };
    if (!statSame(initial_data, final_data)) {
        failure.set("FileChanged", "data.mdb", null, "file", "file size or metadata changed during validation", .{});
        return .failed;
    }
    const final_env = db.dataFileStat() orelse {
        failure.set("BackupDamaged", "data.mdb", null, "file", "cannot stat LMDB data descriptor at end", .{});
        return .failed;
    };
    if (!sameInode(initial_data, final_env)) {
        failure.set("InodeMismatch", "data.mdb", null, "file", "LMDB descriptor changed inode during validation", .{});
        return .failed;
    }
    if (!statSame(initial_data, final_env)) {
        failure.set("FileChanged", "data.mdb", null, "file", "file size or modification time changed during validation", .{});
        return .failed;
    }
    if (result.status == .verified) return .verified;
    return .credentials_not_run;
}

const FreeBsdProcctl = struct {
    extern "c" fn procctl(idtype: c_int, id: c_int, cmd: c_int, data: ?*anyopaque) c_int;
};

const ParentTie = enum { armed, parent_gone, failed };

fn tieChildToParent(parent_pid: posix.pid_t, failure: *Failure) ParentTie {
    if (comptime builtin.os.tag == .freebsd) {
        var signal: c_int = @intCast(posix.SIG.KILL);
        while (true) {
            const rc = FreeBsdProcctl.procctl(0, 0, 11, @ptrCast(&signal));
            if (rc == 0) break;
            const err = posix.errno(rc);
            if (err == .INTR) continue;
            failure.set(
                "ProcctlFailed",
                "validation process",
                null,
                "process",
                "procctl(P_PID, 0, PROC_PDEATHSIG_CTL) failed: errno {d}",
                .{@intFromEnum(err)},
            );
            return .failed;
        }
    } else if (comptime builtin.os.tag == .linux) {
        const rc = std.os.linux.prctl(
            @intFromEnum(std.os.linux.PR.SET_PDEATHSIG),
            @intCast(posix.SIG.KILL),
            0,
            0,
            0,
        );
        const err = std.os.linux.E.init(rc);
        if (err != .SUCCESS) {
            failure.set(
                "ProcctlFailed",
                "validation process",
                null,
                "process",
                "prctl(PR_SET_PDEATHSIG) failed: errno {d}",
                .{@intFromEnum(err)},
            );
            return .failed;
        }
    }
    if (std.c.getppid() != parent_pid) return .parent_gone;
    return .armed;
}

fn sendChildMessage(write_fd: posix.fd_t, options: *const Options, msg: *const ChildMessage) noreturn {
    var encoded_buf: [CHILD_MESSAGE_LEN]u8 = undefined;
    const encoded = encodeChildMessage(msg, &encoded_buf);
    if (builtin.is_test) {
        if (options.test_child_message_hook) |hook| hook(encoded);
    }
    writeAllFd(write_fd, encoded);
    posix.close(write_fd);
    std.c._exit(0);
}

fn childMain(
    write_fd: posix.fd_t,
    read_fd: posix.fd_t,
    manifest_fd: ?posix.fd_t,
    data_fd: posix.fd_t,
    initial_data: posix.Stat,
    dir_path: []const u8,
    key_file: ?[]const u8,
    expected_uid: u32,
    parent_pid: posix.pid_t,
    options: *const Options,
) noreturn {
    var msg: ChildMessage = std.mem.zeroes(ChildMessage);
    msg.tag = .failed;
    switch (tieChildToParent(parent_pid, &msg.failure)) {
        .failed => sendChildMessage(write_fd, options, &msg),
        .parent_gone => {
            posix.close(write_fd);
            std.c._exit(0);
        },
        .armed => {},
    }
    posix.close(read_fd);
    if (manifest_fd) |fd| posix.close(fd);
    disableCoreDumps() catch {
        msg.tag = .failed;
        msg.failure.set("CoreDumpControlFailed", "validation process", null, null, "cannot disable core dumps for child", .{});
        sendChildMessage(write_fd, options, &msg);
    };
    const devnull = posix.open("/dev/null", .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0) catch {
        msg.tag = .failed;
        msg.failure.set("InternalError", "validation child", null, null, "cannot open /dev/null", .{});
        sendChildMessage(write_fd, options, &msg);
    };
    posix.dup2(devnull, posix.STDOUT_FILENO) catch {
        if (devnull > 2) posix.close(devnull);
        msg.tag = .failed;
        msg.failure.set("InternalError", "validation child", null, null, "cannot redirect child stdout", .{});
        sendChildMessage(write_fd, options, &msg);
    };
    posix.dup2(devnull, posix.STDERR_FILENO) catch {
        if (devnull > 2) posix.close(devnull);
        msg.tag = .failed;
        msg.failure.set("InternalError", "validation child", null, null, "cannot redirect child stderr", .{});
        sendChildMessage(write_fd, options, &msg);
    };
    if (devnull > 2) posix.close(devnull);
    if (builtin.is_test) {
        if (options.test_child_hook) |hook| hook();
    }
    msg.tag = childScan(
        data_fd,
        initial_data,
        dir_path,
        key_file,
        expected_uid,
        options,
        &msg.result,
        &msg.failure,
    );
    sendChildMessage(write_fd, options, &msg);
}

const ReadMessageResult = enum { complete, eof, timeout, wait_failed, read_failed, interrupted, out_of_memory };

fn readChildMessage(
    pipe_fd: posix.fd_t,
    interrupt_fd: ?posix.fd_t,
    deadline_ns: u64,
    out: []u8,
    filled_out: *usize,
) ReadMessageResult {
    filled_out.* = 0;
    const flags = posix.fcntl(pipe_fd, posix.F.GETFL, 0) catch return .wait_failed;
    const nonblock: usize = @as(u32, @bitCast(posix.O{ .NONBLOCK = true }));
    _ = posix.fcntl(pipe_fd, posix.F.SETFL, flags | nonblock) catch return .wait_failed;

    var port = born.EvPort.init(std.heap.page_allocator) catch |err| return switch (err) {
        error.OutOfMemory => .out_of_memory,
        else => .wait_failed,
    };
    defer port.deinit();
    var interrupt_tag: u8 = 1;
    port.monitorRead(pipe_fd, null);
    if (interrupt_fd) |fd| port.monitorRead(fd, @ptrCast(&interrupt_tag));
    var events: [2]born.Event = undefined;
    var filled: usize = 0;
    while (filled < out.len) {
        const now = monotonicNs() orelse 0;
        if (now >= deadline_ns) {
            filled_out.* = filled;
            return .timeout;
        }
        const remaining_ns = deadline_ns - now;
        const remaining_ms = std.math.divCeil(u64, remaining_ns, std.time.ns_per_ms) catch 1;
        const timeout_ms: i32 = @intCast(@min(remaining_ms, @as(u64, @intCast(std.math.maxInt(i32)))));
        const count = port.wait(&events, timeout_ms) catch |err| {
            filled_out.* = filled;
            if (isOutOfMemoryErr(err)) return .out_of_memory;
            return .wait_failed;
        };
        if (count == 0) {
            const after = monotonicNs() orelse 0;
            if (after >= deadline_ns) {
                filled_out.* = filled;
                return .timeout;
            }
            continue;
        }
        var readable = false;
        for (events[0..count]) |event| {
            if (interrupt_fd != null and event.udata == @as(?*anyopaque, @ptrCast(&interrupt_tag))) {
                filled_out.* = filled;
                return .interrupted;
            }
            if (event.err) {
                filled_out.* = filled;
                return .wait_failed;
            }
            if (event.readable or event.eof) readable = true;
        }
        if (!readable) continue;
        while (filled < out.len) {
            const got = posix.read(pipe_fd, out[filled..]) catch |err| switch (err) {
                error.WouldBlock => break,
                else => {
                    filled_out.* = filled;
                    return .read_failed;
                },
            };
            if (got == 0) {
                filled_out.* = filled;
                return if (filled == out.len) .complete else .eof;
            }
            filled += got;
        }
    }
    filled_out.* = filled;
    return .complete;
}

fn validateDirectoryInternal(
    directory: Directory,
    manifest: *const backup_manifest.Manifest,
    expected_uid: u32,
    options: *const Options,
    data_fd: posix.fd_t,
    data_stat: posix.Stat,
    manifest_fd: ?posix.fd_t,
    manifest_stat: ?posix.Stat,
) Outcome {
    const dir_before = posix.fstat(directory.fd) catch |err| {
        var failure: Failure = .{};
        failure.set("BackupDirectoryStatFailed", directory.path, null, null, "fstat failed: {s}", .{@errorName(err)});
        return .{ .failed = failure };
    };
    if (builtin.is_test) {
        if (options.test_after_hash_hook) |hook| hook(options.test_hook_ctx);
    }

    const deadline_ms = options.deadline_ms orelse deadlineForSize(manifest.data_size);
    const start_ns = monotonicNs() orelse 0;
    const budget_ns = std.math.mul(u64, deadline_ms, std.time.ns_per_ms) catch
        std.math.maxInt(u64);
    const deadline_ns = std.math.add(u64, start_ns, budget_ns) catch
        std.math.maxInt(u64);

    const pipe_fds = posix.pipe() catch |err| {
        var failure: Failure = .{};
        failure.set("InternalError", "data.mdb", null, null, "cannot create validation pipe: {s}", .{@errorName(err)});
        return .{ .failed = failure };
    };
    const parent_pid = std.c.getpid();
    const fork_rc = posix.system.fork();
    const fork_errno = posix.errno(fork_rc);
    if (fork_errno != .SUCCESS) {
        posix.close(pipe_fds[0]);
        posix.close(pipe_fds[1]);
        var failure: Failure = .{};
        if (fork_errno == .NOMEM) {
            failure.set("OutOfMemory", "data.mdb", null, "database", "out of memory while forking validation child", .{});
        } else {
            failure.set("InternalError", "data.mdb", null, null, "cannot fork validation child: errno {d}", .{@intFromEnum(fork_errno)});
        }
        return .{ .failed = failure };
    }
    const pid: posix.pid_t = @intCast(fork_rc);
    if (pid == 0) {
        childMain(
            pipe_fds[1],
            pipe_fds[0],
            manifest_fd,
            data_fd,
            data_stat,
            directory.path,
            options.key_file,
            expected_uid,
            parent_pid,
            options,
        );
    }
    posix.close(pipe_fds[1]);

    var raw_msg: [CHILD_MESSAGE_LEN]u8 = undefined;
    var filled: usize = 0;
    const read_result = readChildMessage(pipe_fds[0], options.interrupt_fd, deadline_ns, &raw_msg, &filled);
    if (read_result == .timeout or read_result == .wait_failed or read_result == .read_failed or read_result == .interrupted or read_result == .out_of_memory) {
        posix.kill(pid, posix.SIG.KILL) catch {};
        _ = posix.waitpid(pid, 0);
        posix.close(pipe_fds[0]);
        var failure: Failure = .{};
        switch (read_result) {
            .timeout => failure.set("ScanTimeout", "data.mdb", null, "scan", "validation did not finish within {d} ms", .{deadline_ms}),
            .read_failed => failure.set("InternalError", "data.mdb", null, null, "validation pipe read failed", .{}),
            .interrupted => failure.set("RestoreInterrupted", "data.mdb", null, "restore", "received termination signal during validation; validation child stopped and reaped; old database remains active", .{}),
            .out_of_memory => failure.set("OutOfMemory", "data.mdb", null, "database", "out of memory while waiting for validation child", .{}),
            else => failure.set("InternalError", "data.mdb", null, null, "validation wait failed", .{}),
        }
        return .{ .failed = failure };
    }
    posix.close(pipe_fds[0]);
    const waited = posix.waitpid(pid, 0);
    const status: u32 = waited.status;
    if (posix.W.IFSIGNALED(status)) {
        var failure: Failure = .{};
        failure.set("BackupDamaged", "data.mdb", null, "database", "validation child died from signal {d}", .{posix.W.TERMSIG(status)});
        return .{ .failed = failure };
    }
    if (!posix.W.IFEXITED(status)) {
        var failure: Failure = .{};
        failure.set("BackupDamaged", "data.mdb", null, "database", "validation child ended abnormally", .{});
        return .{ .failed = failure };
    }
    const exit_code = posix.W.EXITSTATUS(status);
    if (exit_code != 0) {
        var failure: Failure = .{};
        failure.set("BackupDamaged", "data.mdb", null, "database", "validation child exited with status {d}", .{exit_code});
        return .{ .failed = failure };
    }
    if (read_result != .complete or filled != raw_msg.len) {
        var failure: Failure = .{};
        failure.set("BackupDamaged", "data.mdb", null, "database", "invalid child result message", .{});
        return .{ .failed = failure };
    }
    var msg: ChildMessage = undefined;
    decodeChildMessage(raw_msg[0..], &msg) catch {
        var failure: Failure = .{};
        failure.set("BackupDamaged", "data.mdb", null, "database", "invalid child result message", .{});
        return .{ .failed = failure };
    };
    if (msg.tag == .failed) return .{ .failed = msg.failure };

    var result = msg.result;
    result.data_size = manifest.data_size;
    result.digest = manifest.digest;
    result.status = if (msg.tag == .verified) .verified else .credential_checks_not_run;

    const final_data = posix.fstat(data_fd) catch |err| {
        var failure: Failure = .{};
        failure.set("FileChanged", "data.mdb", null, "file", "data.mdb stat failed at end: {s}", .{@errorName(err)});
        return .{ .failed = failure };
    };
    if (!statSame(data_stat, final_data)) {
        var failure: Failure = .{};
        failure.set("FileChanged", "data.mdb", null, "file", "file size or metadata changed during validation", .{});
        return .{ .failed = failure };
    }
    const path_data = posix.fstatat(directory.fd, "data.mdb", posix.AT.SYMLINK_NOFOLLOW) catch |err| {
        var failure: Failure = .{};
        failure.set("EntryChanged", "data.mdb", null, "file", "path stat failed at end: {s}", .{@errorName(err)});
        return .{ .failed = failure };
    };
    if (!sameInode(data_stat, path_data) or path_data.size != data_stat.size or
        path_data.mtim.sec != data_stat.mtim.sec or path_data.mtim.nsec != data_stat.mtim.nsec)
    {
        var failure: Failure = .{};
        failure.set("FileChanged", "data.mdb", null, "file", "path no longer names the validated file", .{});
        return .{ .failed = failure };
    }
    if (manifest_fd) |mfd| {
        const mstat = posix.fstat(mfd) catch |err| {
            var failure: Failure = .{};
            failure.set("EntryChanged", "manifest", null, "file", "manifest stat failed at end: {s}", .{@errorName(err)});
            return .{ .failed = failure };
        };
        if (!statSame(manifest_stat.?, mstat)) {
            var failure: Failure = .{};
            failure.set("EntryChanged", "manifest", null, "file", "manifest changed during validation", .{});
            return .{ .failed = failure };
        }
        const manifest_path_stat = posix.fstatat(directory.fd, "manifest", posix.AT.SYMLINK_NOFOLLOW) catch |err| {
            var failure: Failure = .{};
            failure.set("EntryChanged", "manifest", null, "file", "manifest path stat failed at end: {s}", .{@errorName(err)});
            return .{ .failed = failure };
        };
        if (!statSame(manifest_stat.?, manifest_path_stat)) {
            var failure: Failure = .{};
            failure.set("EntryChanged", "manifest", null, "file", "manifest path no longer names the validated file", .{});
            return .{ .failed = failure };
        }
    }
    const dir_after = posix.fstat(directory.fd) catch |err| {
        var failure: Failure = .{};
        failure.set("BackupDirectoryChanged", directory.path, null, null, "directory stat failed at end: {s}", .{@errorName(err)});
        return .{ .failed = failure };
    };
    if (!statSame(dir_before, dir_after)) {
        var failure: Failure = .{};
        failure.set("BackupDirectoryChanged", directory.path, null, null, "directory changed during validation", .{});
        return .{ .failed = failure };
    }
    const dir_path_after = posix.fstatat(posix.AT.FDCWD, directory.path, posix.AT.SYMLINK_NOFOLLOW) catch |err| {
        var failure: Failure = .{};
        failure.set("BackupDirectoryChanged", directory.path, null, null, "directory path stat failed at end: {s}", .{@errorName(err)});
        return .{ .failed = failure };
    };
    if (!statSame(dir_before, dir_path_after)) {
        var failure: Failure = .{};
        failure.set("BackupDirectoryChanged", directory.path, null, null, "directory path no longer names the validated directory", .{});
        return .{ .failed = failure };
    }
    return .{ .ok = result };
}

fn checkDirectoryLayout(
    directory: Directory,
    require_manifest_file: bool,
    expected_uid: u32,
    failure: *Failure,
) bool {
    const dir_st = posix.fstat(directory.fd) catch |err| {
        failure.set("BackupDirectoryStatFailed", directory.path, null, null, "fstat failed: {s}", .{@errorName(err)});
        return false;
    };
    if ((@as(u32, @intCast(dir_st.mode)) & posix.S.IFMT) != posix.S.IFDIR) {
        failure.set("BackupDirectoryNotDirectory", directory.path, null, null, "path is not a directory", .{});
        return false;
    }
    if (@as(u32, @intCast(dir_st.uid)) != expected_uid) {
        const actual: u32 = @intCast(dir_st.uid);
        failure.set("BackupDirectoryOwnerMismatch", directory.path, null, null, "owner {d}, expected {d}", .{ actual, expected_uid });
        return false;
    }
    const dir_mode = @as(u32, @intCast(dir_st.mode)) & 0o7777;
    if (dir_mode != 0o700) {
        failure.set("BackupDirectoryInvalidMode", directory.path, null, null, "mode {o:0>4}, expected 0700", .{dir_mode});
        return false;
    }

    var seen_data = false;
    var seen_manifest = false;
    var dir = std.fs.Dir{ .fd = directory.fd };
    var it = dir.iterate();
    while (true) {
        const maybe = it.next() catch |err| {
            failure.set("BackupDirectoryReadFailed", directory.path, null, null, "directory scan failed: {s}", .{@errorName(err)});
            return false;
        };
        const entry = maybe orelse break;
        if (std.mem.eql(u8, entry.name, ".") or std.mem.eql(u8, entry.name, "..")) continue;
        if (std.mem.eql(u8, entry.name, "data.mdb")) {
            seen_data = true;
        } else if (std.mem.eql(u8, entry.name, "manifest")) {
            if (require_manifest_file) {
                seen_manifest = true;
            } else {
                failure.set("UnexpectedEntry", entry.name, null, null, "staging directory contains an unexpected manifest file", .{});
                return false;
            }
        } else {
            failure.set("UnexpectedEntry", entry.name, null, null, "unexpected entry in backup directory", .{});
            return false;
        }
    }
    if (!seen_data) {
        failure.set("MissingEntry", "data.mdb", null, null, "required file is missing", .{});
        return false;
    }
    if (require_manifest_file and !seen_manifest) {
        failure.set("MissingEntry", "manifest", null, null, "required file is missing", .{});
        return false;
    }
    return true;
}

/// Open manifest and data entries for an already checked directory. The
/// caller owns both descriptors through `close`.
pub const BackupSource = struct {
    manifest: backup_manifest.Manifest,
    data_fd: posix.fd_t = -1,
    data_stat: posix.Stat = undefined,
    manifest_fd: ?posix.fd_t = null,
    manifest_stat: ?posix.Stat = null,

    pub fn close(self: *BackupSource) void {
        if (self.data_fd >= 0) {
            posix.close(self.data_fd);
            self.data_fd = -1;
        }
        if (self.manifest_fd) |fd| {
            posix.close(fd);
            self.manifest_fd = null;
        }
    }
};

fn openSourceEntries(
    directory: Directory,
    require_manifest_file: bool,
    expected_manifest: ?*const backup_manifest.Manifest,
    expected_uid: u32,
    failure: *Failure,
) ?BackupSource {
    var source = BackupSource{ .manifest = undefined };
    // Manifest parsing precedes opening the data file; LMDB is opened only
    // after the manifest and digest pass.
    if (require_manifest_file) {
        const manifest_entry = openEntry(directory, "manifest", expected_uid, failure) orelse
            return null;
        source.manifest_fd = manifest_entry.fd;
        source.manifest_stat = manifest_entry.st;
        if (!readManifest(manifest_entry.fd, manifest_entry.st, &source.manifest, failure)) {
            source.close();
            return null;
        }
    } else {
        source.manifest = expected_manifest.?.*;
    }
    const data_entry = openEntry(directory, "data.mdb", expected_uid, failure) orelse {
        source.close();
        return null;
    };
    source.data_fd = data_entry.fd;
    source.data_stat = data_entry.st;
    return source;
}

/// Validate the backup directory layout and open its manifest and data
/// descriptors without hashing or scanning records. Restore uses this to
/// copy the source before validating the staged copy with
/// `validateStagingDirectory`.
pub fn openBackupSource(
    directory: Directory,
    expected_uid: u32,
    failure: *Failure,
) ?BackupSource {
    if (!checkDirectoryLayout(directory, true, expected_uid, failure)) return null;
    return openSourceEntries(directory, true, null, expected_uid, failure);
}

fn validateDataDirectory(
    directory: Directory,
    require_manifest_file: bool,
    expected_manifest: ?*const backup_manifest.Manifest,
    options: *const Options,
) Outcome {
    var failure: Failure = .{};
    disableCoreDumps() catch {
        failure.set("CoreDumpControlFailed", "validation process", null, null, "cannot disable core dumps", .{});
        return .{ .failed = failure };
    };
    const expected_uid = resolveEuid(options);
    if (!checkDirectoryLayout(directory, require_manifest_file, expected_uid, &failure)) {
        return .{ .failed = failure };
    }
    var source = openSourceEntries(
        directory,
        require_manifest_file,
        expected_manifest,
        expected_uid,
        &failure,
    ) orelse return .{ .failed = failure };
    defer source.close();

    // Both restore --check and restore staging validate in this calling process
    // (before validateDirectoryInternal forks the scan child), so checking
    // address space here covers every OpenSSL hash call before C allocations.
    if (!checkAddressSpaceHeadroom(options.map_size, &failure)) return .{ .failed = failure };
    var digest: [32]u8 = undefined;
    if (!hashData(source.data_fd, source.data_stat, &source.manifest, &failure, &digest)) {
        return .{ .failed = failure };
    }
    return validateDirectoryInternal(
        directory,
        &source.manifest,
        expected_uid,
        options,
        source.data_fd,
        source.data_stat,
        source.manifest_fd,
        source.manifest_stat,
    );
}

/// Validate an open backup directory containing data.mdb and manifest.
/// The directory descriptor is not modified or closed by this call.
pub fn validateBackupDirectory(directory: Directory, options: Options) Outcome {
    return validateDataDirectory(directory, true, null, &options);
}

/// Validate an open staging directory containing data.mdb whose expected
/// manifest has already been parsed by restore. Knows nothing about the
/// restore target.
pub fn validateStagingDirectory(
    directory: Directory,
    manifest: backup_manifest.Manifest,
    options: Options,
) Outcome {
    return validateDataDirectory(directory, false, &manifest, &options);
}

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;

fn concatPath(buf: []u8, dir: []const u8, name: []const u8) ![]const u8 {
    if (dir.len + 1 + name.len > buf.len) return error.NameTooLong;
    @memcpy(buf[0..dir.len], dir);
    buf[dir.len] = '/';
    @memcpy(buf[dir.len + 1 ..][0..name.len], name);
    return buf[0 .. dir.len + 1 + name.len];
}

fn chmodDir(path: []const u8, mode: posix.mode_t) !void {
    var dir = try std.fs.openDirAbsolute(path, .{});
    defer dir.close();
    try dir.chmod(mode);
}

fn chmodFile(path: []const u8, mode: posix.mode_t) !void {
    var file = try std.fs.cwd().openFile(path, .{});
    defer file.close();
    try file.chmod(mode);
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

fn writeKeyFile(
    path: []const u8,
    active: u32,
    ids: []const u32,
    keys: []const [credential_crypto.KEY_BYTES]u8,
) !void {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);
    try out.writer(testing.allocator).print(
        "identityd-key-v1\nactive {x:0>8}\n",
        .{active},
    );
    for (ids, keys) |id, *key| {
        var b64_buf: [std.base64.url_safe_no_pad.Encoder.calcSize(credential_crypto.KEY_BYTES)]u8 = undefined;
        const b64 = std.base64.url_safe_no_pad.Encoder.encode(&b64_buf, key);
        try out.writer(testing.allocator).print(
            "key {x:0>8} raw {s}\n",
            .{ id, b64 },
        );
    }
    try writeFileMode(path, out.items, 0o600);
}

fn testKey(seed: u8) [credential_crypto.KEY_BYTES]u8 {
    var key: [credential_crypto.KEY_BYTES]u8 = undefined;
    for (&key, 0..) |*b, i| b.* = seed +% @as(u8, @intCast(i));
    return key;
}

fn testCredentialKey(buf: []u8, id: []const u8, t: credential_store.CredentialType) ![]const u8 {
    if (id.len + 2 > buf.len) return error.NameTooLong;
    @memcpy(buf[0..id.len], id);
    buf[id.len] = 0;
    buf[id.len + 1] = @intFromEnum(t);
    return buf[0 .. id.len + 2];
}

const TestFixture = struct {
    tmp: testing.TmpDir,
    root_buf: [256]u8 = undefined,
    db_buf: [256]u8 = undefined,
    backup_buf: [256]u8 = undefined,
    key_buf: [256]u8 = undefined,
    root: []const u8 = "",
    db_path: []const u8 = "",
    backup_path: []const u8 = "",
    key_path: []const u8 = "",
    key_id: u32 = 0x01020304,
    key: [credential_crypto.KEY_BYTES]u8 = undefined,

    fn init(self: *TestFixture) !void {
        self.tmp = testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        self.root = try self.tmp.dir.realpath(".", &self.root_buf);
        self.db_path = try concatPath(&self.db_buf, self.root, "db");
        self.backup_path = try concatPath(&self.backup_buf, self.root, "backup-20261223T010203Z-1");
        self.key_path = try concatPath(&self.key_buf, self.root, "key");
        self.key_id = 0x01020304;
        self.key = testKey(0x40);
        try writeKeyFile(self.key_path, self.key_id, &.{self.key_id}, &.{self.key});
        try self.tmp.dir.makeDir("backup-20261223T010203Z-1");
        try chmodDir(self.backup_path, 0o700);
        try self.buildBaseDb();
        try self.publish();
    }

    fn deinit(self: *TestFixture) void {
        self.tmp.cleanup();
    }

    fn initOld(self: *TestFixture) !void {
        self.tmp = testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        self.root = try self.tmp.dir.realpath(".", &self.root_buf);
        self.db_path = try concatPath(&self.db_buf, self.root, "db");
        self.backup_path = try concatPath(&self.backup_buf, self.root, "backup-20261223T010203Z-1");
        self.key_path = try concatPath(&self.key_buf, self.root, "key");
        self.key_id = 0x01020304;
        self.key = testKey(0x40);
        try writeKeyFile(self.key_path, self.key_id, &.{self.key_id}, &.{self.key});
        try self.tmp.dir.makeDir("backup-20261223T010203Z-1");
        try chmodDir(self.backup_path, 0o700);
        try self.buildOldDb();
        try self.publish();
    }

    fn buildOldDb(self: *TestFixture) !void {
        var db = try LmdbBackend.open(self.db_path, .{
            .map_size = 16 << 20,
            .map_reserve_size = 0,
            .create = true,
            .namespaces = OLD_NAMESPACES,
            .max_readers = 8,
        });
        defer db.close();
        var check_key: [credential_key.CHECK_KEY_LEN]u8 = undefined;
        try credential_key.checkKey(self.key_id, &check_key);
        var check_value: [credential_key.CHECK_VALUE_LEN]u8 = undefined;
        defer crypto.secureZero(&check_value);
        try credential_key.encodeCheck(self.key_id, &self.key, &check_value);
        try db.put(credential_store.NS_CREDENTIALS, &check_key, &check_value);
        var identities = identity_store.IdentityStore(LmdbBackend).init(&db);
        try identities.create(testing.allocator, .{
            .id = "user:old",
            .display_name = "Old User",
            .email = "old@example.com",
            .handle = "old",
            .identity_type = .user,
            .status = .active,
            .created_at = 1,
            .updated_at = 1,
            .attributes = &.{},
        });
    }

    fn buildBaseDb(self: *TestFixture) !void {
        var ring: credential_crypto.KeyRing = .{};
        defer ring.wipe();
        ring.active_key_id = self.key_id;
        try ring.add(self.key_id, &self.key);

        var db = try LmdbBackend.open(self.db_path, .{
            .map_size = 16 << 20,
            .map_reserve_size = 0,
            .create = true,
            .namespaces = &NAMESPACES,
            .max_readers = 8,
        });
        defer db.close();

        var check_key: [credential_key.CHECK_KEY_LEN]u8 = undefined;
        try credential_key.checkKey(self.key_id, &check_key);
        var check_value: [credential_key.CHECK_VALUE_LEN]u8 = undefined;
        defer crypto.secureZero(&check_value);
        try credential_key.encodeCheck(self.key_id, &self.key, &check_value);
        try db.put(credential_store.NS_CREDENTIALS, &check_key, &check_value);
        try db.put(
            credential_store.NS_CREDENTIALS,
            audit_store.SCHEMA_MARKER_KEY,
            audit_store.SCHEMA_MARKER_VALUE,
        );
        var audit_state: audit_store.State = .{
            .log_id = [_]u8{0x31} ** 16,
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

        var identities = identity_store.IdentityStore(LmdbBackend).init(&db);
        try identities.create(testing.allocator, .{
            .id = "user:alice",
            .display_name = "Alice",
            .email = "alice@example.com",
            .handle = "alice",
            .identity_type = .user,
            .status = .active,
            .created_at = 1,
            .updated_at = 1,
            .attributes = &.{},
        });
        try identities.create(testing.allocator, .{
            .id = "user:bob",
            .display_name = "Bob",
            .email = "bob@example.com",
            .handle = "bob",
            .identity_type = .user,
            .status = .active,
            .created_at = 2,
            .updated_at = 2,
            .attributes = &.{},
        });
        var groups = group_store.GroupStore(LmdbBackend).init(&db);
        try groups.create(testing.allocator, .{
            .id = "group:staff",
            .name = "staff",
            .description = "Staff",
            .group_type = .group,
            .created_at = 1,
            .updated_at = 1,
            .attributes = &.{},
        });
        var edges = edge_store.EdgeStore(LmdbBackend).init(&db);
        try edges.addEdge("user:alice", "member_of", "group:staff", "");

        var batch = try db.writeBatch();
        var work: credential_crypto.Work = .{};
        defer work.wipe();
        var scram: [@import("crypto").CREDENTIAL_LEN]u8 = undefined;
        for (&scram, 0..) |*b, i| b.* = @intCast((i * 3 + 1) & 0xff);
        try CredentialStore.putEncryptedIn(&batch, "user:alice", .password, &scram, &ring, &work);
        var totp: [credential_store.TOTP_VALUE_LEN]u8 = undefined;
        for (&totp, 0..) |*b, i| b.* = @intCast((i * 5 + 2) & 0xff);
        try CredentialStore.putEncryptedIn(&batch, "user:alice", .totp, &totp, &ring, &work);
        const webauthn_value = [_]u8{ 4, 0, 'c', 'r', 'e', 'd', 2, 0, 'p', 'k' };
        try CredentialStore.putEncryptedIn(&batch, "user:alice", .webauthn, &webauthn_value, &ring, &work);
        const phc = "$argon2id$v=19$m=64,t=1,p=1$c2FsdA$aGFzaA";
        try CredentialStore.putEncryptedIn(&batch, "user:alice", .argon2id, phc, &ring, &work);
        try batch.commit();
    }

    fn publish(self: *TestFixture) !void {
        var db_file_buf: [256]u8 = undefined;
        const db_file = try concatPath(&db_file_buf, self.db_path, "data.mdb");
        try self.publishDataFile(db_file);
    }

    fn publishDataFile(self: *TestFixture, source_path: []const u8) !void {
        const bytes = try std.fs.cwd().readFileAlloc(testing.allocator, source_path, 32 << 20);
        defer testing.allocator.free(bytes);
        try self.writeBackupData(bytes);
        try self.refreshManifest();
        try chmodDir(self.backup_path, 0o700);
    }

    fn writeBackupData(self: *TestFixture, bytes: []const u8) !void {
        var backup_data_buf: [256]u8 = undefined;
        const backup_data = try concatPath(&backup_data_buf, self.backup_path, "data.mdb");
        try writeFileMode(backup_data, bytes, 0o600);
    }

    fn readBackupData(self: *TestFixture) ![]u8 {
        var backup_data_buf: [256]u8 = undefined;
        const backup_data = try concatPath(&backup_data_buf, self.backup_path, "data.mdb");
        return std.fs.cwd().readFileAlloc(testing.allocator, backup_data, 64 << 20);
    }

    fn writeManifestText(self: *TestFixture, text: []const u8) !void {
        try self.writeManifestRaw(text);
        try chmodDir(self.backup_path, 0o700);
    }

    fn writeManifestRaw(self: *TestFixture, text: []const u8) !void {
        var manifest_path_buf: [256]u8 = undefined;
        const manifest_path = try concatPath(&manifest_path_buf, self.backup_path, "manifest");
        try writeFileMode(manifest_path, text, 0o600);
    }

    fn refreshManifest(self: *TestFixture) !void {
        var backup_data_buf: [256]u8 = undefined;
        const backup_data = try concatPath(&backup_data_buf, self.backup_path, "data.mdb");
        const bytes = try std.fs.cwd().readFileAlloc(testing.allocator, backup_data, 64 << 20);
        defer testing.allocator.free(bytes);
        var hasher = try openssl.Sha256.init();
        defer hasher.deinit();
        try hasher.update(bytes);
        var digest: [32]u8 = undefined;
        try hasher.final(&digest);
        var manifest_buf: [backup_manifest.MAX_MANIFEST_LEN]u8 = undefined;
        const manifest_text = backup_manifest.format(&manifest_buf, bytes.len, &digest);
        var manifest_path_buf: [256]u8 = undefined;
        const manifest_path = try concatPath(&manifest_path_buf, self.backup_path, "manifest");
        try writeFileMode(manifest_path, manifest_text, 0o600);
    }

    fn publishRecord(self: *TestFixture, ns: []const u8, key: []const u8, value: []const u8) !void {
        {
            var db = try self.openDb();
            defer db.close();
            try db.put(ns, key, value);
        }
        try self.publish();
    }

    fn deleteRecord(self: *TestFixture, ns: []const u8, key: []const u8) !void {
        {
            var db = try self.openDb();
            defer db.close();
            try db.delete(ns, key);
        }
        try self.publish();
    }

    fn openDb(self: *TestFixture) !LmdbBackend {
        return LmdbBackend.open(self.db_path, .{
            .map_size = 16 << 20,
            .map_reserve_size = 0,
            .create = false,
            .namespaces = &NAMESPACES,
            .max_readers = 8,
        });
    }

    fn putAuditFixture(
        self: *TestFixture,
        next_seq: u64,
        records: []const u64,
        prune: audit_store.PruneState,
        closed_blocks: []const u64,
    ) !void {
        const log_id = [_]u8{0x31} ** 16;
        var db = try self.openDb();
        defer db.close();
        var state: audit_store.State = .{ .log_id = log_id, .next_seq = next_seq };
        var state_buf: [audit_store.MAX_STATE_BYTES]u8 = undefined;
        try db.put(
            audit_store.NS_AUDIT_META,
            audit_store.KEY_STATE,
            try audit_store.encodeState(&state_buf, &state),
        );
        var p = prune;
        if (p.removed_records == 0 and next_seq > 1) {
            var present: u64 = 0;
            for (records) |s| {
                if (s >= 1 and s < next_seq) present += 1;
            }
            const missing = (next_seq - 1) -| present;
            p.removed_records = missing;
            if (missing > 0 and p.removed_bytes == 0) p.removed_bytes = missing * 80;
        }
        var prune_buf: [audit_store.MAX_PRUNE_BYTES]u8 = undefined;
        try db.put(
            audit_store.NS_AUDIT_META,
            audit_store.KEY_PRUNE,
            try audit_store.encodePrune(&prune_buf, &p),
        );
        for (records) |seq| {
            var id_buf: [32]u8 = undefined;
            const id = try std.fmt.bufPrint(&id_buf, "user:r{d}", .{seq});
            var record_buf: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
            const value = try audit_store.encodeRecord(&record_buf, &.{
                .op = .create_identity,
                .wall_sec = 100,
                .wall_nsec = 1,
                .guard_sec = 100,
                .guard_nsec = 1,
                .log_id = log_id,
                .client = "tester",
                .transport = @intFromEnum(audit_store.Transport.unix),
                .peer_uid = 1000,
                .id = id,
                .kind_type = 0,
            });
            var key_buf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            const key = audit_store.recordKey(&key_buf, seq, 0);
            try db.put(audit_store.NS_AUDIT, key, value);
        }
        for (closed_blocks) |block| {
            const filter = [_]u8{0} ** audit_store.BLOOM_BYTES;
            var filter_key_buf: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const filter_key = audit_store.blockKey(
                &filter_key_buf,
                audit_store.FILTER_PREFIX,
                block,
            );
            try db.put(audit_store.NS_AUDIT_META, filter_key, &filter);
            var block_state = audit_store.BlockState{};
            var block_state_buf: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
            const block_state_raw = try audit_store.encodeBlockState(
                &block_state_buf,
                &block_state,
            );
            var state_key_buf: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const state_key = audit_store.blockKey(
                &state_key_buf,
                audit_store.BLOCK_STATE_PREFIX,
                block,
            );
            try db.put(audit_store.NS_AUDIT_META, state_key, block_state_raw);
        }
        try self.publish();
    }

    fn options(_: *TestFixture, key_file: ?[]const u8) Options {
        return .{
            .map_size = 16 << 20,
            .key_file = key_file,
            .expected_uid = @intCast(posix.geteuid()),
        };
    }

    fn validate(self: *TestFixture, opts: Options) Outcome {
        var failure: Failure = .{};
        const expected = resolveEuid(&opts);
        const dir = openDirectory(self.backup_path, expected, &failure) orelse
            return .{ .failed = failure };
        defer posix.close(dir.fd);
        return validateBackupDirectory(dir, opts);
    }

    fn expectFailure(self: *TestFixture, opts: Options, expected_name: []const u8) !Failure {
        switch (self.validate(opts)) {
            .failed => |failure| {
                try testing.expectEqualStrings(expected_name, failure.name());
                try testing.expect(failure.file().len > 0);
                return failure;
            },
            .ok => return error.ExpectedFailure,
        }
    }
};

test "validateBackupDirectory verifies a complete backup and reports counts" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    const options = f.options(f.key_path);
    switch (f.validate(options)) {
        .ok => |result| {
            try testing.expectEqual(Status.verified, result.status);
            try testing.expectEqual(@as(u64, 2), result.namespace_counts[0]);
            try testing.expectEqual(@as(u64, 8), result.namespace_counts[1]);
            try testing.expectEqual(@as(u64, 1), result.namespace_counts[2]);
            try testing.expectEqual(@as(u64, 2), result.namespace_counts[3]);
            try testing.expectEqual(@as(u64, 6), result.namespace_counts[4]);
            try testing.expectEqual(@as(u64, 1), result.namespace_counts[5]);
            try testing.expectEqual(@as(u64, 1), result.namespace_counts[6]);
            try testing.expectEqual(@as(u64, 4), result.credential_count);
            try testing.expectEqual(@as(u8, 1), result.check_record_count);
            try testing.expectEqual(@as(u8, 1), result.key_ids_len);
            try testing.expectEqual(f.key_id, result.key_ids[0]);
            try testing.expectEqual(@as(u64, 16 << 20), result.map_size_backup);
            try testing.expectEqual(@as(u64, 16 << 20), result.map_size_configured);
            try testing.expectEqual(@as(u64, 16 << 20), result.map_size_mapped);
        },
        .failed => |failure| {
            std.debug.print("unexpected failure {s}: {s}\n", .{ failure.name(), failure.detail() });
            return error.ExpectedSuccess;
        },
    }
}

test "validateBackupDirectory without a key reports credential checks not run" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    switch (f.validate(f.options(null))) {
        .ok => |result| {
            try testing.expectEqual(Status.credential_checks_not_run, result.status);
            try testing.expectEqual(PartialReason.key_file_not_configured, result.partial_reason);
            try testing.expectEqual(@as(u8, 0), result.key_ids_len);
        },
        .failed => |failure| {
            std.debug.print("unexpected failure {s}: {s}\n", .{ failure.name(), failure.detail() });
            return error.ExpectedPartial;
        },
    }
    var missing_buf: [256]u8 = undefined;
    const missing = try concatPath(&missing_buf, f.root, "missing-key");
    switch (f.validate(f.options(missing))) {
        .ok => |result| {
            try testing.expectEqual(Status.credential_checks_not_run, result.status);
            try testing.expectEqual(PartialReason.key_file_not_found, result.partial_reason);
            try testing.expectEqual(@as(u64, 4), result.credential_count);
            try testing.expectEqual(@as(u8, 1), result.check_record_count);
            try testing.expectEqual(@as(u8, 0), result.key_ids_len);
        },
        .failed => |failure| {
            std.debug.print("unexpected failure {s}: {s}\n", .{ failure.name(), failure.detail() });
            return error.ExpectedPartial;
        },
    }
}

test "validation reports stored, configured and mapped map sizes" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var opts = f.options(f.key_path);
    opts.map_size = 4096;
    switch (f.validate(opts)) {
        .ok => |result| {
            try testing.expectEqual(@as(u64, 16 << 20), result.map_size_backup);
            try testing.expectEqual(@as(u64, 4096), result.map_size_configured);
            try testing.expectEqual(result.data_size, result.map_size_mapped);
        },
        .failed => |failure| {
            std.debug.print("unexpected failure {s}: {s}\n", .{ failure.name(), failure.detail() });
            return error.ExpectedSuccess;
        },
    }
}

test "validation rejects backup directory symlink, non-directory, missing, owner and mode" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    const uid: u32 = @intCast(posix.geteuid());
    var failure: Failure = .{};

    var file_buf: [256]u8 = undefined;
    const file_path = try concatPath(&file_buf, f.root, "not-a-dir");
    try writeFileMode(file_path, "x", 0o600);
    try testing.expect(openDirectory(file_path, uid, &failure) == null);
    try testing.expectEqualStrings("BackupDirectoryNotDirectory", failure.name());

    var missing_buf: [256]u8 = undefined;
    const missing = try concatPath(&missing_buf, f.root, "missing-dir");
    failure.clear();
    try testing.expect(openDirectory(missing, uid, &failure) == null);
    try testing.expectEqualStrings("BackupDirectoryOpenFailed", failure.name());

    var link_buf: [256]u8 = undefined;
    const link_path = try concatPath(&link_buf, f.root, "backup-link");
    try posix.symlink(f.backup_path, link_path);
    failure.clear();
    try testing.expect(openDirectory(link_path, uid, &failure) == null);
    try testing.expectEqualStrings("BackupDirectorySymlink", failure.name());

    var slash_buf: [256]u8 = undefined;
    const link_slash = try std.fmt.bufPrint(&slash_buf, "{s}/", .{link_path});
    failure.clear();
    try testing.expect(openDirectory(link_slash, uid, &failure) == null);
    try testing.expectEqualStrings("BackupDirectorySymlink", failure.name());

    failure.clear();
    try testing.expect(openDirectory(f.backup_path, uid + 1, &failure) == null);
    try testing.expectEqualStrings("BackupDirectoryOwnerMismatch", failure.name());

    try chmodDir(f.backup_path, 0o750);
    failure.clear();
    try testing.expect(openDirectory(f.backup_path, uid, &failure) == null);
    try testing.expectEqualStrings("BackupDirectoryInvalidMode", failure.name());
    try chmodDir(f.backup_path, 0o700);
}

test "validation rejects extra entries, missing entries, symlinks, non-regular files, modes and links" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    const options = f.options(f.key_path);
    const uid: u32 = @intCast(posix.geteuid());
    var path_buf: [256]u8 = undefined;
    const data_path = try concatPath(&path_buf, f.backup_path, "data.mdb");

    var extra_buf: [256]u8 = undefined;
    const extra_path = try concatPath(&extra_buf, f.backup_path, "extra");
    try writeFileMode(extra_path, "extra", 0o600);
    _ = try f.expectFailure(options, "UnexpectedEntry");
    try std.fs.cwd().deleteFile(extra_path);

    var manifest_buf: [256]u8 = undefined;
    const manifest_path = try concatPath(&manifest_buf, f.backup_path, "manifest");
    try std.fs.cwd().deleteFile(manifest_path);
    _ = try f.expectFailure(options, "MissingEntry");
    try f.refreshManifest();

    try std.fs.cwd().deleteFile(data_path);
    try posix.symlink(f.db_path, data_path);
    _ = try f.expectFailure(options, "EntrySymlink");
    try std.fs.cwd().deleteFile(data_path);
    try f.publish();

    try std.fs.cwd().deleteFile(data_path);
    try std.fs.cwd().makeDir(data_path);
    _ = try f.expectFailure(options, "EntryNotRegular");
    try std.fs.cwd().deleteDir(data_path);
    try f.publish();

    try chmodFile(data_path, 0o644);
    _ = try f.expectFailure(options, "EntryInvalidMode");
    try chmodFile(data_path, 0o600);

    var link_buf: [256]u8 = undefined;
    const outside_link = try concatPath(&link_buf, f.root, "data-link");
    try posix.link(data_path, outside_link);
    _ = try f.expectFailure(options, "EntryMultipleLinks");
    try std.fs.cwd().deleteFile(outside_link);

    var failure: Failure = .{};
    const directory = openDirectory(f.backup_path, uid, &failure) orelse
        return error.OpenFailed;
    defer posix.close(directory.fd);
    failure.clear();
    try testing.expect(openEntry(directory, "data.mdb", uid + 1, &failure) == null);
    try testing.expectEqualStrings("EntryOwnerMismatch", failure.name());
}

test "validation reports every manifest grammar error by name" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    const options = f.options(f.key_path);
    const good_digest = "abababababababababababababababababababababababababababababababab";
    const Case = struct { text: []const u8, err_name: []const u8 };
    const big = [_]u8{'x'} ** 257;
    const cases = [_]Case{
        .{ .text = "", .err_name = "ManifestEmpty" },
        .{ .text = big[0..], .err_name = "ManifestTooLarge" },
        .{ .text = "identityd-backup-v1\nformat 1\ndata-size 123\ndata-sha256 " ++ good_digest ++ "\x80\n", .err_name = "ManifestNotAscii" },
        .{ .text = "identityd-backup-v1\nformat 1\ndata-size 123\ndata-sha256 " ++ good_digest, .err_name = "ManifestMissingNewline" },
        .{ .text = "bad\nformat 1\ndata-size 123\ndata-sha256 " ++ good_digest ++ "\n", .err_name = "ManifestBadHeader" },
        .{ .text = "identityd-backup-v1\nformat 2\ndata-size 123\ndata-sha256 " ++ good_digest ++ "\n", .err_name = "ManifestBadFormat" },
        .{ .text = "identityd-backup-v1\nformat 1\ndata-size 01\ndata-sha256 " ++ good_digest ++ "\n", .err_name = "ManifestBadSize" },
        .{ .text = "identityd-backup-v1\nformat 1\ndata-size 123\ndata-sha256 " ++ ("AB" ** 32) ++ "\n", .err_name = "ManifestBadDigest" },
        .{ .text = "identityd-backup-v1\nformat 1\ndata-size 123\ndata-sha256 " ++ good_digest ++ "\nextra\n", .err_name = "ManifestExtraLine" },
    };
    for (cases) |case| {
        try f.writeManifestText(case.text);
        const failure = try f.expectFailure(options, case.err_name);
        try testing.expectEqualStrings("manifest", failure.file());
        try testing.expect(failure.detail().len > 0);
    }
}

test "validation rejects wrong size, wrong digest and short data files" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    const options = f.options(f.key_path);
    const bytes = try f.readBackupData();
    defer testing.allocator.free(bytes);
    var hasher = try openssl.Sha256.init();
    defer hasher.deinit();
    try hasher.update(bytes);
    var digest: [32]u8 = undefined;
    try hasher.final(&digest);

    var manifest_buf: [backup_manifest.MAX_MANIFEST_LEN]u8 = undefined;
    const wrong_size = backup_manifest.format(&manifest_buf, bytes.len + 1, &digest);
    try f.writeManifestText(wrong_size);
    var failure = try f.expectFailure(options, "SizeMismatch");
    try testing.expectEqualStrings("data.mdb", failure.file());

    var wrong_digest = digest;
    wrong_digest[0] ^= 0xff;
    const wrong_digest_text = backup_manifest.format(&manifest_buf, bytes.len, &wrong_digest);
    try f.writeManifestText(wrong_digest_text);
    failure = try f.expectFailure(options, "DigestMismatch");
    try testing.expectEqualStrings("data.mdb", failure.file());

    const half = bytes.len / 2;
    try f.writeBackupData(bytes[0..half]);
    try f.refreshManifest();
    failure = try f.expectFailure(options, "LengthMismatch");
    try testing.expectEqualStrings("data.mdb", failure.file());

    try f.writeBackupData(bytes[0..100]);
    try f.refreshManifest();
    failure = try f.expectFailure(options, "LengthMismatch");
    try testing.expectEqualStrings("data.mdb", failure.file());
}

fn buildDbWithNamespaces(path: []const u8, namespaces: []const []const u8) !void {
    var db = try LmdbBackend.open(path, .{
        .map_size = 16 << 20,
        .map_reserve_size = 0,
        .create = true,
        .namespaces = namespaces,
        .max_readers = 8,
    });
    db.close();
}

fn putSchemaRecords(db_path: []const u8) !void {
    var db = try LmdbBackend.open(db_path, .{
        .map_size = 16 << 20,
        .map_reserve_size = 0,
        .create = false,
        .namespaces = &NAMESPACES,
        .max_readers = 8,
    });
    defer db.close();
    try db.put(
        credential_store.NS_CREDENTIALS,
        audit_store.SCHEMA_MARKER_KEY,
        audit_store.SCHEMA_MARKER_VALUE,
    );
    var state: audit_store.State = .{
        .log_id = [_]u8{0x44} ** 16,
        .next_seq = 1,
    };
    var state_buf: [audit_store.MAX_STATE_BYTES]u8 = undefined;
    try db.put(
        audit_store.NS_AUDIT_META,
        audit_store.KEY_STATE,
        try audit_store.encodeState(&state_buf, &state),
    );
    var prune: audit_store.PruneState = .{
        .guard_sec = 1700000000,
        .guard_nsec = 0,
    };
    var prune_buf: [audit_store.MAX_PRUNE_BYTES]u8 = undefined;
    try db.put(
        audit_store.NS_AUDIT_META,
        audit_store.KEY_PRUNE,
        try audit_store.encodePrune(&prune_buf, &prune),
    );
}

test "validation rejects missing and extra namespaces" {
    const extra_names = NAMESPACES ++ [_][]const u8{"extra_ns"};

    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var db_buf: [256]u8 = undefined;
        const db_path = try concatPath(&db_buf, f.root, "missing-ns-db");
        try buildDbWithNamespaces(db_path, NAMESPACES[0..6]);
        var data_buf: [256]u8 = undefined;
        const db_data = try concatPath(&data_buf, db_path, "data.mdb");
        try f.publishDataFile(db_data);
        const failure = try f.expectFailure(f.options(f.key_path), "NamespaceMissing");
        try testing.expectEqualStrings("edges_rev", failure.namespace());
        try testing.expectEqualStrings("data.mdb", failure.file());
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var db_buf: [256]u8 = undefined;
        const db_path = try concatPath(&db_buf, f.root, "extra-ns-db");
        try buildDbWithNamespaces(db_path, &extra_names);
        var data_buf: [256]u8 = undefined;
        const db_data = try concatPath(&data_buf, db_path, "data.mdb");
        try f.publishDataFile(db_data);
        const failure = try f.expectFailure(f.options(f.key_path), "NamespaceExtra");
        try testing.expectEqualStrings("extra_ns", failure.namespace());
        try testing.expectEqualStrings("data.mdb", failure.file());
    }
}

test "validation accepts a pre-audit seven-namespace backup" {
    var f: TestFixture = undefined;
    try f.initOld();
    defer f.deinit();
    switch (f.validate(f.options(f.key_path))) {
        .ok => |result| {
            try testing.expectEqual(Status.verified, result.status);
            try testing.expectEqual(@as(u64, 1), result.namespace_counts[0]);
            try testing.expectEqual(@as(u64, 0), result.namespace_counts[7]);
            try testing.expectEqual(@as(u64, 0), result.namespace_counts[8]);
            try testing.expectEqual(@as(u8, 1), result.check_record_count);
        },
        .failed => |failure| {
            std.debug.print("unexpected failure {s}: {s}\n", .{ failure.name(), failure.detail() });
            return error.ExpectedSuccess;
        },
    }
}

test "validation rejects incomplete new namespace sets and schema marker errors" {
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var db_buf: [256]u8 = undefined;
        const db_path = try concatPath(&db_buf, f.root, "partial-ns-db");
        var partial: [8][]const u8 = undefined;
        for (0..7) |i| partial[i] = NAMESPACES[i];
        partial[7] = audit_store.NS_AUDIT;
        try buildDbWithNamespaces(db_path, &partial);
        var data_buf: [256]u8 = undefined;
        const db_data = try concatPath(&data_buf, db_path, "data.mdb");
        try f.publishDataFile(db_data);
        const failure = try f.expectFailure(f.options(f.key_path), "NamespaceMissing");
        try testing.expectEqualStrings("audit_meta", failure.namespace());
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        try f.deleteRecord(
            credential_store.NS_CREDENTIALS,
            audit_store.SCHEMA_MARKER_KEY,
        );
        _ = try f.expectFailure(f.options(f.key_path), "MissingSchemaMarker");
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        try f.publishRecord(
            credential_store.NS_CREDENTIALS,
            audit_store.SCHEMA_MARKER_KEY,
            "2",
        );
        _ = try f.expectFailure(f.options(f.key_path), "InvalidSchemaMarker");
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        try f.deleteRecord(audit_store.NS_AUDIT_META, audit_store.KEY_STATE);
        _ = try f.expectFailure(f.options(f.key_path), "MissingAuditState");
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        try f.deleteRecord(audit_store.NS_AUDIT_META, audit_store.KEY_PRUNE);
        _ = try f.expectFailure(f.options(f.key_path), "MissingPruneState");
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        const log_id = [_]u8{7} ** 16;
        var buf: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
        const record = try audit_store.encodeRecord(&buf, &.{
            .op = .create_identity,
            .wall_sec = 100,
            .wall_nsec = 1,
            .guard_sec = 100,
            .guard_nsec = 1,
            .log_id = log_id,
            .client = "tester",
            .transport = @intFromEnum(audit_store.Transport.unix),
            .peer_uid = 1000,
            .id = "user:new",
            .kind_type = 0,
        });
        var key_buf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
        const key = audit_store.recordKey(&key_buf, 1, 0);
        try f.publishRecord(audit_store.NS_AUDIT, key, record);
        _ = try f.expectFailure(f.options(f.key_path), "AuditStateNotAboveHighest");
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var key_buf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
        const key = audit_store.recordKey(&key_buf, 1, 0);
        try f.publishRecord(audit_store.NS_AUDIT, key, "\xff");
        _ = try f.expectFailure(f.options(f.key_path), "MalformedAuditRecord");
    }
}

test "validation rejects unexplained audit sequence gaps" {
    const Case = struct {
        next_seq: u64,
        records: []const u64,
        ranges: []const audit_store.RemovedRange = &.{},
        ranges_evicted: u64 = 0,
        closed_blocks: []const u64 = &.{},
    };
    const cases = [_]Case{
        // Record deleted from the open block: sequences 1, 2 and 4 remain.
        .{ .next_seq = 5, .records = &.{ 1, 2, 4 } },
        // Every record of closed block 0 deleted; sequence 4097 remains.
        .{
            .next_seq = 4098,
            .records = &.{4097},
            .closed_blocks = &.{0},
        },
        // Tail deleted: sequences 1 and 2 remain, next_seq is 5.
        .{ .next_seq = 5, .records = &.{ 1, 2 } },
    };
    for (cases) |case| {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var prune = audit_store.PruneState{
            .guard_sec = 1700000000,
            .guard_nsec = 0,
            .ranges_evicted = case.ranges_evicted,
        };
        for (case.ranges, 0..) |range, i| prune.ranges[i] = range;
        prune.ranges_len = @intCast(case.ranges.len);
        try f.putAuditFixture(
            case.next_seq,
            case.records,
            prune,
            case.closed_blocks,
        );
        const failure = try f.expectFailure(
            f.options(f.key_path),
            "AuditSequenceGap",
        );
        try testing.expectEqualStrings(audit_store.NS_AUDIT, failure.namespace());
    }

    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        const prune = audit_store.PruneState{
            .guard_sec = 1700000000,
            .guard_nsec = 0,
            .ranges = blk: {
                var ranges = [_]audit_store.RemovedRange{.{}} ** audit_store.MAX_REMOVED_RANGES;
                ranges[0] = .{ .first_seq = 2, .last_seq = 2 };
                break :blk ranges;
            },
            .ranges_len = 1,
        };
        try f.putAuditFixture(4, &.{ 1, 3 }, prune, &.{});
        switch (f.validate(f.options(f.key_path))) {
            .ok => {},
            .failed => |failure| {
                std.debug.print("unexpected failure {s}: {s}\n", .{
                    failure.name(),
                    failure.detail(),
                });
                return error.ExpectedSuccess;
            },
        }
    }

    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        const prune = audit_store.PruneState{
            .guard_sec = 1700000000,
            .guard_nsec = 0,
            .ranges_evicted = 1,
        };
        try f.putAuditFixture(4, &.{ 1, 3 }, prune, &.{});
        switch (f.validate(f.options(f.key_path))) {
            .ok => |res| {
                try testing.expectEqual(@as(u64, 1), res.unverified_gaps_total);
                try testing.expectEqual(@as(u8, 1), res.unverified_gaps_len);
                try testing.expectEqual(@as(u64, 2), res.unverified_gaps[0].first_seq);
                try testing.expectEqual(@as(u64, 2), res.unverified_gaps[0].last_seq);
            },
            .failed => |failure| {
                std.debug.print("unexpected failure {s}: {s}\n", .{
                    failure.name(),
                    failure.detail(),
                });
                return error.ExpectedSuccess;
            },
        }
    }
}

test "validation rejects malformed records in every namespace" {
    const Case = struct {
        ns_index: usize,
        key: []const u8,
        value: []const u8,
        err_name: []const u8,
        kind: []const u8,
    };
    const cases = [_]Case{
        .{ .ns_index = 0, .key = "user:broken", .value = "\xff", .err_name = "MalformedIdentity", .kind = "identity" },
        .{ .ns_index = 1, .key = "bogus\x00x", .value = "x", .err_name = "MalformedIdentityIndex", .kind = "identity index" },
        .{ .ns_index = 2, .key = "group:broken", .value = "\xff", .err_name = "MalformedGroup", .kind = "group" },
        .{ .ns_index = 3, .key = "bogus\x00x", .value = "x", .err_name = "MalformedGroupIndex", .kind = "group index" },
        .{ .ns_index = 5, .key = "no-separators", .value = "", .err_name = "MalformedEdge", .kind = "edge" },
        .{ .ns_index = 6, .key = "no-separators", .value = "", .err_name = "MalformedReverseEdge", .kind = "reverse edge" },
        .{ .ns_index = 4, .key = "broken-credential-key", .value = "x", .err_name = "MalformedCredentialKey", .kind = "credential key" },
    };
    for (cases) |case| {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        try f.publishRecord(NAMESPACES[case.ns_index], case.key, case.value);
        const failure = try f.expectFailure(f.options(f.key_path), case.err_name);
        try testing.expectEqualStrings("data.mdb", failure.file());
        try testing.expectEqualStrings(NAMESPACES[case.ns_index], failure.namespace());
        try testing.expectEqualStrings(case.kind, failure.recordKind());
    }
}

fn putTestCredential(f: *TestFixture, identity_id: []const u8) !void {
    var ring: credential_crypto.KeyRing = .{};
    defer ring.wipe();
    ring.active_key_id = f.key_id;
    try ring.add(f.key_id, &f.key);
    var db = try f.openDb();
    defer db.close();
    var batch = try db.writeBatch();
    var work: credential_crypto.Work = .{};
    defer work.wipe();
    var scram: [crypto.CREDENTIAL_LEN]u8 = undefined;
    for (&scram, 0..) |*b, i| b.* = @intCast((i * 11 + 5) & 0xff);
    try CredentialStore.putEncryptedIn(&batch, identity_id, .password, &scram, &ring, &work);
    try batch.commit();
}

const ReferenceCase = enum {
    identity_missing_owner,
    identity_wrong_owner,
    identity_missing_row,
    identity_extra_row,
    group_missing_owner,
    group_missing_row,
    group_extra_row,
    edge_no_reverse,
    reverse_no_edge,
    edge_value_differs,
    credential_missing_identity,
    credential_deleted_identity,
};

/// Each case corrupts only the reference named; every record still passes
/// the structural checks without the reference checks.
fn expectBrokenReference(
    kind: ReferenceCase,
    expect_ns: []const u8,
    expect_kind: []const u8,
    expect_detail: []const u8,
) !void {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    switch (kind) {
        .identity_missing_owner => try f.publishRecord("identity_idx", "email\x00ghost@example.com", "user:ghost"),
        .identity_wrong_owner => try f.publishRecord("identity_idx", "email\x00bob@example.com", "user:alice"),
        .identity_missing_row => try f.deleteRecord("identity_idx", "email\x00bob@example.com"),
        .identity_extra_row => try f.publishRecord("identity_idx", "email\x00extra@example.com", "user:alice"),
        .group_missing_owner => try f.publishRecord("group_idx", "name\x00ghost", "group:ghost"),
        .group_missing_row => try f.deleteRecord("group_idx", "name\x00staff"),
        .group_extra_row => try f.publishRecord("group_idx", "name\x00extra", "group:staff"),
        .edge_no_reverse => try f.deleteRecord("edges_rev", "group:staff\x00member_of\x00user:alice"),
        .reverse_no_edge => try f.deleteRecord("edges", "user:alice\x00member_of\x00group:staff"),
        .edge_value_differs => try f.publishRecord("edges", "user:alice\x00member_of\x00group:staff", "changed"),
        .credential_missing_identity => {
            try putTestCredential(&f, "user:ghost");
            try f.publish();
        },
        .credential_deleted_identity => {
            {
                var db = try f.openDb();
                defer db.close();
                var store = identity_store.IdentityStore(LmdbBackend).init(&db);
                try store.create(testing.allocator, .{
                    .id = "user:ghost",
                    .display_name = "Ghost",
                    .email = null,
                    .handle = null,
                    .identity_type = .user,
                    .status = .deleted,
                    .created_at = 1,
                    .updated_at = 1,
                    .attributes = &.{},
                });
            }
            try putTestCredential(&f, "user:ghost");
            try f.publish();
        },
    }
    const failure = try f.expectFailure(f.options(f.key_path), "BrokenReference");
    try testing.expectEqualStrings(expect_ns, failure.namespace());
    try testing.expectEqualStrings(expect_kind, failure.recordKind());
    try testing.expectEqualStrings(expect_detail, failure.detail());
    try testing.expectEqualStrings("data.mdb", failure.file());
}

test "rejects index row with a missing identity owner" {
    try expectBrokenReference(
        .identity_missing_owner,
        "identity_idx",
        "identity index",
        "identity index row owner is missing",
    );
}

test "rejects index row naming another existing identity" {
    try expectBrokenReference(
        .identity_wrong_owner,
        "identity_idx",
        "identity index",
        "identity index row does not match owner record",
    );
}

test "rejects missing identity index row" {
    try expectBrokenReference(
        .identity_missing_row,
        "identity_idx",
        "identity index",
        "identity index row count does not match identity records",
    );
}

test "rejects extra identity index row" {
    try expectBrokenReference(
        .identity_extra_row,
        "identity_idx",
        "identity index",
        "identity index row does not match owner record",
    );
}

test "rejects group index row with a missing owner" {
    try expectBrokenReference(
        .group_missing_owner,
        "group_idx",
        "group index",
        "group index row owner is missing",
    );
}

test "rejects missing group index row" {
    try expectBrokenReference(
        .group_missing_row,
        "group_idx",
        "group index",
        "group index row count does not match group records",
    );
}

test "rejects extra group index row" {
    try expectBrokenReference(
        .group_extra_row,
        "group_idx",
        "group index",
        "group index row does not match owner record",
    );
}

test "rejects edge without a reverse edge" {
    try expectBrokenReference(
        .edge_no_reverse,
        "edges",
        "edge",
        "edge has no reverse edge",
    );
}

test "rejects reverse edge without a forward edge" {
    try expectBrokenReference(
        .reverse_no_edge,
        "edges_rev",
        "reverse edge",
        "reverse edge has no forward edge",
    );
}

test "rejects edge values that differ from the reverse edge" {
    try expectBrokenReference(
        .edge_value_differs,
        "edges",
        "edge",
        "edge value differs from its reverse edge",
    );
}

test "rejects credential whose identity is missing" {
    try expectBrokenReference(
        .credential_missing_identity,
        "credentials",
        "credential",
        "credential identity is missing",
    );
}

test "rejects credential whose identity is deleted" {
    try expectBrokenReference(
        .credential_deleted_identity,
        "credentials",
        "credential",
        "credential identity is deleted",
    );
}

test "validation allows an edge whose endpoint records do not exist" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    {
        var db = try f.openDb();
        defer db.close();
        var batch = try db.writeBatch();
        try edge_store.EdgeStore(LmdbBackend).addEdgeIn(
            &batch,
            "user:alice",
            "points_to",
            "user:missing",
            "payload",
        );
        try batch.commit();
    }
    try f.publish();
    switch (f.validate(f.options(f.key_path))) {
        .ok => |result| try testing.expectEqual(Status.verified, result.status),
        .failed => |failure| {
            std.debug.print("unexpected failure {s}: {s}\n", .{ failure.name(), failure.detail() });
            return error.ExpectedSuccess;
        },
    }
}

test "validation rejects damaged credentials of every type and moved credentials" {
    const Case = struct { t: credential_store.CredentialType, kind: []const u8 };
    const cases = [_]Case{
        .{ .t = .password, .kind = "password credential" },
        .{ .t = .argon2id, .kind = "argon2id credential" },
        .{ .t = .totp, .kind = "totp credential" },
        .{ .t = .webauthn, .kind = "webauthn credential" },
    };
    for (cases) |case| {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var key_buf: [256]u8 = undefined;
        const cred_key = try testCredentialKey(&key_buf, "user:alice", case.t);
        {
            var db = try f.openDb();
            defer db.close();
            const value = (try db.get(testing.allocator, credential_store.NS_CREDENTIALS, cred_key)) orelse
                return error.MissingCredential;
            defer testing.allocator.free(value);
            var copy: [credential_crypto.RECORD_MAX]u8 = undefined;
            try testing.expect(value.len <= copy.len);
            @memcpy(copy[0..value.len], value);
            copy[value.len - 1] ^= 0xff;
            try db.put(credential_store.NS_CREDENTIALS, cred_key, copy[0..value.len]);
        }
        try f.publish();
        const failure = try f.expectFailure(f.options(f.key_path), "CredentialDamaged");
        try testing.expectEqualStrings("credentials", failure.namespace());
        try testing.expectEqualStrings(case.kind, failure.recordKind());
        try testing.expect(std.mem.indexOf(u8, failure.detail(), "user:alice") != null);
        try testing.expect(std.mem.indexOf(u8, failure.detail(), "AuthenticationFailed") != null);
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var old_buf: [256]u8 = undefined;
        const old_key = try testCredentialKey(&old_buf, "user:alice", .password);
        var new_buf: [256]u8 = undefined;
        const new_key = try testCredentialKey(&new_buf, "user:bob", .password);
        {
            var db = try f.openDb();
            defer db.close();
            const value = (try db.get(testing.allocator, credential_store.NS_CREDENTIALS, old_key)) orelse
                return error.MissingCredential;
            defer testing.allocator.free(value);
            var copy: [credential_crypto.RECORD_MAX]u8 = undefined;
            try testing.expect(value.len <= copy.len);
            @memcpy(copy[0..value.len], value);
            try db.delete(credential_store.NS_CREDENTIALS, old_key);
            try db.put(credential_store.NS_CREDENTIALS, new_key, copy[0..value.len]);
        }
        try f.publish();
        const failure = try f.expectFailure(f.options(f.key_path), "CredentialDamaged");
        try testing.expectEqualStrings("password credential", failure.recordKind());
        try testing.expect(std.mem.indexOf(u8, failure.detail(), "user:bob") != null);
    }
}

test "validation enforces check records, key ids and key material" {
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var db_buf: [256]u8 = undefined;
        const db_path = try concatPath(&db_buf, f.root, "empty-db");
        try buildDbWithNamespaces(db_path, &NAMESPACES);
        try putSchemaRecords(db_path);
        var data_buf: [256]u8 = undefined;
        const db_data = try concatPath(&data_buf, db_path, "data.mdb");
        try f.publishDataFile(db_data);
        const failure = try f.expectFailure(f.options(f.key_path), "MissingCheckRecord");
        try testing.expectEqualStrings("credentials", failure.namespace());
        try testing.expectEqualStrings("credential check record", failure.recordKind());
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var check_key: [credential_key.CHECK_KEY_LEN]u8 = undefined;
        try credential_key.checkKey(f.key_id, &check_key);
        try f.deleteRecord(credential_store.NS_CREDENTIALS, &check_key);
        const failure = try f.expectFailure(f.options(f.key_path), "PlaintextDatabase");
        try testing.expectEqualStrings("credentials", failure.namespace());
        try testing.expectEqualStrings("credential check record", failure.recordKind());
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var key_buf: [256]u8 = undefined;
        const key_path = try concatPath(&key_buf, f.root, "missing-id-key");
        const other_id = f.key_id + 1;
        const other_key = testKey(0x70);
        try writeKeyFile(key_path, other_id, &.{other_id}, &.{other_key});
        const failure = try f.expectFailure(f.options(key_path), "MissingDatabaseKey");
        try testing.expectEqualStrings(key_path, failure.file());
        try testing.expectEqualStrings("credentials", failure.namespace());
        try testing.expectEqualStrings("credential check record", failure.recordKind());
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var key_buf: [256]u8 = undefined;
        const key_path = try concatPath(&key_buf, f.root, "wrong-material-key");
        const wrong_key = testKey(0x90);
        try writeKeyFile(key_path, f.key_id, &.{f.key_id}, &.{wrong_key});
        const failure = try f.expectFailure(f.options(key_path), "CredentialCheckFailed");
        try testing.expectEqualStrings(key_path, failure.file());
        try testing.expectEqualStrings("credential check record", failure.recordKind());
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var key_buf: [256]u8 = undefined;
        const key_path = try concatPath(&key_buf, f.root, "active-not-listed-key");
        const new_id = f.key_id + 2;
        const new_key = testKey(0xa0);
        try writeKeyFile(key_path, new_id, &.{ f.key_id, new_id }, &.{ f.key, new_key });
        const failure = try f.expectFailure(f.options(key_path), "ActiveKeyNotInDatabase");
        try testing.expectEqualStrings(key_path, failure.file());
        try testing.expectEqualStrings("credential check record", failure.recordKind());
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var check_key: [credential_key.CHECK_KEY_LEN]u8 = undefined;
        try credential_key.checkKey(f.key_id, &check_key);
        {
            var db = try f.openDb();
            defer db.close();
            const value = (try db.get(testing.allocator, credential_store.NS_CREDENTIALS, &check_key)) orelse
                return error.MissingCheckRecord;
            defer testing.allocator.free(value);
            try testing.expectEqual(@as(usize, credential_key.CHECK_VALUE_LEN), value.len);
            var copy: [credential_key.CHECK_VALUE_LEN]u8 = undefined;
            @memcpy(&copy, value);
            copy[0] ^= 0xff;
            try db.put(credential_store.NS_CREDENTIALS, &check_key, &copy);
        }
        try f.publish();
        const failure = try f.expectFailure(f.options(f.key_path), "CredentialHeaderCorrupt");
        try testing.expectEqualStrings("credential check record", failure.recordKind());
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        try f.publishRecord(credential_store.NS_CREDENTIALS, "\x00bad-check-key", "x");
        const failure = try f.expectFailure(f.options(f.key_path), "CredentialHeaderCorrupt");
        try testing.expectEqualStrings("credential check record", failure.recordKind());
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        try chmodFile(f.key_path, 0o644);
        const failure = try f.expectFailure(f.options(f.key_path), "KeyFileLoadFailed");
        try testing.expectEqualStrings(f.key_path, failure.file());
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var link_buf: [256]u8 = undefined;
        const link_path = try concatPath(&link_buf, f.root, "key-link");
        try posix.symlink(f.key_path, link_path);
        const failure = try f.expectFailure(f.options(link_path), "KeyFileLoadFailed");
        try testing.expectEqualStrings(link_path, failure.file());
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var bad_buf: [256]u8 = undefined;
        const bad_path = try concatPath(&bad_buf, f.root, "bad-key");
        try writeFileMode(bad_path, "not a key file\n", 0o600);
        const failure = try f.expectFailure(f.options(bad_path), "KeyFileLoadFailed");
        try testing.expectEqualStrings(bad_path, failure.file());
        try testing.expect(failure.detail().len > 0);
    }
}

test "validation reports every key id seen in sorted order" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    const second_id: u32 = 0x05060708;
    const second_key = testKey(0xb0);
    var check_key: [credential_key.CHECK_KEY_LEN]u8 = undefined;
    try credential_key.checkKey(second_id, &check_key);
    var check_value: [credential_key.CHECK_VALUE_LEN]u8 = undefined;
    defer crypto.secureZero(&check_value);
    try credential_key.encodeCheck(second_id, &second_key, &check_value);
    var ring2: credential_crypto.KeyRing = .{};
    defer ring2.wipe();
    ring2.active_key_id = second_id;
    try ring2.add(second_id, &second_key);
    {
        var db = try f.openDb();
        defer db.close();
        try db.put(credential_store.NS_CREDENTIALS, &check_key, &check_value);
        var batch = try db.writeBatch();
        var work: credential_crypto.Work = .{};
        defer work.wipe();
        var scram: [crypto.CREDENTIAL_LEN]u8 = undefined;
        for (&scram, 0..) |*b, i| b.* = @intCast((i * 7 + 3) & 0xff);
        try CredentialStore.putEncryptedIn(&batch, "user:bob", .password, &scram, &ring2, &work);
        try batch.commit();
    }
    try f.publish();
    var key_buf: [256]u8 = undefined;
    const key_path = try concatPath(&key_buf, f.root, "two-key");
    try writeKeyFile(key_path, second_id, &.{ second_id, f.key_id }, &.{ second_key, f.key });
    switch (f.validate(f.options(key_path))) {
        .ok => |result| {
            try testing.expectEqual(Status.verified, result.status);
            try testing.expectEqual(@as(u8, 2), result.key_ids_len);
            try testing.expectEqual(f.key_id, result.key_ids[0]);
            try testing.expectEqual(second_id, result.key_ids[1]);
            try testing.expectEqual(@as(u8, 2), result.check_record_count);
            try testing.expectEqual(@as(u64, 5), result.credential_count);
        },
        .failed => |failure| {
            std.debug.print("unexpected failure {s}: {s}\n", .{ failure.name(), failure.detail() });
            return error.ExpectedSuccess;
        },
    }
}

test "staging directory validation uses the provided manifest and rejects extras" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    const bytes = try f.readBackupData();
    defer testing.allocator.free(bytes);
    var hasher = try openssl.Sha256.init();
    defer hasher.deinit();
    try hasher.update(bytes);
    var digest: [32]u8 = undefined;
    try hasher.final(&digest);
    const manifest = backup_manifest.Manifest{ .data_size = bytes.len, .digest = digest };

    var stage_buf: [256]u8 = undefined;
    const stage_path = try concatPath(&stage_buf, f.root, ".restore-1-1");
    try std.fs.cwd().makeDir(stage_path);
    try chmodDir(stage_path, 0o700);
    var stage_data_buf: [256]u8 = undefined;
    const stage_data = try concatPath(&stage_data_buf, stage_path, "data.mdb");
    try writeFileMode(stage_data, bytes, 0o600);

    const uid: u32 = @intCast(posix.geteuid());
    var failure: Failure = .{};
    const directory = openDirectory(stage_path, uid, &failure) orelse
        return error.OpenFailed;
    defer posix.close(directory.fd);
    const opts = Options{
        .map_size = 16 << 20,
        .key_file = f.key_path,
        .expected_uid = uid,
    };
    switch (validateStagingDirectory(directory, manifest, opts)) {
        .ok => |result| {
            try testing.expectEqual(Status.verified, result.status);
            try testing.expectEqual(@as(u64, 4), result.credential_count);
        },
        .failed => |f2| {
            std.debug.print("unexpected failure {s}: {s}\n", .{ f2.name(), f2.detail() });
            return error.ExpectedSuccess;
        },
    }
    var manifest_file_buf: [256]u8 = undefined;
    const manifest_file = try concatPath(&manifest_file_buf, stage_path, "manifest");
    try writeFileMode(manifest_file, "unexpected", 0o600);
    switch (validateStagingDirectory(directory, manifest, opts)) {
        .failed => |f2| try testing.expectEqualStrings("UnexpectedEntry", f2.name()),
        .ok => return error.ExpectedFailure,
    }
    try std.fs.cwd().deleteFile(manifest_file);
    try std.fs.cwd().deleteFile(stage_data);
    switch (validateStagingDirectory(directory, manifest, opts)) {
        .failed => |f2| try testing.expectEqualStrings("MissingEntry", f2.name()),
        .ok => return error.ExpectedFailure,
    }
}

fn pwriteAll(fd: posix.fd_t, data: []const u8, offset: u64) !void {
    var off: usize = 0;
    while (off < data.len) {
        const n = try posix.pwrite(fd, data[off..], offset + off);
        if (n == 0) return error.WriteZero;
        off += n;
    }
}

fn addTestIdentities(f: *TestFixture, first: usize, count: usize, name_len: usize) !void {
    var db = try f.openDb();
    defer db.close();
    const Store = identity_store.IdentityStore(LmdbBackend);
    var batch = try db.writeBatch();
    var i = first;
    while (i < first + count) : (i += 1) {
        var id_buf: [64]u8 = undefined;
        var email_buf: [64]u8 = undefined;
        var handle_buf: [64]u8 = undefined;
        var name_buf: [256]u8 = undefined;
        const id = try std.fmt.bufPrint(&id_buf, "user:m{d:0>4}", .{i});
        const email = try std.fmt.bufPrint(&email_buf, "m{d:0>4}@example.com", .{i});
        const handle = try std.fmt.bufPrint(&handle_buf, "m{d:0>4}", .{i});
        @memset(&name_buf, 'N');
        const prefix = "Mutant ";
        @memcpy(name_buf[0..prefix.len], prefix);
        const identity = identity_store.Identity{
            .id = id,
            .display_name = name_buf[0..@min(name_len, name_buf.len)],
            .email = email,
            .handle = handle,
            .identity_type = .user,
            .status = .active,
            .created_at = @intCast(i + 1),
            .updated_at = @intCast(i + 1),
            .attributes = &.{},
        };
        try Store.createIn(&batch, testing.allocator, &identity);
    }
    try batch.commit();
}

const PageLayout = struct {
    psize: usize,
    last_pg: u64,
};

fn readPageLayout(bytes: []const u8) !PageLayout {
    var meta_page0: RawMetaPage = undefined;
    {
        var buf: [16 + @sizeOf(RawMeta)]u8 = undefined;
        @memcpy(&buf, bytes[0..buf.len]);
        try testing.expect(parseMetaPage(&buf, &meta_page0));
    }
    const psize: usize = @intCast(meta_page0.meta.mm_dbs[0].md_pad);
    try testing.expect(psize >= 512 and psize <= 65536);
    var meta_page1: RawMetaPage = undefined;
    {
        var buf: [16 + @sizeOf(RawMeta)]u8 = undefined;
        @memcpy(&buf, bytes[psize..][0..buf.len]);
        try testing.expect(parseMetaPage(&buf, &meta_page1));
    }
    const last_pg = @max(meta_page0.meta.mm_last_pg, meta_page1.meta.mm_last_pg);
    try testing.expect(bytes.len >= (@as(usize, @intCast(last_pg)) + 1) * psize);
    return .{ .psize = psize, .last_pg = last_pg };
}

fn pageBase(layout: PageLayout, page: u64) usize {
    return @intCast(page * @as(u64, layout.psize));
}

fn pageFlagsAt(bytes: []const u8, layout: PageLayout, page: u64) u16 {
    return std.mem.readInt(u16, bytes[pageBase(layout, page) + 10 ..][0..2], builtin.cpu.arch.endian());
}

fn pageNodeCount(bytes: []const u8, layout: PageLayout, page: u64) usize {
    const base = pageBase(layout, page);
    const lower = std.mem.readInt(u16, bytes[base + 12 ..][0..2], builtin.cpu.arch.endian());
    if (lower < 16 or lower > layout.psize or (lower - 16) % 2 != 0) return 0;
    return (lower - 16) / 2;
}

fn pageNodeOffset(bytes: []const u8, layout: PageLayout, page: u64, index: usize) ?usize {
    const base = pageBase(layout, page);
    const ptr_offset = base + 16 + index * 2;
    if (ptr_offset + 2 > base + layout.psize) return null;
    const ptr = std.mem.readInt(u16, bytes[ptr_offset..][0..2], builtin.cpu.arch.endian());
    if (@as(usize, ptr) + 8 > layout.psize) return null;
    return base + ptr;
}

fn branchChildPgno(bytes: []const u8, node: usize) u64 {
    const lo = std.mem.readInt(u16, bytes[node..][0..2], builtin.cpu.arch.endian());
    const hi = std.mem.readInt(u16, bytes[node + 2 ..][0..2], builtin.cpu.arch.endian());
    const top = std.mem.readInt(u16, bytes[node + 4 ..][0..2], builtin.cpu.arch.endian());
    var pgno: u64 = @as(u64, lo) | (@as(u64, hi) << 16);
    if (@sizeOf(usize) > 4) pgno |= @as(u64, top) << 32;
    return pgno;
}

fn collectLeavesForBranch(
    bytes: []const u8,
    layout: PageLayout,
    branch_page: u64,
    depth: u8,
    out: *std.ArrayList(u64),
) !void {
    if (depth > 8) return error.BranchTooDeep;
    const nodes = pageNodeCount(bytes, layout, branch_page);
    var i: usize = 0;
    while (i < nodes) : (i += 1) {
        const node = pageNodeOffset(bytes, layout, branch_page, i) orelse continue;
        const child = branchChildPgno(bytes, node);
        if (child < 2 or child > layout.last_pg) continue;
        const flags = pageFlagsAt(bytes, layout, child);
        if ((flags & 0x02) != 0) {
            try out.append(testing.allocator, child);
        } else if ((flags & 0x01) != 0) {
            try collectLeavesForBranch(bytes, layout, child, depth + 1, out);
        }
    }
}

fn findIdentityBranchPage(bytes: []const u8, layout: PageLayout) !u64 {
    var page: u64 = 2;
    while (page <= layout.last_pg) : (page += 1) {
        if ((pageFlagsAt(bytes, layout, page) & 0x01) == 0) continue;
        const nodes = pageNodeCount(bytes, layout, page);
        var saw_user = false;
        var saw_nul = false;
        var index: usize = 1;
        while (index < nodes) : (index += 1) {
            const node = pageNodeOffset(bytes, layout, page, index) orelse continue;
            const base = pageBase(layout, page);
            if (node + 8 > base + layout.psize) continue;
            const ksize = std.mem.readInt(u16, bytes[node + 6 ..][0..2], builtin.cpu.arch.endian());
            if (@as(usize, ksize) + 8 > layout.psize - (node - base)) continue;
            const key = bytes[node + 8 ..][0..ksize];
            if (std.mem.indexOfScalar(u8, key, 0) != null) saw_nul = true;
            if (std.mem.startsWith(u8, key, "user:m")) saw_user = true;
        }
        if (saw_user and !saw_nul) return page;
    }
    return error.NoIdentityBranch;
}

/// Fields that no other record can contradict may differ when a verified
/// mutation changed them: identity display_name, created_at, updated_at and
/// attributes; group description, created_at, updated_at and attributes.
fn expectSameVerifiedIdentity(original: []const u8, mutated: []const u8) !void {
    const a = try identity_store.decodeIdentityView(original);
    const b = try identity_store.decodeIdentityView(mutated);
    try testing.expectEqual(a.identity_type, b.identity_type);
    try testing.expectEqual(a.status, b.status);
    try testing.expectEqual(a.email == null, b.email == null);
    if (a.email) |email| try testing.expectEqualStrings(email, b.email.?);
    try testing.expectEqual(a.handle == null, b.handle == null);
    if (a.handle) |handle| try testing.expectEqualStrings(handle, b.handle.?);
}

fn expectSameVerifiedGroup(original: []const u8, mutated: []const u8) !void {
    const a = try group_store.decodeGroupView(original);
    const b = try group_store.decodeGroupView(mutated);
    try testing.expectEqual(a.group_type, b.group_type);
    try testing.expectEqualStrings(a.name, b.name);
}

fn verifyVerifiedMutation(original_db_path: []const u8, backup_path: []const u8) !void {
    var original = try LmdbBackend.open(original_db_path, .{
        .map_size = 16 << 20,
        .create = false,
        .read_only = true,
        .no_lock = true,
        .namespaces = &NAMESPACES,
        .max_readers = 8,
    });
    defer original.close();
    var mutated = try LmdbBackend.open(backup_path, .{
        .map_size = 16 << 20,
        .create = false,
        .read_only = true,
        .no_lock = true,
        .namespaces = &NAMESPACES,
        .max_readers = 8,
    });
    defer mutated.close();
    var original_txn = try original.readTxn();
    defer original_txn.abort();
    var mutated_txn = try mutated.readTxn();
    defer mutated_txn.abort();
    for (NAMESPACES, 0..) |namespace, ns_index| {
        var original_count: u64 = 0;
        var it = try original_txn.iterator(namespace, "");
        defer it.deinit();
        while (try it.next()) |entry| {
            original_count += 1;
            const found = (try mutated_txn.get(namespace, entry.key)) orelse
                return error.VerifiedMutationLostRecord;
            switch (ns_index) {
                0 => try expectSameVerifiedIdentity(entry.value, found),
                2 => try expectSameVerifiedGroup(entry.value, found),
                // Version 1 records and control records have no MAC; a
                // mutation that still decodes and validates is accepted.
                7, 8 => {},
                else => if (!std.mem.eql(u8, found, entry.value)) {
                    return error.VerifiedMutationChangedRecord;
                },
            }
        }
        var mutated_count: u64 = 0;
        var mutated_it = try mutated_txn.iterator(namespace, "");
        defer mutated_it.deinit();
        while (try mutated_it.next()) |_| mutated_count += 1;
        if (mutated_count != original_count) return error.VerifiedMutationExtraRecord;
    }
}

var parent_death_pid_path_buf: [256]u8 = undefined;
var parent_death_pid_path: ?[]const u8 = null;

fn holdForParentDeathHook() void {
    if (parent_death_pid_path) |path| {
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
    std.Thread.sleep(60 * std.time.ns_per_s);
}

fn processAlive(pid: posix.pid_t) bool {
    posix.kill(pid, 0) catch |err| return err != error.ProcessNotFound;
    return true;
}

fn readPidFile(path: []const u8) ?posix.pid_t {
    var file = std.fs.cwd().openFile(path, .{}) catch return null;
    defer file.close();
    var buf: [32]u8 = undefined;
    const n = posix.read(file.handle, &buf) catch return null;
    const text = std.mem.trim(u8, buf[0..n], " \r\n\t");
    return std.fmt.parseInt(posix.pid_t, text, 10) catch null;
}

fn waitForPidFile(path: []const u8, timeout_ms: u64) ?posix.pid_t {
    var waited: u64 = 0;
    while (waited <= timeout_ms) : (waited += 10) {
        if (readPidFile(path)) |pid| return pid;
        std.Thread.sleep(10 * std.time.ns_per_ms);
    }
    return null;
}

fn waitForProcessGone(pid: posix.pid_t, timeout_ms: u64) bool {
    var waited: u64 = 0;
    while (waited <= timeout_ms) : (waited += 10) {
        if (!processAlive(pid)) return true;
        std.Thread.sleep(10 * std.time.ns_per_ms);
    }
    return !processAlive(pid);
}

fn corruptChildMessageHook(encoded: []u8) void {
    @memset(encoded, 0xA5);
}

fn badLengthChildMessageHook(encoded: []u8) void {
    const failure_offset = CHILD_MESSAGE_HEADER_LEN + CHILD_RESULT_LEN;
    encoded[failure_offset] = 255;
}

const HookCtx = struct {
    data_path: []const u8,
    tmp_path: []const u8,
};

fn swapDataInodeHook(ctx: ?*anyopaque) void {
    const h: *HookCtx = @ptrCast(@alignCast(ctx.?));
    const bytes = std.fs.cwd().readFileAlloc(std.heap.page_allocator, h.data_path, 1 << 20) catch return;
    defer std.heap.page_allocator.free(bytes);
    writeFileMode(h.tmp_path, bytes, 0o600) catch return;
    posix.rename(h.tmp_path, h.data_path) catch return;
}

fn touchDataFileHook(ctx: ?*anyopaque) void {
    const h: *HookCtx = @ptrCast(@alignCast(ctx.?));
    var file = std.fs.cwd().openFile(h.data_path, .{ .mode = .read_write }) catch return;
    defer file.close();
    var byte: [1]u8 = undefined;
    const n = posix.pread(file.handle, &byte, 0) catch return;
    if (n != 1) return;
    _ = posix.pwrite(file.handle, &byte, 0) catch return;
    var ts = posix.clock_gettime(.REALTIME) catch return;
    ts.sec += 2;
    const times = [2]posix.timespec{ ts, ts };
    posix.futimens(file.handle, &times) catch return;
}

fn sleepChildHook() void {
    std.Thread.sleep(60 * std.time.ns_per_s);
}

fn abortChildHook() void {
    posix.abort();
}

const Snapshot = struct {
    dir: posix.Stat,
    data: posix.Stat,
    manifest: posix.Stat,
    entries: [3][64]u8 = undefined,
    entry_lens: [3]usize = [_]usize{0} ** 3,
    entry_count: usize = 0,
};

fn takeSnapshot(path: []const u8) !Snapshot {
    const uid: u32 = @intCast(posix.geteuid());
    var failure: Failure = .{};
    const directory = openDirectory(path, uid, &failure) orelse {
        std.debug.print("snapshot open failed {s}\n", .{failure.name()});
        return error.SnapshotFailed;
    };
    defer posix.close(directory.fd);
    var snap: Snapshot = .{
        .dir = try posix.fstat(directory.fd),
        .data = try posix.fstatat(directory.fd, "data.mdb", posix.AT.SYMLINK_NOFOLLOW),
        .manifest = try posix.fstatat(directory.fd, "manifest", posix.AT.SYMLINK_NOFOLLOW),
    };
    var dir = std.fs.Dir{ .fd = directory.fd };
    var it = dir.iterate();
    while (try it.next()) |entry| {
        if (snap.entry_count >= snap.entries.len) return error.TooManyEntries;
        const len = @min(entry.name.len, snap.entries[0].len);
        @memcpy(snap.entries[snap.entry_count][0..len], entry.name[0..len]);
        snap.entry_lens[snap.entry_count] = len;
        snap.entry_count += 1;
    }
    return snap;
}

fn expectSnapshotEqual(a: *const Snapshot, b: *const Snapshot) !void {
    try testing.expect(statSame(a.dir, b.dir));
    try testing.expect(statSame(a.data, b.data));
    try testing.expect(statSame(a.manifest, b.manifest));
    try testing.expectEqual(a.entry_count, b.entry_count);
    // Entry listing order can differ only if the directory changed; compare
    // each entry name against the same set regardless of order.
    for (a.entries[0..a.entry_count], a.entry_lens[0..a.entry_count]) |name, len| {
        var found = false;
        for (b.entries[0..b.entry_count], b.entry_lens[0..b.entry_count]) |other, other_len| {
            if (std.mem.eql(u8, name[0..len], other[0..other_len])) found = true;
        }
        try testing.expect(found);
    }
}

test "validation leaves the backup directory and both files unchanged" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    const before = try takeSnapshot(f.backup_path);
    switch (f.validate(f.options(f.key_path))) {
        .ok => |result| try testing.expectEqual(Status.verified, result.status),
        .failed => |failure| {
            std.debug.print("unexpected failure {s}: {s}\n", .{ failure.name(), failure.detail() });
            return error.ExpectedSuccess;
        },
    }
    const after = try takeSnapshot(f.backup_path);
    try expectSnapshotEqual(&before, &after);
}

test "validation rejects an inode swap and an in-place file change after hashing" {
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var data_buf: [256]u8 = undefined;
        const data_path = try concatPath(&data_buf, f.backup_path, "data.mdb");
        var tmp_buf: [256]u8 = undefined;
        const tmp_path = try concatPath(&tmp_buf, f.root, "swap-data");
        var ctx = HookCtx{ .data_path = data_path, .tmp_path = tmp_path };
        var opts = f.options(f.key_path);
        opts.test_after_hash_hook = &swapDataInodeHook;
        opts.test_hook_ctx = &ctx;
        const failure = try f.expectFailure(opts, "InodeMismatch");
        try testing.expectEqualStrings("data.mdb", failure.file());
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var data_buf: [256]u8 = undefined;
        const data_path = try concatPath(&data_buf, f.backup_path, "data.mdb");
        var ctx = HookCtx{ .data_path = data_path, .tmp_path = "" };
        var opts = f.options(f.key_path);
        opts.test_after_hash_hook = &touchDataFileHook;
        opts.test_hook_ctx = &ctx;
        const failure = try f.expectFailure(opts, "FileChanged");
        try testing.expectEqualStrings("data.mdb", failure.file());
    }
}

test "deadline derives from data size with a floor and saturates on overflow" {
    try testing.expectEqual(DEADLINE_FLOOR_MS, deadlineForSize(0));
    try testing.expectEqual(DEADLINE_FLOOR_MS, deadlineForSize(1));
    const floor_bytes = DEADLINE_MIN_RATE_BYTES_PER_SEC * DEADLINE_FLOOR_MS / 1000;
    try testing.expectEqual(DEADLINE_FLOOR_MS, deadlineForSize(floor_bytes));
    try testing.expectEqual(DEADLINE_FLOOR_MS + 1, deadlineForSize(floor_bytes + 1));
    const measured = deadlineForSize(734_793_728);
    try testing.expect(measured > DEADLINE_FLOOR_MS);
    const expected = std.math.divCeil(u64, 734_793_728 * 1000, DEADLINE_MIN_RATE_BYTES_PER_SEC) catch unreachable;
    try testing.expectEqual(expected, measured);
    try testing.expectEqual(std.math.maxInt(u64), deadlineForSize(std.math.maxInt(u64)));
}

test "validation rejects swapped leaf pages and a wrong separator key" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    try addTestIdentities(&f, 0, 300, 200);
    try f.publish();
    switch (f.validate(f.options(f.key_path))) {
        .ok => {},
        .failed => |failure| {
            std.debug.print("tree fixture is invalid: {s}: {s}\n", .{ failure.name(), failure.detail() });
            return error.InvalidTreeFixture;
        },
    }
    const base_bytes = try f.readBackupData();
    defer testing.allocator.free(base_bytes);
    const layout = try readPageLayout(base_bytes);
    const branch_page = try findIdentityBranchPage(base_bytes, layout);
    var leaves: std.ArrayList(u64) = .empty;
    defer leaves.deinit(testing.allocator);
    try collectLeavesForBranch(base_bytes, layout, branch_page, 0, &leaves);
    try testing.expect(leaves.items.len >= 2);

    const mutated = try testing.allocator.dupe(u8, base_bytes);
    defer testing.allocator.free(mutated);

    // Swap two identity leaf pages: all records remain valid, but each page
    // header names the page it came from and tree order/lookups also break.
    {
        @memcpy(mutated, base_bytes);
        const page_a = pageBase(layout, leaves.items[0]);
        const page_b = pageBase(layout, leaves.items[1]);
        var temp: [65536]u8 = undefined;
        try testing.expect(layout.psize <= temp.len);
        @memcpy(temp[0..layout.psize], mutated[page_a..][0..layout.psize]);
        @memcpy(mutated[page_a..][0..layout.psize], mutated[page_b..][0..layout.psize]);
        @memcpy(mutated[page_b..][0..layout.psize], temp[0..layout.psize]);
        try f.writeBackupData(mutated);
        try f.refreshManifest();
        const failure = try f.expectFailure(f.options(f.key_path), "PageNumberMismatch");
        try testing.expectEqualStrings("data.mdb", failure.file());
        try testing.expectEqualStrings("page", failure.recordKind());
    }

    // Change a branch separator key: the cursor still walks every leaf in
    // order, but lookups for keys steered by the separator fail.
    {
        @memcpy(mutated, base_bytes);
        const nodes = pageNodeCount(mutated, layout, branch_page);
        try testing.expect(nodes >= 2);
        const node = pageNodeOffset(mutated, layout, branch_page, 1) orelse
            return error.MissingBranchNode;
        const ksize = std.mem.readInt(u16, mutated[node + 6 ..][0..2], builtin.cpu.arch.endian());
        try testing.expect(ksize >= 8);
        const key_offset = node + 8;
        mutated[key_offset] ^= 0x20;
        try f.writeBackupData(mutated);
        try f.refreshManifest();
        const failure = try f.expectFailure(f.options(f.key_path), "TreeInvalid");
        try testing.expectEqualStrings("identities", failure.namespace());
        try testing.expectEqualStrings("data.mdb", failure.file());
    }
}

test "child message decoding rejects random and malformed encodings" {
    var prng = std.Random.DefaultPrng.init(0x1234_5678_9abc_def0);
    const rng = prng.random();
    var buf: [CHILD_MESSAGE_LEN]u8 = undefined;
    var msg: ChildMessage = undefined;
    var i: usize = 0;
    while (i < 256) : (i += 1) {
        rng.bytes(&buf);
        try testing.expectError(error.InvalidChildMessage, decodeChildMessage(&buf, &msg));
    }

    msg = std.mem.zeroes(ChildMessage);
    msg.tag = .failed;
    msg.failure.set("BackupDamaged", "data.mdb", null, "database", "test failure", .{});
    var encoded_buf: [CHILD_MESSAGE_LEN]u8 = undefined;
    const encoded = encodeChildMessage(&msg, &encoded_buf);
    var decoded: ChildMessage = undefined;
    try decodeChildMessage(encoded, &decoded);

    var ok_msg = std.mem.zeroes(ChildMessage);
    ok_msg.tag = .verified;
    ok_msg.result.status = .verified;
    ok_msg.result.unverified_gaps_total = 3;
    ok_msg.result.unverified_gaps_len = 2;
    ok_msg.result.unverified_gaps[0] = .{ .first_seq = 5, .last_seq = 9 };
    ok_msg.result.unverified_gaps[1] = .{ .first_seq = 20, .last_seq = 21 };
    const ok_encoded = encodeChildMessage(&ok_msg, &encoded_buf);
    var ok_dec: ChildMessage = undefined;
    try decodeChildMessage(ok_encoded, &ok_dec);
    try testing.expectEqual(@as(u64, 3), ok_dec.result.unverified_gaps_total);
    try testing.expectEqual(@as(u8, 2), ok_dec.result.unverified_gaps_len);
    try testing.expectEqual(@as(u64, 20), ok_dec.result.unverified_gaps[1].first_seq);

    var bad = encoded_buf;
    bad[4] = 2;
    try testing.expectError(error.InvalidChildMessage, decodeChildMessage(&bad, &msg));

    bad = encoded_buf;
    bad[5] = 99;
    try testing.expectError(error.InvalidChildMessage, decodeChildMessage(&bad, &msg));

    bad = encoded_buf;
    bad[CHILD_MESSAGE_HEADER_LEN + 1] = 99;
    try testing.expectError(error.InvalidChildMessage, decodeChildMessage(&bad, &msg));

    bad = encoded_buf;
    bad[CHILD_MESSAGE_HEADER_LEN + CHILD_RESULT_LEN] = 255;
    try testing.expectError(error.InvalidChildMessage, decodeChildMessage(&bad, &msg));
}

test "validation maps an invalid child message to BackupDamaged" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    {
        var opts = f.options(f.key_path);
        opts.test_child_message_hook = &corruptChildMessageHook;
        const failure = try f.expectFailure(opts, "BackupDamaged");
        try testing.expect(std.mem.indexOf(u8, failure.detail(), "invalid child result message") != null);
    }
    {
        var opts = f.options(f.key_path);
        opts.test_child_message_hook = &badLengthChildMessageHook;
        const failure = try f.expectFailure(opts, "BackupDamaged");
        try testing.expect(std.mem.indexOf(u8, failure.detail(), "invalid child result message") != null);
    }
}

test "validation child dies when its parent is killed during a scan" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var path_buf: [256]u8 = undefined;
    const path = try concatPath(&path_buf, f.root, "child.pid");
    @memcpy(parent_death_pid_path_buf[0..path.len], path);
    parent_death_pid_path = parent_death_pid_path_buf[0..path.len];
    defer parent_death_pid_path = null;

    const helper_pid = try posix.fork();
    if (helper_pid == 0) {
        var opts = f.options(f.key_path);
        opts.deadline_ms = 600_000;
        opts.test_child_hook = &holdForParentDeathHook;
        _ = f.validate(opts);
        posix.exit(0);
    }
    const child_pid = waitForPidFile(path, 5000) orelse {
        posix.kill(helper_pid, posix.SIG.KILL) catch {};
        _ = posix.waitpid(helper_pid, 0);
        return error.ChildDidNotStart;
    };
    try testing.expect(processAlive(child_pid));
    try testing.expect(processAlive(helper_pid));
    try posix.kill(helper_pid, posix.SIG.KILL);
    _ = posix.waitpid(helper_pid, 0);
    if (!waitForProcessGone(child_pid, 5000)) {
        posix.kill(child_pid, posix.SIG.KILL) catch {};
        return error.ChildSurvivedParent;
    }
}

test "check validation ends on SIGINT with no child left" {
    for ([_]bool{ false, true }) |to_group| {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var path_buf: [256]u8 = undefined;
        const path = try concatPath(&path_buf, f.root, "child.pid");
        @memcpy(parent_death_pid_path_buf[0..path.len], path);
        parent_death_pid_path = parent_death_pid_path_buf[0..path.len];
        defer parent_death_pid_path = null;

        const helper_pid = try posix.fork();
        if (helper_pid == 0) {
            posix.setpgid(0, 0) catch {};
            const sa = posix.Sigaction{
                .handler = .{ .handler = posix.SIG.DFL },
                .mask = posix.sigemptyset(),
                .flags = 0,
            };
            posix.sigaction(posix.SIG.INT, &sa, null);
            var opts = f.options(f.key_path);
            opts.deadline_ms = 600_000;
            opts.test_child_hook = &holdForParentDeathHook;
            _ = f.validate(opts);
            posix.exit(0);
        }
        var reaped = false;
        var child_pid: ?posix.pid_t = null;
        defer {
            if (!reaped) {
                posix.kill(helper_pid, posix.SIG.KILL) catch {};
                _ = posix.waitpid(helper_pid, 0);
            }
            if (child_pid) |cp| {
                if (processAlive(cp)) posix.kill(cp, posix.SIG.KILL) catch {};
            }
        }
        child_pid = waitForPidFile(path, 5000) orelse return error.ChildDidNotStart;
        try testing.expect(processAlive(child_pid.?));
        if (to_group) {
            posix.kill(-helper_pid, posix.SIG.INT) catch return error.SignalFailed;
        } else {
            posix.kill(helper_pid, posix.SIG.INT) catch return error.SignalFailed;
        }
        const waited = posix.waitpid(helper_pid, 0);
        reaped = true;
        try testing.expect(posix.W.IFSIGNALED(waited.status));
        try testing.expectEqual(@as(u32, posix.SIG.INT), posix.W.TERMSIG(waited.status));
        if (!waitForProcessGone(child_pid.?, 5000)) return error.ChildSurvivedCheck;
    }
}

test "seeded mutations of real data.mdb end in success or a named failure" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    try addTestIdentities(&f, 0, 80, 200);
    {
        var db = try f.openDb();
        defer db.close();
        var ring: credential_crypto.KeyRing = .{};
        defer ring.wipe();
        ring.active_key_id = f.key_id;
        try ring.add(f.key_id, &f.key);
        var batch2 = try db.writeBatch();
        var work: credential_crypto.Work = .{};
        defer work.wipe();
        var webauthn: [4096]u8 = undefined;
        std.mem.writeInt(u16, webauthn[0..2], 1, .little);
        webauthn[2] = 'i';
        std.mem.writeInt(u16, webauthn[3..5], 4091, .little);
        @memset(webauthn[5..], 'w');
        try CredentialStore.putEncryptedIn(&batch2, "user:bob", .webauthn, &webauthn, &ring, &work);
        try batch2.commit();
    }
    try f.publish();
    var opts = f.options(f.key_path);
    opts.deadline_ms = 1000;
    switch (f.validate(opts)) {
        .ok => {},
        .failed => |failure| {
            std.debug.print("mutation fixture is invalid: {s}: {s}\n", .{ failure.name(), failure.detail() });
            return error.InvalidMutationFixture;
        },
    }
    verifyVerifiedMutation(f.db_path, f.backup_path) catch |err| {
        std.debug.print("baseline fixture comparison failed: {s}\n", .{@errorName(err)});
        return err;
    };
    const bytes = try f.readBackupData();
    defer testing.allocator.free(bytes);

    var meta_page0: RawMetaPage = undefined;
    {
        var buf: [16 + @sizeOf(RawMeta)]u8 = undefined;
        @memcpy(&buf, bytes[0..buf.len]);
        try testing.expect(parseMetaPage(&buf, &meta_page0));
    }
    const psize: u64 = meta_page0.meta.mm_dbs[0].md_pad;
    try testing.expect(psize >= 512 and psize <= 65536);
    var meta_page1: RawMetaPage = undefined;
    {
        var buf: [16 + @sizeOf(RawMeta)]u8 = undefined;
        const page1_offset: usize = @intCast(psize);
        @memcpy(&buf, bytes[page1_offset..][0..buf.len]);
        try testing.expect(parseMetaPage(&buf, &meta_page1));
    }
    const last_pg: u64 = @max(meta_page0.meta.mm_last_pg, meta_page1.meta.mm_last_pg);
    try testing.expect(@as(u64, bytes.len) >= (last_pg + 1) * psize);
    const layout = PageLayout{ .psize = @intCast(psize), .last_pg = last_pg };

    var branch_pages: std.ArrayList(u64) = .empty;
    defer branch_pages.deinit(testing.allocator);
    var leaf_pages: std.ArrayList(u64) = .empty;
    defer leaf_pages.deinit(testing.allocator);
    var leaf_mutation_offsets: std.ArrayList(u64) = .empty;
    defer leaf_mutation_offsets.deinit(testing.allocator);
    var overflow_pages: std.ArrayList(u64) = .empty;
    defer overflow_pages.deinit(testing.allocator);
    var node_offsets: std.ArrayList(u64) = .empty;
    defer node_offsets.deinit(testing.allocator);
    var branch_pgno_offsets: std.ArrayList(u64) = .empty;
    defer branch_pgno_offsets.deinit(testing.allocator);

    var page: u64 = 2;
    while (page <= last_pg) : (page += 1) {
        const base: usize = @intCast(page * psize);
        const flags = std.mem.readInt(u16, bytes[base + 10 ..][0..2], builtin.cpu.arch.endian());
        if ((flags & 0x01) != 0) {
            try branch_pages.append(testing.allocator, base);
        } else if ((flags & 0x02) != 0) {
            var skip_leaf = false;
            const leaf_lower = std.mem.readInt(u16, bytes[base + 12 ..][0..2], builtin.cpu.arch.endian());
            const leaf_upper = std.mem.readInt(u16, bytes[base + 14 ..][0..2], builtin.cpu.arch.endian());
            if (leaf_lower >= 16 and leaf_lower <= psize and (leaf_lower - 16) % 2 == 0) {
                const leaf_nodes: usize = (leaf_lower - 16) / 2;
                var m: usize = 0;
                while (m < leaf_nodes and !skip_leaf) : (m += 1) {
                    const ptr = std.mem.readInt(u16, bytes[base + 16 + m * 2 ..][0..2], builtin.cpu.arch.endian());
                    if (@as(u64, ptr) + 8 > psize) continue;
                    const ksize = std.mem.readInt(u16, bytes[base + ptr + 6 ..][0..2], builtin.cpu.arch.endian());
                    if (@as(u64, ptr) + 8 + ksize > psize) continue;
                    const key = bytes[base + ptr + 8 ..][0..ksize];
                    for (NAMESPACES) |ns| {
                        if (std.mem.eql(u8, key, ns)) skip_leaf = true;
                    }
                }
            }
            if (!skip_leaf) {
                try leaf_pages.append(testing.allocator, base);
                // Page header, pointer array, node headers, keys and node data
                // values are all valid mutation targets. Only the main
                // namespace directory leaf is skipped.
                if (leaf_lower >= 16 and leaf_lower <= psize and
                    (leaf_lower - 16) % 2 == 0 and
                    leaf_upper >= leaf_lower and leaf_upper <= psize)
                {
                    var byte_i: usize = 0;
                    while (byte_i < leaf_lower) : (byte_i += 1) {
                        try leaf_mutation_offsets.append(testing.allocator, base + byte_i);
                    }
                    var node_byte: usize = leaf_upper;
                    while (node_byte < psize) : (node_byte += 1) {
                        try leaf_mutation_offsets.append(testing.allocator, base + node_byte);
                    }
                }
            }
        } else if ((flags & 0x04) != 0) {
            try overflow_pages.append(testing.allocator, base);
        }
        if ((flags & 0x03) != 0) {
            const lower = std.mem.readInt(u16, bytes[base + 12 ..][0..2], builtin.cpu.arch.endian());
            if (lower >= 16 and lower <= psize and (lower - 16) % 2 == 0) {
                const nodes: usize = (lower - 16) / 2;
                var n: usize = 0;
                while (n < nodes) : (n += 1) {
                    const ptr = std.mem.readInt(u16, bytes[base + 16 + n * 2 ..][0..2], builtin.cpu.arch.endian());
                    if ((flags & 0x03) != 0 and @as(u64, ptr) + 4 <= psize) {
                        try node_offsets.append(testing.allocator, base + ptr);
                        try node_offsets.append(testing.allocator, base + ptr + 1);
                        try node_offsets.append(testing.allocator, base + ptr + 2);
                        try node_offsets.append(testing.allocator, base + ptr + 3);
                    }
                    if ((flags & 0x01) != 0 and @as(u64, ptr) + 6 <= psize) {
                        var b: usize = 0;
                        while (b < 6) : (b += 1) {
                            try branch_pgno_offsets.append(testing.allocator, base + ptr + b);
                        }
                    }
                }
            }
        }
    }
    try testing.expect(branch_pages.items.len > 0);
    try testing.expect(leaf_pages.items.len > 0);
    try testing.expect(leaf_mutation_offsets.items.len > 0);
    try testing.expect(overflow_pages.items.len > 0);
    try testing.expect(node_offsets.items.len > 0);
    try testing.expect(branch_pgno_offsets.items.len > 0);
    const identity_branch = try findIdentityBranchPage(bytes, layout);
    var identity_leaves: std.ArrayList(u64) = .empty;
    defer identity_leaves.deinit(testing.allocator);
    try collectLeavesForBranch(bytes, layout, identity_branch, 0, &identity_leaves);
    try testing.expect(identity_leaves.items.len >= 2);

    const iterations: usize = if (build_options.slow_tests) 2000 else 100;
    const seed: u64 = 0x5eed_2026_1223;
    var prng = std.Random.DefaultPrng.init(seed);
    const rng = prng.random();
    const category_count: usize = 8;
    var category_counts = [_]usize{0} ** category_count;
    var successes: usize = 0;
    var failures: usize = 0;
    var timeouts: usize = 0;

    var backup_data_buf: [256]u8 = undefined;
    const backup_data = try concatPath(&backup_data_buf, f.backup_path, "data.mdb");
    var data_file = try std.fs.cwd().openFile(backup_data, .{ .mode = .read_write });
    defer data_file.close();

    const page_size: usize = @intCast(psize);
    const page_buf_a = try testing.allocator.alloc(u8, page_size);
    defer testing.allocator.free(page_buf_a);
    const page_buf_b = try testing.allocator.alloc(u8, page_size);
    defer testing.allocator.free(page_buf_b);
    var saved_page_a: ?usize = null;
    var saved_page_b: ?usize = null;
    var byte_offset: ?usize = null;
    var byte_original: u8 = 0;

    var iter: usize = 0;
    while (iter < iterations) : (iter += 1) {
        const category = iter % category_count;
        category_counts[category] += 1;
        switch (category) {
            5 => {
                // Page swap: exchange two complete live identity leaf pages.
                const first = rng.uintLessThan(usize, identity_leaves.items.len);
                var second = rng.uintLessThan(usize, identity_leaves.items.len);
                if (second == first) second = (second + 1) % identity_leaves.items.len;
                const offset_a = pageBase(layout, identity_leaves.items[first]);
                const offset_b = pageBase(layout, identity_leaves.items[second]);
                @memcpy(page_buf_a, bytes[offset_a..][0..page_size]);
                @memcpy(page_buf_b, bytes[offset_b..][0..page_size]);
                @memcpy(bytes[offset_a..][0..page_size], page_buf_b);
                @memcpy(bytes[offset_b..][0..page_size], page_buf_a);
                try pwriteAll(data_file.handle, bytes[offset_a..][0..page_size], offset_a);
                try pwriteAll(data_file.handle, bytes[offset_b..][0..page_size], offset_b);
                saved_page_a = offset_a;
                saved_page_b = offset_b;
            },
            6 => {
                // Copied page: overwrite one live identity leaf with another.
                const source = rng.uintLessThan(usize, identity_leaves.items.len);
                var dest = rng.uintLessThan(usize, identity_leaves.items.len);
                if (dest == source) dest = (dest + 1) % identity_leaves.items.len;
                const source_offset = pageBase(layout, identity_leaves.items[source]);
                const dest_offset = pageBase(layout, identity_leaves.items[dest]);
                @memcpy(page_buf_a, bytes[dest_offset..][0..page_size]);
                @memcpy(bytes[dest_offset..][0..page_size], bytes[source_offset..][0..page_size]);
                try pwriteAll(data_file.handle, bytes[dest_offset..][0..page_size], dest_offset);
                saved_page_a = dest_offset;
            },
            else => {
                const position: usize = switch (category) {
                    0 => rng.uintLessThan(usize, @intCast(@min(bytes.len, @as(usize, @intCast(2 * psize))))),
                    1 => @as(usize, @intCast(branch_pages.items[rng.uintLessThan(usize, branch_pages.items.len)])) +
                        rng.uintLessThan(usize, page_size),
                    2 => @intCast(leaf_mutation_offsets.items[rng.uintLessThan(usize, leaf_mutation_offsets.items.len)]),
                    3 => @as(usize, @intCast(overflow_pages.items[rng.uintLessThan(usize, overflow_pages.items.len)])) +
                        16 + rng.uintLessThan(usize, page_size - 16),
                    4 => @as(usize, @intCast(node_offsets.items[rng.uintLessThan(usize, node_offsets.items.len)])) +
                        rng.uintLessThan(usize, 4),
                    else => @intCast(branch_pgno_offsets.items[rng.uintLessThan(usize, branch_pgno_offsets.items.len)]),
                };
                const mutation_offset = @min(position, bytes.len - 1);
                const original = bytes[mutation_offset];
                const mask: u8 = 0x80 | rng.uintLessThan(u8, 0x80);
                bytes[mutation_offset] = original ^ mask;
                try pwriteAll(data_file.handle, bytes[mutation_offset..][0..1], mutation_offset);
                byte_offset = mutation_offset;
                byte_original = original;
            },
        }

        var hasher = try openssl.Sha256.init();
        defer hasher.deinit();
        try hasher.update(bytes);
        var digest: [32]u8 = undefined;
        try hasher.final(&digest);
        var manifest_buf: [backup_manifest.MAX_MANIFEST_LEN]u8 = undefined;
        const manifest_text = backup_manifest.format(&manifest_buf, bytes.len, &digest);
        try f.writeManifestRaw(manifest_text);

        const started = monotonicNs() orelse 0;
        switch (f.validate(opts)) {
            .ok => {
                successes += 1;
                verifyVerifiedMutation(f.db_path, f.backup_path) catch |err| {
                    std.debug.print("verified mutation {d} category {d} failed record comparison: {s}\n", .{ iter, category, @errorName(err) });
                    return err;
                };
            },
            .failed => |failure| {
                failures += 1;
                try testing.expect(failure.name().len > 0);
                try testing.expect(failure.file().len > 0);
                if (std.mem.eql(u8, failure.name(), "ScanTimeout")) timeouts += 1;
            },
        }
        const elapsed_ms = ((monotonicNs() orelse started) - started) / std.time.ns_per_ms;
        try testing.expect(elapsed_ms < 15000);

        if (byte_offset) |offset| {
            bytes[offset] = byte_original;
            try pwriteAll(data_file.handle, bytes[offset..][0..1], offset);
            byte_offset = null;
        } else if (saved_page_b) |offset_b| {
            const offset_a = saved_page_a.?;
            @memcpy(bytes[offset_a..][0..page_size], page_buf_a);
            @memcpy(bytes[offset_b..][0..page_size], page_buf_b);
            try pwriteAll(data_file.handle, bytes[offset_a..][0..page_size], offset_a);
            try pwriteAll(data_file.handle, bytes[offset_b..][0..page_size], offset_b);
            saved_page_a = null;
            saved_page_b = null;
        } else if (saved_page_a) |offset| {
            @memcpy(bytes[offset..][0..page_size], page_buf_a);
            try pwriteAll(data_file.handle, bytes[offset..][0..page_size], offset);
            saved_page_a = null;
        }
    }
    try testing.expect(successes + failures == iterations);
    try testing.expect(failures > 0);
    for (category_counts) |count| try testing.expect(count > 0);

    // A valid edit to a field no other record constrains still verifies and
    // remains equal under the named exception list.
    {
        const marker = "Mutant ";
        const at = std.mem.indexOf(u8, bytes, marker) orelse
            return error.MissingDisplayName;
        const mutation_offset = at + marker.len;
        const original = bytes[mutation_offset];
        bytes[mutation_offset] = if (original == 'N') 'O' else 'N';
        try pwriteAll(data_file.handle, bytes[mutation_offset..][0..1], mutation_offset);
        var hasher = try openssl.Sha256.init();
        defer hasher.deinit();
        try hasher.update(bytes);
        var digest: [32]u8 = undefined;
        try hasher.final(&digest);
        var manifest_buf: [backup_manifest.MAX_MANIFEST_LEN]u8 = undefined;
        const manifest_text = backup_manifest.format(&manifest_buf, bytes.len, &digest);
        try f.writeManifestRaw(manifest_text);
        switch (f.validate(opts)) {
            .ok => try verifyVerifiedMutation(f.db_path, f.backup_path),
            .failed => |failure| {
                std.debug.print("unexpected display name mutation failure: {s}: {s}\n", .{ failure.name(), failure.detail() });
                return error.ExpectedSuccess;
            },
        }
        bytes[mutation_offset] = original;
        try pwriteAll(data_file.handle, bytes[mutation_offset..][0..1], mutation_offset);
    }

    // A mutation outside all records: both meta copies' stored map size. The
    // configured map size is used for LMDB and records stay unchanged.
    {
        const meta_size_offset = 16 + @offsetOf(RawMeta, "mm_mapsize");
        const map_page0 = meta_size_offset;
        const map_page1 = page_size + meta_size_offset;
        bytes[map_page0] ^= 1;
        bytes[map_page1] ^= 1;
        try pwriteAll(data_file.handle, bytes[map_page0..][0..1], map_page0);
        try pwriteAll(data_file.handle, bytes[map_page1..][0..1], map_page1);
        var hasher = try openssl.Sha256.init();
        defer hasher.deinit();
        try hasher.update(bytes);
        var digest: [32]u8 = undefined;
        try hasher.final(&digest);
        var manifest_buf: [backup_manifest.MAX_MANIFEST_LEN]u8 = undefined;
        const manifest_text = backup_manifest.format(&manifest_buf, bytes.len, &digest);
        try f.writeManifestRaw(manifest_text);
        switch (f.validate(opts)) {
            .ok => try verifyVerifiedMutation(f.db_path, f.backup_path),
            .failed => |failure| {
                std.debug.print("unexpected meta mutation failure: {s}: {s}\n", .{ failure.name(), failure.detail() });
                return error.ExpectedSuccess;
            },
        }
    }

    if (build_options.slow_tests) {
        std.debug.print(
            "seed mutations {d}: ok={d} failed={d} timeout={d}\n",
            .{ iterations, successes, failures, timeouts },
        );
    }
}

test "validation child death becomes BackupDamaged and hangs become ScanTimeout" {
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var opts = f.options(f.key_path);
        opts.test_child_hook = &abortChildHook;
        const failure = try f.expectFailure(opts, "BackupDamaged");
        try testing.expectEqualStrings("data.mdb", failure.file());
        try testing.expect(std.mem.indexOf(u8, failure.detail(), "signal") != null);
        try testing.expect(std.mem.indexOf(u8, failure.detail(), "panic") == null);
    }
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var opts = f.options(f.key_path);
        opts.deadline_ms = 100;
        opts.test_child_hook = &sleepChildHook;
        const start = monotonicNs() orelse 0;
        const failure = try f.expectFailure(opts, "ScanTimeout");
        const elapsed_ms = ((monotonicNs() orelse start) - start) / std.time.ns_per_ms;
        try testing.expect(elapsed_ms >= 50);
        try testing.expect(elapsed_ms < 15000);
        try testing.expectEqualStrings("data.mdb", failure.file());
        try testing.expectEqualStrings("scan", failure.recordKind());
    }
}

test "validation checks every page header and skips overflow continuation pages" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    {
        var db = try f.openDb();
        defer db.close();
        const big = [_]u8{'x'} ** 8192;
        var store = edge_store.EdgeStore(LmdbBackend).init(&db);
        try store.addEdge("user:alice", "big", "user:bob", &big);
    }
    try f.publish();
    const bytes = try f.readBackupData();
    defer testing.allocator.free(bytes);
    const layout = try readPageLayout(bytes);
    var overflow_page: ?u64 = null;
    var overflow_pages: u32 = 0;
    var page: u64 = 2;
    while (page <= layout.last_pg) : (page += 1) {
        if ((pageFlagsAt(bytes, layout, page) & 0x04) == 0) continue;
        const pages = std.mem.readInt(u32, bytes[pageBase(layout, page) + 12 ..][0..4], builtin.cpu.arch.endian());
        if (pages >= 2) {
            overflow_page = page;
            overflow_pages = pages;
            break;
        }
    }
    const first_overflow = overflow_page orelse return error.NoOverflowPage;
    try testing.expect(overflow_pages >= 2);
    try testing.expect(first_overflow + 1 <= layout.last_pg);

    const mutated = try testing.allocator.dupe(u8, bytes);
    defer testing.allocator.free(mutated);
    const cont = pageBase(layout, first_overflow + 1);
    std.mem.writeInt(u64, mutated[cont..][0..8], 0xdead_beef, builtin.cpu.arch.endian());
    try f.writeBackupData(mutated);
    var data_buf: [256]u8 = undefined;
    const data_path = try concatPath(&data_buf, f.backup_path, "data.mdb");
    const fd = try posix.open(data_path, .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
    defer posix.close(fd);
    var failure: Failure = .{};
    var meta: StoredMeta = undefined;
    try testing.expect(readStoredMeta(fd, bytes.len, &failure, &meta));
    try testing.expect(checkPageHeaders(fd, meta, &failure));

    const first = pageBase(layout, first_overflow);
    var wrong = [_]u8{0} ** 8;
    std.mem.writeInt(u64, &wrong, first_overflow + 100, builtin.cpu.arch.endian());
    try pwriteAll(fd, &wrong, first);
    try testing.expect(!checkPageHeaders(fd, meta, &failure));
    try testing.expectEqualStrings("PageNumberMismatch", failure.name());
    try testing.expectEqualStrings("data.mdb", failure.file());
    try testing.expectEqualStrings("page", failure.recordKind());

    std.mem.writeInt(u64, mutated[first..][0..8], first_overflow, builtin.cpu.arch.endian());
    try pwriteAll(fd, mutated[first..][0..8], first);
    try testing.expect(checkPageHeaders(fd, meta, &failure));

    var zero_pages = [_]u8{0} ** 4;
    try pwriteAll(fd, &zero_pages, first + 12);
    try testing.expect(!checkPageHeaders(fd, meta, &failure));
    try testing.expectEqualStrings("PageHeaderInvalid", failure.name());
    try testing.expectEqualStrings("page", failure.recordKind());
    var huge_pages: [4]u8 = undefined;
    std.mem.writeInt(u32, &huge_pages, 0xffff_ffff, builtin.cpu.arch.endian());
    try pwriteAll(fd, &huge_pages, first + 12);
    try testing.expect(!checkPageHeaders(fd, meta, &failure));
    try testing.expectEqualStrings("PageHeaderInvalid", failure.name());
    try pwriteAll(fd, bytes[first + 12 ..][0..4], first + 12);
    try testing.expect(checkPageHeaders(fd, meta, &failure));

    var leaf_page: u64 = 2;
    while (leaf_page <= layout.last_pg and
        (pageFlagsAt(bytes, layout, leaf_page) & 0x02) == 0) : (leaf_page += 1)
    {}
    try testing.expect(leaf_page <= layout.last_pg);
    const leaf_base = pageBase(layout, leaf_page);
    std.mem.writeInt(u64, &wrong, leaf_page + 7, builtin.cpu.arch.endian());
    try pwriteAll(fd, &wrong, leaf_base);
    try testing.expect(!checkPageHeaders(fd, meta, &failure));
    try testing.expectEqualStrings("PageNumberMismatch", failure.name());
}

fn namespaceRoot(value: []const u8) !u64 {
    if (value.len != @sizeOf(RawMdbDb)) return error.BadNamespaceRecord;
    return std.mem.readInt(u64, value[40..48], builtin.cpu.arch.endian());
}

test "validation rejects exchanged edges and edges_rev root pages" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var path_buf: [512]u8 = undefined;
    const path_z = try std.fmt.bufPrintZ(&path_buf, "{s}", .{f.db_path});
    var env = try lmdb.Environment.init(path_z, .{
        .map_size = 16 << 20,
        .max_dbs = 16,
        .max_readers = 4,
        .read_only = true,
        .no_lock = true,
    });
    defer env.deinit();
    var txn = try lmdb.Transaction.init(env, .{ .mode = .ReadOnly });
    defer txn.abort();
    const main = try lmdb.Database.open(txn, null, .{});
    const edges_value = (try main.get("edges")).?;
    const rev_value = (try main.get("edges_rev")).?;
    const root_a = try namespaceRoot(edges_value);
    const root_b = try namespaceRoot(rev_value);
    try testing.expect(root_a >= 2);
    try testing.expect(root_b >= 2);
    try testing.expect(root_a != root_b);

    const bytes = try f.readBackupData();
    defer testing.allocator.free(bytes);
    const layout = try readPageLayout(bytes);
    try testing.expect(root_a <= layout.last_pg);
    try testing.expect(root_b <= layout.last_pg);
    const mutated = try testing.allocator.dupe(u8, bytes);
    defer testing.allocator.free(mutated);
    const base_a = pageBase(layout, root_a);
    const base_b = pageBase(layout, root_b);
    var temp: [65536]u8 = undefined;
    try testing.expect(layout.psize <= temp.len);
    @memcpy(temp[0..layout.psize], mutated[base_a..][0..layout.psize]);
    @memcpy(mutated[base_a..][0..layout.psize], mutated[base_b..][0..layout.psize]);
    @memcpy(mutated[base_b..][0..layout.psize], temp[0..layout.psize]);
    try f.writeBackupData(mutated);
    try f.refreshManifest();
    const failure = try f.expectFailure(f.options(f.key_path), "PageNumberMismatch");
    try testing.expectEqualStrings("data.mdb", failure.file());
    try testing.expectEqualStrings("page", failure.recordKind());
}

test "validation rejects a namespace entry with the wrong record size" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    var db_buf: [512]u8 = undefined;
    const db_path = try concatPath(&db_buf, f.root, "bad-ns-db");
    try std.fs.cwd().makePath(db_path);
    var path_buf: [512]u8 = undefined;
    const path_z = try std.fmt.bufPrintZ(&path_buf, "{s}", .{db_path});
    var env = try lmdb.Environment.init(path_z, .{
        .map_size = 16 << 20,
        .max_dbs = 16,
        .max_readers = 4,
    });
    defer env.deinit();
    var txn = try lmdb.Transaction.init(env, .{ .mode = .ReadWrite });
    const main = try lmdb.Database.open(txn, null, .{ .create = true });
    const bad_value = [_]u8{0} ** (@sizeOf(RawMdbDb) - 1);
    try main.set("identities", &bad_value);
    try txn.commit();
    var data_buf: [512]u8 = undefined;
    const data_path = try concatPath(&data_buf, db_path, "data.mdb");
    try f.publishDataFile(data_path);
    const failure = try f.expectFailure(f.options(f.key_path), "NamespaceEntryInvalid");
    try testing.expectEqualStrings("data.mdb", failure.file());
    try testing.expectEqualStrings("identities", failure.namespace());
    try testing.expectEqualStrings("namespace", failure.recordKind());
}

test "map size compatibility accepts configured and reserved sizes" {
    try testing.expect(mapSizeMatchesConfigured(16 << 20, 16 << 20));
    try testing.expect(!mapSizeMatchesConfigured(32 << 20, 16 << 20));
    if (@sizeOf(usize) >= 8) {
        const configured: u64 = 64 << 30;
        try testing.expect(mapSizeMatchesConfigured(lmdb_mod.reservedMapSize(@intCast(configured)), configured));
        try testing.expect(!mapSizeMatchesConfigured((1 << 44) + 1, configured));
    }
}

fn testPutBlockMeta(
    f: *TestFixture,
    block: u64,
    filter: *const [audit_store.BLOOM_BYTES]u8,
    bs: *const audit_store.BlockState,
) !void {
    {
        var db = try f.openDb();
        defer db.close();
        var fkb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        try db.put(
            audit_store.NS_AUDIT_META,
            audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, block),
            filter,
        );
        var sbuf: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
        try db.put(
            audit_store.NS_AUDIT_META,
            audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, block),
            try audit_store.encodeBlockState(&sbuf, bs),
        );
    }
    try f.publish();
}

fn expectValidateFailsWith(f: *TestFixture, want_name: []const u8) !void {
    switch (f.validate(f.options(f.key_path))) {
        .ok => return error.ExpectedValidationFailure,
        .failed => |failure| {
            if (!std.mem.eql(u8, failure.name(), want_name)) {
                std.debug.print("wanted failure {s}, got {s}: {s}\n", .{
                    want_name,
                    failure.name(),
                    failure.detail(),
                });
                return error.UnexpectedFailureName;
            }
        },
    }
}

test "validation dirty block filter superset and orphan meta and prune consistency rules" {
    // Partially cleaned dirty closed block 0: present seqs 2, 3 (plus open seq 4097).
    const base_ranges = blk: {
        var r = [_]audit_store.RemovedRange{.{}} ** audit_store.MAX_REMOVED_RANGES;
        r[0] = .{ .first_seq = 1, .last_seq = 1 };
        r[1] = .{ .first_seq = 4, .last_seq = 4096 };
        break :blk r;
    };
    const base_prune = audit_store.PruneState{
        .guard_sec = 1700000000,
        .ranges = base_ranges,
        .ranges_len = 2,
        .removed_records = 4094,
        .removed_bytes = 4094 * 90,
    };
    var exact_present_filter = [_]u8{0} ** audit_store.BLOOM_BYTES;
    audit_store.bloomAdd(&exact_present_filter, "user:r2");
    audit_store.bloomAdd(&exact_present_filter, "user:r3");

    // 1. Dirty block with superset filter (extra bit for removed id) and wider min/max passes.
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        try f.putAuditFixture(4098, &.{ 2, 3, 4097 }, base_prune, &.{});
        var wide_filter = exact_present_filter;
        audit_store.bloomAdd(&wide_filter, "u:removed-long-ago");
        try testPutBlockMeta(&f, 0, &wide_filter, &.{
            .min_wall_sec = 50,
            .max_wall_sec = 500,
            .last_rebuild_sec = 10,
            .dirty = true,
        });
        switch (f.validate(f.options(f.key_path))) {
            .ok => {},
            .failed => |fail| {
                std.debug.print("dirty superset failed: {s}: {s}\n", .{ fail.name(), fail.detail() });
                return error.ExpectedSuccess;
            },
        }

        // 2. Clean (not dirty) block with same superset filter must fail exact match.
        try testPutBlockMeta(&f, 0, &wide_filter, &.{
            .min_wall_sec = 100,
            .min_wall_nsec = 1,
            .max_wall_sec = 100,
            .max_wall_nsec = 1,
            .last_rebuild_sec = 10,
            .dirty = false,
        });
        try expectValidateFailsWith(&f, "AuditFilterMismatch");

        // 3. Dirty filter missing a present bit fails.
        var zero_filter = [_]u8{0} ** audit_store.BLOOM_BYTES;
        try testPutBlockMeta(&f, 0, &zero_filter, &.{
            .min_wall_sec = 50,
            .max_wall_sec = 500,
            .last_rebuild_sec = 10,
            .dirty = true,
        });
        try expectValidateFailsWith(&f, "AuditFilterMismatch");

        // 4. Dirty block min/max not containing remaining records fails.
        try testPutBlockMeta(&f, 0, &wide_filter, &.{
            .min_wall_sec = 200, // above remaining min 100
            .max_wall_sec = 500,
            .last_rebuild_sec = 10,
            .dirty = true,
        });
        try expectValidateFailsWith(&f, "AuditBlockStateMismatch");
    }

    // 5. Orphan filter and state on an empty block fail even when all its sequences are listed.
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var p = audit_store.PruneState{
            .guard_sec = 1700000000,
            .removed_records = 4096,
            .removed_bytes = 4096 * 90,
            .ranges_len = 1,
        };
        p.ranges[0] = .{ .first_seq = 1, .last_seq = 4096 };
        try f.putAuditFixture(4098, &.{4097}, p, &.{0});
        try expectValidateFailsWith(&f, "OrphanAuditMeta");
        // Remove filter only -> remaining block state on empty block also fails.
        {
            var fkb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            try f.deleteRecord(
                audit_store.NS_AUDIT_META,
                audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, 0),
            );
        }
        try expectValidateFailsWith(&f, "OrphanAuditMeta");
    }

    const exact_bs = audit_store.BlockState{
        .min_wall_sec = 100,
        .min_wall_nsec = 1,
        .max_wall_sec = 100,
        .max_wall_nsec = 1,
        .last_rebuild_sec = 10,
        .dirty = false,
    };

    // 6. Listed range covering a present sequence fails.
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var p = base_prune;
        p.ranges[1] = .{ .first_seq = 2, .last_seq = 4096 }; // covers present seq 2
        try f.putAuditFixture(4098, &.{ 2, 3, 4097 }, p, &.{});
        try testPutBlockMeta(&f, 0, &exact_present_filter, &exact_bs);
        try expectValidateFailsWith(&f, "MalformedPruneState");
    }

    // 7. Wrong prune removed_records total fails.
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        var p = base_prune;
        p.removed_records = 1234; // exact missing count is 4094
        try f.putAuditFixture(4098, &.{ 2, 3, 4097 }, p, &.{});
        try testPutBlockMeta(&f, 0, &exact_present_filter, &exact_bs);
        try expectValidateFailsWith(&f, "MalformedPruneState");
    }
}

test "validation UnverifiedGap caps listed ranges at 64 and still fails structural damage" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    // Present at even seqs 2..140 -> 71 isolated missing odd seqs 1..141, no listed ranges.
    var present: [70]u64 = undefined;
    for (0..70) |i| present[i] = @as(u64, @intCast(i)) * 2 + 2;
    const prune = audit_store.PruneState{
        .guard_sec = 1700000000,
        .ranges_evicted = 5,
    };
    try f.putAuditFixture(142, &present, prune, &.{});

    switch (f.validate(f.options(f.key_path))) {
        .ok => |res| {
            try testing.expectEqual(@as(u64, 71), res.unverified_gaps_total);
            try testing.expectEqual(@as(u8, 64), res.unverified_gaps_len);
            try testing.expectEqual(@as(u64, 1), res.unverified_gaps[0].first_seq);
            try testing.expectEqual(@as(u64, 1), res.unverified_gaps[0].last_seq);
            try testing.expectEqual(@as(u64, 127), res.unverified_gaps[63].first_seq);
            try testing.expectEqual(@as(u64, 127), res.unverified_gaps[63].last_seq);
        },
        .failed => |fail| {
            std.debug.print("unverified gap fixture failed: {s}: {s}\n", .{ fail.name(), fail.detail() });
            return error.ExpectedSuccess;
        },
    }

    // Structural/CBOR record corruption still fails validation when ranges_evicted > 0.
    var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
    try f.publishRecord(
        audit_store.NS_AUDIT,
        audit_store.recordKey(&kb, 2, 0),
        "not-a-valid-cbor-audit-record",
    );
    switch (f.validate(f.options(f.key_path))) {
        .ok => return error.ExpectedValidationFailure,
        .failed => {},
    }
}

const ExpValBase = struct {
    log_id: [16]u8 = [_]u8{0x31} ** 16,
    receipt: [16]u8 = [_]u8{0x44} ** 16,
    m1_id: [16]u8 = [_]u8{0x55} ** 16,
    m2_id: [16]u8 = [_]u8{0x66} ** 16,
};

fn expValRecordBase(op: audit_store.OpCode) audit_store.RecordFields {
    return .{
        .op = op,
        .wall_sec = 100,
        .guard_sec = 100,
        .client = "ops",
        .transport = 1,
        .peer_uid = 1000,
    };
}

fn expValWriteBaseline(f: *TestFixture, base: *const ExpValBase) !void {
    var db = try f.openDb();
    {
        defer db.close();
        var b = try db.writeBatch();
        var done = false;
        defer if (!done) b.abort();

        var f1 = expValRecordBase(.set_password);
        f1.id = "";
        f1.redaction_count = 1;
        f1.log_id = base.log_id;
        var b1: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
        const v1 = try audit_store.encodeRecord(&b1, &f1);
        var dig1: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(v1, &dig1, .{});
        var kb: [11]u8 = undefined;
        try b.delete(audit_store.NS_AUDIT, audit_store.recordKey(&kb, 7, 0));
        try b.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, 1, 0), v1);

        var f2 = expValRecordBase(.set_password);
        f2.id = "u:normal-2";
        f2.log_id = base.log_id;
        var b2: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
        const v2 = try audit_store.encodeRecord(&b2, &f2);
        try b.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, 2, 0), v2);

        var f3 = expValRecordBase(.create_identity);
        f3.id = "u:normal-3";
        f3.kind_type = 1;
        f3.log_id = base.log_id;
        var b3: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
        try b.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, 3, 0), try audit_store.encodeRecord(&b3, &f3));

        var f4 = expValRecordBase(.add_edge);
        f4.from = "";
        f4.edge_type = "member_of";
        f4.to = "u:keep-4";
        f4.redaction_count = 1;
        f4.log_id = base.log_id;
        var b4: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
        const v4 = try audit_store.encodeRecord(&b4, &f4);
        var dig4: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(v4, &dig4, .{});
        try b.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, 4, 0), v4);

        const proofs = [_]audit_store.ExpungeProof{
            .{ .seq = 1, .part = 0, .digest = dig1 },
            .{ .seq = 4, .part = 0, .digest = dig4 },
        };
        var fm = expValRecordBase(.expunge_marker);
        fm.log_id = base.log_id;
        fm.marker_id = base.m1_id;
        fm.expunge_records_changed = 2;
        fm.expunge_fields_redacted = 2;
        fm.expunge_proofs = &proofs;
        var bm: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
        try b.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, 5, 0), try audit_store.encodeRecord(&bm, &fm));

        var fs = expValRecordBase(.expunge_marker);
        fs.log_id = base.log_id;
        fs.marker_id = base.receipt;
        fs.expunge_records_changed = 2;
        fs.expunge_fields_redacted = 2;
        var bs: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
        try b.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, 6, 0), try audit_store.encodeRecord(&bs, &fs));

        var st = audit_store.State{ .log_id = base.log_id, .next_seq = 7 };
        var stb: [audit_store.MAX_STATE_BYTES]u8 = undefined;
        try b.put(audit_store.NS_AUDIT_META, audit_store.KEY_STATE, try audit_store.encodeState(&stb, &st));
        const pr = audit_store.PruneState{ .guard_sec = 100, .guard_nsec = 0 };
        var pb: [audit_store.MAX_PRUNE_BYTES]u8 = undefined;
        try b.put(audit_store.NS_AUDIT_META, audit_store.KEY_PRUNE, try audit_store.encodePrune(&pb, &pr));

        var job = audit_store.ExpungeJob{};
        _ = job.setTarget("u:running-expunge-target");
        _ = job.setClient("ops");
        job.peer_uid = 1000;
        job.receipt_id = [_]u8{0x99} ** 16;
        job.pos_seq = 3;
        var jb: [audit_store.MAX_EXPUNGE_JOB_BYTES]u8 = undefined;
        try b.put(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE, try audit_store.encodeExpungeJob(&jb, &job));

        const last = audit_store.ExpungeLast{
            .receipt_id = base.receipt,
            .records_changed = 2,
            .fields_redacted = 2,
            .wall_sec = 100,
            .wall_nsec = 0,
            .summary_seq = 6,
        };
        var lb: [audit_store.MAX_EXPUNGE_LAST_BYTES]u8 = undefined;
        try b.put(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE_LAST, try audit_store.encodeExpungeLast(&lb, &last));

        done = true;
        try b.commit();
    }
    try f.publish();
}

fn expValPutOne(f: *TestFixture, ns: []const u8, key: []const u8, value: []const u8) !void {
    {
        var db = try f.openDb();
        defer db.close();
        var b = try db.writeBatch();
        var done = false;
        defer if (!done) b.abort();
        try b.put(ns, key, value);
        done = true;
        try b.commit();
    }
    try f.publish();
}

fn b_put_two(f: *TestFixture, seq: u64, value: []const u8, next_seq: u64) !void {
    {
        var db = try f.openDb();
        defer db.close();
        var b = try db.writeBatch();
        var done = false;
        defer if (!done) b.abort();
        var kb: [11]u8 = undefined;
        try b.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, seq, 0), value);
        const st_raw = (try b.get(audit_store.NS_AUDIT_META, audit_store.KEY_STATE)).?;
        var st = try audit_store.decodeState(st_raw);
        st.next_seq = next_seq;
        var stb: [audit_store.MAX_STATE_BYTES]u8 = undefined;
        try b.put(audit_store.NS_AUDIT_META, audit_store.KEY_STATE, try audit_store.encodeState(&stb, &st));
        done = true;
        try b.commit();
    }
    try f.publish();
}

test "validator accepts and checks redacted records markers summary and running job" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    const opts = f.options(f.key_path);
    var base = ExpValBase{};

    // Baseline with redacted records, proof marker, summary and running job verifies.
    try expValWriteBaseline(&f, &base);
    switch (f.validate(opts)) {
        .ok => {},
        .failed => |fail| {
            std.debug.print("baseline expunge validation failed: {s}: {s}\n", .{ fail.name(), fail.detail() });
            return error.ExpectedExpungeValidationOk;
        },
    }

    // 1. Corrupt running job value.
    try expValPutOne(&f, audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE, "not-cbor-job");
    _ = try f.expectFailure(opts, "MalformedExpungeJob");

    // 2. Running job cursor above next_seq.
    try expValWriteBaseline(&f, &base);
    {
        var job = audit_store.ExpungeJob{};
        _ = job.setTarget("u:running-expunge-target");
        _ = job.setClient("ops");
        job.peer_uid = 1000;
        job.pos_seq = 99;
        var jb: [audit_store.MAX_EXPUNGE_JOB_BYTES]u8 = undefined;
        try expValPutOne(&f, audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE, try audit_store.encodeExpungeJob(&jb, &job));
    }
    _ = try f.expectFailure(opts, "MalformedExpungeJob");

    // 3. Redacted record body altered so no proof matches current digest.
    try expValWriteBaseline(&f, &base);
    {
        var f1 = expValRecordBase(.set_password);
        f1.id = "";
        f1.redaction_count = 1;
        f1.wall_sec = 101;
        var b1: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
        const v1 = try audit_store.encodeRecord(&b1, &f1);
        var kb: [11]u8 = undefined;
        try expValPutOne(&f, audit_store.NS_AUDIT, audit_store.recordKey(&kb, 1, 0), v1);
    }
    _ = try f.expectFailure(opts, "UnprovenRedactedRecord");

    // 4. Redacted record with inconsistent redaction_count fails codec.
    try expValWriteBaseline(&f, &base);
    {
        var f1 = expValRecordBase(.set_password);
        f1.id = "";
        f1.redaction_count = 5;
        var b1: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
        const v1 = try audit_store.encodeRecord(&b1, &f1);
        var kb: [11]u8 = undefined;
        try expValPutOne(&f, audit_store.NS_AUDIT, audit_store.recordKey(&kb, 1, 0), v1);
    }
    _ = try f.expectFailure(opts, "MalformedAuditRecord");

    // 5. Proof naming a present NON-redacted record.
    try expValWriteBaseline(&f, &base);
    {
        var dig2: [32]u8 = undefined;
        {
            var db = try f.openDb();
            defer db.close();
            var txn = try db.readTxn();
            defer txn.abort();
            var kb: [11]u8 = undefined;
            const raw2 = (try txn.get(audit_store.NS_AUDIT, audit_store.recordKey(&kb, 2, 0))).?;
            std.crypto.hash.sha2.Sha256.hash(raw2, &dig2, .{});
        }
        const proofs = [_]audit_store.ExpungeProof{
            .{ .seq = 2, .part = 0, .digest = dig2 },
        };
        var fm = expValRecordBase(.expunge_marker);
        fm.marker_id = base.m2_id;
        fm.expunge_records_changed = 1;
        fm.expunge_fields_redacted = 1;
        fm.expunge_proofs = &proofs;
        var bm: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
        const mv = try audit_store.encodeRecord(&bm, &fm);
        try b_put_two(&f, 7, mv, 8);
    }
    _ = try f.expectFailure(opts, "MalformedExpungeProof");

    // 6. Duplicate marker_id across marker records.
    try expValWriteBaseline(&f, &base);
    {
        const proofs = [_]audit_store.ExpungeProof{.{
            .seq = 1,
            .part = 0,
            .digest = [_]u8{0} ** 32,
        }};
        var fm = expValRecordBase(.expunge_marker);
        fm.marker_id = base.m1_id; // shared with marker at seq 5
        fm.expunge_records_changed = 1;
        fm.expunge_fields_redacted = 1;
        fm.expunge_proofs = &proofs;
        var bm: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
        try b_put_two(&f, 7, try audit_store.encodeRecord(&bm, &fm), 8);
    }
    _ = try f.expectFailure(opts, "DuplicateExpungeMarkerId");

    // 7. Summary metadata disagrees with summary marker totals.
    try expValWriteBaseline(&f, &base);
    {
        const last = audit_store.ExpungeLast{
            .receipt_id = base.receipt,
            .records_changed = 999,
            .fields_redacted = 999,
            .wall_sec = 100,
            .wall_nsec = 0,
            .summary_seq = 6,
        };
        var lb: [audit_store.MAX_EXPUNGE_LAST_BYTES]u8 = undefined;
        try expValPutOne(&f, audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE_LAST, try audit_store.encodeExpungeLast(&lb, &last));
    }
    _ = try f.expectFailure(opts, "MalformedExpungeLast");

    // 8. Corrupt last-summary metadata bytes.
    try expValPutOne(&f, audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE_LAST, "bad-last");
    _ = try f.expectFailure(opts, "MalformedExpungeLast");
}

test "validator reports expunge map OutOfMemory distinctly from damaged backup" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();
    const opts = f.options(f.key_path);
    var base = ExpValBase{};

    // Control: the good backup verifies cleanly with normal allocation.
    try expValWriteBaseline(&f, &base);
    switch (f.validate(opts)) {
        .ok => {},
        .failed => |fail| {
            std.debug.print("unexpected baseline failure {s}: {s}\n", .{ fail.name(), fail.detail() });
            return error.ExpectedSuccess;
        },
    }

    // Inject OOM only into the validator's expunge maps (inherited across the
    // validator child fork). A good backup must report OutOfMemory, never
    // MalformedAuditRecord / damaged data.
    var tiny_buf: [64]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&tiny_buf);
    expunge_map_allocator = fba.allocator();
    defer expunge_map_allocator = std.heap.page_allocator;

    const failure = try f.expectFailure(opts, "OutOfMemory");
    try testing.expect(std.mem.indexOf(u8, failure.detail(), "out of memory") != null);
    try testing.expect(std.mem.indexOf(u8, failure.detail(), "invalid audit record") == null);
}

fn limitLabel(text: []const u8) [64]u8 {
    var label: [64]u8 = [_]u8{0} ** 64;
    const n = @min(text.len, label.len - 1);
    @memcpy(label[0..n], text[0..n]);
    return label;
}

fn runCheckUnderAddressSpaceLimit(
    f: *TestFixture,
    limit_bytes: i64,
    expect_unlimited_ok: bool,
) [64]u8 {
    const old = posix.getrlimit(.AS) catch return limitLabel("GETLIMIT-FAILED");
    posix.setrlimit(.AS, .{
        .cur = if (expect_unlimited_ok) old.cur else limit_bytes,
        .max = old.max,
    }) catch return limitLabel("SETLIMIT-FAILED");

    const outcome = f.validate(f.options(f.key_path));
    return switch (outcome) {
        .ok => limitLabel("OKVERIFIED"),
        .failed => |fail| blk: {
            if (std.mem.eql(u8, fail.name(), "OutOfMemory") and
                std.ascii.indexOfIgnoreCase(fail.detail(), "out of memory") != null)
            {
                break :blk limitLabel("OUTOFMEM");
            }
            break :blk limitLabel(fail.name());
        },
    };
}

fn runLimitHelper(f: *TestFixture, limit_bytes: i64, unlimited_ok: bool) [64]u8 {
    const pipe_fds = posix.pipe() catch return limitLabel("PIPE-FAILED");
    const pid = posix.fork() catch {
        posix.close(pipe_fds[0]);
        posix.close(pipe_fds[1]);
        return limitLabel("FORK-FAILED");
    };
    if (pid == 0) {
        posix.close(pipe_fds[0]);
        const out = runCheckUnderAddressSpaceLimit(f, limit_bytes, unlimited_ok);
        _ = posix.write(pipe_fds[1], &out) catch {};
        posix.close(pipe_fds[1]);
        std.c._exit(0);
    }
    posix.close(pipe_fds[1]);
    var got: [64]u8 = [_]u8{0} ** 64;
    var off: usize = 0;
    while (off < got.len) {
        const n = posix.read(pipe_fds[0], got[off..]) catch break;
        if (n == 0) break;
        off += n;
    }
    posix.close(pipe_fds[0]);
    const w = posix.waitpid(pid, 0);
    if (!posix.W.IFEXITED(w.status) or posix.W.EXITSTATUS(w.status) != 0 or off == 0) {
        return limitLabel("HELPER-DIED");
    }
    return got;
}

test "restore check under address space limits reports OutOfMemory and never crashes" {
    var f: TestFixture = undefined;
    try f.init();
    defer f.deinit();

    // Control without limit: fixture verifies cleanly.
    {
        const got = runLimitHelper(&f, 0, true);
        const label = std.mem.sliceTo(&got, 0);
        if (!std.mem.eql(u8, label, "OKVERIFIED")) {
            std.debug.print("unlimited check label={s}\n", .{label});
            return error.TestUnexpectedResult;
        }
    }

    // Tight limits (below the 16 MiB map plus 128 MiB preflight headroom):
    // every one must report OutOfMemory with an out-of-memory message and
    // neither crash a helper nor report a damaged backup.
    for ([_]i64{ 16 << 20, 32 << 20, 64 << 20 }) |limit| {
        const got = runLimitHelper(&f, limit, false);
        const label = std.mem.sliceTo(&got, 0);
        if (!std.mem.eql(u8, label, "OUTOFMEM")) {
            std.debug.print("limit {d} label={s}\n", .{ limit, label });
            return error.TestUnexpectedResult;
        }
    }

    // Mid limits where LMDB mapping can fit and later scan allocations may
    // or may not need to fail: outcome is verified or OutOfMemory, never
    // BackupDamaged and never a crashed process.
    for ([_]i64{ 192 << 20, 256 << 20 }) |limit| {
        const got = runLimitHelper(&f, limit, false);
        const label = std.mem.sliceTo(&got, 0);
        if (!std.mem.eql(u8, label, "OUTOFMEM") and !std.mem.eql(u8, label, "OKVERIFIED")) {
            std.debug.print("mid limit {d} label={s}\n", .{ limit, label });
            return error.TestUnexpectedResult;
        }
    }
}

const RestoreValSpec = struct {
    seq: u64,
    rec_log_id: [16]u8,
    rid: [16]u8,
    md: [16]u8 = [_]u8{0x77} ** 16,
};

fn putRestoreValRecords(
    f: *TestFixture,
    specs: []const RestoreValSpec,
    next_seq: u64,
    state_log_id: [16]u8,
    consumed: ?[16]u8,
) !void {
    {
        var db = try f.openDb();
        defer db.close();
        for (specs) |s| {
            const rf = audit_store.RecordFields{
                .op = .restore,
                .wall_sec = 100,
                .wall_nsec = 1,
                .guard_sec = 100,
                .guard_nsec = 1,
                .log_id = s.rec_log_id,
                .restore = .{
                    .manifest_digest = [_]u8{s.md[0]} ** 32,
                    .restore_id = s.rid,
                },
            };
            var rb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
            var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            try db.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, s.seq, 0), try audit_store.encodeRecord(&rb, &rf));
        }
        var state: audit_store.State = .{
            .log_id = state_log_id,
            .consumed_restore_id = consumed,
            .next_seq = next_seq,
        };
        var sbuf: [audit_store.MAX_STATE_BYTES]u8 = undefined;
        try db.put(audit_store.NS_AUDIT_META, audit_store.KEY_STATE, try audit_store.encodeState(&sbuf, &state));
    }
    try f.publish();
}

test "validator restore record and consumed state checks accept valid and reject mismatch" {
    const old_log = [_]u8{0x31} ** 16;
    const new_log = [_]u8{0x55} ** 16;
    const rid1 = [_]u8{0x11} ** 16;
    const rid2 = [_]u8{0x22} ** 16;

    // Valid: one restore record at seq 3 under new log id, consumed matches.
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        try f.putAuditFixture(3, &.{ 1, 2 }, .{ .guard_sec = 100, .guard_nsec = 1 }, &.{});
        try putRestoreValRecords(&f, &.{.{
            .seq = 3,
            .rec_log_id = new_log,
            .rid = rid1,
        }}, 4, new_log, rid1);
        switch (f.validate(f.options(f.key_path))) {
            .ok => {},
            .failed => |fail| {
                std.debug.print("valid restore record failed validation: {s}: {s}\n", .{ fail.name(), fail.detail() });
                return error.ExpectedSuccess;
            },
        }
    }

    // Valid with two restores: earlier restore record keeps old log id, latest
    // matches consumed id and current state log id.
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        try f.putAuditFixture(3, &.{ 1, 2 }, .{ .guard_sec = 100, .guard_nsec = 1 }, &.{});
        try putRestoreValRecords(&f, &.{
            .{ .seq = 3, .rec_log_id = old_log, .rid = rid1 },
            .{ .seq = 4, .rec_log_id = new_log, .rid = rid2 },
        }, 5, new_log, rid2);
        switch (f.validate(f.options(f.key_path))) {
            .ok => {},
            .failed => |fail| {
                std.debug.print("two restores valid failed: {s}: {s}\n", .{ fail.name(), fail.detail() });
                return error.ExpectedSuccess;
            },
        }

        // Same two records but consumed points to earlier restore -> mismatch.
        try putRestoreValRecords(&f, &.{
            .{ .seq = 3, .rec_log_id = old_log, .rid = rid1 },
            .{ .seq = 4, .rec_log_id = new_log, .rid = rid2 },
        }, 5, old_log, rid1);
        try expectValidateFailsWith(&f, "AuditRestoreStateMismatch");
    }

    // Restore record present without consumed restore id -> mismatch.
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        try f.putAuditFixture(3, &.{ 1, 2 }, .{ .guard_sec = 100, .guard_nsec = 1 }, &.{});
        try putRestoreValRecords(&f, &.{.{
            .seq = 3,
            .rec_log_id = new_log,
            .rid = rid1,
        }}, 4, new_log, null);
        try expectValidateFailsWith(&f, "AuditRestoreStateMismatch");
    }

    // Consumed restore record log id does not match 0x00state.log_id -> mismatch.
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        try f.putAuditFixture(3, &.{ 1, 2 }, .{ .guard_sec = 100, .guard_nsec = 1 }, &.{});
        try putRestoreValRecords(&f, &.{.{
            .seq = 3,
            .rec_log_id = old_log,
            .rid = rid1,
        }}, 4, new_log, rid1);
        try expectValidateFailsWith(&f, "AuditRestoreStateMismatch");
    }

    // Restore record with malformed field 26 (missing) -> MalformedAuditRecord.
    {
        var f: TestFixture = undefined;
        try f.init();
        defer f.deinit();
        try f.putAuditFixture(3, &.{ 1, 2 }, .{ .guard_sec = 100, .guard_nsec = 1 }, &.{});
        {
            var db = try f.openDb();
            {
                // Start from valid op 11 bytes and change CBOR operation field 3
                // from 11 to 10 so field 26 appears on a non-restore operation.
                // Field 3 is encoded as 0x03 and uint 11 as 0x0b.
                var rb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
                const raw = try audit_store.encodeRecord(&rb, &.{
                    .op = .restore,
                    .wall_sec = 100,
                    .wall_nsec = 1,
                    .guard_sec = 100,
                    .guard_nsec = 1,
                    .log_id = new_log,
                    .restore = .{ .manifest_digest = [_]u8{1} ** 32, .restore_id = rid1 },
                });
                var found = false;
                var i: usize = 0;
                while (i + 1 < raw.len) : (i += 1) {
                    if (rb[i] == 0x03 and rb[i + 1] == 0x0b) {
                        rb[i + 1] = 0x0a;
                        found = true;
                        break;
                    }
                }
                try testing.expect(found);
                var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
                try db.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, 3, 0), rb[0..raw.len]);
            }
            db.close();
        }
        try f.publish();
        try expectValidateFailsWith(&f, "MalformedAuditRecord");
    }
}
