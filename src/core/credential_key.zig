//! # Credential key file and check records
//!
//! Reads and creates the strict ASCII key file, validates the opened
//! descriptor, holds one locked process key-ring page, and encodes, verifies
//! and scans the per-key database check records. Every input is bounded and
//! validated; errors carry line numbers and static reasons, never key content.

const std = @import("std");
const builtin = @import("builtin");
const crypto = @import("crypto");
const credential_crypto = @import("credential_crypto");

const KeyRing = credential_crypto.KeyRing;
const XChaCha20Poly1305 = std.crypto.aead.chacha_poly.XChaCha20Poly1305;

pub const MAX_FILE_BYTES: usize = 65536;
pub const MAX_LINE_BYTES: usize = 4096;
pub const MAX_KEYS: usize = credential_crypto.KEY_MAX;
pub const MAX_LINES: usize = 2 + MAX_KEYS;
pub const KEY_ID_HEX_LEN: usize = 8;
pub const PAYLOAD_LEN: usize = 43;
pub const SINGLE_RAW_FILE_LEN: usize = 94;

pub const KEY_FILE_HEADER = "identityd-key-v1";
pub const ACTIVE_PREFIX = "active ";
pub const KEY_PREFIX = "key ";
pub const WRAPPER_RAW = "raw";

pub const CHECK_KEY_PREFIX = "\x00identityd-cred-key-v1";
pub const CHECK_KEY_PREFIX_LEN: usize = 22;
pub const CHECK_KEY_LEN: usize = CHECK_KEY_PREFIX_LEN + 4;
pub const CHECK_VALUE_LEN: usize = 82;
pub const CHECK_MAGIC = "IDCE";
pub const CHECK_VERSION: u8 = 1;
pub const CHECK_ALGORITHM: u8 = credential_crypto.ALGORITHM_ID;
pub const CHECK_OFF_KEY_ID: usize = 6;
pub const CHECK_OFF_NONCE: usize = 10;
pub const CHECK_OFF_CIPHERTEXT: usize = 34;
pub const CHECK_OFF_TAG: usize = 66;
pub const CHECK_NONCE_LEN: usize = 24;
pub const CHECK_PLAINTEXT_LEN: usize = 32;
pub const CHECK_TAG_LEN: usize = 16;
pub const CHECK_AAD_LABEL = "identityd-credentials-check-v1";
pub const CHECK_AAD_LABEL_LEN: usize = 30;
pub const CHECK_AAD_LEN: usize = 64;
pub const CHECK_PLAINTEXT = "identityd credential check v1\x00\x00\x00".*;

comptime {
    std.debug.assert(MAX_KEYS == 64);
    std.debug.assert(MAX_LINES == 66);
    std.debug.assert(KEY_ID_HEX_LEN == 8);
    std.debug.assert(PAYLOAD_LEN == 43);
    std.debug.assert(SINGLE_RAW_FILE_LEN == 94);
    std.debug.assert(CHECK_KEY_PREFIX.len == CHECK_KEY_PREFIX_LEN);
    std.debug.assert(CHECK_KEY_LEN == 26);
    std.debug.assert(CHECK_VALUE_LEN == 82);
    std.debug.assert(CHECK_MAGIC.len == 4);
    std.debug.assert(CHECK_AAD_LABEL.len == CHECK_AAD_LABEL_LEN);
    std.debug.assert(CHECK_AAD_LEN == 64);
    std.debug.assert(CHECK_PLAINTEXT.len == CHECK_PLAINTEXT_LEN);
    std.debug.assert(CHECK_OFF_CIPHERTEXT + CHECK_PLAINTEXT_LEN + CHECK_TAG_LEN ==
        CHECK_VALUE_LEN);
    std.debug.assert(@sizeOf(KeyRing) <= credential_crypto.RING_PAGE_SIZE);
}

pub const SyscallFailure = struct {
    call: []const u8 = "",
    errno: std.posix.E = .SUCCESS,
};

pub const Diagnostic = struct {
    line: u32 = 0,
    reason: []const u8 = "",
    expected_uid: ?u32 = null,
    actual_uid: ?u32 = null,
    expected_mode: []const u8 = "",
    actual_mode: ?u32 = null,
};

pub const ParseError = error{
    FileTooLarge,
    MissingHeader,
    BadHeader,
    BadActiveLine,
    DuplicateActive,
    BadKeyLine,
    BadKeyId,
    ZeroKeyId,
    DuplicateKeyId,
    TooManyKeys,
    UnknownWrapper,
    WrongPayloadLength,
    InvalidCharacter,
    InvalidBase64,
    NonCanonicalBase64,
    MissingActive,
    MissingKey,
    ActiveNotFound,
    LineTooLong,
    MissingNewline,
    EmptyLine,
    CarriageReturn,
    ExtraLine,
};

pub const DescriptorError = error{
    NotRegular,
    OwnerMismatch,
    InvalidMode,
    MultipleLinks,
    BadSize,
};

pub const LoadError = error{
    OpenFailed,
    StatFailed,
    ReadFailed,
    FileChanged,
    OutOfMemory,
} || DescriptorError || ParseError;

pub const CreateError = error{
    InvalidKeyId,
    PathAlreadyExists,
    OpenFailed,
    ModeFailed,
    WriteFailed,
    SyncFailed,
    ParentSyncFailed,
    CleanupFailed,
    EncodeFailed,
};

pub const EncodeCheckError = error{InvalidKeyId};

pub const VerifyCheckError = error{
    BadLength,
    BadMagic,
    BadVersion,
    BadAlgorithm,
    InvalidKeyId,
    KeyIdMismatch,
    AuthenticationFailed,
    InvalidCheck,
};

pub const CheckScanError = error{
    BadCheckKey,
    DuplicateKeyId,
    TooManyKeys,
    MissingKey,
    CheckFailed,
};

pub const CheckScan = struct {
    ids: [MAX_KEYS]u32 = undefined,
    count: u8 = 0,

    pub fn slice(self: *const CheckScan) []const u32 {
        std.debug.assert(self.count <= MAX_KEYS);
        return self.ids[0..self.count];
    }
};

pub const ScanDiagnostic = struct {
    key_id: ?u32 = null,
    reason: []const u8 = "",
};

pub const DescriptorStats = struct {
    mode: u32,
    uid: u32,
    nlink: u64,
    size: i64,
};

/// Ownership decision on stat values, testable without changing file owners.
pub fn checkOwner(actual_uid: u32, expected_uid: u32) error{OwnerMismatch}!void {
    if (actual_uid != expected_uid) return error.OwnerMismatch;
}

pub fn checkMode(mode: u32) error{InvalidMode}!void {
    const perms = mode & 0o7777;
    if (perms != 0o400 and perms != 0o600) return error.InvalidMode;
}

pub fn checkDescriptorStats(
    stats: DescriptorStats,
    expected_uid: u32,
) DescriptorError!void {
    if ((stats.mode & std.posix.S.IFMT) != std.posix.S.IFREG) return error.NotRegular;
    try checkOwner(stats.uid, expected_uid);
    try checkMode(stats.mode);
    if (stats.nlink != 1) return error.MultipleLinks;
    if (stats.size < 1 or stats.size > MAX_FILE_BYTES) return error.BadSize;
}

fn mark(diag: *Diagnostic, line: u32, err: anyerror) void {
    diag.line = line;
    diag.reason = @errorName(err);
}

const wipeHook = if (builtin.is_test) struct {
    var calls: usize = 0;
    var nonzero: bool = false;

    fn check(buf: []const u8) void {
        calls += 1;
        for (buf) |b| {
            if (b != 0) {
                nonzero = true;
                break;
            }
        }
    }
} else struct {
    inline fn check(_: []const u8) void {}
};

fn isLowerHex(c: u8) bool {
    return (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
}

fn parseKeyId(text: []const u8, diag: *Diagnostic, line: u32) ParseError!u32 {
    if (text.len != KEY_ID_HEX_LEN) {
        mark(diag, line, error.BadKeyId);
        return error.BadKeyId;
    }
    var value: u32 = 0;
    for (text) |c| {
        if (!isLowerHex(c)) {
            mark(diag, line, error.BadKeyId);
            return error.BadKeyId;
        }
        value = (value << 4) | @as(u32, if (c <= '9') c - '0' else c - 'a' + 10);
    }
    if (value == 0) {
        mark(diag, line, error.ZeroKeyId);
        return error.ZeroKeyId;
    }
    return value;
}

fn base64Value(c: u8) ?u8 {
    if (c >= 'A' and c <= 'Z') return c - 'A';
    if (c >= 'a' and c <= 'z') return c - 'a' + 26;
    if (c >= '0' and c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return null;
}

fn decodeRawPayload(
    payload: []const u8,
    key_out: *[credential_crypto.KEY_BYTES]u8,
    diag: *Diagnostic,
    line: u32,
) ParseError!void {
    if (payload.len != PAYLOAD_LEN) {
        mark(diag, line, error.WrongPayloadLength);
        return error.WrongPayloadLength;
    }
    for (payload) |c| {
        if (base64Value(c) == null) {
            mark(diag, line, error.InvalidCharacter);
            return error.InvalidCharacter;
        }
    }
    const last_value = base64Value(payload[PAYLOAD_LEN - 1]).?;
    if ((last_value & 0x03) != 0) {
        mark(diag, line, error.NonCanonicalBase64);
        return error.NonCanonicalBase64;
    }
    const decoded_size = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(payload) catch {
        mark(diag, line, error.InvalidBase64);
        return error.InvalidBase64;
    };
    if (decoded_size != credential_crypto.KEY_BYTES) {
        mark(diag, line, error.WrongPayloadLength);
        return error.WrongPayloadLength;
    }
    std.base64.url_safe_no_pad.Decoder.decode(key_out, payload) catch {
        mark(diag, line, error.InvalidBase64);
        return error.InvalidBase64;
    };
}

fn parseKeyLine(
    line: []const u8,
    ring: *KeyRing,
    diag: *Diagnostic,
    line_no: u32,
) ParseError!void {
    if (!std.mem.startsWith(u8, line, KEY_PREFIX)) {
        if (std.mem.startsWith(u8, line, ACTIVE_PREFIX)) {
            mark(diag, line_no, error.DuplicateActive);
            return error.DuplicateActive;
        }
        mark(diag, line_no, error.BadKeyLine);
        return error.BadKeyLine;
    }
    const body = line[KEY_PREFIX.len..];
    const first_space = std.mem.indexOfScalar(u8, body, ' ') orelse {
        mark(diag, line_no, error.BadKeyLine);
        return error.BadKeyLine;
    };
    const kid_text = body[0..first_space];
    const after_kid = body[first_space + 1 ..];
    const key_id = try parseKeyId(kid_text, diag, line_no);
    const second_space = std.mem.indexOfScalar(u8, after_kid, ' ') orelse {
        mark(diag, line_no, error.BadKeyLine);
        return error.BadKeyLine;
    };
    const wrapper = after_kid[0..second_space];
    const payload = after_kid[second_space + 1 ..];
    if (wrapper.len == 0 or wrapper.len > 32) {
        mark(diag, line_no, error.BadKeyLine);
        return error.BadKeyLine;
    }
    for (wrapper) |c| {
        if (!((c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '-')) {
            mark(diag, line_no, error.BadKeyLine);
            return error.BadKeyLine;
        }
    }
    if (!std.mem.eql(u8, wrapper, WRAPPER_RAW)) {
        mark(diag, line_no, error.UnknownWrapper);
        return error.UnknownWrapper;
    }
    var key: [credential_crypto.KEY_BYTES]u8 = undefined;
    defer {
        crypto.secureZero(&key);
        wipeHook.check(&key);
    }
    try decodeRawPayload(payload, &key, diag, line_no);
    if (ring.count >= MAX_KEYS) {
        mark(diag, line_no, error.TooManyKeys);
        return error.TooManyKeys;
    }
    ring.add(key_id, &key) catch |err| switch (err) {
        error.InvalidKeyId => {
            mark(diag, line_no, error.ZeroKeyId);
            return error.ZeroKeyId;
        },
        error.DuplicateKeyId => {
            mark(diag, line_no, error.DuplicateKeyId);
            return error.DuplicateKeyId;
        },
        error.KeyRingFull => {
            mark(diag, line_no, error.TooManyKeys);
            return error.TooManyKeys;
        },
    };
}

/// Parse an untrusted key file into `ring`. The ring is zeroed first and on
/// every error. Line content is never copied into the diagnostic.
pub fn parseKeyFile(
    text: []const u8,
    ring: *KeyRing,
    diag: *Diagnostic,
) ParseError!void {
    diag.* = .{};
    ring.wipe();
    errdefer ring.wipe();
    if (text.len > MAX_FILE_BYTES) {
        mark(diag, 0, error.FileTooLarge);
        return error.FileTooLarge;
    }
    if (text.len == 0) {
        mark(diag, 0, error.MissingHeader);
        return error.MissingHeader;
    }

    var pos: usize = 0;
    var line_no: u32 = 0;
    var active_id: ?u32 = null;
    while (pos < text.len) {
        if (line_no >= MAX_LINES) {
            mark(diag, line_no + 1, error.ExtraLine);
            return error.ExtraLine;
        }
        const nl = std.mem.indexOfScalarPos(u8, text, pos, '\n') orelse {
            mark(diag, line_no + 1, error.MissingNewline);
            return error.MissingNewline;
        };
        const line = text[pos..nl];
        line_no += 1;
        pos = nl + 1;
        if (line.len > MAX_LINE_BYTES) {
            mark(diag, line_no, error.LineTooLong);
            return error.LineTooLong;
        }
        if (line.len == 0) {
            mark(diag, line_no, error.EmptyLine);
            return error.EmptyLine;
        }
        for (line) |c| {
            if (c == '\r') {
                mark(diag, line_no, error.CarriageReturn);
                return error.CarriageReturn;
            }
            if (c < 0x20 or c > 0x7e) {
                mark(diag, line_no, error.InvalidCharacter);
                return error.InvalidCharacter;
            }
        }
        if (line_no == 1) {
            if (!std.mem.eql(u8, line, KEY_FILE_HEADER)) {
                mark(diag, line_no, error.BadHeader);
                return error.BadHeader;
            }
            continue;
        }
        if (line_no == 2) {
            if (!std.mem.startsWith(u8, line, ACTIVE_PREFIX)) {
                mark(diag, line_no, error.BadActiveLine);
                return error.BadActiveLine;
            }
            const kid_text = line[ACTIVE_PREFIX.len..];
            active_id = try parseKeyId(kid_text, diag, line_no);
            continue;
        }
        try parseKeyLine(line, ring, diag, line_no);
    }
    if (line_no == 0) {
        mark(diag, 0, error.MissingHeader);
        return error.MissingHeader;
    }
    const active = active_id orelse {
        mark(diag, 2, error.MissingActive);
        return error.MissingActive;
    };
    if (ring.count == 0) {
        mark(diag, line_no + 1, error.MissingKey);
        return error.MissingKey;
    }
    if (ring.lookup(active) == null) {
        mark(diag, 2, error.ActiveNotFound);
        return error.ActiveNotFound;
    }
    ring.active_key_id = active;
}

fn openForLoad(path: []const u8, flags: std.posix.O, diag: *Diagnostic) !std.posix.fd_t {
    const path_z = std.posix.toPosixPath(path) catch {
        diag.reason = "NameTooLong";
        return error.OpenFailed;
    };
    while (true) {
        const rc = std.c.open(&path_z, flags, @as(std.posix.mode_t, 0));
        const err = std.posix.errno(rc);
        switch (err) {
            .SUCCESS => return @intCast(rc),
            .INTR => continue,
            else => {
                diag.reason = @tagName(err);
                return error.OpenFailed;
            },
        }
    }
}

fn openForCreate(
    path: []const u8,
    flags: std.posix.O,
    failure: *SyscallFailure,
) CreateError!std.posix.fd_t {
    const path_z = std.posix.toPosixPath(path) catch {
        failure.call = "open";
        failure.errno = .NAMETOOLONG;
        return error.OpenFailed;
    };
    while (true) {
        const rc = std.c.open(&path_z, flags, @as(std.posix.mode_t, 0o600));
        const err = std.posix.errno(rc);
        switch (err) {
            .SUCCESS => return @intCast(rc),
            .INTR => continue,
            .EXIST => return error.PathAlreadyExists,
            else => {
                failure.call = "open";
                failure.errno = err;
                return error.OpenFailed;
            },
        }
    }
}

fn descriptorStats(st: anytype) DescriptorStats {
    return .{
        .mode = @intCast(st.mode),
        .uid = @intCast(st.uid),
        .nlink = @intCast(st.nlink),
        .size = @intCast(st.size),
    };
}

fn sameFile(a: anytype, b: anytype) bool {
    return a.dev == b.dev and
        a.ino == b.ino and
        a.nlink == b.nlink and
        a.mode == b.mode and
        a.uid == b.uid and
        a.size == b.size and
        a.mtim.sec == b.mtim.sec and
        a.mtim.nsec == b.mtim.nsec;
}

fn setDescriptorDiag(
    diag: *Diagnostic,
    stats: DescriptorStats,
    expected_uid: u32,
    err: DescriptorError,
) void {
    diag.* = .{
        .line = 0,
        .reason = @errorName(err),
        .expected_uid = expected_uid,
        .actual_uid = stats.uid,
        .expected_mode = "0400 or 0600",
        .actual_mode = stats.mode & 0o7777,
    };
}

/// Open and read a key file, checking the opened descriptor before reading.
/// A FIFO opens non-blocking and is rejected as not regular. The read buffer
/// is wiped on every path.
pub fn loadKeyFile(
    allocator: std.mem.Allocator,
    path: []const u8,
    expected_uid: u32,
    ring: *KeyRing,
    diag: *Diagnostic,
) LoadError!void {
    diag.* = .{};
    ring.wipe();
    const flags: std.posix.O = .{
        .ACCMODE = .RDONLY,
        .CLOEXEC = true,
        .NOFOLLOW = true,
        .NONBLOCK = true,
    };
    const fd = openForLoad(path, flags, diag) catch return error.OpenFailed;
    defer std.posix.close(fd);

    const before = std.posix.fstat(fd) catch |err| {
        diag.reason = @errorName(err);
        return error.StatFailed;
    };
    const stats = descriptorStats(before);
    checkDescriptorStats(stats, expected_uid) catch |err| {
        setDescriptorDiag(diag, stats, expected_uid, err);
        return err;
    };
    const file_size: usize = @intCast(stats.size);
    const buf = try allocator.alloc(u8, file_size);
    defer {
        crypto.secureZero(buf);
        wipeHook.check(buf);
        allocator.free(buf);
    }

    var filled: usize = 0;
    while (filled < buf.len) {
        const n = std.posix.read(fd, buf[filled..]) catch |err| {
            diag.reason = @errorName(err);
            return error.ReadFailed;
        };
        if (n == 0) break;
        filled += n;
    }
    if (filled != buf.len) {
        mark(diag, 0, error.FileChanged);
        return error.FileChanged;
    }
    var extra: [1]u8 = undefined;
    defer crypto.secureZero(&extra);
    const extra_read = std.posix.read(fd, &extra) catch |err| {
        diag.reason = @errorName(err);
        return error.ReadFailed;
    };
    if (extra_read != 0) {
        mark(diag, 0, error.FileChanged);
        return error.FileChanged;
    }
    const after = std.posix.fstat(fd) catch |err| {
        diag.reason = @errorName(err);
        return error.StatFailed;
    };
    if (!sameFile(before, after)) {
        mark(diag, 0, error.FileChanged);
        return error.FileChanged;
    }
    try parseKeyFile(buf, ring, diag);
}

fn encodeKeyLine(
    line_buf: *[128]u8,
    key_id: u32,
    key: *const [credential_crypto.KEY_BYTES]u8,
) CreateError![]const u8 {
    var payload: [PAYLOAD_LEN]u8 = undefined;
    defer crypto.secureZero(&payload);
    const encoded = std.base64.url_safe_no_pad.Encoder.encode(&payload, key);
    std.debug.assert(encoded.len == PAYLOAD_LEN);
    const line = std.fmt.bufPrint(
        line_buf,
        KEY_FILE_HEADER ++ "\nactive {x:0>8}\nkey {x:0>8} raw {s}\n",
        .{ key_id, key_id, encoded },
    ) catch return error.EncodeFailed;
    crypto.secureZero(&payload);
    return line;
}

fn writeAllFd(fd: std.posix.fd_t, bytes: []const u8, failure: *SyscallFailure) CreateError!void {
    var offset: usize = 0;
    while (offset < bytes.len) {
        var rc = fileSys.write(fd, bytes[offset..]);
        var err = std.posix.errno(rc);
        while (err == .INTR) {
            rc = fileSys.write(fd, bytes[offset..]);
            err = std.posix.errno(rc);
        }
        if (err != .SUCCESS) {
            failure.call = "write";
            failure.errno = err;
            return error.WriteFailed;
        }
        if (rc == 0) {
            failure.call = "write";
            failure.errno = .IO;
            return error.WriteFailed;
        }
        offset += @intCast(rc);
    }
}

const fileSys = if (builtin.is_test) struct {
    var fail_fchmod_errno: ?std.posix.E = null;
    var fail_write_errno: ?std.posix.E = null;
    var fail_fsync_errno: ?std.posix.E = null;
    var fail_parent_fsync_errno: ?std.posix.E = null;

    fn fchmod(fd: std.posix.fd_t, mode: std.posix.mode_t) c_int {
        if (fail_fchmod_errno) |err| {
            std.c._errno().* = @intFromEnum(err);
            return -1;
        }
        return std.c.fchmod(fd, mode);
    }

    fn write(fd: std.posix.fd_t, bytes: []const u8) isize {
        if (fail_write_errno) |err| {
            fail_write_errno = null;
            std.c._errno().* = @intFromEnum(err);
            return -1;
        }
        return std.c.write(fd, bytes.ptr, bytes.len);
    }

    fn fsync(fd: std.posix.fd_t) c_int {
        if (fail_fsync_errno) |err| {
            std.c._errno().* = @intFromEnum(err);
            return -1;
        }
        return std.c.fsync(fd);
    }

    fn parentFsync(fd: std.posix.fd_t) c_int {
        if (fail_parent_fsync_errno) |err| {
            std.c._errno().* = @intFromEnum(err);
            return -1;
        }
        return std.c.fsync(fd);
    }
} else struct {
    fn fchmod(fd: std.posix.fd_t, mode: std.posix.mode_t) c_int {
        return std.c.fchmod(fd, mode);
    }

    fn write(fd: std.posix.fd_t, bytes: []const u8) isize {
        return std.c.write(fd, bytes.ptr, bytes.len);
    }

    fn fsync(fd: std.posix.fd_t) c_int {
        return std.c.fsync(fd);
    }

    fn parentFsync(fd: std.posix.fd_t) c_int {
        return std.c.fsync(fd);
    }
};

fn removeCreated(path: []const u8) CreateError!void {
    std.posix.unlink(path) catch return error.CleanupFailed;
}

fn syncParentDir(path: []const u8, failure: *SyscallFailure) CreateError!void {
    const parent = std.fs.path.dirname(path) orelse ".";
    const flags: std.posix.O = .{
        .ACCMODE = .RDONLY,
        .DIRECTORY = true,
        .CLOEXEC = true,
    };
    const fd = openForCreate(parent, flags, failure) catch {
        failure.call = "open-parent";
        return error.ParentSyncFailed;
    };
    defer std.posix.close(fd);
    const rc = fileSys.parentFsync(fd);
    const err = std.posix.errno(rc);
    if (err != .SUCCESS) {
        failure.call = "fsync-parent";
        failure.errno = err;
        return error.ParentSyncFailed;
    }
}

/// Create a new key file with mode 0600 regardless of umask. An existing
/// path is never removed or replaced. A failed write or fsync removes only
/// the file created by this call.
pub fn createKeyFile(
    path: []const u8,
    key_id: u32,
    key: *const [credential_crypto.KEY_BYTES]u8,
    failure: *SyscallFailure,
) CreateError!void {
    failure.* = .{};
    if (key_id == 0) {
        failure.call = "key-id";
        failure.errno = .INVAL;
        return error.InvalidKeyId;
    }
    var line_buf: [128]u8 = undefined;
    defer {
        crypto.secureZero(&line_buf);
        wipeHook.check(&line_buf);
    }
    const content = try encodeKeyLine(&line_buf, key_id, key);
    const flags: std.posix.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .EXCL = true,
        .CLOEXEC = true,
        .NOFOLLOW = true,
    };
    const fd = try openForCreate(path, flags, failure);
    var open_fd = true;
    defer if (open_fd) std.posix.close(fd);

    const chmod_rc = fileSys.fchmod(fd, 0o600);
    const chmod_err = std.posix.errno(chmod_rc);
    if (chmod_err != .SUCCESS) {
        failure.call = "fchmod";
        failure.errno = chmod_err;
        std.posix.close(fd);
        open_fd = false;
        try removeCreated(path);
        return error.ModeFailed;
    }
    writeAllFd(fd, content, failure) catch |err| {
        std.posix.close(fd);
        open_fd = false;
        try removeCreated(path);
        return err;
    };
    const sync_rc = fileSys.fsync(fd);
    const sync_err = std.posix.errno(sync_rc);
    if (sync_err != .SUCCESS) {
        failure.call = "fsync";
        failure.errno = sync_err;
        std.posix.close(fd);
        open_fd = false;
        try removeCreated(path);
        return error.SyncFailed;
    }
    std.posix.close(fd);
    open_fd = false;
    syncParentDir(path, failure) catch |err| {
        try removeCreated(path);
        return err;
    };
}

extern "c" fn mlock(addr: ?*const anyopaque, len: usize) c_int;

const memSys = if (builtin.is_test) struct {
    var fail_mmap_errno: ?std.posix.E = null;
    var fail_mlock: ?std.posix.E = null;
    var fail_madvise: ?std.posix.E = null;
    var mlock_calls: usize = 0;
    var madvise_calls: usize = 0;

    fn doMmap(
        len: usize,
        prot: c_uint,
        flags: std.c.MAP,
    ) *anyopaque {
        if (fail_mmap_errno) |err| {
            std.c._errno().* = @intFromEnum(err);
            return std.c.MAP_FAILED;
        }
        return std.c.mmap(null, len, prot, flags, -1, 0);
    }

    fn doMlock(addr: ?*const anyopaque, len: usize) c_int {
        mlock_calls += 1;
        if (fail_mlock) |errno_value| {
            std.c._errno().* = @intFromEnum(errno_value);
            return -1;
        }
        return mlock(addr, len);
    }

    fn doMadvise(ptr: *align(std.heap.page_size_min) anyopaque, len: usize, advice: u32) c_int {
        madvise_calls += 1;
        if (fail_madvise) |errno_value| {
            std.c._errno().* = @intFromEnum(errno_value);
            return -1;
        }
        return std.c.madvise(ptr, len, advice);
    }
} else struct {
    fn doMmap(
        len: usize,
        prot: c_uint,
        flags: std.c.MAP,
    ) *anyopaque {
        return std.c.mmap(null, len, prot, flags, -1, 0);
    }

    fn doMlock(addr: ?*const anyopaque, len: usize) c_int {
        return mlock(addr, len);
    }

    fn doMadvise(ptr: *align(std.heap.page_size_min) anyopaque, len: usize, advice: u32) c_int {
        return std.c.madvise(ptr, len, advice);
    }
};

const has_madv_nocore = @hasDecl(std.c.MADV, "NOCORE");
const madv_nocore: u32 = if (has_madv_nocore) std.c.MADV.NOCORE else 0;

pub const InitRingError = error{ MapFailed, MlockFailed, MadviseFailed };

/// Allocate the one page-aligned key-ring page, lock it and exclude it from
/// core dumps. `failure` names the failed call and errno on return.
pub fn initLocked(failure: *SyscallFailure) InitRingError!*KeyRing {
    failure.* = .{};
    const page_ptr = memSys.doMmap(
        credential_crypto.RING_PAGE_SIZE,
        std.posix.PROT.READ | std.posix.PROT.WRITE,
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
    );
    if (page_ptr == std.c.MAP_FAILED) {
        failure.call = "mmap";
        failure.errno = @enumFromInt(std.c._errno().*);
        return error.MapFailed;
    }
    const page_bytes: [*]align(std.heap.page_size_min) u8 =
        @ptrCast(@alignCast(page_ptr));
    const page = page_bytes[0..credential_crypto.RING_PAGE_SIZE];
    errdefer std.posix.munmap(page);
    @memset(page, 0);
    const ring: *KeyRing = @ptrCast(@alignCast(page.ptr));
    const lock_ptr: *const anyopaque = @ptrCast(ring);
    const lock_rc = memSys.doMlock(lock_ptr, credential_crypto.RING_PAGE_SIZE);
    if (lock_rc != 0) {
        failure.call = "mlock";
        failure.errno = std.posix.errno(lock_rc);
        return error.MlockFailed;
    }
    if (has_madv_nocore) {
        const adv_ptr: *align(std.heap.page_size_min) anyopaque = @ptrCast(@alignCast(ring));
        const adv_rc = memSys.doMadvise(adv_ptr, credential_crypto.RING_PAGE_SIZE, madv_nocore);
        if (adv_rc != 0) {
            failure.call = "madvise";
            failure.errno = std.posix.errno(adv_rc);
            return error.MadviseFailed;
        }
    }
    return ring;
}

/// Wipe the whole key-ring page and unmap it; unmapping releases the lock.
pub fn wipeAndUnlock(ring: *KeyRing) void {
    const page_ptr: [*]align(std.heap.page_size_min) u8 = @ptrCast(@alignCast(ring));
    const page = page_ptr[0..credential_crypto.RING_PAGE_SIZE];
    crypto.secureZero(page);
    std.posix.munmap(page);
}

/// Fill the 26-byte reserved check-record key for `key_id`.
pub fn checkKey(key_id: u32, out: *[CHECK_KEY_LEN]u8) EncodeCheckError!void {
    if (key_id == 0) return error.InvalidKeyId;
    @memcpy(out[0..CHECK_KEY_PREFIX_LEN], CHECK_KEY_PREFIX);
    std.mem.writeInt(u32, out[CHECK_KEY_PREFIX_LEN..][0..4], key_id, .big);
}

pub fn parseCheckKey(key: []const u8) error{BadCheckKey}!u32 {
    if (key.len != CHECK_KEY_LEN) return error.BadCheckKey;
    if (!std.mem.eql(u8, key[0..CHECK_KEY_PREFIX_LEN], CHECK_KEY_PREFIX)) {
        return error.BadCheckKey;
    }
    const key_id = std.mem.readInt(u32, key[CHECK_KEY_PREFIX_LEN..][0..4], .big);
    if (key_id == 0) return error.BadCheckKey;
    return key_id;
}

fn checkAad(value: []const u8, aad: *[CHECK_AAD_LEN]u8) void {
    @memcpy(aad[0..CHECK_AAD_LABEL_LEN], CHECK_AAD_LABEL);
    @memcpy(aad[CHECK_AAD_LABEL_LEN..], value[0..34]);
}

fn encodeCheckWithNonceInner(
    key_id: u32,
    key: *const [credential_crypto.KEY_BYTES]u8,
    nonce: [CHECK_NONCE_LEN]u8,
    out: *[CHECK_VALUE_LEN]u8,
) EncodeCheckError!void {
    if (key_id == 0) return error.InvalidKeyId;
    @memcpy(out[0..4], CHECK_MAGIC);
    out[4] = CHECK_VERSION;
    out[5] = CHECK_ALGORITHM;
    std.mem.writeInt(u32, out[CHECK_OFF_KEY_ID..][0..4], key_id, .big);
    @memcpy(out[CHECK_OFF_NONCE..][0..CHECK_NONCE_LEN], &nonce);
    var aad: [CHECK_AAD_LEN]u8 = undefined;
    defer crypto.secureZero(&aad);
    checkAad(out, &aad);
    var tag: [CHECK_TAG_LEN]u8 = undefined;
    defer crypto.secureZero(&tag);
    XChaCha20Poly1305.encrypt(
        out[CHECK_OFF_CIPHERTEXT..][0..CHECK_PLAINTEXT_LEN],
        &tag,
        &CHECK_PLAINTEXT,
        &aad,
        nonce,
        key.*,
    );
    @memcpy(out[CHECK_OFF_TAG..][0..CHECK_TAG_LEN], &tag);
}

/// Encode one check record with a fresh random check nonce.
pub fn encodeCheck(
    key_id: u32,
    key: *const [credential_crypto.KEY_BYTES]u8,
    out: *[CHECK_VALUE_LEN]u8,
) EncodeCheckError!void {
    var nonce: [CHECK_NONCE_LEN]u8 = undefined;
    std.crypto.random.bytes(&nonce);
    return encodeCheckWithNonceInner(key_id, key, nonce, out);
}

/// Deterministic check-record nonce entry point for tests only.
pub const TestSeam = if (builtin.is_test) struct {
    pub fn encodeCheckWithNonce(
        key_id: u32,
        key: *const [credential_crypto.KEY_BYTES]u8,
        nonce: [CHECK_NONCE_LEN]u8,
        out: *[CHECK_VALUE_LEN]u8,
    ) EncodeCheckError!void {
        return encodeCheckWithNonceInner(key_id, key, nonce, out);
    }
} else struct {};

/// Verify an 82-byte check record for `key_id` with `key`.
pub fn verifyCheck(
    key_id: u32,
    key: *const [credential_crypto.KEY_BYTES]u8,
    value: []const u8,
) VerifyCheckError!void {
    if (key_id == 0) return error.InvalidKeyId;
    if (value.len != CHECK_VALUE_LEN) return error.BadLength;
    if (!std.mem.eql(u8, value[0..4], CHECK_MAGIC)) return error.BadMagic;
    if (value[4] != CHECK_VERSION) return error.BadVersion;
    if (value[5] != CHECK_ALGORITHM) return error.BadAlgorithm;
    const stored_id = std.mem.readInt(u32, value[CHECK_OFF_KEY_ID..][0..4], .big);
    if (stored_id == 0) return error.InvalidKeyId;
    if (stored_id != key_id) return error.KeyIdMismatch;
    const nonce: [CHECK_NONCE_LEN]u8 = value[CHECK_OFF_NONCE..][0..CHECK_NONCE_LEN].*;
    const tag: [CHECK_TAG_LEN]u8 = value[CHECK_OFF_TAG..][0..CHECK_TAG_LEN].*;
    var aad: [CHECK_AAD_LEN]u8 = undefined;
    defer crypto.secureZero(&aad);
    checkAad(value, &aad);
    var plain: [CHECK_PLAINTEXT_LEN]u8 = undefined;
    defer crypto.secureZero(&plain);
    XChaCha20Poly1305.decrypt(
        &plain,
        value[CHECK_OFF_CIPHERTEXT..][0..CHECK_PLAINTEXT_LEN],
        tag,
        &aad,
        nonce,
        key.*,
    ) catch return error.AuthenticationFailed;
    if (!std.crypto.timing_safe.eql([CHECK_PLAINTEXT_LEN]u8, plain, CHECK_PLAINTEXT)) {
        return error.InvalidCheck;
    }
}

/// Walk check-record entries (`entry.key`, `entry.value`) from an iterator
/// bounded by its caller, verify each against `ring`, and return the listed
/// key ids in entry order.
pub fn scanChecks(
    iterator: anytype,
    ring: *const KeyRing,
    diag: *ScanDiagnostic,
) !CheckScan {
    diag.* = .{};
    var result: CheckScan = .{};
    while (try iterator.next()) |entry| {
        const key_id = parseCheckKey(entry.key) catch |err| {
            diag.reason = @errorName(err);
            return error.BadCheckKey;
        };
        const key = ring.lookup(key_id) orelse {
            diag.key_id = key_id;
            diag.reason = @errorName(error.MissingKey);
            return error.MissingKey;
        };
        verifyCheck(key_id, key, entry.value) catch |err| {
            diag.key_id = key_id;
            diag.reason = @errorName(err);
            return error.CheckFailed;
        };
        var i: usize = 0;
        while (i < result.count) : (i += 1) {
            if (result.ids[i] == key_id) {
                diag.key_id = key_id;
                diag.reason = @errorName(error.DuplicateKeyId);
                return error.DuplicateKeyId;
            }
        }
        if (result.count >= MAX_KEYS) {
            diag.key_id = key_id;
            diag.reason = @errorName(error.TooManyKeys);
            return error.TooManyKeys;
        }
        result.ids[result.count] = key_id;
        result.count += 1;
    }
    return result;
}

const testing = std.testing;

fn testKey(seed: u8) [credential_crypto.KEY_BYTES]u8 {
    var key: [credential_crypto.KEY_BYTES]u8 = undefined;
    for (&key, 0..) |*b, i| b.* = seed +% @as(u8, @intCast(i));
    return key;
}

fn buildKeyFile(
    out: []u8,
    active_id: u32,
    ids: []const u32,
    keys: []const [credential_crypto.KEY_BYTES]u8,
) ![]const u8 {
    var w: std.Io.Writer = .fixed(out);
    try w.print(KEY_FILE_HEADER ++ "\nactive {x:0>8}\n", .{active_id});
    for (ids, keys) |id, key| {
        var payload: [PAYLOAD_LEN]u8 = undefined;
        const encoded = std.base64.url_safe_no_pad.Encoder.encode(&payload, &key);
        try w.print("key {x:0>8} raw {s}\n", .{ id, encoded });
    }
    return w.buffered();
}

fn tmpPath(tmp: *testing.TmpDir, buf: []u8, name: []const u8) ![]const u8 {
    var dir_buf: [512]u8 = undefined;
    const dir = try tmp.dir.realpath(".", &dir_buf);
    return std.fmt.bufPrint(buf, "{s}/{s}", .{ dir, name });
}

fn ringIsZero(ring: *const KeyRing) bool {
    for (std.mem.asBytes(ring)) |b| {
        if (b != 0) return false;
    }
    return true;
}

fn expectParseError(text: []const u8, err: ParseError, line: u32) !void {
    var ring: KeyRing = .{};
    defer ring.wipe();
    var diag: Diagnostic = .{};
    try testing.expectError(err, parseKeyFile(text, &ring, &diag));
    try testing.expectEqual(line, diag.line);
    try testing.expectEqualStrings(@errorName(err), diag.reason);
    try testing.expect(ringIsZero(&ring));
}

fn decodeHex(out: []u8, hex: []const u8) ![]u8 {
    return std.fmt.hexToBytes(out, hex);
}

/// Resolve the nearest existing prefix of `path` with realpath and append
/// the missing components lexically. Trailing slashes and `.`/`..` are
/// normalized so containment checks match the path the kernel will use.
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

/// Refuse a key file path equal to or inside the database directory. Both
/// paths are resolved through the nearest existing parent so symlinked
/// parents, `..`, trailing slashes and a database directory that does not
/// exist yet are handled.
pub fn checkKeyPathOutsideDatabase(
    allocator: std.mem.Allocator,
    key_file: []const u8,
    db_path: []const u8,
) !void {
    const db = try canonicalizePath(allocator, db_path);
    defer allocator.free(db);
    const key = try canonicalizePath(allocator, key_file);
    defer allocator.free(key);
    if (db.len == 1 and db[0] == '/') return error.KeyInsideDatabase;
    if (std.mem.eql(u8, key, db)) return error.KeyInsideDatabase;
    if (key.len > db.len and std.mem.startsWith(u8, key, db) and key[db.len] == '/') {
        return error.KeyInsideDatabase;
    }
}

fn chmodPath(tmp: *testing.TmpDir, name: []const u8, mode: u16) !void {
    var file = try tmp.dir.openFile(name, .{});
    defer file.close();
    try file.chmod(mode);
}

fn fileMode(path: []const u8) !u32 {
    const flags: std.posix.O = .{ .ACCMODE = .RDONLY, .CLOEXEC = true };
    const fd = try std.posix.open(path, flags, 0);
    defer std.posix.close(fd);
    const st = try std.posix.fstat(fd);
    return @intCast(st.mode & 0o7777);
}

test "key file grammar accepts one key and exact 94-byte form" {
    const key = testKey(0x10);
    const ids = [_]u32{0x01020304};
    const keys = [_][credential_crypto.KEY_BYTES]u8{key};
    var buf: [512]u8 = undefined;
    const text = try buildKeyFile(&buf, 0x01020304, &ids, &keys);
    try testing.expectEqual(@as(usize, SINGLE_RAW_FILE_LEN), text.len);
    try testing.expect(std.mem.startsWith(u8, text, KEY_FILE_HEADER ++ "\nactive 01020304\n"));
    try testing.expect(std.mem.endsWith(u8, text, "\n"));

    var ring: KeyRing = .{};
    defer ring.wipe();
    var diag: Diagnostic = .{};
    try parseKeyFile(text, &ring, &diag);
    try testing.expectEqual(@as(u32, 0x01020304), ring.active_key_id);
    try testing.expectEqual(@as(u8, 1), ring.count);
    const got = ring.lookup(0x01020304).?;
    try testing.expectEqualSlices(u8, &key, got);
    try testing.expectEqual(@as(u32, 0), diag.line);
    try testing.expectEqualStrings("", diag.reason);
}

test "key file grammar accepts multiple keys and selects active id" {
    const key_a = testKey(0x20);
    const key_b = testKey(0x60);
    const key_c = testKey(0xa0);
    const ids = [_]u32{ 1, 2, 3 };
    const keys = [_][credential_crypto.KEY_BYTES]u8{ key_a, key_b, key_c };
    var buf: [512]u8 = undefined;
    const text = try buildKeyFile(&buf, 2, &ids, &keys);

    var ring: KeyRing = .{};
    defer ring.wipe();
    var diag: Diagnostic = .{};
    try parseKeyFile(text, &ring, &diag);
    try testing.expectEqual(@as(u32, 2), ring.active_key_id);
    try testing.expectEqual(@as(u8, 3), ring.count);
    try testing.expectEqualSlices(u8, &key_a, ring.lookup(1).?);
    try testing.expectEqualSlices(u8, &key_b, ring.lookup(2).?);
    try testing.expectEqualSlices(u8, &key_c, ring.lookup(3).?);
    try testing.expect(ring.lookup(4) == null);
}

test "key file parser rejects malformed untrusted input with line and reason" {
    const key = testKey(0x11);
    const ids = [_]u32{1};
    const keys = [_][credential_crypto.KEY_BYTES]u8{key};
    var valid_buf: [512]u8 = undefined;
    const valid = try buildKeyFile(&valid_buf, 1, &ids, &keys);

    try expectParseError("", error.MissingHeader, 0);
    try expectParseError("identityd-key-v1", error.MissingNewline, 1);
    try expectParseError("identityd-key-v2\n", error.BadHeader, 1);
    try expectParseError("identityd-key-v1\r\n", error.CarriageReturn, 1);
    try expectParseError("identityd-key-v1\n\n", error.EmptyLine, 2);
    try expectParseError("identityd-key-v1\n# comment\n", error.BadActiveLine, 2);
    try expectParseError(
        "identityd-key-v1\nactive 00000000\n",
        error.ZeroKeyId,
        2,
    );
    try expectParseError(
        "identityd-key-v1\nactive 0102030Z\n",
        error.BadKeyId,
        2,
    );
    try expectParseError(
        "identityd-key-v1\nactive 01020304\nactive 01020304\n",
        error.DuplicateActive,
        3,
    );
    try expectParseError(
        "identityd-key-v1\nactive 01020304\n",
        error.MissingKey,
        3,
    );
    try expectParseError(
        "identityd-key-v1\nactive 01020305\nkey 01020304 raw " ++
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
        error.ActiveNotFound,
        2,
    );
    try expectParseError(
        "identityd-key-v1\nactive 01020304\nkey 00000000 raw " ++
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
        error.ZeroKeyId,
        3,
    );
    try expectParseError(
        "identityd-key-v1\nactive 01020304\nkey 0102030Z raw " ++
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
        error.BadKeyId,
        3,
    );
    try expectParseError(
        "identityd-key-v1\nactive 01020304\nkey 01020304\n",
        error.BadKeyLine,
        3,
    );
    try expectParseError(
        "identityd-key-v1\nactive 01020304\nkey 01020304 raw\n",
        error.BadKeyLine,
        3,
    );
    try expectParseError(
        "identityd-key-v1\nactive 01020304\nkey 01020304 raw " ++
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
        error.WrongPayloadLength,
        3,
    );
    try expectParseError(
        "identityd-key-v1\nactive 01020304\nkey 01020304 raw " ++
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
        error.InvalidCharacter,
        3,
    );
    try expectParseError(
        "identityd-key-v1\nactive 01020304\nkey 01020304 raw " ++
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA!\n",
        error.InvalidCharacter,
        3,
    );
    try expectParseError(
        "identityd-key-v1\nactive 01020304\nkey 01020304 raw " ++
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA!A\n",
        error.InvalidCharacter,
        3,
    );
    try expectParseError(
        "identityd-key-v1\nactive 01020304\nkey 01020304 " ++
            "other AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
        error.UnknownWrapper,
        3,
    );
    try expectParseError(
        "identityd-key-v1\nactive 01020304\nkey 01020304 raw " ++
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB\n",
        error.NonCanonicalBase64,
        3,
    );
    try expectParseError(
        "identityd-key-v1\nactive 01020304\nkey 01020304 raw " ++
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n" ++
            "key 01020304 raw AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
        error.DuplicateKeyId,
        4,
    );
    try expectParseError(
        "identityd-key-v1\nactive 01020304\nkey 01020304 raw " ++
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n\xff\n",
        error.InvalidCharacter,
        4,
    );
    try testing.expectEqual(@as(usize, 94), valid.len);

    // A malformed line must not leak its key payload into the diagnostic.
    const payload = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB";
    var bad_buf: [256]u8 = undefined;
    const bad = try std.fmt.bufPrint(
        &bad_buf,
        "identityd-key-v1\nactive 01020304\nkey 01020304 raw {s}\n",
        .{payload},
    );
    var ring: KeyRing = .{};
    defer ring.wipe();
    var diag: Diagnostic = .{};
    try testing.expectError(error.NonCanonicalBase64, parseKeyFile(bad, &ring, &diag));
    try testing.expect(std.mem.indexOf(u8, diag.reason, payload) == null);
    try testing.expect(std.mem.indexOf(u8, diag.reason, "key 01020304") == null);
}

test "key file parser bounds line count, line length and file size" {
    const key = testKey(0x33);
    var ids: [65]u32 = undefined;
    var keys: [65][credential_crypto.KEY_BYTES]u8 = undefined;
    for (0..65) |i| {
        ids[i] = @intCast(i + 1);
        keys[i] = key;
    }
    var many_buf: [8192]u8 = undefined;
    const many = try buildKeyFile(&many_buf, 1, ids[0..65], keys[0..65]);
    try expectParseError(many, error.ExtraLine, 67);

    const long_payload = [_]u8{'A'} ** 4200;
    var long_buf: [5000]u8 = undefined;
    const long = try std.fmt.bufPrint(
        &long_buf,
        "identityd-key-v1\nactive 00000001\nkey 00000001 raw {s}\n",
        .{long_payload[0..]},
    );
    try expectParseError(long, error.LineTooLong, 3);

    const huge = [_]u8{'A'} ** (MAX_FILE_BYTES + 1);
    try expectParseError(&huge, error.FileTooLarge, 0);
}

test "descriptor ownership decision, mode, link count and size are checked" {
    const uid: u32 = 1000;
    try checkOwner(uid, uid);
    try testing.expectError(error.OwnerMismatch, checkOwner(uid, uid + 1));
    try checkMode(0o400);
    try checkMode(0o600);
    try testing.expectError(error.InvalidMode, checkMode(0o640));
    try testing.expectError(error.InvalidMode, checkMode(0o440));
    try testing.expectError(error.InvalidMode, checkMode(0o700));
    try testing.expectError(error.InvalidMode, checkMode(0o660));
    const base = DescriptorStats{
        .mode = std.posix.S.IFREG | 0o600,
        .uid = uid,
        .nlink = 1,
        .size = 94,
    };
    try checkDescriptorStats(base, uid);
    try testing.expectError(error.OwnerMismatch, checkDescriptorStats(base, uid + 1));
    try testing.expectError(
        error.NotRegular,
        checkDescriptorStats(.{
            .mode = std.posix.S.IFDIR | 0o600,
            .uid = uid,
            .nlink = 1,
            .size = 1,
        }, uid),
    );
    try testing.expectError(
        error.InvalidMode,
        checkDescriptorStats(.{
            .mode = std.posix.S.IFREG | 0o640,
            .uid = uid,
            .nlink = 1,
            .size = 1,
        }, uid),
    );
    try testing.expectError(
        error.MultipleLinks,
        checkDescriptorStats(.{
            .mode = std.posix.S.IFREG | 0o600,
            .uid = uid,
            .nlink = 2,
            .size = 1,
        }, uid),
    );
    try testing.expectError(
        error.BadSize,
        checkDescriptorStats(.{
            .mode = std.posix.S.IFREG | 0o400,
            .uid = uid,
            .nlink = 1,
            .size = 0,
        }, uid),
    );
    try testing.expectError(
        error.BadSize,
        checkDescriptorStats(.{
            .mode = std.posix.S.IFREG | 0o400,
            .uid = uid,
            .nlink = 1,
            .size = MAX_FILE_BYTES + 1,
        }, uid),
    );
}

test "loadKeyFile validates real modes, symlink, directory, FIFO, hard link and size" {
    const key = testKey(0x44);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [512]u8 = undefined;
    const path = try tmpPath(&tmp, &path_buf, "key");
    const ids = [_]u32{7};
    const keys = [_][credential_crypto.KEY_BYTES]u8{key};
    var text_buf: [512]u8 = undefined;
    const text = try buildKeyFile(&text_buf, 7, &ids, &keys);
    try tmp.dir.writeFile(.{ .sub_path = "key", .data = text });
    try chmodPath(&tmp, "key", 0o644);

    const euid: u32 = @intCast(std.posix.geteuid());
    const other_uid = if (euid == std.math.maxInt(u32)) euid - 1 else euid + 1;
    var ring: KeyRing = .{};
    defer ring.wipe();
    var diag: Diagnostic = .{};

    // Mode 0644 is rejected.
    try testing.expectError(error.InvalidMode, loadKeyFile(
        testing.allocator,
        path,
        euid,
        &ring,
        &diag,
    ));
    try testing.expectEqual(@as(?u32, euid), diag.actual_uid);
    try testing.expectEqual(@as(?u32, 0o644), diag.actual_mode);
    try testing.expectEqualStrings("0400 or 0600", diag.expected_mode);

    try chmodPath(&tmp, "key", 0o600);
    try loadKeyFile(testing.allocator, path, euid, &ring, &diag);
    try testing.expectEqual(@as(u32, 7), ring.active_key_id);
    try testing.expectEqualSlices(u8, &key, ring.lookup(7).?);
    ring.wipe();
    try chmodPath(&tmp, "key", 0o400);
    try loadKeyFile(testing.allocator, path, euid, &ring, &diag);
    try testing.expectEqual(@as(u8, 1), ring.count);
    ring.wipe();
    try chmodPath(&tmp, "key", 0o640);
    try testing.expectError(error.InvalidMode, loadKeyFile(
        testing.allocator,
        path,
        euid,
        &ring,
        &diag,
    ));
    try chmodPath(&tmp, "key", 0o600);

    // Ownership decision on the opened descriptor names expected and actual.
    try testing.expectError(error.OwnerMismatch, loadKeyFile(
        testing.allocator,
        path,
        other_uid,
        &ring,
        &diag,
    ));
    try testing.expectEqual(@as(?u32, other_uid), diag.expected_uid);
    try testing.expectEqual(@as(?u32, euid), diag.actual_uid);
    try testing.expectEqual(@as(?u32, 0o600), diag.actual_mode);
    try testing.expectEqualStrings("OwnerMismatch", diag.reason);

    // Symlink is refused by O_NOFOLLOW.
    var link_buf: [512]u8 = undefined;
    const link_path = try tmpPath(&tmp, &link_buf, "link");
    try tmp.dir.symLink("key", "link", .{});
    try testing.expectError(error.OpenFailed, loadKeyFile(
        testing.allocator,
        link_path,
        euid,
        &ring,
        &diag,
    ));
    try testing.expect(diag.reason.len != 0);

    // Directory is refused as not regular.
    var dir_buf: [512]u8 = undefined;
    const dir_path = try tmpPath(&tmp, &dir_buf, ".");
    try testing.expectError(error.NotRegular, loadKeyFile(
        testing.allocator,
        dir_path,
        euid,
        &ring,
        &diag,
    ));
    try testing.expectEqualStrings("NotRegular", diag.reason);

    // FIFO open does not block and is refused as not regular.
    const Fifo = struct {
        extern "c" fn mkfifo(path: [*:0]const u8, mode: std.posix.mode_t) c_int;
    };
    var fifo_buf: [512]u8 = undefined;
    const fifo_path = try tmpPath(&tmp, &fifo_buf, "fifo");
    var fifo_z_buf: [512]u8 = undefined;
    const fifo_z = try std.fmt.bufPrintZ(&fifo_z_buf, "{s}", .{fifo_path});
    try testing.expectEqual(@as(c_int, 0), Fifo.mkfifo(fifo_z.ptr, 0o600));
    try testing.expectError(error.NotRegular, loadKeyFile(
        testing.allocator,
        fifo_path,
        euid,
        &ring,
        &diag,
    ));

    // Hard link is refused with link count 1 required.
    var hard_buf: [512]u8 = undefined;
    const hard_path = try tmpPath(&tmp, &hard_buf, "hard");
    try std.posix.link(path, hard_path);
    try testing.expectError(error.MultipleLinks, loadKeyFile(
        testing.allocator,
        hard_path,
        euid,
        &ring,
        &diag,
    ));
    try testing.expectEqual(@as(?u32, 0o600), diag.actual_mode);

    // Empty and oversized files are refused as bad size.
    try tmp.dir.writeFile(.{ .sub_path = "empty", .data = "" });
    try chmodPath(&tmp, "empty", 0o600);
    var empty_buf: [512]u8 = undefined;
    const empty_path = try tmpPath(&tmp, &empty_buf, "empty");
    try testing.expectError(error.BadSize, loadKeyFile(
        testing.allocator,
        empty_path,
        euid,
        &ring,
        &diag,
    ));
    {
        var big = try tmp.dir.createFile("big", .{});
        defer big.close();
        try big.setEndPos(MAX_FILE_BYTES + 1);
        try big.chmod(0o600);
    }
    var big_buf: [512]u8 = undefined;
    const big_path = try tmpPath(&tmp, &big_buf, "big");
    try testing.expectError(error.BadSize, loadKeyFile(
        testing.allocator,
        big_path,
        euid,
        &ring,
        &diag,
    ));
}

test "loadKeyFile wipes its read buffer on success and parse failure" {
    const key = testKey(0x55);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [512]u8 = undefined;
    const path = try tmpPath(&tmp, &path_buf, "key");
    const ids = [_]u32{1};
    const keys = [_][credential_crypto.KEY_BYTES]u8{key};
    var text_buf: [512]u8 = undefined;
    const text = try buildKeyFile(&text_buf, 1, &ids, &keys);
    try tmp.dir.writeFile(.{ .sub_path = "key", .data = text });
    try chmodPath(&tmp, "key", 0o600);
    const euid: u32 = @intCast(std.posix.geteuid());

    wipeHook.calls = 0;
    wipeHook.nonzero = false;
    defer wipeHook.calls = 0;
    defer wipeHook.nonzero = false;
    var ring: KeyRing = .{};
    defer ring.wipe();
    var diag: Diagnostic = .{};
    try loadKeyFile(testing.allocator, path, euid, &ring, &diag);
    try testing.expect(wipeHook.calls >= 2);
    try testing.expect(!wipeHook.nonzero);
    ring.wipe();

    try tmp.dir.writeFile(.{ .sub_path = "bad", .data = "identityd-key-v2\n" });
    try chmodPath(&tmp, "bad", 0o600);
    var bad_buf: [512]u8 = undefined;
    const bad_path = try tmpPath(&tmp, &bad_buf, "bad");
    wipeHook.calls = 0;
    wipeHook.nonzero = false;
    try testing.expectError(error.BadHeader, loadKeyFile(
        testing.allocator,
        bad_path,
        euid,
        &ring,
        &diag,
    ));
    try testing.expect(wipeHook.calls >= 1);
    try testing.expect(!wipeHook.nonzero);
    try testing.expect(ringIsZero(&ring));
}

test "createKeyFile sets mode 0600 under umask 0 and 077 and parser accepts it" {
    const key = testKey(0x66);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const old_umask = std.c.umask(0);
    defer _ = std.c.umask(old_umask);

    var failure: SyscallFailure = .{};
    var path_buf: [512]u8 = undefined;
    const path_zero = try tmpPath(&tmp, &path_buf, "key-zero");
    try createKeyFile(path_zero, 0x01020304, &key, &failure);
    try testing.expectEqual(@as(u32, 0o600), try fileMode(path_zero));

    _ = std.c.umask(0o077);
    var path_buf2: [512]u8 = undefined;
    const path_077 = try tmpPath(&tmp, &path_buf2, "key-077");
    try createKeyFile(path_077, 0x0a0b0c0d, &key, &failure);
    try testing.expectEqual(@as(u32, 0o600), try fileMode(path_077));

    _ = std.c.umask(0o777);
    var path_buf3: [512]u8 = undefined;
    const path_777 = try tmpPath(&tmp, &path_buf3, "key-777");
    try createKeyFile(path_777, 0x01020305, &key, &failure);
    try testing.expectEqual(@as(u32, 0o600), try fileMode(path_777));

    var ring: KeyRing = .{};
    defer ring.wipe();
    var diag: Diagnostic = .{};
    try loadKeyFile(testing.allocator, path_077, @intCast(std.posix.geteuid()), &ring, &diag);
    try testing.expectEqual(@as(u32, 0x0a0b0c0d), ring.active_key_id);
    try testing.expectEqualSlices(u8, &key, ring.lookup(0x0a0b0c0d).?);

    var content_buf: [256]u8 = undefined;
    var file = try tmp.dir.openFile("key-077", .{});
    defer file.close();
    const n = try file.readAll(&content_buf);
    var expected_buf: [256]u8 = undefined;
    const ids = [_]u32{0x0a0b0c0d};
    const keys = [_][credential_crypto.KEY_BYTES]u8{key};
    const expected = try buildKeyFile(&expected_buf, 0x0a0b0c0d, &ids, &keys);
    try testing.expectEqualSlices(u8, expected, content_buf[0..n]);
}

test "createKeyFile retries EINTR from write" {
    const key = testKey(0x7b);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [512]u8 = undefined;
    const path = try tmpPath(&tmp, &path_buf, "eintr");
    var failure: SyscallFailure = .{};
    fileSys.fail_write_errno = .INTR;
    defer fileSys.fail_write_errno = null;
    try createKeyFile(path, 0x01020306, &key, &failure);
    fileSys.fail_write_errno = null;
    try testing.expectEqualStrings("", failure.call);
    try testing.expectEqual(std.posix.E.SUCCESS, failure.errno);
    try testing.expectEqual(@as(u32, 0o600), try fileMode(path));
    var ring: credential_crypto.KeyRing = .{};
    defer ring.wipe();
    var diag: Diagnostic = .{};
    try loadKeyFile(testing.allocator, path, @intCast(std.posix.geteuid()), &ring, &diag);
    try testing.expectEqualSlices(u8, &key, ring.lookup(0x01020306).?);
}

test "createKeyFile refuses existing paths without removing them" {
    const key = testKey(0x77);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [512]u8 = undefined;
    const path = try tmpPath(&tmp, &path_buf, "existing");
    try tmp.dir.writeFile(.{ .sub_path = "existing", .data = "keep this" });
    var failure: SyscallFailure = .{};
    try testing.expectError(error.PathAlreadyExists, createKeyFile(path, 1, &key, &failure));
    var read_buf: [64]u8 = undefined;
    var file = try tmp.dir.openFile("existing", .{});
    defer file.close();
    const n = try file.readAll(&read_buf);
    try testing.expectEqualStrings("keep this", read_buf[0..n]);
}

test "createKeyFile reports syscall errno and removes only its new file on failure" {
    const key = testKey(0x88);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var failure: SyscallFailure = .{};

    var path_buf: [512]u8 = undefined;
    const path_chmod = try tmpPath(&tmp, &path_buf, "chmod-fail");
    fileSys.fail_fchmod_errno = .ACCES;
    defer fileSys.fail_fchmod_errno = null;
    try testing.expectError(error.ModeFailed, createKeyFile(path_chmod, 1, &key, &failure));
    fileSys.fail_fchmod_errno = null;
    try testing.expectEqualStrings("fchmod", failure.call);
    try testing.expectEqual(std.posix.E.ACCES, failure.errno);
    try testing.expectError(error.FileNotFound, tmp.dir.openFile("chmod-fail", .{}));

    var path_buf2: [512]u8 = undefined;
    const path_write = try tmpPath(&tmp, &path_buf2, "write-fail");
    fileSys.fail_write_errno = .FBIG;
    defer fileSys.fail_write_errno = null;
    try testing.expectError(error.WriteFailed, createKeyFile(path_write, 2, &key, &failure));
    fileSys.fail_write_errno = null;
    try testing.expectEqualStrings("write", failure.call);
    try testing.expectEqual(std.posix.E.FBIG, failure.errno);
    try testing.expectError(error.FileNotFound, tmp.dir.openFile("write-fail", .{}));

    var path_buf3: [512]u8 = undefined;
    const path_fsync = try tmpPath(&tmp, &path_buf3, "fsync-fail");
    fileSys.fail_fsync_errno = .NODEV;
    defer fileSys.fail_fsync_errno = null;
    try testing.expectError(error.SyncFailed, createKeyFile(path_fsync, 3, &key, &failure));
    fileSys.fail_fsync_errno = null;
    try testing.expectEqualStrings("fsync", failure.call);
    try testing.expectEqual(std.posix.E.NODEV, failure.errno);
    try testing.expectError(error.FileNotFound, tmp.dir.openFile("fsync-fail", .{}));

    var path_buf4: [512]u8 = undefined;
    const path_parent = try tmpPath(&tmp, &path_buf4, "parent-fail");
    fileSys.fail_parent_fsync_errno = .DQUOT;
    defer fileSys.fail_parent_fsync_errno = null;
    try testing.expectError(error.ParentSyncFailed, createKeyFile(path_parent, 4, &key, &failure));
    fileSys.fail_parent_fsync_errno = null;
    try testing.expectEqualStrings("fsync-parent", failure.call);
    try testing.expectEqual(std.posix.E.DQUOT, failure.errno);
    try testing.expectError(error.FileNotFound, tmp.dir.openFile("parent-fail", .{}));

    var path_buf5: [512]u8 = undefined;
    const path_zero = try tmpPath(&tmp, &path_buf5, "zero-id");
    try testing.expectError(error.InvalidKeyId, createKeyFile(path_zero, 0, &key, &failure));
    try testing.expectError(error.FileNotFound, tmp.dir.openFile("zero-id", .{}));
}

test "locked key ring page locks one page and reports mlock and madvise failures" {
    try testing.expect(@sizeOf(KeyRing) <= credential_crypto.RING_PAGE_SIZE);
    var failure: SyscallFailure = .{};
    memSys.fail_mlock = null;
    memSys.fail_madvise = null;

    const ring = try initLocked(&failure);
    defer wipeAndUnlock(ring);
    try testing.expectEqual(@as(usize, 0), @intFromPtr(ring) % std.heap.page_size_min);
    try testing.expectEqual(@as(u8, 0), ring.count);
    const key = testKey(0x99);
    try ring.add(5, &key);
    try testing.expectEqualSlices(u8, &key, ring.lookup(5).?);

    memSys.fail_mmap_errno = .ACCES;
    defer memSys.fail_mmap_errno = null;
    try testing.expectError(error.MapFailed, initLocked(&failure));
    memSys.fail_mmap_errno = null;
    try testing.expectEqualStrings("mmap", failure.call);
    try testing.expectEqual(std.posix.E.ACCES, failure.errno);

    memSys.fail_mlock = .NOMEM;
    defer memSys.fail_mlock = null;
    try testing.expectError(error.MlockFailed, initLocked(&failure));
    try testing.expectEqualStrings("mlock", failure.call);
    try testing.expectEqual(std.posix.E.NOMEM, failure.errno);
    memSys.fail_mlock = null;

    memSys.fail_madvise = .PERM;
    defer memSys.fail_madvise = null;
    try testing.expectError(error.MadviseFailed, initLocked(&failure));
    try testing.expectEqualStrings("madvise", failure.call);
    try testing.expectEqual(std.posix.E.PERM, failure.errno);
    memSys.fail_madvise = null;

    // One 4 KiB page fits the 64 KiB default login-class memlock limit.
    const old_limit = try std.posix.getrlimit(.MEMLOCK);
    const soft_limit = @min(old_limit.max, 64 * 1024);
    try std.posix.setrlimit(.MEMLOCK, .{ .cur = soft_limit, .max = old_limit.max });
    defer std.posix.setrlimit(.MEMLOCK, old_limit) catch {};
    const limited_ring = try initLocked(&failure);
    wipeAndUnlock(limited_ring);
}

test "check record keys and values encode, verify and reject field changes" {
    const key = testKey(0xaa);
    const key_id: u32 = 0x01020304;
    var key_buf: [CHECK_KEY_LEN]u8 = undefined;
    try checkKey(key_id, &key_buf);
    try testing.expectEqual(@as(usize, 26), key_buf.len);
    try testing.expectEqualSlices(u8, CHECK_KEY_PREFIX, key_buf[0..CHECK_KEY_PREFIX_LEN]);
    try testing.expectEqual(key_id, try parseCheckKey(&key_buf));
    try testing.expectError(error.InvalidKeyId, checkKey(0, &key_buf));
    try testing.expectError(error.BadCheckKey, parseCheckKey(key_buf[0 .. CHECK_KEY_LEN - 1]));
    var bad_key = key_buf;
    bad_key[0] = 'X';
    try testing.expectError(error.BadCheckKey, parseCheckKey(&bad_key));
    bad_key = key_buf;
    @memset(bad_key[CHECK_KEY_PREFIX_LEN..], 0);
    try testing.expectError(error.BadCheckKey, parseCheckKey(&bad_key));

    var nonce: [CHECK_NONCE_LEN]u8 = undefined;
    for (&nonce, 0..) |*b, i| b.* = @intCast(i + 1);
    var value: [CHECK_VALUE_LEN]u8 = undefined;
    defer crypto.secureZero(&value);
    try TestSeam.encodeCheckWithNonce(key_id, &key, nonce, &value);
    try testing.expectEqualSlices(u8, CHECK_MAGIC, value[0..4]);
    try testing.expectEqual(@as(u8, CHECK_VERSION), value[4]);
    try testing.expectEqual(@as(u8, CHECK_ALGORITHM), value[5]);
    try testing.expectEqual(key_id, std.mem.readInt(u32, value[CHECK_OFF_KEY_ID..][0..4], .big));
    try testing.expectEqualSlices(u8, &nonce, value[CHECK_OFF_NONCE..][0..CHECK_NONCE_LEN]);
    try verifyCheck(key_id, &key, &value);

    const wrong_key = testKey(0xbb);
    try testing.expectError(error.AuthenticationFailed, verifyCheck(key_id, &wrong_key, &value));
    try testing.expectError(error.KeyIdMismatch, verifyCheck(key_id + 1, &key, &value));
    try testing.expectError(
        error.BadLength,
        verifyCheck(key_id, &key, value[0 .. CHECK_VALUE_LEN - 1]),
    );
    var oversized: [CHECK_VALUE_LEN + 1]u8 = undefined;
    @memcpy(oversized[0..CHECK_VALUE_LEN], &value);
    oversized[CHECK_VALUE_LEN] = 0;
    try testing.expectError(error.BadLength, verifyCheck(key_id, &key, &oversized));

    var bit: usize = 0;
    while (bit < CHECK_VALUE_LEN * 8) : (bit += 1) {
        var modified = value;
        modified[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        if (verifyCheck(key_id, &key, &modified)) |_| {
            return error.TestUnexpectedResult;
        } else |_| {}
    }
    try testing.expectError(
        error.InvalidKeyId,
        TestSeam.encodeCheckWithNonce(0, &key, nonce, &value),
    );
}

test "check record matches independent libsodium vector" {
    var key: [credential_crypto.KEY_BYTES]u8 = undefined;
    for (&key, 0..) |*b, i| b.* = @intCast((0x21 + 3 * i) % 256);
    var nonce: [CHECK_NONCE_LEN]u8 = undefined;
    for (&nonce, 0..) |*b, i| b.* = @intCast((0xF0 + 256 - 5 * i) % 256);
    const key_id: u32 = 0xC0FFEE07;
    var value: [CHECK_VALUE_LEN]u8 = undefined;
    defer crypto.secureZero(&value);
    try TestSeam.encodeCheckWithNonce(key_id, &key, nonce, &value);
    var expected: [CHECK_VALUE_LEN]u8 = undefined;
    _ = try decodeHex(
        &expected,
        "494443450101c0ffee07f0ebe6e1dcd7d2cdc8c3beb9b4afaaa5" ++
            "a09b96918c87827d19fd2012cdd1bc81b3dfc44ad1819542dc9c59d9" ++
            "058dcfb4b021a056c47ba721059ecbce6fdb3cdfafcbf7dcb7550776",
    );
    try testing.expectEqualSlices(u8, &expected, &value);
    try verifyCheck(key_id, &key, &value);
}

const MockEntry = struct {
    key: []const u8,
    value: []const u8,
};

const MockIterator = struct {
    entries: []const MockEntry,
    index: usize = 0,
    fail: bool = false,

    pub fn next(self: *MockIterator) !?MockEntry {
        if (self.fail) return error.IterFailed;
        if (self.index >= self.entries.len) return null;
        const entry = self.entries[self.index];
        self.index += 1;
        return entry;
    }
};

test "key file path check refuses the database directory and its children" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [512]u8 = undefined;
    const root = try tmp.dir.realpath(".", &root_buf);
    try tmp.dir.makeDir("db");
    try tmp.dir.makeDir("real");
    try tmp.dir.makeDir("real/db");
    try tmp.dir.makeDir("other");
    try tmp.dir.symLink("real", "link", .{});
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const db = try std.fmt.allocPrint(a, "{s}/db", .{root});
    const db_slash = try std.fmt.allocPrint(a, "{s}/db/", .{root});
    const inside = try std.fmt.allocPrint(a, "{s}/db/key", .{root});
    const dotdot = try std.fmt.allocPrint(a, "{s}/db/../db/key", .{root});
    const newdb = try std.fmt.allocPrint(a, "{s}/newdb", .{root});
    const newdb_key = try std.fmt.allocPrint(a, "{s}/newdb/key", .{root});
    const link_db = try std.fmt.allocPrint(a, "{s}/link/db", .{root});
    const real_db_key = try std.fmt.allocPrint(a, "{s}/real/db/key", .{root});
    const link_newdb = try std.fmt.allocPrint(a, "{s}/link/newdb", .{root});
    const real_newdb_key = try std.fmt.allocPrint(a, "{s}/real/newdb/key", .{root});
    const link_dotdot = try std.fmt.allocPrint(a, "{s}/link/../db", .{root});
    const sibling = try std.fmt.allocPrint(a, "{s}/db-key", .{root});
    const child_sibling = try std.fmt.allocPrint(a, "{s}/db2/key", .{root});
    const other_key = try std.fmt.allocPrint(a, "{s}/other/key", .{root});

    const refused = [_]struct { key: []const u8, db_path: []const u8 }{
        .{ .key = inside, .db_path = db },
        .{ .key = db, .db_path = db },
        .{ .key = inside, .db_path = db_slash },
        .{ .key = dotdot, .db_path = db },
        .{ .key = newdb_key, .db_path = newdb },
        .{ .key = real_db_key, .db_path = link_db },
        .{ .key = real_newdb_key, .db_path = link_newdb },
        .{ .key = inside, .db_path = link_dotdot },
    };
    for (refused) |case| {
        try testing.expectError(
            error.KeyInsideDatabase,
            checkKeyPathOutsideDatabase(a, case.key, case.db_path),
        );
    }
    try checkKeyPathOutsideDatabase(a, sibling, db);
    try checkKeyPathOutsideDatabase(a, child_sibling, db);
    try checkKeyPathOutsideDatabase(a, other_key, db);
}

test "scanChecks verifies every listed check and reports malformed or unknown keys" {
    const key_a = testKey(0x12);
    const key_b = testKey(0x34);
    var ring: KeyRing = .{};
    defer ring.wipe();
    try ring.add(1, &key_a);
    try ring.add(2, &key_b);
    var key_a_buf: [CHECK_KEY_LEN]u8 = undefined;
    var key_b_buf: [CHECK_KEY_LEN]u8 = undefined;
    try checkKey(1, &key_a_buf);
    try checkKey(2, &key_b_buf);
    var val_a: [CHECK_VALUE_LEN]u8 = undefined;
    var val_b: [CHECK_VALUE_LEN]u8 = undefined;
    defer crypto.secureZero(&val_a);
    defer crypto.secureZero(&val_b);
    var nonce = [_]u8{0x42} ** CHECK_NONCE_LEN;
    try TestSeam.encodeCheckWithNonce(1, &key_a, nonce, &val_a);
    nonce[0] ^= 1;
    try TestSeam.encodeCheckWithNonce(2, &key_b, nonce, &val_b);
    const entries = [_]MockEntry{
        .{ .key = &key_a_buf, .value = &val_a },
        .{ .key = &key_b_buf, .value = &val_b },
    };
    var iter = MockIterator{ .entries = &entries };
    var diag: ScanDiagnostic = .{};
    const scan = try scanChecks(&iter, &ring, &diag);
    try testing.expectEqual(@as(u8, 2), scan.count);
    try testing.expectEqualSlices(u32, &[_]u32{ 1, 2 }, scan.slice());
    try testing.expectEqualStrings("", diag.reason);

    const missing_entries = [_]MockEntry{.{ .key = &key_b_buf, .value = &val_b }};
    var empty_ring: KeyRing = .{};
    defer empty_ring.wipe();
    try empty_ring.add(1, &key_a);
    var iter_missing = MockIterator{ .entries = &missing_entries };
    try testing.expectError(error.MissingKey, scanChecks(&iter_missing, &empty_ring, &diag));
    try testing.expectEqual(@as(?u32, 2), diag.key_id);
    try testing.expectEqualStrings("MissingKey", diag.reason);

    var bad_entries = [_]MockEntry{.{ .key = &key_a_buf, .value = &val_a }};
    bad_entries[0].value = bad_entries[0].value[0..10];
    var iter_bad = MockIterator{ .entries = &bad_entries };
    try testing.expectError(error.CheckFailed, scanChecks(&iter_bad, &ring, &diag));
    try testing.expectEqual(@as(?u32, 1), diag.key_id);
    try testing.expectEqualStrings("BadLength", diag.reason);

    var wrong_value = val_a;
    wrong_value[CHECK_VALUE_LEN - 1] ^= 1;
    const wrong_entries = [_]MockEntry{.{ .key = &key_a_buf, .value = &wrong_value }};
    var iter_wrong = MockIterator{ .entries = &wrong_entries };
    try testing.expectError(error.CheckFailed, scanChecks(&iter_wrong, &ring, &diag));
    try testing.expectEqualStrings("AuthenticationFailed", diag.reason);

    const dup_entries = [_]MockEntry{
        .{ .key = &key_a_buf, .value = &val_a },
        .{ .key = &key_a_buf, .value = &val_a },
    };
    var iter_dup = MockIterator{ .entries = &dup_entries };
    try testing.expectError(error.DuplicateKeyId, scanChecks(&iter_dup, &ring, &diag));
    try testing.expectEqualStrings("DuplicateKeyId", diag.reason);

    var bad_key_buf = key_a_buf;
    bad_key_buf[0] = 'X';
    const bad_key_entries = [_]MockEntry{.{ .key = &bad_key_buf, .value = &val_a }};
    var iter_bad_key = MockIterator{ .entries = &bad_key_entries };
    try testing.expectError(error.BadCheckKey, scanChecks(&iter_bad_key, &ring, &diag));

    var iter_fail = MockIterator{ .entries = &entries, .fail = true };
    try testing.expectError(error.IterFailed, scanChecks(&iter_fail, &ring, &diag));
}
