//! # identityd configuration
//!
//! Parses `identityd.conf`, an INI file. Sections: `[server]`, `[database]`,
//! `[credentials]`, `[backup]`, `[audit]`, `[tls]`, `[argon2]`, `[scram]` and one
//! `[client.<name>]` per authorized client.
//! Lines are `key = value`; `#` and `;` start a comment line; whitespace
//! around keys and values is trimmed. Every string in the returned `Config`
//! is a copy owned by the caller's arena.

const std = @import("std");

pub const Config = struct {
    server: Server = .{},
    database: Database = .{},
    credentials: Credentials = .{},
    backup: Backup = .{},
    audit: Audit = .{},
    tls: Tls = .{},
    argon2: Argon2 = .{},
    scram: Scram = .{},
    clients: []const Client = &.{},

    pub const Server = struct {
        socket: []const u8 = "/var/run/identityd/identityd.sock",
        listen: ?[]const u8 = null,
        /// Connections across the daemon; null derives the total from the
        /// descriptor limit.
        max_connections: ?u32 = null,
        /// Worker threads; null: CPUs minus crypto threads (`resolve`).
        workers: ?u16 = null,
        /// Crypto pool threads; null: CPUs / 4 (`resolve`).
        crypto_threads: ?u8 = null,
    };

    pub const Database = struct {
        path: []const u8 = "/var/db/identityd",
        /// Virtual; the file stays sparse. Doubled at run time when full.
        map_size: u64 = MAP_SIZE_DEFAULT,
        /// Most edges a hard delete removes together with the entity;
        /// above it the delete answers `has_edges`.
        delete_edges_max: u32 = DELETE_EDGES_MAX_DEFAULT,
        /// Most write ops the writer commits in one transaction.
        writer_batch: u32 = WRITER_BATCH_DEFAULT,
        /// Most keys one writer transaction writes before it closes early.
        writer_dirty_keys: u32 = WRITER_DIRTY_KEYS_DEFAULT,
        /// LMDB reader slots; null: 2 * workers + 8 (`resolve`).
        max_readers: ?u32 = null,
    };

    pub const Credentials = struct {
        /// Absolute path of the mandatory credential key file.
        key_file: ?[]const u8 = null,
    };

    pub const Backup = struct {
        /// Absolute backup directory. Backup is disabled when unset.
        directory: ?[]const u8 = null,
        /// Maximum output write rate in bytes per second.
        max_write_rate: u64 = BACKUP_MAX_WRITE_RATE_DEFAULT,
    };

    pub const Audit = struct {
        /// `[audit] retention_days`: days kept, default 365; null = `forever`.
        /// Startup-only setting.
        retention_days: ?u64 = AUDIT_RETENTION_DAYS_DEFAULT,
    };

    pub const Tls = struct {
        cert: ?[]const u8 = null,
        key: ?[]const u8 = null,
        client_ca: ?[]const u8 = null,
        crl: ?[]const u8 = null,
        /// `require` needs kernel TLS offload on every connection;
        /// `prefer` continues in userland when it is missing. Default
        /// `require`.
        ktls: ?Ktls = null,
        /// Handshake threads, each owning one balanced TCP listener.
        /// Null: CPUs / 8 clamped to 1..8 (`resolve`).
        handshake_threads: ?u16 = null,
        /// Accepted, unfinished handshakes across all handshake threads.
        handshake_queue: ?u32 = null,
        /// Handshake deadline in milliseconds from accept.
        handshake_timeout_ms: ?u32 = null,
        /// Unfinished handshakes plus established TLS connections. Null:
        /// derived from physical memory (`resolve`).
        max_tls_connections: ?u32 = null,

        /// True when the section carries at least one key.
        pub fn present(self: Tls) bool {
            return self.cert != null or self.key != null or
                self.client_ca != null or self.crl != null or
                self.ktls != null or self.handshake_threads != null or
                self.handshake_queue != null or self.handshake_timeout_ms != null or
                self.max_tls_connections != null;
        }
    };

    pub const Ktls = enum { require, prefer };

    pub const Argon2 = struct {
        memory_kib: u32 = 19456,
        iterations: u32 = 2,
        parallelism: u8 = 1,
    };

    pub const Scram = struct {
        /// PBKDF2 iterations in stored SCRAM credentials; 0 disables them.
        iterations: u32 = SCRAM_ITERATIONS_DEFAULT,
    };

    pub const Client = struct {
        name: []const u8,
        cert_uri: ?[]const u8 = null,
        uid: ?u32 = null,
        backup: bool = false,
        /// Grants `audit_query`; default false. Allowed on Unix or TLS clients.
        audit_read: bool = false,
        /// Grants `audit_expunge`; default false, requires `uid`, Unix only.
        audit_expunge: bool = false,
    };
};

pub const MAP_SIZE_DEFAULT: u64 = 64 * 1024 * 1024 * 1024;
pub const MAP_SIZE_MIN: u64 = 1024 * 1024;
pub const DELETE_EDGES_MAX_DEFAULT: u32 = 1024;
pub const DELETE_EDGES_MAX_LIMIT: u32 = 16384;
pub const WRITER_BATCH_DEFAULT: u32 = 1024;
pub const WRITER_BATCH_LIMIT: u32 = 65536;
/// LMDB fails a write transaction with MDB_TXN_FULL once its parent holds
/// about 111k dirty keys (worst value size measured: 3000 bytes, one
/// overflow page run per key); see doc/BENCHMARKS.md, "Writer dirty-key
/// budget". The limit keeps a factor of three below that, the default six.
pub const WRITER_DIRTY_KEYS_DEFAULT: u32 = 16384;
pub const WRITER_DIRTY_KEYS_MIN: u32 = 64;
pub const WRITER_DIRTY_KEYS_LIMIT: u32 = 32768;

/// Backup output rate limit in bytes per second: default 512 MiB, range 1 MiB to 4 GiB.
pub const BACKUP_MAX_WRITE_RATE_DEFAULT: u64 = 512 * 1024 * 1024;
pub const BACKUP_MAX_WRITE_RATE_MIN: u64 = 1024 * 1024;
pub const BACKUP_MAX_WRITE_RATE_MAX: u64 = 4 * 1024 * 1024 * 1024;

pub const AUDIT_RETENTION_DAYS_DEFAULT: u64 = 365;
pub const AUDIT_RETENTION_DAYS_MIN: u64 = 1;
pub const AUDIT_RETENTION_DAYS_MAX: u64 = 36500;

pub const WORKERS_LIMIT: u16 = 256;
pub const CRYPTO_THREADS_LIMIT: u8 = 64;
pub const MAX_CONNECTIONS_DEFAULT: u32 = 65536;
pub const MAX_CONNECTIONS_LIMIT: u32 = 1 << 20;
/// Descriptors the daemon itself uses outside connection slots.
pub const FDS_RESERVED: u32 = 64;
pub const MAX_READERS_LIMIT: u32 = 65536;

pub const HANDSHAKE_THREADS_LIMIT: u16 = 64;
/// The handshake-thread default is CPUs / 8 clamped to 1..this.
pub const HANDSHAKE_THREADS_DEFAULT_MAX: u16 = 8;
pub const HANDSHAKE_QUEUE_MIN: u32 = 16;
pub const HANDSHAKE_QUEUE_LIMIT: u32 = 8192;
pub const HANDSHAKE_QUEUE_DEFAULT: u32 = 2048;
pub const HANDSHAKE_TIMEOUT_MS_MIN: u32 = 100;
pub const HANDSHAKE_TIMEOUT_MS_LIMIT: u32 = 60000;
pub const HANDSHAKE_TIMEOUT_MS_DEFAULT: u32 = 5000;
pub const MAX_TLS_CONNECTIONS_LIMIT: u32 = 1048576;
/// Least TLS connection cap the memory-derived default may produce.
pub const TLS_CONNECTIONS_MIN: u32 = 256;
/// Physical memory is divided by this to get the TLS memory budget.
pub const TLS_MEMORY_DIVISOR: u64 = 16;
/// Memory budget per TLS connection: SSL state, output chunk and kernel
/// allowance (doc/design/tls-listener.md, section 4).
pub const TLS_BUDGET_PER_CONNECTION: u64 = 64 * 1024;
/// Physical memory assumed when `hw.physmem` cannot be read.
pub const TLS_PHYSMEM_FALLBACK: u64 = 1024 * 1024 * 1024;

comptime {
    std.debug.assert(TLS_BUDGET_PER_CONNECTION > 0);
    std.debug.assert(TLS_MEMORY_DIVISOR > 0);
    std.debug.assert(HANDSHAKE_THREADS_DEFAULT_MAX >= 1);
    std.debug.assert(HANDSHAKE_THREADS_DEFAULT_MAX <= HANDSHAKE_THREADS_LIMIT);
    std.debug.assert(HANDSHAKE_QUEUE_MIN <= HANDSHAKE_QUEUE_DEFAULT);
    std.debug.assert(HANDSHAKE_QUEUE_DEFAULT <= HANDSHAKE_QUEUE_LIMIT);
    std.debug.assert(HANDSHAKE_TIMEOUT_MS_MIN <= HANDSHAKE_TIMEOUT_MS_DEFAULT);
    std.debug.assert(HANDSHAKE_TIMEOUT_MS_DEFAULT <= HANDSHAKE_TIMEOUT_MS_LIMIT);
}

pub const ARGON2_MEMORY_KIB_MIN: u32 = 8;
pub const ARGON2_MEMORY_KIB_LIMIT: u32 = 1048576;
pub const ARGON2_ITERATIONS_LIMIT: u32 = 16;
pub const ARGON2_PARALLELISM_LIMIT: u32 = 8;

pub const SCRAM_ITERATIONS_DEFAULT: u32 = 4096;
pub const SCRAM_ITERATIONS_MIN: u32 = 4096;
pub const SCRAM_ITERATIONS_LIMIT: u32 = 10_000_000;

/// Thread, reader and connection counts after defaults are applied.
pub const Resolved = struct {
    workers: u16,
    crypto_threads: u8,
    max_readers: u32,
    max_connections: u32,
    handshake_threads: u16,
    max_tls_connections: u32,
    descriptors_available: u64,
};

pub const ResolveError = error{
    TooFewReaders,
    TooFewDescriptors,
    TlsCapAboveMaxConnections,
};

const ThreadCounts = struct {
    workers: u16,
    crypto_threads: u8,
    handshake_threads: u16,
};

fn handshakeThreads(config: *const Config, cpus: usize) u16 {
    if (config.server.listen == null) return 0;
    const limit: usize = HANDSHAKE_THREADS_DEFAULT_MAX;
    return config.tls.handshake_threads orelse
        @intCast(std.math.clamp(cpus / 8, 1, limit));
}

fn threadCounts(config: *const Config, cpus: usize) ThreadCounts {
    std.debug.assert(cpus >= 1);
    const crypto: u8 = config.server.crypto_threads orelse
        @intCast(std.math.clamp(cpus / 4, 1, CRYPTO_THREADS_LIMIT));
    const handshake = handshakeThreads(config, cpus);
    const workers: u16 = config.server.workers orelse
        @intCast(std.math.clamp(cpus -| crypto -| handshake, 1, WORKERS_LIMIT));
    return .{ .workers = workers, .crypto_threads = crypto, .handshake_threads = handshake };
}

pub const DescriptorBudget = struct {
    wanted: u32,
    available: u64,
    reserved: u64,
};

/// Connection descriptors wanted and available under `nofile`.
pub fn descriptorBudget(config: *const Config, cpus: usize, nofile: u64) DescriptorBudget {
    const counts = threadCounts(config, cpus);
    const reserved = @as(u64, FDS_RESERVED) +
        4 * @as(u64, counts.workers) +
        2 * @as(u64, counts.handshake_threads);
    return .{
        .wanted = config.server.max_connections orelse MAX_CONNECTIONS_DEFAULT,
        .available = nofile -| reserved,
        .reserved = reserved,
    };
}

/// Apply the defaults that depend on the CPUs available to the process:
/// crypto threads CPUs / 4, handshake threads CPUs / 8 clamped to 1..8 and
/// workers CPUs minus crypto and handshake threads (each at least 1 and at
/// most its limit), max_readers 2 * workers + 8. An explicit max_readers
/// must leave one reader slot per worker plus one. An unset
/// max_connections is the default capped by the descriptors available after
/// the daemon reserve, four descriptors per worker and two per handshake
/// thread (listener and kqueue). The TLS connection cap defaults to the smaller of
/// max_connections and a memory-derived budget: physical memory over
/// `TLS_MEMORY_DIVISOR` over `TLS_BUDGET_PER_CONNECTION`, at least
/// `TLS_CONNECTIONS_MIN`; an unreadable `physmem` falls back to
/// `TLS_PHYSMEM_FALLBACK`. An explicit cap above max_connections is
/// refused.
pub fn resolve(
    config: *const Config,
    cpus: usize,
    nofile: u64,
    physmem: ?u64,
) ResolveError!Resolved {
    const threads = threadCounts(config, cpus);
    const readers: u32 = config.database.max_readers orelse 2 * @as(u32, threads.workers) + 8;
    if (readers < @as(u32, threads.workers) + 1) return error.TooFewReaders;
    const budget = descriptorBudget(config, cpus, nofile);
    const connections: u32 = if (config.server.max_connections) |wanted| blk: {
        if (@as(u64, wanted) > budget.available) return error.TooFewDescriptors;
        break :blk wanted;
    } else blk: {
        const derived = @min(@as(u64, MAX_CONNECTIONS_DEFAULT), budget.available);
        if (derived == 0) return error.TooFewDescriptors;
        break :blk @intCast(derived);
    };
    std.debug.assert(threads.workers >= 1);
    std.debug.assert(threads.crypto_threads >= 1);
    const handshake_threads = threads.handshake_threads;
    const max_tls_connections: u32 = if (config.tls.max_tls_connections) |wanted| blk: {
        if (wanted > connections) return error.TlsCapAboveMaxConnections;
        break :blk wanted;
    } else blk: {
        const mem = physmem orelse TLS_PHYSMEM_FALLBACK;
        const derived = @max(
            @as(u64, TLS_CONNECTIONS_MIN),
            (mem / TLS_MEMORY_DIVISOR) / TLS_BUDGET_PER_CONNECTION,
        );
        break :blk @intCast(@min(@as(u64, connections), derived));
    };
    return .{
        .workers = threads.workers,
        .crypto_threads = threads.crypto_threads,
        .max_readers = readers,
        .max_connections = connections,
        .handshake_threads = handshake_threads,
        .max_tls_connections = max_tls_connections,
        .descriptors_available = budget.available,
    };
}

pub const ParseError = error{
    SyntaxError,
    UnknownSection,
    UnknownKey,
    InvalidValue,
    DuplicateKey,
    DuplicateSection,
    OutOfMemory,
};

/// Set by `parse` on failure: 1-based line number and a static message.
pub const Diagnostic = struct {
    line: u32 = 0,
    message: []const u8 = "",
};

pub fn validClientName(name: []const u8) bool {
    if (name.len == 0 or name.len > 64) return false;
    for (name) |c| {
        const ok = (c >= 'A' and c <= 'Z') or
            (c >= 'a' and c <= 'z') or
            (c >= '0' and c <= '9') or
            c == '_' or c == '-';
        if (!ok) return false;
    }
    return true;
}

fn dupe(arena: std.mem.Allocator, s: []const u8) ParseError![]const u8 {
    return arena.dupe(u8, s) catch return error.OutOfMemory;
}

/// Parse a byte size: decimal digits with an optional `K`, `M` or `G`
/// suffix (powers of 1024, case-insensitive).
pub fn parseSize(value: []const u8) error{InvalidValue}!u64 {
    if (value.len == 0) return error.InvalidValue;
    var i: usize = 0;
    while (i < value.len and value[i] >= '0' and value[i] <= '9') : (i += 1) {}
    if (i == 0) return error.InvalidValue;
    const num = std.fmt.parseInt(u64, value[0..i], 10) catch return error.InvalidValue;
    var mult: u64 = 1;
    if (i < value.len) {
        if (i != value.len - 1) return error.InvalidValue;
        const c = value[i];
        switch (c) {
            'K', 'k' => mult = 1024,
            'M', 'm' => mult = 1024 * 1024,
            'G', 'g' => mult = 1024 * 1024 * 1024,
            else => return error.InvalidValue,
        }
    }
    const result = std.math.mul(u64, num, mult) catch return error.InvalidValue;
    return result;
}

/// A decimal u32 in `min..max`, or null.
fn parseBounded(value: []const u8, min: u32, max: u32) ?u32 {
    std.debug.assert(min <= max);
    const v = std.fmt.parseInt(u32, value, 10) catch return null;
    if (v < min or v > max) return null;
    return v;
}

const ClientParseState = struct {
    name: ?[]const u8 = null,
    cert: ?[]const u8 = null,
    uid: ?u32 = null,
    backup: bool = false,
    audit_read: bool = false,
    audit_expunge: bool = false,
    has_cert: bool = false,
    has_uid: bool = false,
    header_line: u32 = 0,
};

fn invalidValue(diag: *Diagnostic, line: u32) ParseError {
    diag.line = line;
    diag.message = "invalid value";
    return error.InvalidValue;
}

fn unknownKey(diag: *Diagnostic, line: u32) ParseError {
    diag.line = line;
    diag.message = "unknown key";
    return error.UnknownKey;
}

fn flushClient(
    arena: std.mem.Allocator,
    clients: *std.ArrayList(Config.Client),
    state: *const ClientParseState,
    diag: *Diagnostic,
) ParseError!void {
    if (!state.has_cert and !state.has_uid) {
        diag.line = state.header_line;
        diag.message = "client section requires cert_uri or uid";
        return error.InvalidValue;
    }
    const name = state.name orelse return error.InvalidValue;
    try clients.append(arena, .{
        .name = name,
        .cert_uri = if (state.has_cert) state.cert else null,
        .uid = if (state.has_uid) state.uid else null,
        .backup = state.backup,
        .audit_read = state.audit_read,
        .audit_expunge = state.audit_expunge,
    });
}

fn applyServer(
    config: *Config,
    arena: std.mem.Allocator,
    key: []const u8,
    val: []const u8,
    line: u32,
    diag: *Diagnostic,
) ParseError!void {
    if (std.mem.eql(u8, key, "socket")) {
        config.server.socket = try dupe(arena, val);
    } else if (std.mem.eql(u8, key, "listen")) {
        config.server.listen = try dupe(arena, val);
    } else if (std.mem.eql(u8, key, "max_connections")) {
        const v = std.fmt.parseInt(u32, val, 10) catch return invalidValue(diag, line);
        if (v < 1 or v > MAX_CONNECTIONS_LIMIT) return invalidValue(diag, line);
        config.server.max_connections = v;
    } else if (std.mem.eql(u8, key, "crypto_threads")) {
        const v = parseBounded(val, 1, CRYPTO_THREADS_LIMIT) orelse
            return invalidValue(diag, line);
        config.server.crypto_threads = @intCast(v);
    } else if (std.mem.eql(u8, key, "workers")) {
        const v = parseBounded(val, 1, WORKERS_LIMIT) orelse
            return invalidValue(diag, line);
        config.server.workers = @intCast(v);
    } else {
        return unknownKey(diag, line);
    }
}

fn applyDatabase(
    config: *Config,
    arena: std.mem.Allocator,
    key: []const u8,
    val: []const u8,
    line: u32,
    diag: *Diagnostic,
) ParseError!void {
    if (std.mem.eql(u8, key, "path")) {
        config.database.path = try dupe(arena, val);
    } else if (std.mem.eql(u8, key, "map_size")) {
        const v = parseSize(val) catch return invalidValue(diag, line);
        if (v < MAP_SIZE_MIN) return invalidValue(diag, line);
        config.database.map_size = v;
    } else if (std.mem.eql(u8, key, "delete_edges_max")) {
        config.database.delete_edges_max = parseBounded(val, 0, DELETE_EDGES_MAX_LIMIT) orelse
            return invalidValue(diag, line);
    } else if (std.mem.eql(u8, key, "writer_batch")) {
        config.database.writer_batch = parseBounded(val, 1, WRITER_BATCH_LIMIT) orelse
            return invalidValue(diag, line);
    } else if (std.mem.eql(u8, key, "writer_dirty_keys")) {
        const v = parseBounded(val, WRITER_DIRTY_KEYS_MIN, WRITER_DIRTY_KEYS_LIMIT) orelse
            return invalidValue(diag, line);
        config.database.writer_dirty_keys = v;
    } else if (std.mem.eql(u8, key, "max_readers")) {
        config.database.max_readers = parseBounded(val, 2, MAX_READERS_LIMIT) orelse
            return invalidValue(diag, line);
    } else {
        return unknownKey(diag, line);
    }
}

fn applyCredentials(
    config: *Config,
    arena: std.mem.Allocator,
    key: []const u8,
    val: []const u8,
    line: u32,
    diag: *Diagnostic,
) ParseError!void {
    if (!std.mem.eql(u8, key, "key_file")) return unknownKey(diag, line);
    if (!std.fs.path.isAbsolute(val)) return invalidValue(diag, line);
    config.credentials.key_file = try dupe(arena, val);
}

fn applyBackup(
    config: *Config,
    arena: std.mem.Allocator,
    key: []const u8,
    val: []const u8,
    line: u32,
    diag: *Diagnostic,
) ParseError!void {
    if (std.mem.eql(u8, key, "directory")) {
        if (!std.fs.path.isAbsolute(val)) return invalidValue(diag, line);
        config.backup.directory = try dupe(arena, val);
    } else if (std.mem.eql(u8, key, "max_write_rate")) {
        const v = parseSize(val) catch return invalidValue(diag, line);
        if (v < BACKUP_MAX_WRITE_RATE_MIN or v > BACKUP_MAX_WRITE_RATE_MAX) {
            return invalidValue(diag, line);
        }
        config.backup.max_write_rate = v;
    } else {
        return unknownKey(diag, line);
    }
}

fn invalidRetention(diag: *Diagnostic, line: u32) ParseError {
    diag.line = line;
    diag.message = "invalid retention_days (want 1..36500 or forever)";
    return error.InvalidValue;
}

fn applyAudit(
    config: *Config,
    key: []const u8,
    val: []const u8,
    line: u32,
    diag: *Diagnostic,
) ParseError!void {
    if (std.mem.eql(u8, key, "retention_days")) {
        if (std.mem.eql(u8, val, "forever")) {
            config.audit.retention_days = null;
            return;
        }
        if (val.len == 0) return invalidRetention(diag, line);
        for (val) |c| {
            if (c < '0' or c > '9') return invalidRetention(diag, line);
        }
        const days = std.fmt.parseInt(u64, val, 10) catch
            return invalidRetention(diag, line);
        if (days < AUDIT_RETENTION_DAYS_MIN or days > AUDIT_RETENTION_DAYS_MAX) {
            return invalidRetention(diag, line);
        }
        config.audit.retention_days = days;
        return;
    }
    diag.line = line;
    diag.message = "unknown key in [audit]";
    return error.UnknownKey;
}

fn applyTls(
    config: *Config,
    arena: std.mem.Allocator,
    key: []const u8,
    val: []const u8,
    line: u32,
    diag: *Diagnostic,
) ParseError!void {
    if (std.mem.eql(u8, key, "cert")) {
        config.tls.cert = try dupe(arena, val);
    } else if (std.mem.eql(u8, key, "key")) {
        config.tls.key = try dupe(arena, val);
    } else if (std.mem.eql(u8, key, "client_ca")) {
        config.tls.client_ca = try dupe(arena, val);
    } else if (std.mem.eql(u8, key, "crl")) {
        config.tls.crl = try dupe(arena, val);
    } else if (std.mem.eql(u8, key, "ktls")) {
        if (std.mem.eql(u8, val, "require")) {
            config.tls.ktls = .require;
        } else if (std.mem.eql(u8, val, "prefer")) {
            config.tls.ktls = .prefer;
        } else {
            return invalidValue(diag, line);
        }
    } else if (std.mem.eql(u8, key, "handshake_threads")) {
        const v = parseBounded(val, 1, HANDSHAKE_THREADS_LIMIT) orelse
            return invalidValue(diag, line);
        config.tls.handshake_threads = @intCast(v);
    } else if (std.mem.eql(u8, key, "handshake_queue")) {
        config.tls.handshake_queue =
            parseBounded(val, HANDSHAKE_QUEUE_MIN, HANDSHAKE_QUEUE_LIMIT) orelse
            return invalidValue(diag, line);
    } else if (std.mem.eql(u8, key, "handshake_timeout_ms")) {
        config.tls.handshake_timeout_ms =
            parseBounded(val, HANDSHAKE_TIMEOUT_MS_MIN, HANDSHAKE_TIMEOUT_MS_LIMIT) orelse
            return invalidValue(diag, line);
    } else if (std.mem.eql(u8, key, "max_tls_connections")) {
        config.tls.max_tls_connections =
            parseBounded(val, 1, MAX_TLS_CONNECTIONS_LIMIT) orelse
            return invalidValue(diag, line);
    } else {
        return unknownKey(diag, line);
    }
}

fn applyArgon2(
    config: *Config,
    key: []const u8,
    val: []const u8,
    line: u32,
    diag: *Diagnostic,
) ParseError!void {
    if (std.mem.eql(u8, key, "memory_kib")) {
        const v = std.fmt.parseInt(u32, val, 10) catch return invalidValue(diag, line);
        if (v < ARGON2_MEMORY_KIB_MIN or v > ARGON2_MEMORY_KIB_LIMIT)
            return invalidValue(diag, line);
        config.argon2.memory_kib = v;
    } else if (std.mem.eql(u8, key, "iterations")) {
        const v = std.fmt.parseInt(u32, val, 10) catch return invalidValue(diag, line);
        if (v < 1 or v > ARGON2_ITERATIONS_LIMIT) return invalidValue(diag, line);
        config.argon2.iterations = v;
    } else if (std.mem.eql(u8, key, "parallelism")) {
        const v = parseBounded(val, 1, ARGON2_PARALLELISM_LIMIT) orelse
            return invalidValue(diag, line);
        config.argon2.parallelism = @intCast(v);
    } else {
        return unknownKey(diag, line);
    }
}

fn applyScram(
    config: *Config,
    key: []const u8,
    val: []const u8,
    line: u32,
    diag: *Diagnostic,
) ParseError!void {
    if (!std.mem.eql(u8, key, "iterations")) return unknownKey(diag, line);
    const v = std.fmt.parseInt(u32, val, 10) catch return invalidValue(diag, line);
    if (v != 0 and (v < SCRAM_ITERATIONS_MIN or v > SCRAM_ITERATIONS_LIMIT))
        return invalidValue(diag, line);
    config.scram.iterations = v;
}

fn applyClient(
    state: *ClientParseState,
    arena: std.mem.Allocator,
    key: []const u8,
    val: []const u8,
    line: u32,
    diag: *Diagnostic,
) ParseError!void {
    if (std.mem.eql(u8, key, "cert_uri")) {
        const prefix = "identityd:client/";
        if (!std.mem.startsWith(u8, val, prefix)) return invalidValue(diag, line);
        if (!validClientName(val[prefix.len..])) return invalidValue(diag, line);
        state.cert = try dupe(arena, val);
        state.has_cert = true;
    } else if (std.mem.eql(u8, key, "uid")) {
        state.uid = std.fmt.parseInt(u32, val, 10) catch return invalidValue(diag, line);
        state.has_uid = true;
    } else if (std.mem.eql(u8, key, "backup")) {
        if (std.mem.eql(u8, val, "true")) {
            state.backup = true;
        } else if (std.mem.eql(u8, val, "false")) {
            state.backup = false;
        } else {
            return invalidValue(diag, line);
        }
    } else if (std.mem.eql(u8, key, "audit_read")) {
        if (std.mem.eql(u8, val, "true")) {
            state.audit_read = true;
        } else if (std.mem.eql(u8, val, "false")) {
            state.audit_read = false;
        } else {
            return invalidValue(diag, line);
        }
    } else if (std.mem.eql(u8, key, "audit_expunge")) {
        if (std.mem.eql(u8, val, "true")) {
            state.audit_expunge = true;
        } else if (std.mem.eql(u8, val, "false")) {
            state.audit_expunge = false;
        } else {
            diag.line = line;
            diag.message = "audit_expunge must be true or false";
            return error.InvalidValue;
        }
    } else {
        return unknownKey(diag, line);
    }
}

const Section = enum { server, database, credentials, backup, audit, tls, argon2, scram, client };

const SectionSpec = struct {
    name: []const u8,
    section: Section,
};

const section_specs = [_]SectionSpec{
    .{ .name = "server", .section = .server },
    .{ .name = "database", .section = .database },
    .{ .name = "credentials", .section = .credentials },
    .{ .name = "backup", .section = .backup },
    .{ .name = "audit", .section = .audit },
    .{ .name = "tls", .section = .tls },
    .{ .name = "argon2", .section = .argon2 },
    .{ .name = "scram", .section = .scram },
};

const OpenedSection = struct {
    section: Section,
    client_name: ?[]const u8 = null,
};

fn duplicateSection(diag: *Diagnostic, line: u32) ParseError {
    diag.line = line;
    diag.message = "duplicate section";
    return error.DuplicateSection;
}

fn openSection(
    arena: std.mem.Allocator,
    line: []const u8,
    lineno: u32,
    seen: *std.EnumSet(Section),
    client_names: *std.StringHashMap(void),
    diag: *Diagnostic,
) ParseError!OpenedSection {
    if (line.len < 2 or line[line.len - 1] != ']') {
        diag.line = lineno;
        diag.message = "bad section header";
        return error.SyntaxError;
    }
    const name = line[1 .. line.len - 1];
    for (section_specs) |spec| {
        if (!std.mem.eql(u8, name, spec.name)) continue;
        if (seen.contains(spec.section)) return duplicateSection(diag, lineno);
        seen.insert(spec.section);
        return .{ .section = spec.section };
    }

    if (std.mem.startsWith(u8, name, "client.")) {
        const client_name = name["client.".len..];
        if (!validClientName(client_name)) {
            diag.line = lineno;
            diag.message = "unknown section";
            return error.UnknownSection;
        }
        if (client_names.contains(client_name)) return duplicateSection(diag, lineno);
        client_names.put(client_name, {}) catch return error.OutOfMemory;
        return .{
            .section = .client,
            .client_name = try dupe(arena, client_name),
        };
    }

    diag.line = lineno;
    diag.message = "unknown section";
    return error.UnknownSection;
}

const KeyValue = struct {
    key: []const u8,
    value: []const u8,
};

fn parseKeyLine(line: []const u8, lineno: u32, diag: *Diagnostic) ParseError!KeyValue {
    const eq = std.mem.indexOfScalar(u8, line, '=') orelse {
        diag.line = lineno;
        diag.message = "expected =";
        return error.SyntaxError;
    };
    const key = std.mem.trim(u8, line[0..eq], " \t");
    const value = std.mem.trim(u8, line[eq + 1 ..], " \t");
    if (key.len == 0) {
        diag.line = lineno;
        diag.message = "empty key";
        return error.SyntaxError;
    }
    if (value.len == 0) {
        diag.line = lineno;
        diag.message = "empty value";
        return error.InvalidValue;
    }
    return .{ .key = key, .value = value };
}

const Parser = struct {
    arena: std.mem.Allocator,
    config: Config = .{},
    clients: std.ArrayList(Config.Client) = .empty,
    seen_sections: std.EnumSet(Section) = .initEmpty(),
    seen_clients: std.StringHashMap(void),
    used_keys: std.StringHashMap(void),
    current: ?Section = null,
    client: ClientParseState = .{},
    client_pending: bool = false,
    argon2_header_line: u32 = 0,

    fn init(arena: std.mem.Allocator) Parser {
        return .{
            .arena = arena,
            .seen_clients = std.StringHashMap(void).init(arena),
            .used_keys = std.StringHashMap(void).init(arena),
        };
    }

    fn deinit(self: *Parser) void {
        self.seen_clients.deinit();
        self.used_keys.deinit();
    }

    fn flushPending(self: *Parser, diag: *Diagnostic) ParseError!void {
        if (!self.client_pending) return;
        try flushClient(self.arena, &self.clients, &self.client, diag);
        self.client_pending = false;
    }

    fn open(self: *Parser, line: []const u8, lineno: u32, diag: *Diagnostic) ParseError!void {
        try self.flushPending(diag);
        const opened = try openSection(
            self.arena,
            line,
            lineno,
            &self.seen_sections,
            &self.seen_clients,
            diag,
        );
        self.current = opened.section;
        if (opened.section == .argon2) self.argon2_header_line = lineno;
        if (opened.client_name) |client_name| {
            self.client = .{
                .name = client_name,
                .header_line = lineno,
            };
            self.client_pending = true;
        }
        self.used_keys.clearRetainingCapacity();
    }

    fn key(self: *Parser, line: []const u8, lineno: u32, diag: *Diagnostic) ParseError!void {
        const current = self.current orelse {
            diag.line = lineno;
            diag.message = "expected section header";
            return error.SyntaxError;
        };
        const kv = try parseKeyLine(line, lineno, diag);
        if (self.used_keys.contains(kv.key)) {
            diag.line = lineno;
            diag.message = "duplicate key";
            return error.DuplicateKey;
        }
        self.used_keys.put(kv.key, {}) catch return error.OutOfMemory;

        switch (current) {
            .server => try applyServer(&self.config, self.arena, kv.key, kv.value, lineno, diag),
            .database => try applyDatabase(
                &self.config,
                self.arena,
                kv.key,
                kv.value,
                lineno,
                diag,
            ),
            .credentials => try applyCredentials(
                &self.config,
                self.arena,
                kv.key,
                kv.value,
                lineno,
                diag,
            ),
            .backup => try applyBackup(
                &self.config,
                self.arena,
                kv.key,
                kv.value,
                lineno,
                diag,
            ),
            .audit => try applyAudit(&self.config, kv.key, kv.value, lineno, diag),
            .tls => try applyTls(&self.config, self.arena, kv.key, kv.value, lineno, diag),
            .argon2 => try applyArgon2(&self.config, kv.key, kv.value, lineno, diag),
            .scram => try applyScram(&self.config, kv.key, kv.value, lineno, diag),
            .client => try applyClient(&self.client, self.arena, kv.key, kv.value, lineno, diag),
        }
    }

    fn finish(self: *Parser, diag: *Diagnostic) ParseError!Config {
        try self.flushPending(diag);
        const parallelism = @as(u32, self.config.argon2.parallelism);
        if (self.argon2_header_line != 0 and
            self.config.argon2.memory_kib < ARGON2_MEMORY_KIB_MIN * parallelism)
        {
            diag.line = self.argon2_header_line;
            diag.message = "memory_kib below 8 * parallelism";
            return error.InvalidValue;
        }
        self.config.clients = try self.clients.toOwnedSlice(self.arena);
        return self.config;
    }
};

/// Parse configuration text. Keys not present keep their defaults.
pub fn parse(arena: std.mem.Allocator, text: []const u8, diag: *Diagnostic) ParseError!Config {
    var parser = Parser.init(arena);
    defer parser.deinit();

    var it = std.mem.splitScalar(u8, text, '\n');
    var lineno: u32 = 0;
    while (it.next()) |raw| {
        lineno += 1;
        var line = raw;
        if (line.len > 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
        line = std.mem.trim(u8, line, " \t");

        if (line.len == 0) continue;
        if (line[0] == '#' or line[0] == ';') continue;
        if (line[0] == '[') {
            try parser.open(line, lineno, diag);
            continue;
        }
        try parser.key(line, lineno, diag);
    }
    return parser.finish(diag);
}

pub const ValidateError = error{
    ListenSyntax,
    TlsWithoutListen,
    MissingTlsKey,
    DuplicateCertUri,
    DuplicateUid,
    MissingUid,
    BackupRequiresUid,
    AuditExpungeRequiresUid,
    OutOfMemory,
};

/// Validate a parsed configuration against the rules that do not depend
/// on the machine: `listen` syntax, the TLS section requirements, unique
/// `cert_uri` and `uid` values, and at least one Unix client uid. On
/// failure `diag.message` names the offending key.
pub fn validate(
    arena: std.mem.Allocator,
    config: *const Config,
    diag: *Diagnostic,
) ValidateError!void {
    try validateListen(config, diag);
    try validateClients(arena, config, diag);
}

/// `listen` syntax, the TLS keys a listener requires, and `[tls]` keys
/// without a listener.
fn validateListen(config: *const Config, diag: *Diagnostic) ValidateError!void {
    const listen = config.server.listen orelse {
        if (config.tls.present()) {
            diag.message = "[tls] keys require [server] listen";
            return error.TlsWithoutListen;
        }
        return;
    };
    if (!validListen(listen)) {
        diag.message = "[server] listen must be an IPv4 literal, a bracketed IPv6 " ++
            "literal or localhost with a port from 1 to 65535";
        return error.ListenSyntax;
    }
    if (config.tls.cert == null) {
        diag.message = "[server] listen requires [tls] cert";
        return error.MissingTlsKey;
    }
    if (config.tls.key == null) {
        diag.message = "[server] listen requires [tls] key";
        return error.MissingTlsKey;
    }
    if (config.tls.client_ca == null) {
        diag.message = "[server] listen requires [tls] client_ca";
        return error.MissingTlsKey;
    }
    var has_cert_uri = false;
    for (config.clients) |client| {
        if (client.cert_uri != null) has_cert_uri = true;
    }
    if (!has_cert_uri) {
        diag.message = "[server] listen requires a [client.*] cert_uri";
        return error.MissingTlsKey;
    }
}

/// Unique `cert_uri` and `uid` values across `[client.*]`, and at least
/// one uid so the Unix socket has a peer mapping.
fn validateClients(
    arena: std.mem.Allocator,
    config: *const Config,
    diag: *Diagnostic,
) ValidateError!void {
    var seen_uris = std.StringHashMap(void).init(arena);
    var seen_uids = std.AutoHashMap(u32, void).init(arena);
    var any_uid = false;
    for (config.clients) |client| {
        if (client.backup and client.uid == null) {
            diag.message = std.fmt.allocPrint(
                arena,
                "[client.{s}] backup = true requires uid",
                .{client.name},
            ) catch return error.OutOfMemory;
            return error.BackupRequiresUid;
        }
        if (client.audit_expunge and client.uid == null) {
            diag.message = std.fmt.allocPrint(
                arena,
                "[client.{s}] audit_expunge = true requires uid",
                .{client.name},
            ) catch return error.OutOfMemory;
            return error.AuditExpungeRequiresUid;
        }
        if (client.cert_uri) |uri| {
            if (seen_uris.contains(uri)) {
                diag.message = std.fmt.allocPrint(
                    arena,
                    "duplicate [client.*] cert_uri {s}",
                    .{uri},
                ) catch return error.OutOfMemory;
                return error.DuplicateCertUri;
            }
            seen_uris.put(uri, {}) catch return error.OutOfMemory;
        }
        if (client.uid) |uid| {
            any_uid = true;
            if (seen_uids.contains(uid)) {
                diag.message = std.fmt.allocPrint(
                    arena,
                    "duplicate [client.*] uid {d}",
                    .{uid},
                ) catch return error.OutOfMemory;
                return error.DuplicateUid;
            }
            seen_uids.put(uid, {}) catch return error.OutOfMemory;
        }
    }
    if (!any_uid) {
        diag.message = "no [client.*] uid is configured; the Unix socket refuses every peer";
        return error.MissingUid;
    }
}

/// `listen` accepts an IPv4 literal, a bracketed IPv6 literal or
/// `localhost`, each with a port from 1 to 65535.
fn validListen(value: []const u8) bool {
    if (value.len == 0) return false;
    if (value[0] == '[') {
        const close = std.mem.indexOfScalar(u8, value, ']') orelse return false;
        if (close + 1 >= value.len or value[close + 1] != ':') return false;
        if (parsePort(value[close + 2 ..]) == null) return false;
        _ = std.net.Ip6Address.parse(value[1..close], 1) catch return false;
        return true;
    }
    const colon = std.mem.lastIndexOfScalar(u8, value, ':') orelse return false;
    const host = value[0..colon];
    if (parsePort(value[colon + 1 ..]) == null) return false;
    if (std.mem.eql(u8, host, "localhost")) return true;
    _ = std.net.Ip4Address.parse(host, 1) catch return false;
    return true;
}

/// A decimal port from 1 to 65535, or null.
fn parsePort(value: []const u8) ?u16 {
    if (value.len == 0 or value.len > 5) return null;
    for (value) |c| {
        if (c < '0' or c > '9') return null;
    }
    const v = std.fmt.parseInt(u32, value, 10) catch return null;
    if (v < 1 or v > 65535) return null;
    return @intCast(v);
}

test "declarations compile" {
    std.testing.refAllDecls(@This());
}

test "parseSize decimal" {
    try std.testing.expectEqual(@as(u64, 1024), try parseSize("1024"));
}

test "parseSize lowercase k suffix" {
    try std.testing.expectEqual(@as(u64, 4096), try parseSize("4k"));
}

test "parseSize M suffix" {
    try std.testing.expectEqual(@as(u64, 268435456), try parseSize("256M"));
}

test "parseSize G suffix" {
    try std.testing.expectEqual(@as(u64, 2147483648), try parseSize("2G"));
}

test "parseSize rejects malformed values" {
    for ([_][]const u8{ "", "M", "12X", "-1", "1.5M", "99999999999G" }) |value| {
        try std.testing.expectError(error.InvalidValue, parseSize(value));
    }
}

test "parse empty text keeps defaults" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    const c = try parse(arena.allocator(), "", &diag);
    try std.testing.expectEqual(@as(usize, 0), c.clients.len);
    try std.testing.expectEqualStrings("/var/run/identityd/identityd.sock", c.server.socket);
}

const full_file =
    \\[server]
    \\socket = /var/run/identityd/test.sock
    \\listen = 127.0.0.1:9600
    \\max_connections = 512
    \\crypto_threads = 4
    \\
    \\[database]
    \\path = /var/db/identityd-test
    \\map_size = 1G
    \\
    \\[tls]
    \\cert = /usr/local/etc/identityd/server.crt
    \\key = /usr/local/etc/identityd/server.key
    \\client_ca = /usr/local/etc/identityd/clients-ca.crt
    \\crl = /usr/local/etc/identityd/clients.crl
    \\
    \\[argon2]
    \\memory_kib = 65536
    \\iterations = 3
    \\parallelism = 2
    \\
    \\[client.mailserver]
    \\cert_uri = identityd:client/mailserver
    \\
    \\[client.idctl]
    \\uid = 0
;

test "parse full file" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    const c = try parse(arena.allocator(), full_file, &diag);
    try std.testing.expectEqualStrings("/var/run/identityd/test.sock", c.server.socket);
    try std.testing.expectEqualStrings("127.0.0.1:9600", c.server.listen.?);
    try std.testing.expectEqual(@as(?u32, 512), c.server.max_connections);
    try std.testing.expectEqual(@as(?u8, 4), c.server.crypto_threads);
    try std.testing.expectEqualStrings("/var/db/identityd-test", c.database.path);
    try std.testing.expectEqual(@as(u64, 1073741824), c.database.map_size);
    try std.testing.expectEqualStrings("/usr/local/etc/identityd/server.crt", c.tls.cert.?);
    try std.testing.expectEqualStrings("/usr/local/etc/identityd/server.key", c.tls.key.?);
    try std.testing.expectEqualStrings(
        "/usr/local/etc/identityd/clients-ca.crt",
        c.tls.client_ca.?,
    );
    try std.testing.expectEqualStrings("/usr/local/etc/identityd/clients.crl", c.tls.crl.?);
    try std.testing.expectEqual(@as(u32, 65536), c.argon2.memory_kib);
    try std.testing.expectEqual(@as(u32, 3), c.argon2.iterations);
    try std.testing.expectEqual(@as(u8, 2), c.argon2.parallelism);
    try std.testing.expectEqual(@as(usize, 2), c.clients.len);
    try std.testing.expectEqualStrings("mailserver", c.clients[0].name);
    try std.testing.expectEqualStrings("identityd:client/mailserver", c.clients[0].cert_uri.?);
    try std.testing.expect(c.clients[0].uid == null);
    try std.testing.expectEqualStrings("idctl", c.clients[1].name);
    try std.testing.expect(c.clients[1].cert_uri == null);
    try std.testing.expectEqual(@as(u32, 0), c.clients[1].uid.?);
}

test "parse credentials key_file and reject invalid paths or keys" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    const c = try parse(
        arena.allocator(),
        "[credentials]\nkey_file = /usr/local/etc/identityd/key\n",
        &diag,
    );
    try std.testing.expectEqualStrings(
        "/usr/local/etc/identityd/key",
        c.credentials.key_file.?,
    );

    try std.testing.expectError(
        error.InvalidValue,
        parse(arena.allocator(), "[credentials]\nkey_file = relative/key\n", &diag),
    );
    try std.testing.expectEqual(@as(u32, 2), diag.line);
    try std.testing.expectError(
        error.InvalidValue,
        parse(arena.allocator(), "[credentials]\nkey_file = ./key\n", &diag),
    );
    try std.testing.expectError(
        error.UnknownKey,
        parse(arena.allocator(), "[credentials]\nother = /key\n", &diag),
    );
    try std.testing.expectError(
        error.DuplicateKey,
        parse(
            arena.allocator(),
            "[credentials]\nkey_file = /a\nkey_file = /b\n",
            &diag,
        ),
    );
    try std.testing.expectError(
        error.DuplicateSection,
        parse(arena.allocator(), "[credentials]\n[credentials]\n", &diag),
    );
}

test "parse skips comment lines and handles CRLF" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    const c = try parse(arena.allocator(), "# c\n; c\n\n[server]\r\nsocket = /tmp/s\r\n", &diag);
    try std.testing.expectEqualStrings("/tmp/s", c.server.socket);
}

test "parse rejects unknown section" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    try std.testing.expectError(error.UnknownSection, parse(arena.allocator(), "[bogus]", &diag));
    try std.testing.expectEqual(@as(u32, 1), diag.line);
}

test "parse rejects unknown key" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    try std.testing.expectError(
        error.UnknownKey,
        parse(arena.allocator(), "[server]\nfoo = 1", &diag),
    );
    try std.testing.expectEqual(@as(u32, 2), diag.line);
}

test "parse rejects key before any section" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    try std.testing.expectError(error.SyntaxError, parse(arena.allocator(), "socket = x", &diag));
    try std.testing.expectEqual(@as(u32, 1), diag.line);
}

test "parse rejects line without equals sign" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    try std.testing.expectError(
        error.SyntaxError,
        parse(arena.allocator(), "[server]\nsocket", &diag),
    );
    try std.testing.expectEqual(@as(u32, 2), diag.line);
}

test "parse rejects duplicate key" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    try std.testing.expectError(
        error.DuplicateKey,
        parse(arena.allocator(), "[server]\nsocket = a\nsocket = b", &diag),
    );
    try std.testing.expectEqual(@as(u32, 3), diag.line);
}

test "parse rejects duplicate section" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    try std.testing.expectError(
        error.DuplicateSection,
        parse(arena.allocator(), "[tls]\n[tls]", &diag),
    );
    try std.testing.expectEqual(@as(u32, 2), diag.line);
}

test "parse rejects max_connections outside 1..1048576" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const cases = [_][]const u8{
        "[server]\nmax_connections = 0",
        "[server]\nmax_connections = 1048577",
        "[server]\nmax_connections = 4294967296",
    };
    for (cases) |text| {
        var diag = Diagnostic{};
        try std.testing.expectError(error.InvalidValue, parse(arena.allocator(), text, &diag));
        try std.testing.expectEqual(@as(u32, 2), diag.line);
    }
}

test "parse rejects map_size below 1 MiB" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    try std.testing.expectError(
        error.InvalidValue,
        parse(arena.allocator(), "[database]\nmap_size = 512K", &diag),
    );
    try std.testing.expectEqual(@as(u32, 2), diag.line);
}

test "database writer keys: defaults, values and bounds" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    const defaults = try parse(arena.allocator(), "", &diag);
    try std.testing.expectEqual(@as(u64, 64 * 1024 * 1024 * 1024), defaults.database.map_size);
    try std.testing.expectEqual(@as(u32, 1024), defaults.database.delete_edges_max);
    try std.testing.expectEqual(@as(u32, 1024), defaults.database.writer_batch);
    try std.testing.expectEqual(WRITER_DIRTY_KEYS_DEFAULT, defaults.database.writer_dirty_keys);

    const c = try parse(arena.allocator(),
        \\[database]
        \\delete_edges_max = 0
        \\writer_batch = 1
        \\writer_dirty_keys = 64
    , &diag);
    try std.testing.expectEqual(@as(u32, 0), c.database.delete_edges_max);
    try std.testing.expectEqual(@as(u32, 1), c.database.writer_batch);
    try std.testing.expectEqual(@as(u32, 64), c.database.writer_dirty_keys);

    const bad = [_][]const u8{
        "[database]\ndelete_edges_max = 16385",
        "[database]\ndelete_edges_max = -1",
        "[database]\nwriter_batch = 0",
        "[database]\nwriter_batch = 65537",
        "[database]\nwriter_dirty_keys = 63",
        "[database]\nwriter_dirty_keys = 32769",
        "[database]\nwriter_dirty_keys = many",
    };
    for (bad) |text| {
        try std.testing.expectError(error.InvalidValue, parse(arena.allocator(), text, &diag));
        try std.testing.expectEqual(@as(u32, 2), diag.line);
    }
}

test "scram iterations defaults and bounds" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    const defaults = try parse(arena.allocator(), "", &diag);
    try std.testing.expectEqual(SCRAM_ITERATIONS_DEFAULT, defaults.scram.iterations);

    const valid = [_]struct { text: []const u8, iterations: u32 }{
        .{ .text = "[scram]\niterations = 0", .iterations = 0 },
        .{ .text = "[scram]\niterations = 4096", .iterations = 4096 },
        .{ .text = "[scram]\niterations = 10000000", .iterations = 10000000 },
    };
    for (valid) |case| {
        const c = try parse(arena.allocator(), case.text, &diag);
        try std.testing.expectEqual(case.iterations, c.scram.iterations);
    }

    const invalid = [_][]const u8{
        "[scram]\niterations = 4095",
        "[scram]\niterations = 10000001",
    };
    for (invalid) |text| {
        try std.testing.expectError(error.InvalidValue, parse(arena.allocator(), text, &diag));
        try std.testing.expectEqual(@as(u32, 2), diag.line);
    }
}

test "scram section rejects unknown and duplicate keys" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    try std.testing.expectError(
        error.UnknownKey,
        parse(arena.allocator(), "[scram]\ncost = 4096", &diag),
    );
    try std.testing.expectEqual(@as(u32, 2), diag.line);
    try std.testing.expectError(
        error.DuplicateKey,
        parse(arena.allocator(), "[scram]\niterations = 4096\niterations = 4097", &diag),
    );
    try std.testing.expectEqual(@as(u32, 3), diag.line);
}

test "parse rejects duplicate scram section" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    try std.testing.expectError(
        error.DuplicateSection,
        parse(arena.allocator(), "[scram]\niterations = 4096\n[scram]", &diag),
    );
    try std.testing.expectEqual(@as(u32, 3), diag.line);
}

test "argon2 memory parallelism cross-check uses the section header line" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const bad =
        \\[server]
        \\socket = /var/run/identityd/test.sock
        \\[argon2]
        \\memory_kib = 15
        \\parallelism = 2
    ;
    var diag = Diagnostic{};
    try std.testing.expectError(error.InvalidValue, parse(arena.allocator(), bad, &diag));
    try std.testing.expectEqual(@as(u32, 3), diag.line);
    try std.testing.expectEqualStrings("memory_kib below 8 * parallelism", diag.message);

    const good =
        \\[argon2]
        \\memory_kib = 16
        \\parallelism = 2
    ;
    const c = try parse(arena.allocator(), good, &diag);
    try std.testing.expectEqual(@as(u32, 16), c.argon2.memory_kib);
    try std.testing.expectEqual(@as(u8, 2), c.argon2.parallelism);
}

test "parse client section with cert_uri" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    const c = try parse(
        arena.allocator(),
        "[client.mailserver]\ncert_uri = identityd:client/mailserver",
        &diag,
    );
    try std.testing.expectEqual(@as(usize, 1), c.clients.len);
    try std.testing.expectEqualStrings("mailserver", c.clients[0].name);
    try std.testing.expectEqualStrings("identityd:client/mailserver", c.clients[0].cert_uri.?);
    try std.testing.expect(c.clients[0].uid == null);
}

test "parse rejects client section with neither cert_uri nor uid" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    try std.testing.expectError(
        error.InvalidValue,
        parse(arena.allocator(), "[client.a]\n[server]", &diag),
    );
    try std.testing.expectEqual(@as(u32, 1), diag.line);
}

test "parse rejects cert_uri without identityd prefix" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    try std.testing.expectError(
        error.InvalidValue,
        parse(arena.allocator(), "[client.a]\ncert_uri = https://x", &diag),
    );
    try std.testing.expectEqual(@as(u32, 2), diag.line);
}

test "parse rejects cert_uri with invalid client suffix" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const cases = [_][]const u8{
        "[client.a]\ncert_uri = identityd:client/",
        "[client.a]\ncert_uri = identityd:client/a/b",
        "[client.a]\ncert_uri = identityd:client/a b",
    };
    for (cases) |text| {
        var diag = Diagnostic{};
        try std.testing.expectError(error.InvalidValue, parse(arena.allocator(), text, &diag));
        try std.testing.expectEqual(@as(u32, 2), diag.line);
    }
}

test "parse accepts cert_uri with valid client suffix" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    const text = "[client.a]\ncert_uri = identityd:client/mailserver-1_x";
    const c = try parse(arena.allocator(), text, &diag);
    try std.testing.expectEqualStrings("identityd:client/mailserver-1_x", c.clients[0].cert_uri.?);
}

test "parse rejects client name with invalid characters" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    try std.testing.expectError(
        error.UnknownSection,
        parse(arena.allocator(), "[client.bad name]", &diag),
    );
    try std.testing.expectEqual(@as(u32, 1), diag.line);
}

test "parse result outlives the input text" {
    const text = try std.testing.allocator.dupe(u8, full_file);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    const c = try parse(arena.allocator(), text, &diag);
    std.testing.allocator.free(text);
    try std.testing.expectEqualStrings("/var/run/identityd/test.sock", c.server.socket);
    try std.testing.expectEqualStrings("mailserver", c.clients[0].name);
}

test "parse rejects empty value" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    try std.testing.expectError(
        error.InvalidValue,
        parse(arena.allocator(), "[server]\nsocket =", &diag),
    );
    try std.testing.expectEqual(@as(u32, 2), diag.line);
}

// Defaults scale with the CPUs: with a TCP listener, 20 CPUs give 5 crypto
// threads, 2 handshake threads, 13 workers and 34 readers; Unix-only keeps
// 15 workers and no handshake threads. Explicit values win and a reader table
// smaller than workers + 1 is refused. The TLS cap comes from the memory
// budget below.
test "resolve derives workers, crypto threads and readers from the CPU count" {
    const unix = Config{};
    const nofile: u64 = 1_000_000;
    const physmem: ?u64 = 64 * 1024 * 1024 * 1024;
    try std.testing.expectEqual(Resolved{
        .workers = 15,
        .crypto_threads = 5,
        .max_readers = 38,
        .max_connections = MAX_CONNECTIONS_DEFAULT,
        .handshake_threads = 0,
        .max_tls_connections = MAX_CONNECTIONS_DEFAULT,
        .descriptors_available = 999876,
    }, try resolve(&unix, 20, nofile, physmem));

    var tls = Config{};
    tls.server.listen = "127.0.0.1:9600";
    const cases = [_]struct { cpus: usize, want: Resolved }{
        .{ .cpus = 20, .want = .{
            .workers = 13,
            .crypto_threads = 5,
            .max_readers = 34,
            .max_connections = MAX_CONNECTIONS_DEFAULT,
            .handshake_threads = 2,
            .max_tls_connections = MAX_CONNECTIONS_DEFAULT,
            .descriptors_available = 999880,
        } },
        .{ .cpus = 1, .want = .{
            .workers = 1,
            .crypto_threads = 1,
            .max_readers = 10,
            .max_connections = MAX_CONNECTIONS_DEFAULT,
            .handshake_threads = 1,
            .max_tls_connections = MAX_CONNECTIONS_DEFAULT,
            .descriptors_available = 999930,
        } },
        .{ .cpus = 4, .want = .{
            .workers = 2,
            .crypto_threads = 1,
            .max_readers = 12,
            .max_connections = MAX_CONNECTIONS_DEFAULT,
            .handshake_threads = 1,
            .max_tls_connections = MAX_CONNECTIONS_DEFAULT,
            .descriptors_available = 999926,
        } },
        .{ .cpus = 256, .want = .{
            .workers = 184,
            .crypto_threads = 64,
            .max_readers = 376,
            .max_connections = MAX_CONNECTIONS_DEFAULT,
            .handshake_threads = 8,
            .max_tls_connections = MAX_CONNECTIONS_DEFAULT,
            .descriptors_available = 999184,
        } },
    };
    for (cases) |case| {
        try std.testing.expectEqual(case.want, try resolve(&tls, case.cpus, nofile, physmem));
    }

    var explicit = Config{};
    explicit.server.listen = "127.0.0.1:9600";
    explicit.server.workers = 4;
    explicit.server.crypto_threads = 2;
    explicit.database.max_readers = 5;
    explicit.tls.handshake_threads = 3;
    const want = Resolved{
        .workers = 4,
        .crypto_threads = 2,
        .max_readers = 5,
        .max_connections = MAX_CONNECTIONS_DEFAULT,
        .handshake_threads = 3,
        .max_tls_connections = MAX_CONNECTIONS_DEFAULT,
        .descriptors_available = 999914,
    };
    try std.testing.expectEqual(want, try resolve(&explicit, 20, nofile, physmem));
    explicit.database.max_readers = 4;
    try std.testing.expectError(error.TooFewReaders, resolve(&explicit, 20, nofile, physmem));
}

test "resolve caps or refuses max_connections by the descriptor limit" {
    var config = Config{};
    config.server.workers = 1;
    const physmem: ?u64 = 64 * 1024 * 1024 * 1024;

    const large = try resolve(&config, 4, 100_000, physmem);
    try std.testing.expectEqual(MAX_CONNECTIONS_DEFAULT, large.max_connections);
    try std.testing.expectEqual(@as(u64, 99932), large.descriptors_available);

    const small = try resolve(&config, 4, 88, physmem);
    try std.testing.expectEqual(@as(u32, 20), small.max_connections);
    try std.testing.expectEqual(@as(u64, 20), small.descriptors_available);
    // The TLS cap never exceeds the resolved connection total.
    try std.testing.expectEqual(@as(u32, 20), small.max_tls_connections);

    config.server.max_connections = 10;
    const explicit = try resolve(&config, 4, 78, physmem);
    try std.testing.expectEqual(@as(u32, 10), explicit.max_connections);
    try std.testing.expectError(error.TooFewDescriptors, resolve(&config, 4, 77, physmem));

    config.server.max_connections = null;
    try std.testing.expectError(error.TooFewDescriptors, resolve(&config, 4, 68, physmem));
}

test "resolve derives the TLS cap from physical memory" {
    var config = Config{};
    config.server.workers = 1;
    const nofile: u64 = 1_000_000;

    // 64 GiB: 4 GiB budget over 64 KiB per connection is the 65536 cap.
    const big = try resolve(&config, 4, nofile, 64 * 1024 * 1024 * 1024);
    try std.testing.expectEqual(@as(u32, 65536), big.max_tls_connections);

    // 1 GiB: 64 MiB budget is 1024 connections.
    const small = try resolve(&config, 4, nofile, 1024 * 1024 * 1024);
    try std.testing.expectEqual(@as(u32, 1024), small.max_tls_connections);

    // Unreadable physmem falls back to 1 GiB; a tiny host stays at the
    // 256-connection floor.
    const unknown = try resolve(&config, 4, nofile, null);
    try std.testing.expectEqual(@as(u32, 1024), unknown.max_tls_connections);
    const tiny = try resolve(&config, 4, nofile, 16 * 1024 * 1024);
    try std.testing.expectEqual(@as(u32, TLS_CONNECTIONS_MIN), tiny.max_tls_connections);

    // An explicit cap wins and is refused above the connection total.
    config.tls.max_tls_connections = 512;
    const capped = try resolve(&config, 4, nofile, 64 * 1024 * 1024 * 1024);
    try std.testing.expectEqual(@as(u32, 512), capped.max_tls_connections);
    config.server.max_connections = 256;
    try std.testing.expectError(
        error.TlsCapAboveMaxConnections,
        resolve(&config, 4, nofile, 64 * 1024 * 1024 * 1024),
    );
}

test "parse workers and max_readers with bounds" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    const text_ok = "[server]\nworkers = 8\n[database]\nmax_readers = 64\n";
    const c = try parse(arena.allocator(), text_ok, &diag);
    try std.testing.expectEqual(@as(?u16, 8), c.server.workers);
    try std.testing.expectEqual(@as(?u32, 64), c.database.max_readers);
    try std.testing.expect(c.server.crypto_threads == null);
    const bad = [_][]const u8{
        "[server]\nworkers = 0",
        "[server]\nworkers = 257",
        "[database]\nmax_readers = 1",
    };
    for (bad) |text| {
        try std.testing.expectError(error.InvalidValue, parse(arena.allocator(), text, &diag));
    }
}

test "parse tls tuning keys" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    const text =
        \\[tls]
        \\ktls = prefer
        \\handshake_threads = 4
        \\handshake_queue = 1024
        \\handshake_timeout_ms = 10000
        \\max_tls_connections = 4096
    ;
    const c = try parse(arena.allocator(), text, &diag);
    try std.testing.expectEqual(Config.Ktls.prefer, c.tls.ktls.?);
    try std.testing.expectEqual(@as(?u16, 4), c.tls.handshake_threads);
    try std.testing.expectEqual(@as(?u32, 1024), c.tls.handshake_queue);
    try std.testing.expectEqual(@as(?u32, 10000), c.tls.handshake_timeout_ms);
    try std.testing.expectEqual(@as(?u32, 4096), c.tls.max_tls_connections);
    try std.testing.expect(c.tls.present());

    const require_text = "[tls]\nktls = require\n";
    const c2 = try parse(arena.allocator(), require_text, &diag);
    try std.testing.expectEqual(Config.Ktls.require, c2.tls.ktls.?);
}

test "parse rejects tls tuning values out of range" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const bad = [_][]const u8{
        "[tls]\nktls = maybe",
        "[tls]\nktls =",
        "[tls]\nhandshake_threads = 0",
        "[tls]\nhandshake_threads = 65",
        "[tls]\nhandshake_threads = x",
        "[tls]\nhandshake_queue = 15",
        "[tls]\nhandshake_queue = 8193",
        "[tls]\nhandshake_timeout_ms = 99",
        "[tls]\nhandshake_timeout_ms = 60001",
        "[tls]\nmax_tls_connections = 0",
        "[tls]\nmax_tls_connections = 1048577",
        "[tls]\nmax_tls_connections =",
    };
    for (bad) |text| {
        var diag = Diagnostic{};
        try std.testing.expectError(error.InvalidValue, parse(arena.allocator(), text, &diag));
        try std.testing.expectEqual(@as(u32, 2), diag.line);
    }
}

// A Unix-only configuration is valid: a socket, at least one uid mapping,
// no TLS keys. Everything else the validator refuses is listed below.
const valid_unix =
    \\[server]
    \\socket = /var/run/identityd/test.sock
    \\
    \\[client.admin]
    \\uid = 0
;

test "parse backup config and client backup permission" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    const c = try parse(arena.allocator(),
        \\[backup]
        \\directory = /var/backups/identityd
        \\max_write_rate = 256M
        \\[client.scheduler]
        \\uid = 1001
        \\backup = true
        \\[client.other]
        \\uid = 1002
        \\
    , &diag);
    try std.testing.expectEqualStrings("/var/backups/identityd", c.backup.directory.?);
    try std.testing.expectEqual(@as(u64, 256 * 1024 * 1024), c.backup.max_write_rate);
    try std.testing.expect(c.clients[0].backup);
    try std.testing.expect(!c.clients[1].backup);

    const defaults = try parse(arena.allocator(), "", &diag);
    try std.testing.expect(defaults.backup.directory == null);
    try std.testing.expectEqual(BACKUP_MAX_WRITE_RATE_DEFAULT, defaults.backup.max_write_rate);

    try std.testing.expectError(
        error.InvalidValue,
        parse(arena.allocator(), "[backup]\ndirectory = relative/path\n", &diag),
    );
    try std.testing.expectError(
        error.InvalidValue,
        parse(arena.allocator(), "[backup]\nmax_write_rate = 512K\n", &diag),
    );
    try std.testing.expectError(
        error.InvalidValue,
        parse(arena.allocator(), "[backup]\nmax_write_rate = 8G\n", &diag),
    );
    try std.testing.expectError(
        error.UnknownKey,
        parse(arena.allocator(), "[backup]\nother = x\n", &diag),
    );
    try std.testing.expectError(
        error.InvalidValue,
        parse(arena.allocator(), "[client.a]\nuid = 1\nbackup = yes\n", &diag),
    );
}

test "audit retention_days defaults 365, accepts bounds and forever, rejects invalid" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const base = "[server]\n[database]\n[credentials]\nkey_file = /k\n[audit]\n";
    var diag: Diagnostic = .{};
    const def = try parse(a, base, &diag);
    try std.testing.expectEqual(@as(?u64, 365), def.audit.retention_days);

    for ([_][]const u8{ "1", "30", "36500" }) |val| {
        const text = try std.fmt.allocPrint(a, "{s}retention_days = {s}\n", .{ base, val });
        const cfg = try parse(a, text, &diag);
        try std.testing.expectEqual(@as(?u64, try std.fmt.parseInt(u64, val, 10)), cfg.audit.retention_days);
    }
    const forever = try parse(a, base ++ "retention_days = forever\n", &diag);
    try std.testing.expectEqual(@as(?u64, null), forever.audit.retention_days);

    const bad_values = [_][]const u8{ "0", "-1", "+5", "36501", "Forever", "FOREVER", "abc", "1.5", "99999999999999999999999" };
    for (bad_values) |bad| {
        const text = try std.fmt.allocPrint(a, "{s}retention_days = {s}\n", .{ base, bad });
        const want_line: u32 = 6;
        try std.testing.expectError(error.InvalidValue, parse(a, text, &diag));
        try std.testing.expectEqual(want_line, diag.line);
        try std.testing.expect(std.mem.indexOf(u8, diag.message, "retention_days") != null);
    }
    try std.testing.expectError(
        error.UnknownKey,
        parse(a, base ++ "retention_hours = 5\n", &diag),
    );
    try std.testing.expectError(
        error.InvalidValue,
        parse(a, base ++ "retention_days =\n", &diag),
    );
}

test "audit_read defaults false, accepts booleans and rejects other values" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag: Diagnostic = .{};
    const good = try parse(arena.allocator(),
        \\[client.unix]
        \\uid = 1001
        \\[client.tls]
        \\cert_uri = identityd:client/tls
        \\audit_read = true
    , &diag);
    try validate(arena.allocator(), &good, &diag);
    try std.testing.expect(!good.clients[0].audit_read);
    try std.testing.expect(good.clients[1].audit_read);

    const bad_values = [_][]const u8{ "yes", "1", "TRUE", "on", "\"true\"", "0" };
    for (bad_values) |bad| {
        var local_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer local_arena.deinit();
        const text = try std.fmt.allocPrint(local_arena.allocator(), "[client.x]\nuid = 1\naudit_read = {s}\n", .{bad});
        diag = .{};
        try std.testing.expectError(error.InvalidValue, parse(local_arena.allocator(), text, &diag));
        try std.testing.expectEqual(@as(u32, 3), diag.line);
    }
}

test "validate rejects backup permission without uid" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    const c = try parse(arena.allocator(),
        \\[client.web]
        \\cert_uri = identityd:client/web
        \\backup = true
        \\[client.admin]
        \\uid = 0
        \\
    , &diag);
    try std.testing.expectError(error.BackupRequiresUid, validate(arena.allocator(), &c, &diag));
    try std.testing.expect(std.mem.indexOf(u8, diag.message, "[client.web]") != null);
    try std.testing.expect(std.mem.indexOf(u8, diag.message, "uid") != null);
}

test "validate accepts a Unix-only config with a uid" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    const c = try parse(arena.allocator(), valid_unix, &diag);
    try validate(arena.allocator(), &c, &diag);
}

test "validate refuses configs with no uid mapping" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    const c = try parse(
        arena.allocator(),
        "[server]\nsocket = /run/x.sock\n[client.web]\ncert_uri = identityd:client/web",
        &diag,
    );
    try std.testing.expectError(error.MissingUid, validate(arena.allocator(), &c, &diag));
    try std.testing.expect(std.mem.indexOf(u8, diag.message, "[client.*]") != null);
}

test "validate refuses tls keys without listen" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diagnostic{};
    const c = try parse(
        arena.allocator(),
        "[server]\nsocket = /run/x.sock\n[tls]\nktls = require\n[client.admin]\nuid = 0",
        &diag,
    );
    try std.testing.expectError(error.TlsWithoutListen, validate(arena.allocator(), &c, &diag));
    try std.testing.expectEqualStrings("[tls] keys require [server] listen", diag.message);
}

test "validate refuses a listen missing the tls keys it needs" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const base =
        \\[server]
        \\socket = /run/x.sock
        \\listen = 127.0.0.1:9600
        \\[client.web]
        \\cert_uri = identityd:client/web
        \\[client.admin]
        \\uid = 0
    ;
    // A listener with no [tls] section at all still requires its keys.
    {
        var diag = Diagnostic{};
        const c = try parse(arena.allocator(), base, &diag);
        try std.testing.expectError(error.MissingTlsKey, validate(arena.allocator(), &c, &diag));
        try std.testing.expectEqualStrings("[server] listen requires [tls] cert", diag.message);
    }
    const partial = [_][]const u8{
        base ++ "\n[tls]\nktls = require",
        base ++ "\n[tls]\ncert = /etc/cert.pem",
        base ++ "\n[tls]\ncert = /etc/cert.pem\nkey = /etc/key.pem",
        base ++
            \\
            \\[tls]
            \\cert = /etc/cert.pem
            \\key = /etc/key.pem
        ,
    };
    for (partial) |text| {
        var diag = Diagnostic{};
        const c = try parse(arena.allocator(), text, &diag);
        try std.testing.expectError(error.MissingTlsKey, validate(arena.allocator(), &c, &diag));
        try std.testing.expect(diag.message.len > 0);
    }
    // A listener with every TLS key but no client cert_uri is refused too.
    {
        var diag = Diagnostic{};
        const c = try parse(arena.allocator(),
            \\[server]
            \\socket = /run/x.sock
            \\listen = 127.0.0.1:9600
            \\[tls]
            \\cert = /etc/cert.pem
            \\key = /etc/key.pem
            \\client_ca = /etc/ca.pem
            \\[client.admin]
            \\uid = 0
        , &diag);
        try std.testing.expectError(error.MissingTlsKey, validate(arena.allocator(), &c, &diag));
        try std.testing.expectEqualStrings(
            "[server] listen requires a [client.*] cert_uri",
            diag.message,
        );
    }
}

test "validate refuses duplicate cert_uri and duplicate uid" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var diag = Diagnostic{};
    const dup_uri = try parse(
        arena.allocator(),
        "[client.a]\ncert_uri = identityd:client/shared\n" ++
            "[client.b]\ncert_uri = identityd:client/shared\n" ++
            "[client.admin]\nuid = 0",
        &diag,
    );
    try std.testing.expectError(
        error.DuplicateCertUri,
        validate(arena.allocator(), &dup_uri, &diag),
    );
    try std.testing.expect(std.mem.indexOf(u8, diag.message, "identityd:client/shared") != null);

    diag = Diagnostic{};
    const dup_uid = try parse(
        arena.allocator(),
        "[client.a]\nuid = 7\n[client.b]\nuid = 7\n[client.web]\ncert_uri = identityd:client/web",
        &diag,
    );
    try std.testing.expectError(error.DuplicateUid, validate(arena.allocator(), &dup_uid, &diag));
    try std.testing.expect(std.mem.indexOf(u8, diag.message, "uid 7") != null);
}

test "validate checks listen syntax" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    // Valid literals pass validation with the required TLS keys present.
    const good = [_][]const u8{
        "127.0.0.1:9600",
        "0.0.0.0:1",
        "255.255.255.255:65535",
        "[::1]:9600",
        "[2001:db8::1]:65535",
        "localhost:9600",
    };
    for (good) |listen| {
        var diag = Diagnostic{};
        const text = std.fmt.allocPrint(
            arena.allocator(),
            "[server]\nsocket = /run/x.sock\nlisten = {s}\n" ++
                "[tls]\ncert = /etc/cert.pem\nkey = /etc/key.pem\n" ++
                "client_ca = /etc/ca.pem\n" ++
                "[client.web]\ncert_uri = identityd:client/web\n" ++
                "[client.admin]\nuid = 0",
            .{listen},
        ) catch return error.OutOfMemory;
        const c = try parse(arena.allocator(), text, &diag);
        try validate(arena.allocator(), &c, &diag);
    }

    const bad = [_][]const u8{
        "9600",
        "127.0.0.1",
        ":9600",
        "127.0.0.1:",
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "127.0.0.1:99999",
        "example.com:9600",
        "01.2.3.4:9600",
        "127.0.0.01:9600",
        "[::1]",
        "[::1:9600",
        "[::1]:0",
        "localhost:",
        "[fe80::1]:70000",
    };
    for (bad) |listen| {
        var diag = Diagnostic{};
        const text = std.fmt.allocPrint(
            arena.allocator(),
            "[server]\nsocket = /run/x.sock\nlisten = {s}\n[client.admin]\nuid = 0",
            .{listen},
        ) catch return error.OutOfMemory;
        const c = try parse(arena.allocator(), text, &diag);
        try std.testing.expectError(error.ListenSyntax, validate(arena.allocator(), &c, &diag));
    }
}

test "audit_expunge defaults false requires uid and accepts only booleans" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag: Diagnostic = .{};
    const good = try parse(arena.allocator(),
        \\[client.u1]
        \\uid = 1001
        \\[client.u2]
        \\uid = 1002
        \\audit_expunge = true
        \\[client.both]
        \\uid = 1003
        \\cert_uri = identityd:client/both
        \\audit_expunge = true
    , &diag);
    try validate(arena.allocator(), &good, &diag);
    try std.testing.expect(!good.clients[0].audit_expunge);
    try std.testing.expect(good.clients[1].audit_expunge);
    try std.testing.expect(good.clients[2].audit_expunge);

    var a2 = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a2.deinit();
    const nuid = try parse(a2.allocator(),
        \\[client.tls]
        \\cert_uri = identityd:client/tls
        \\audit_expunge = true
        \\[client.admin]
        \\uid = 1001
    , &diag);
    diag = .{};
    try std.testing.expectError(error.AuditExpungeRequiresUid, validate(a2.allocator(), &nuid, &diag));

    const bad_values = [_][]const u8{ "yes", "1", "TRUE", "\"true\"", "on", "0" };
    for (bad_values) |bad| {
        var a3 = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer a3.deinit();
        const text = try std.fmt.allocPrint(a3.allocator(), "[client.x]\nuid = 1\naudit_expunge = {s}\n", .{bad});
        diag = .{};
        try std.testing.expectError(error.InvalidValue, parse(a3.allocator(), text, &diag));
        try std.testing.expectEqual(@as(u32, 3), diag.line);
    }
}
