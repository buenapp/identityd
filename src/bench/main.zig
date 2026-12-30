//! # identityd-bench
//!
//! Load generator for identityd. `--threads` worker threads each own a
//! born EvPort and `--connections` non-blocking connections to the
//! server's Unix socket; every connection keeps `--depth` requests in
//! flight, matched to replies by request id. `--preload` seeds the
//! database before measuring; `--requests` bounds the run.
//!
//! Reads are edge-triggered and drained to EAGAIN, writes are attempted
//! immediately and write interest is armed only after a real EAGAIN, the
//! same discipline as the server. The measured loop has no timers or
//! sleeps; only refused connection-setup attempts are paced with short
//! sleeps before measurement starts.
//!
//! ## Workloads
//!
//! `get`, `email`, `has_edge`, `has_path` read preloaded identities,
//! groups and membership edges by deterministic key. `create_delete`
//! creates and immediately deletes identities under a key space disjoint
//! from the preload. `delete_edges` preloads `--requests` identities with
//! `--edges-per-entity` edges each, then deletes one identity (and its
//! edges) per request. `verify` verifies a round-robin preloaded
//! password. `get_scram_credential` reads a round-robin preloaded SCRAM
//! credential. `verify_totp` sends a wrong code for a round-robin preloaded
//! TOTP credential. `mix:name=w,...` weights several workloads; weights
//! must sum to 100.
//!
//! Preload requests are pipelined on blocking connections with at most
//! `PRELOAD_WINDOW` requests in flight each. Password and TOTP preloads use
//! the smaller `PASSWORD_PRELOAD_WINDOW` and retry `busy` replies.
//!
//! ## Crypto cost mode
//!
//! `--crypto-cost` connects to nothing and times Argon2id hash and verify,
//! SCRAM-SHA-256 derive and verify, and TOTP verification on the calling
//! thread. TOTP is timed over 1000 verifications per run and reported per
//! verification. The machine line keys are `<op>_ms_p50`, `<op>_ms_min`,
//! `<op>_ms_max` and `<op>_per_s` for Argon2 and SCRAM operations, and
//! `totp_verify_us_p50`, `totp_verify_us_min`, `totp_verify_us_max` and
//! `totp_verify_per_s` for TOTP.
//!
//! `--credential-crypto` connects to nothing and times
//! `credential_crypto.seal` and `open` with the real namespace, record key
//! and AAD at 28, 100, 160 and 4096 bytes, for a typical and the longest
//! identity id. Exact nanosecond p50 and p99 come from per-operation
//! `CLOCK_MONOTONIC` samples; a clock-pair calibration and batched mean
//! bound the timestamp cost, and jemalloc `thread.allocated` deltas report
//! record allocations.
//!
//! `--idle N` opens N extra connections spread over the bench threads.
//! They are monitored for EOF but never written to, and close with the
//! measured connections at the end of the run. Connection setup retries
//! are reported as `connect_retries`, and the slowest worker's idle-open
//! wall time as `idle_open_ms`.
//!
//! `--tls HOST:PORT` replaces `--socket` with a TCP TLS 1.3 client that
//! verifies the server certificate against `--tls-ca` and the host name,
//! presents `--tls-cert`/`--tls-key`, and never enables kTLS. Handshakes run
//! non-blocking on each worker's born port; handshake time and errors and
//! per-request bench CPU are reported beside the latency results.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const born = @import("born");
const protocol = @import("protocol");
const crypto = @import("crypto");
const credential_crypto = @import("credential_crypto");
const tls = @import("tls");
const build_options = @import("build_options");
const histogram_mod = @import("histogram.zig");

const Histogram = histogram_mod.Histogram;

// ============================================================================
// Configuration
// ============================================================================

pub const Op = enum {
    get,
    email,
    has_edge,
    has_path,
    create_delete,
    delete_edges,
    add_edge_new,
    set_password,
    verify,
    get_scram_credential,
    verify_totp,
};

/// Largest `--edges-per-entity`.
pub const EDGES_PER_ENTITY_MAX: u32 = 65536;

/// Preload requests in flight per connection. Replies are small frames, so
/// this many never fill a socket buffer and the blocking loop cannot
/// deadlock against server backpressure.
const PRELOAD_WINDOW: u64 = 128;

/// Password preload requests in flight; smaller than the graph window
/// because every reply waits for password hashing.
const PASSWORD_PRELOAD_WINDOW: u64 = 8;

/// Total busy replies retried before the password preload gives up.
const PRELOAD_BUSY_RETRIES_MAX: u64 = 4096;

/// Crypto-cost runs: default and largest accepted count.
const CRYPTO_RUNS_DEFAULT: u32 = 20;
const CRYPTO_RUNS_MAX: u32 = 1000;
/// TOTP verifications in one crypto-cost run.
const TOTP_VERIFICATIONS_PER_RUN: u32 = 1000;

/// Descriptors reserved for the bench itself, preload and library code.
const DESCRIPTOR_RESERVE: u64 = 64;
/// Reads used to drain unexpected idle-connection input for one event.
const IDLE_READS_PER_EVENT_MAX: u8 = 4;
/// Total connection attempts before a refused setup connect fails.
const CONNECT_RETRIES_MAX: u32 = 2000;
/// Pause between retryable connection attempts.
const CONNECT_RETRY_PAUSE_NS: u64 = std.time.ns_per_ms;

comptime {
    std.debug.assert(PASSWORD_PRELOAD_WINDOW <= PRELOAD_WINDOW);
}

pub const PreloadMode = enum { create, existing };

pub const MixEntry = struct { op: Op, weight: u16 };

pub const Workload = union(enum) {
    single: Op,
    mix: []MixEntry,

    pub fn usesVerify(self: Workload) bool {
        return switch (self) {
            .single => |op| op == .verify,
            .mix => |entries| for (entries) |e| {
                if (e.op == .verify and e.weight > 0) break true;
            } else false,
        };
    }

    pub fn usesPasswords(self: Workload) bool {
        return switch (self) {
            .single => |op| op == .verify or op == .get_scram_credential,
            .mix => |entries| for (entries) |e| {
                if ((e.op == .verify or e.op == .get_scram_credential) and
                    e.weight > 0) break true;
            } else false,
        };
    }

    pub fn usesVerifyTotp(self: Workload) bool {
        return switch (self) {
            .single => |op| op == .verify_totp,
            .mix => |entries| for (entries) |e| {
                if (e.op == .verify_totp and e.weight > 0) break true;
            } else false,
        };
    }

    pub fn usesCreateDelete(self: Workload) bool {
        return switch (self) {
            .single => |op| op == .create_delete,
            .mix => |entries| for (entries) |e| {
                if (e.op == .create_delete and e.weight > 0) break true;
            } else false,
        };
    }

    pub fn usesDeleteEdges(self: Workload) bool {
        return switch (self) {
            .single => |op| op == .delete_edges,
            .mix => |entries| for (entries) |e| {
                if (e.op == .delete_edges and e.weight > 0) break true;
            } else false,
        };
    }

    pub fn usesSetPassword(self: Workload) bool {
        return switch (self) {
            .single => |op| op == .set_password,
            .mix => |entries| for (entries) |e| {
                if (e.op == .set_password and e.weight > 0) break true;
            } else false,
        };
    }

    pub fn name(self: Workload) []const u8 {
        return switch (self) {
            .single => |op| @tagName(op),
            .mix => "mix",
        };
    }
};

pub const TlsTarget = struct {
    host: []const u8,
    port: u16,
};

pub const Config = struct {
    socket_path: []const u8 = "",
    tls_target: ?TlsTarget = null,
    tls_cert: []const u8 = "",
    tls_key: []const u8 = "",
    tls_ca: []const u8 = "",
    tls_addrs: []const std.net.Address = &.{},
    tls_client: ?*tls.ClientConfig = null,
    threads: u16 = 1,
    connections: u16 = 1,
    depth: u16 = 1,
    requests: u64 = 1000,
    /// When > 0, stop issuing new requests after this many milliseconds and
    /// run for the duration instead of a fixed request count.
    duration_ms: u64 = 0,
    /// Initial `read_key` for connections; offsets `add_edge_new` keys on
    /// repeated runs against one database.
    key_offset: u64 = 0,
    preload: u64 = 0,
    /// `existing`: the preload data is already in the database; only the
    /// key ranges are derived from `--preload`.
    preload_mode: PreloadMode = .create,
    /// Edges per preloaded entity for `delete_edges`.
    edges_per_entity: u32 = 0,
    /// Preloaded identities `0 .. passwords` that receive a password.
    /// Verify and get_scram_credential workloads default this to
    /// min(preload, 256); other workloads default it to zero. An explicit
    /// `--passwords` keeps its value.
    passwords: u64 = 0,
    /// Preloaded identities `0 .. totp` that receive a TOTP credential.
    /// verify_totp workloads default this to min(preload, 256); other
    /// workloads default it to zero. An explicit `--totp` keeps its value.
    totp: u64 = 0,
    workload: Workload = .{ .single = .get },
    /// Additional idle connections held open during the measured run.
    idle: u64 = 0,
    /// Time local crypto operations instead of connecting to a server.
    crypto_cost: bool = false,
    /// Time credential seal and open with the real record functions.
    credential_crypto: bool = false,
    crypto_runs: u32 = CRYPTO_RUNS_DEFAULT,
    argon2_memory_kib: u32 = 19456,
    argon2_iterations: u32 = 2,
    argon2_parallelism: u24 = 1,
    scram_iterations: u32 = crypto.DEFAULT_ITERATIONS,

    /// Preload group count: enough that membership is not a single list.
    pub fn groups(self: *const Config) u64 {
        return @max(1, self.preload / 64);
    }
};

/// Why the last parse failed; set by parseArgs and parseWorkload.
var diag_buf: [256]u8 = undefined;
var diag_len: usize = 0;

fn diag() []const u8 {
    return diag_buf[0..diag_len];
}

fn setDiag(comptime fmt: []const u8, args: anytype) void {
    const s = std.fmt.bufPrint(&diag_buf, fmt, args) catch {
        const too_long = "diagnostic too long";
        @memcpy(diag_buf[0..too_long.len], too_long);
        diag_len = too_long.len;
        return;
    };
    diag_len = s.len;
}

pub const ParseError = error{ Help, InvalidArgs, OutOfMemory };

pub fn opFromName(name: []const u8) ?Op {
    const map = .{
        .{ "get", Op.get },
        .{ "email", Op.email },
        .{ "has_edge", Op.has_edge },
        .{ "has_path", Op.has_path },
        .{ "create_delete", Op.create_delete },
        .{ "delete_edges", Op.delete_edges },
        .{ "add_edge_new", Op.add_edge_new },
        .{ "set_password", Op.set_password },
        .{ "verify", Op.verify },
        .{ "get_scram_credential", Op.get_scram_credential },
        .{ "verify_totp", Op.verify_totp },
    };
    inline for (map) |e| {
        if (std.mem.eql(u8, name, e[0])) return e[1];
    }
    return null;
}

/// Parse `get`, `verify`, or `mix:name=w,name=w,...`. Mix weights must
/// sum to 100.
pub fn parseWorkload(allocator: std.mem.Allocator, arg: []const u8) ParseError!Workload {
    if (opFromName(arg)) |op| return .{ .single = op };
    if (!std.mem.startsWith(u8, arg, "mix:")) {
        setDiag("unknown workload '{s}'", .{arg});
        return error.InvalidArgs;
    }
    var entries: std.ArrayList(MixEntry) = .empty;
    errdefer entries.deinit(allocator);
    var total: u32 = 0;
    var it = std.mem.splitScalar(u8, arg["mix:".len..], ',');
    while (it.next()) |part| {
        const eq = std.mem.indexOfScalar(u8, part, '=') orelse {
            setDiag("bad mix entry '{s}': want name=weight", .{part});
            return error.InvalidArgs;
        };
        const op = opFromName(part[0..eq]) orelse {
            setDiag("bad mix entry '{s}': unknown workload", .{part});
            return error.InvalidArgs;
        };
        const weight = std.fmt.parseInt(u16, part[eq + 1 ..], 10) catch {
            setDiag("bad mix entry '{s}': bad weight", .{part});
            return error.InvalidArgs;
        };
        total += weight;
        try entries.append(allocator, .{ .op = op, .weight = weight });
    }
    if (entries.items.len == 0) {
        setDiag("empty mix", .{});
        return error.InvalidArgs;
    }
    if (total != 100) {
        setDiag("mix weights sum to {d}, want 100", .{total});
        return error.InvalidArgs;
    }
    return .{ .mix = try entries.toOwnedSlice(allocator) };
}

fn parseIntArg(comptime T: type, flag: []const u8, value: []const u8) ParseError!T {
    return std.fmt.parseInt(T, value, 10) catch {
        setDiag("bad value '{s}' for {s}", .{ value, flag });
        return error.InvalidArgs;
    };
}

/// Parse `HOST:PORT` for `--tls`. IPv6 literals are bracketed; the host is
/// kept without brackets for certificate verification.
pub fn parseTlsTarget(text: []const u8) ?TlsTarget {
    if (text.len == 0) return null;
    if (text[0] == '[') {
        const close = std.mem.indexOfScalar(u8, text, ']') orelse return null;
        if (close == 1 or close + 1 >= text.len or text[close + 1] != ':') return null;
        const port = std.fmt.parseInt(u16, text[close + 2 ..], 10) catch return null;
        if (port == 0) return null;
        return .{ .host = text[1..close], .port = port };
    }
    const colon = std.mem.lastIndexOfScalar(u8, text, ':') orelse return null;
    const host = text[0..colon];
    if (host.len == 0) return null;
    // An unbracketed IPv6 literal is ambiguous; require brackets.
    if (std.mem.indexOfScalar(u8, host, ':') != null) return null;
    const port = std.fmt.parseInt(u16, text[colon + 1 ..], 10) catch return null;
    if (port == 0) return null;
    return .{ .host = host, .port = port };
}

/// Parse argv (without argv[0]). `--socket` or `--tls` is required.
pub fn parseArgs(allocator: std.mem.Allocator, args: []const []const u8) ParseError!Config {
    var cfg = Config{};
    var passwords_seen = false;
    var totp_seen = false;
    var i: usize = 0;
    while (i < args.len) {
        const flag = args[i];
        if (std.mem.eql(u8, flag, "--help")) return error.Help;
        if (std.mem.eql(u8, flag, "--crypto-cost")) {
            cfg.crypto_cost = true;
            i += 1;
            continue;
        }
        if (std.mem.eql(u8, flag, "--credential-crypto")) {
            cfg.credential_crypto = true;
            i += 1;
            continue;
        }
        if (!std.mem.startsWith(u8, flag, "--") or i + 1 >= args.len) {
            setDiag("expected a flag with a value, got '{s}'", .{flag});
            return error.InvalidArgs;
        }
        const value = args[i + 1];
        i += 2;
        if (std.mem.eql(u8, flag, "--socket")) {
            cfg.socket_path = value;
        } else if (std.mem.eql(u8, flag, "--tls")) {
            cfg.tls_target = parseTlsTarget(value) orelse {
                setDiag("bad value '{s}' for --tls: want HOST:PORT", .{value});
                return error.InvalidArgs;
            };
        } else if (std.mem.eql(u8, flag, "--tls-cert")) {
            cfg.tls_cert = value;
        } else if (std.mem.eql(u8, flag, "--tls-key")) {
            cfg.tls_key = value;
        } else if (std.mem.eql(u8, flag, "--tls-ca")) {
            cfg.tls_ca = value;
        } else if (std.mem.eql(u8, flag, "--threads")) {
            cfg.threads = try parseIntArg(u16, flag, value);
        } else if (std.mem.eql(u8, flag, "--connections")) {
            cfg.connections = try parseIntArg(u16, flag, value);
        } else if (std.mem.eql(u8, flag, "--depth")) {
            cfg.depth = try parseIntArg(u16, flag, value);
        } else if (std.mem.eql(u8, flag, "--requests")) {
            cfg.requests = try parseIntArg(u64, flag, value);
        } else if (std.mem.eql(u8, flag, "--duration-ms")) {
            cfg.duration_ms = try parseIntArg(u64, flag, value);
        } else if (std.mem.eql(u8, flag, "--key-offset")) {
            cfg.key_offset = try parseIntArg(u64, flag, value);
        } else if (std.mem.eql(u8, flag, "--preload")) {
            cfg.preload = try parseIntArg(u64, flag, value);
        } else if (std.mem.eql(u8, flag, "--preload-mode")) {
            cfg.preload_mode = std.meta.stringToEnum(PreloadMode, value) orelse {
                setDiag("bad value '{s}' for {s}: want create or existing", .{ value, flag });
                return error.InvalidArgs;
            };
        } else if (std.mem.eql(u8, flag, "--edges-per-entity")) {
            cfg.edges_per_entity = try parseIntArg(u32, flag, value);
        } else if (std.mem.eql(u8, flag, "--passwords")) {
            cfg.passwords = try parseIntArg(u64, flag, value);
            passwords_seen = true;
        } else if (std.mem.eql(u8, flag, "--totp")) {
            cfg.totp = try parseIntArg(u64, flag, value);
            totp_seen = true;
        } else if (std.mem.eql(u8, flag, "--idle")) {
            cfg.idle = try parseIntArg(u64, flag, value);
        } else if (std.mem.eql(u8, flag, "--runs")) {
            cfg.crypto_runs = try parseIntArg(u32, flag, value);
        } else if (std.mem.eql(u8, flag, "--argon2-memory-kib")) {
            cfg.argon2_memory_kib = try parseIntArg(u32, flag, value);
        } else if (std.mem.eql(u8, flag, "--argon2-iterations")) {
            cfg.argon2_iterations = try parseIntArg(u32, flag, value);
        } else if (std.mem.eql(u8, flag, "--argon2-parallelism")) {
            cfg.argon2_parallelism = try parseIntArg(u24, flag, value);
        } else if (std.mem.eql(u8, flag, "--scram-iterations")) {
            cfg.scram_iterations = try parseIntArg(u32, flag, value);
        } else if (std.mem.eql(u8, flag, "--workload")) {
            cfg.workload = try parseWorkload(allocator, value);
        } else {
            setDiag("unknown flag '{s}'", .{flag});
            return error.InvalidArgs;
        }
    }
    if (cfg.crypto_cost and cfg.credential_crypto) {
        setDiag("--crypto-cost and --credential-crypto are mutually exclusive", .{});
        return error.InvalidArgs;
    }
    if (!cfg.crypto_cost and !cfg.credential_crypto and
        cfg.socket_path.len == 0 and cfg.tls_target == null)
    {
        setDiag("--socket or --tls is required", .{});
        return error.InvalidArgs;
    }
    if (cfg.socket_path.len > 0 and cfg.tls_target != null) {
        setDiag("--socket and --tls are mutually exclusive", .{});
        return error.InvalidArgs;
    }
    if (cfg.socket_path.len > 103) {
        setDiag("socket path longer than sun_path", .{});
        return error.InvalidArgs;
    }
    if (cfg.tls_target != null) {
        if (cfg.tls_cert.len == 0) {
            setDiag("--tls-cert is required with --tls", .{});
            return error.InvalidArgs;
        }
        if (cfg.tls_key.len == 0) {
            setDiag("--tls-key is required with --tls", .{});
            return error.InvalidArgs;
        }
        if (cfg.tls_ca.len == 0) {
            setDiag("--tls-ca is required with --tls", .{});
            return error.InvalidArgs;
        }
    } else if (cfg.tls_cert.len > 0 or cfg.tls_key.len > 0 or cfg.tls_ca.len > 0) {
        setDiag("--tls-cert, --tls-key and --tls-ca require --tls", .{});
        return error.InvalidArgs;
    }
    if (cfg.threads == 0 or cfg.connections == 0 or cfg.depth == 0) {
        setDiag("--threads, --connections and --depth must be at least 1", .{});
        return error.InvalidArgs;
    }
    if (cfg.crypto_runs == 0 or cfg.crypto_runs > CRYPTO_RUNS_MAX) {
        setDiag("--runs must be in 1..{d}", .{CRYPTO_RUNS_MAX});
        return error.InvalidArgs;
    }
    const argon2_params: crypto.Argon2Params = .{
        .memory_kib = cfg.argon2_memory_kib,
        .iterations = cfg.argon2_iterations,
        .parallelism = cfg.argon2_parallelism,
    };
    crypto.checkArgon2Params(&argon2_params) catch {
        setDiag("argon2 parameters are outside the accepted bounds", .{});
        return error.InvalidArgs;
    };
    if (cfg.scram_iterations == 0 or cfg.scram_iterations > crypto.SCRAM_ITERATIONS_MAX) {
        setDiag("--scram-iterations must be in 1..{d}", .{crypto.SCRAM_ITERATIONS_MAX});
        return error.InvalidArgs;
    }
    if (cfg.edges_per_entity > EDGES_PER_ENTITY_MAX) {
        setDiag("--edges-per-entity must be at most {d}", .{EDGES_PER_ENTITY_MAX});
        return error.InvalidArgs;
    }
    if (passwords_seen) {
        if (cfg.preload == 0) {
            setDiag("--passwords requires --preload of at least 1", .{});
            return error.InvalidArgs;
        }
        if (cfg.passwords == 0 or cfg.passwords > cfg.preload) {
            setDiag("--passwords must be in 1..preload", .{});
            return error.InvalidArgs;
        }
    } else {
        cfg.passwords = if (cfg.workload.usesPasswords()) @min(cfg.preload, 256) else 0;
    }
    if (cfg.workload.usesPasswords() and cfg.passwords == 0) {
        setDiag("workload {s} requires --preload of at least 1", .{cfg.workload.name()});
        return error.InvalidArgs;
    }
    if (totp_seen) {
        if (cfg.preload == 0) {
            setDiag("--totp requires --preload of at least 1", .{});
            return error.InvalidArgs;
        }
        if (cfg.totp == 0 or cfg.totp > cfg.preload) {
            setDiag("--totp must be in 1..preload", .{});
            return error.InvalidArgs;
        }
    } else {
        cfg.totp = if (cfg.workload.usesVerifyTotp()) @min(cfg.preload, 256) else 0;
    }
    if (cfg.workload.usesVerifyTotp() and cfg.totp == 0) {
        setDiag("workload {s} requires --preload of at least 1", .{cfg.workload.name()});
        return error.InvalidArgs;
    }
    if (cfg.workload.usesDeleteEdges() and std.meta.activeTag(cfg.workload) != .single) {
        setDiag("delete_edges cannot be part of a mix", .{});
        return error.InvalidArgs;
    }
    if (cfg.workload.usesSetPassword() and cfg.preload == 0) {
        setDiag("workload {s} requires --preload of at least 1", .{cfg.workload.name()});
        return error.InvalidArgs;
    }
    return cfg;
}

const usage_text =
    \\usage: identityd-bench --socket PATH [options]
    \\       identityd-bench --tls HOST:PORT --tls-cert PATH --tls-key PATH
    \\                      --tls-ca PATH [options]
    \\       identityd-bench --crypto-cost [crypto options]
    \\  --socket PATH      server Unix socket (or --tls, unless --crypto-cost)
    \\  --tls HOST:PORT    TCP TLS 1.3 server address (mutually exclusive with
    \\                     --socket)
    \\  --tls-cert PATH    client certificate chain (required with --tls)
    \\  --tls-key PATH     client private key (required with --tls)
    \\  --tls-ca PATH      CA bundle for server verification (required with --tls)
    \\  --threads N        worker threads, one born EvPort each (1)
    \\  --connections N    connections per thread (1)
    \\  --depth N          requests in flight per connection (1)
    \\  --requests N       total measured requests (1000)
    \\  --duration-ms N    stop issuing after N ms instead of request count (0)
    \\  --key-offset N     initial per-connection key offset (0)
    \\  --preload N        identities, groups and edges to create first (0)
    \\  --preload-mode M   create (default) or existing: data already loaded
    \\  --edges-per-entity N
    \\                     delete_edges: edges of each preloaded identity (0)
    \\  --passwords N      preloaded identities with a password
    \\                     (verify, get_scram_credential: min(preload,256);
    \\                     other workloads: 0)
    \\  --totp N           preloaded identities with a TOTP credential
    \\                     (verify_totp: min(preload,256); other workloads: 0)
    \\  --idle N           extra idle connections held during the run (0)
    \\  --workload W       get|email|has_edge|has_path|create_delete|
    \\                     delete_edges|add_edge_new|set_password|verify|
    \\                     get_scram_credential|verify_totp or
    \\                     mix:name=w,name=w (weights sum to 100)
    \\  --crypto-cost      time local crypto operations; do not connect
    \\  --credential-crypto
    \\                     time credential seal and open; do not connect
    \\  --runs N           crypto-cost runs per operation (20, 1..1000)
    \\  --argon2-memory-kib N
    \\                     Argon2id memory cost (19456)
    \\  --argon2-iterations N
    \\                     Argon2id iterations (2)
    \\  --argon2-parallelism N
    \\                     Argon2id lanes (1)
    \\  --scram-iterations N
    \\                     SCRAM PBKDF2 iterations (4096)
    \\
;

// ============================================================================
// Keys and payloads (deterministic, shared by preload and workers)
// ============================================================================

const EDGE_TYPE = "member_of";
const ROOT_GROUP = "svc:bench-root";

/// Size of every id and password buffer the builders fill. The buffer
/// type carries the size contract behind their `catch unreachable`.
const BENCH_KEY_BUF_LEN = 64;

fn preId(buf: *[BENCH_KEY_BUF_LEN]u8, k: u64) []const u8 {
    return std.fmt.bufPrint(buf, "svc:bench-pre-{d:0>8}", .{k}) catch unreachable;
}

fn preEmail(buf: *[BENCH_KEY_BUF_LEN]u8, k: u64) []const u8 {
    return std.fmt.bufPrint(buf, "pre{d:0>8}@bench.invalid", .{k}) catch unreachable;
}

fn groupId(buf: *[BENCH_KEY_BUF_LEN]u8, g: u64) []const u8 {
    return std.fmt.bufPrint(buf, "svc:bench-grp-{d:0>6}", .{g}) catch unreachable;
}

fn cdId(buf: *[BENCH_KEY_BUF_LEN]u8, worker: usize, conn: usize, k: u64) []const u8 {
    return std.fmt.bufPrint(
        buf,
        "svc:bench-cd-{d}-{d}-{d:0>10}",
        .{ worker, conn, k },
    ) catch unreachable;
}

/// Identity deleted by the k-th `delete_edges` request.
fn deId(buf: *[BENCH_KEY_BUF_LEN]u8, k: u64) []const u8 {
    return std.fmt.bufPrint(buf, "svc:bench-de-{d:0>10}", .{k}) catch unreachable;
}

/// Target of the j-th edge of every `delete_edges` identity.
fn targetId(buf: *[BENCH_KEY_BUF_LEN]u8, j: u64) []const u8 {
    return std.fmt.bufPrint(buf, "svc:bench-tgt-{d:0>6}", .{j}) catch unreachable;
}

fn edgeFromId(buf: *[BENCH_KEY_BUF_LEN]u8, worker: usize, conn: usize, k: u64) []const u8 {
    return std.fmt.bufPrint(
        buf,
        "e:bench-from-{d}-{d}-{d}",
        .{ worker, conn, k },
    ) catch unreachable;
}

fn edgeToId(buf: *[BENCH_KEY_BUF_LEN]u8, worker: usize, conn: usize, k: u64) []const u8 {
    return std.fmt.bufPrint(
        buf,
        "e:bench-to-{d}-{d}-{d}",
        .{ worker, conn, k },
    ) catch unreachable;
}

/// Password of preloaded identity `k`.
fn benchPassword(buf: *[BENCH_KEY_BUF_LEN]u8, k: u64) []const u8 {
    return std.fmt.bufPrint(buf, "bench-password-{d}", .{k}) catch unreachable;
}

fn encodePasswordPayload(out: []u8, id: []const u8, password: []const u8) ![]const u8 {
    var fba = std.heap.FixedBufferAllocator.init(out);
    var enc = protocol.FieldEncoder.init(fba.allocator());
    try enc.writeStr(id);
    try enc.writeStr(password);
    return enc.buf.items;
}

comptime {
    // Every id and password builder above fits BENCH_KEY_BUF_LEN for any
    // u64 input (20 decimal digits at most).
    std.debug.assert("svc:bench-pre-".len + 20 <= BENCH_KEY_BUF_LEN);
    std.debug.assert("pre".len + 20 + "@bench.invalid".len <= BENCH_KEY_BUF_LEN);
    std.debug.assert("svc:bench-grp-".len + 20 <= BENCH_KEY_BUF_LEN);
    std.debug.assert("svc:bench-cd-65535-65535-".len + 20 <= BENCH_KEY_BUF_LEN);
    std.debug.assert("svc:bench-de-".len + 20 <= BENCH_KEY_BUF_LEN);
    std.debug.assert("svc:bench-tgt-".len + 20 <= BENCH_KEY_BUF_LEN);
    std.debug.assert("e:bench-from-65535-65535-".len + 20 <= BENCH_KEY_BUF_LEN);
    std.debug.assert("e:bench-to-65535-65535-".len + 20 <= BENCH_KEY_BUF_LEN);
    std.debug.assert("bench-password-".len + 20 <= BENCH_KEY_BUF_LEN);
}

/// Encode a request payload for `op` into `out`. `aux` is the
/// create_delete phase (0 create, 1 delete); `key` is the record key.
/// Returns the payload slice inside `out`.
fn encodePayload(
    out: []u8,
    op: Op,
    cfg: *const Config,
    worker: usize,
    conn: usize,
    key: u64,
    phase: u8,
) ![]const u8 {
    var fba = std.heap.FixedBufferAllocator.init(out);
    var enc = protocol.FieldEncoder.init(fba.allocator());
    var kb: [BENCH_KEY_BUF_LEN]u8 = undefined;
    var gb: [BENCH_KEY_BUF_LEN]u8 = undefined;
    switch (op) {
        .get => try enc.writeStr(preId(&kb, key)),
        .email => try enc.writeStr(preEmail(&kb, key)),
        .has_edge => {
            try enc.writeStr(preId(&kb, key));
            try enc.writeStr(EDGE_TYPE);
            try enc.writeStr(groupId(&gb, key % cfg.groups()));
        },
        .has_path => {
            try enc.writeStr(preId(&kb, key));
            try enc.writeStr(ROOT_GROUP);
            try enc.writeStr(EDGE_TYPE);
            try enc.writeU8(4);
        },
        .create_delete => {
            const id = cdId(&kb, worker, conn, key);
            if (phase == 0) {
                try enc.writeStr(id);
                try enc.writeStr("Bench CD");
                try enc.writeOptionalStr(null);
                try enc.writeU8(1); // service_account: caller-chosen id
                try enc.writeU8(0); // status active
                try enc.writeU64(0);
                try enc.writeU64(0);
            } else {
                try enc.writeStr(id);
            }
        },
        .delete_edges => try enc.writeStr(deId(&kb, key)),
        .add_edge_new => {
            try enc.writeStr(edgeFromId(&kb, worker, conn, key));
            try enc.writeStr("bench_rel");
            try enc.writeStr(edgeToId(&gb, worker, conn, key));
            try enc.writeStr("");
        },
        .set_password => {
            var pb: [BENCH_KEY_BUF_LEN]u8 = undefined;
            const password = benchPassword(&pb, key);
            defer std.crypto.secureZero(u8, pb[0..password.len]);
            try enc.writeStr(preId(&kb, key));
            try enc.writeStr(password);
        },
        .verify => {
            var pb: [BENCH_KEY_BUF_LEN]u8 = undefined;
            const password = benchPassword(&pb, key);
            defer std.crypto.secureZero(u8, pb[0..password.len]);
            try enc.writeStr(preId(&kb, key));
            try enc.writeStr(password);
        },
        .get_scram_credential => try enc.writeStr(preId(&kb, key)),
        .verify_totp => {
            try enc.writeStr(preId(&kb, key));
            try enc.writeStr("000000");
        },
    }
    return enc.buf.items;
}

/// Request tag a workload op sends for `phase`.
fn requestTag(op: Op, phase: u8) protocol.Tag {
    return switch (op) {
        .get => .get_identity,
        .email => .lookup_by_email,
        .has_edge => .has_edge,
        .has_path => .has_path,
        .create_delete => if (phase == 0) .create_identity else .delete_identity,
        .delete_edges => .delete_identity,
        .add_edge_new => .add_edge,
        .set_password => .set_password,
        .verify => .verify_password,
        .get_scram_credential => .get_scram_credential,
        .verify_totp => .verify_totp,
    };
}

// ============================================================================
// Worker
// ============================================================================

/// Error counters: one bucket per protocol.ErrorCode field, then
/// unknown_code for wire values outside the enum, io, mismatch, and a
/// false verify_password reply.
const ERR_FIELDS = @typeInfo(protocol.ErrorCode).@"enum".fields;
const ERR_CODE_COUNT = ERR_FIELDS.len;
const ERR_UNKNOWN = ERR_CODE_COUNT;
const ERR_IO = ERR_CODE_COUNT + 1;
const ERR_MISMATCH = ERR_CODE_COUNT + 2;
const ERR_VERIFY_FALSE = ERR_CODE_COUNT + 3;
const ERR_KINDS = ERR_CODE_COUNT + 4;

/// Bucket index for a wire error code, or ERR_UNKNOWN when the value
/// is not a protocol.ErrorCode.
fn errCodeIndex(code: u8) usize {
    const e = std.meta.intToEnum(protocol.ErrorCode, code) catch {
        return ERR_UNKNOWN;
    };
    inline for (ERR_FIELDS, 0..) |f, idx| {
        if (@intFromEnum(e) == f.value) return idx;
    }
    unreachable;
}

fn errorName(i: usize) []const u8 {
    return switch (i) {
        ERR_UNKNOWN => "unknown_code",
        ERR_IO => "io",
        ERR_MISMATCH => "mismatch",
        ERR_VERIFY_FALSE => "verify_false",
        else => {
            inline for (ERR_FIELDS, 0..) |f, idx| {
                if (i == idx) return f.name;
            }
            unreachable;
        },
    };
}

/// Monotonic time in nanoseconds. std.time.Timer picks MONOTONIC_FAST on
/// FreeBSD, whose tick granularity is too coarse for latency; MONOTONIC
/// is the precise clock.
fn monotonicNs() !u64 {
    const ts = try posix.clock_gettime(posix.CLOCK.MONOTONIC);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

/// CPU time consumed by the calling thread, for the measured-phase CPU cost.
fn threadCpuNs() !u64 {
    const ts = try posix.clock_gettime(posix.CLOCK.THREAD_CPUTIME_ID);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

fn resolveTlsAddresses(
    allocator: std.mem.Allocator,
    target: TlsTarget,
) ![]std.net.Address {
    if (std.net.Address.parseIp(target.host, target.port)) |addr| {
        const one = try allocator.alloc(std.net.Address, 1);
        one[0] = addr;
        return one;
    } else |_| {}
    const list = try std.net.getAddressList(allocator, target.host, target.port);
    defer list.deinit();
    if (list.addrs.len == 0) return error.AddressNotAvailable;
    const addrs = try allocator.alloc(std.net.Address, list.addrs.len);
    @memcpy(addrs, list.addrs);
    return addrs;
}

/// Descriptors needed by the measured connections, idle connections and reserve.
fn descriptorRequirement(threads: u16, connections: u16, idle: u64) u64 {
    const measured = @as(u64, threads) * @as(u64, connections);
    return measured +| idle +| DESCRIPTOR_RESERVE;
}

fn descriptorsFit(limit: u64, threads: u16, connections: u16, idle: u64) bool {
    return descriptorRequirement(threads, connections, idle) <= limit;
}

fn rlimitDescriptors(value: std.c.rlim_t) u64 {
    if (value == std.c.RLIM.INFINITY) return std.math.maxInt(u64);
    const wide: i128 = @intCast(value);
    if (wide < 0) return std.math.maxInt(u64);
    return @intCast(wide);
}

/// Raise RLIMIT_NOFILE's soft limit to its hard limit and return the
/// resulting soft limit. An infinite limit counts as u64's maximum.
fn raiseDescriptorLimit() u64 {
    const initial = posix.getrlimit(.NOFILE) catch |err| {
        std.debug.print("reading RLIMIT_NOFILE failed: {s}\n", .{@errorName(err)});
        return 0;
    };
    var cur = initial.cur;
    if (initial.cur < initial.max) {
        if (posix.setrlimit(.NOFILE, .{ .cur = initial.max, .max = initial.max })) |_| {
            cur = initial.max;
        } else |err| {
            std.debug.print(
                "raising RLIMIT_NOFILE to {d} failed: {s}; keeping {d}\n",
                .{ initial.max, @errorName(err), initial.cur },
            );
        }
    }
    return rlimitDescriptors(cur);
}

// ============================================================================
// Crypto cost mode
// ============================================================================

const CryptoCostSamples = struct {
    runs: usize,
    argon2_hash: [CRYPTO_RUNS_MAX]u64 = undefined,
    argon2_verify: [CRYPTO_RUNS_MAX]u64 = undefined,
    scram_derive: [CRYPTO_RUNS_MAX]u64 = undefined,
    scram_verify: [CRYPTO_RUNS_MAX]u64 = undefined,
    totp_verify: [CRYPTO_RUNS_MAX]u64 = undefined,
};

const SampleStats = struct {
    median_ns: u64,
    min_ns: u64,
    max_ns: u64,
    per_s: f64,
};

const CryptoCostStats = struct {
    argon2_hash: SampleStats,
    argon2_verify: SampleStats,
    scram_derive: SampleStats,
    scram_verify: SampleStats,
    totp_verify: SampleStats,
};

fn lessThanU64(_: void, lhs: u64, rhs: u64) bool {
    return lhs < rhs;
}

/// Median, extremes and operations per core-second of one sample set.
fn summarizeSamples(samples: []const u64) SampleStats {
    std.debug.assert(samples.len > 0);
    std.debug.assert(samples.len <= CRYPTO_RUNS_MAX);
    var copy: [CRYPTO_RUNS_MAX]u64 = undefined;
    @memcpy(copy[0..samples.len], samples);
    std.sort.insertion(u64, copy[0..samples.len], {}, lessThanU64);
    const sorted = copy[0..samples.len];
    const mid = samples.len / 2;
    const median = if (samples.len % 2 == 1)
        sorted[mid]
    else
        sorted[mid - 1] / 2 + sorted[mid] / 2 +
            (sorted[mid - 1] % 2 + sorted[mid] % 2) / 2;
    return .{
        .median_ns = median,
        .min_ns = sorted[0],
        .max_ns = sorted[samples.len - 1],
        .per_s = if (median == 0) 0 else 1e9 / @as(f64, @floatFromInt(median)),
    };
}

fn summarizeCryptoCost(samples: *const CryptoCostSamples) CryptoCostStats {
    const runs = samples.runs;
    return .{
        .argon2_hash = summarizeSamples(samples.argon2_hash[0..runs]),
        .argon2_verify = summarizeSamples(samples.argon2_verify[0..runs]),
        .scram_derive = summarizeSamples(samples.scram_derive[0..runs]),
        .scram_verify = summarizeSamples(samples.scram_verify[0..runs]),
        .totp_verify = summarizeSamples(samples.totp_verify[0..runs]),
    };
}

fn measureArgon2Cost(samples: *CryptoCostSamples, cfg: *const Config) !void {
    const password = "bench-crypto-cost-password";
    const params: crypto.Argon2Params = .{
        .memory_kib = cfg.argon2_memory_kib,
        .iterations = cfg.argon2_iterations,
        .parallelism = cfg.argon2_parallelism,
    };
    var phc_buf: [crypto.ARGON2_PHC_MAX_LEN]u8 = undefined;
    for (0..samples.runs) |run| {
        const start = try monotonicNs();
        const phc = try crypto.argon2Hash(std.heap.page_allocator, password, params, &phc_buf);
        const middle = try monotonicNs();
        const verified = try crypto.argon2Verify(std.heap.page_allocator, phc, password);
        const end = try monotonicNs();
        if (!verified) return error.VerificationFailed;
        samples.argon2_hash[run] = middle - start;
        samples.argon2_verify[run] = end - middle;
    }
    std.crypto.secureZero(u8, &phc_buf);
}

fn measureScramCost(samples: *CryptoCostSamples, cfg: *const Config) !void {
    const password = "bench-crypto-cost-password";
    var salt: [crypto.SALT_LEN]u8 = undefined;
    for (&salt, 0..) |*byte, i| byte.* = @intCast(i);
    for (0..samples.runs) |run| {
        var credential: crypto.ScramCredential = undefined;
        const start = try monotonicNs();
        credential = try crypto.generateCredentialWithSalt(password, &salt, cfg.scram_iterations);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&credential));
        const middle = try monotonicNs();
        const verified = try crypto.verifyPassword(password, &credential);
        const end = try monotonicNs();
        if (!verified) return error.VerificationFailed;
        samples.scram_derive[run] = middle - start;
        samples.scram_verify[run] = end - middle;
    }
    std.crypto.secureZero(u8, &salt);
}

fn measureTotpCost(samples: *CryptoCostSamples) !void {
    var secret: [crypto.TOTP_SECRET_LEN]u8 = undefined;
    for (&secret, 0..) |*byte, i| byte.* = @intCast(0x40 + i);
    defer std.crypto.secureZero(u8, &secret);
    const time: u64 = 1_717_000_000 - 1_717_000_000 % crypto.TOTP_PERIOD;
    const code = crypto.totpGenerate(&secret, time);
    for (0..samples.runs) |run| {
        const start = try monotonicNs();
        for (0..TOTP_VERIFICATIONS_PER_RUN) |verification| {
            const offset: u64 = @as(u64, @intCast(verification)) % crypto.TOTP_PERIOD;
            const verified = crypto.totpVerify(&secret, code, time + offset);
            std.mem.doNotOptimizeAway(verified);
            if (!verified) return error.VerificationFailed;
        }
        const end = try monotonicNs();
        samples.totp_verify[run] = (end - start) / TOTP_VERIFICATIONS_PER_RUN;
    }
}

fn measureCryptoCost(cfg: *const Config) !CryptoCostSamples {
    var samples: CryptoCostSamples = .{ .runs = cfg.crypto_runs };
    try measureArgon2Cost(&samples, cfg);
    try measureScramCost(&samples, cfg);
    try measureTotpCost(&samples);
    return samples;
}

fn writeCostHumanLine(
    out: *std.Io.Writer,
    name: []const u8,
    stats: *const SampleStats,
) !void {
    try out.print("{s:<17} {d:>9.3} {d:>9.3} {d:>9.3} {d:>11.0}\n", .{
        name,
        @as(f64, @floatFromInt(stats.median_ns)) / 1e6,
        @as(f64, @floatFromInt(stats.min_ns)) / 1e6,
        @as(f64, @floatFromInt(stats.max_ns)) / 1e6,
        stats.per_s,
    });
}

fn writeCostMachineOp(
    out: *std.Io.Writer,
    name: []const u8,
    stats: *const SampleStats,
    unit: []const u8,
    scale: f64,
) !void {
    try out.print(
        " {s}_{s}_p50={d:.3} {s}_{s}_min={d:.3} {s}_{s}_max={d:.3} {s}_per_s={d:.0}",
        .{
            name, unit,        @as(f64, @floatFromInt(stats.median_ns)) / scale,
            name, unit,        @as(f64, @floatFromInt(stats.min_ns)) / scale,
            name, unit,        @as(f64, @floatFromInt(stats.max_ns)) / scale,
            name, stats.per_s,
        },
    );
}

fn writeCryptoCostReport(
    out: *std.Io.Writer,
    runs: u32,
    stats: *const CryptoCostStats,
) !void {
    try out.print("\ncrypto cost: {d} runs per operation\n", .{runs});
    try out.print("operation          median ms    min ms    max ms  ops/core-s\n", .{});
    try writeCostHumanLine(out, "argon2_hash", &stats.argon2_hash);
    try writeCostHumanLine(out, "argon2_verify", &stats.argon2_verify);
    try writeCostHumanLine(out, "scram_derive", &stats.scram_derive);
    try writeCostHumanLine(out, "scram_verify", &stats.scram_verify);
    try writeCostHumanLine(out, "totp_verify", &stats.totp_verify);
    try out.print("crypto_cost runs={d}", .{runs});
    try writeCostMachineOp(out, "argon2_hash", &stats.argon2_hash, "ms", 1e6);
    try writeCostMachineOp(out, "argon2_verify", &stats.argon2_verify, "ms", 1e6);
    try writeCostMachineOp(out, "scram_derive", &stats.scram_derive, "ms", 1e6);
    try writeCostMachineOp(out, "scram_verify", &stats.scram_verify, "ms", 1e6);
    try writeCostMachineOp(out, "totp_verify", &stats.totp_verify, "us", 1e3);
    try out.print("\n", .{});
}

// ============================================================================
// Credential seal and open benchmark
// ============================================================================

/// Samples per case for 28, 100 and 160-byte records, and for 4096 bytes.
const CREDENTIAL_CRYPTO_SMALL_SAMPLES: usize = 100_000;
const CREDENTIAL_CRYPTO_LARGE_SAMPLES: usize = 20_000;
const CREDENTIAL_CRYPTO_LARGE_SIZE: usize = 4096;
const CREDENTIAL_CRYPTO_ID_TYPICAL = "user:7bnh5amr6volbnbw5u34yjujwm";

const CREDENTIAL_CRYPTO_TYPE_PASSWORD: u8 = 0x01;
const CREDENTIAL_CRYPTO_TYPE_TOTP: u8 = 0x02;
const CREDENTIAL_CRYPTO_TYPE_WEBAUTHN: u8 = 0x03;
const CREDENTIAL_CRYPTO_TYPE_ARGON2ID: u8 = 0x04;

comptime {
    std.debug.assert(CREDENTIAL_CRYPTO_ID_TYPICAL.len == 31);
    std.debug.assert(CREDENTIAL_CRYPTO_ID_TYPICAL.len <= credential_crypto.IDENTITY_ID_MAX);
}

pub const CredentialCryptoIdKind = enum { typical, longest };

const CredentialCryptoCase = struct {
    size: usize,
    type_byte: u8,
};

const credential_crypto_cases = [_]CredentialCryptoCase{
    .{ .size = 28, .type_byte = CREDENTIAL_CRYPTO_TYPE_TOTP },
    .{ .size = 100, .type_byte = CREDENTIAL_CRYPTO_TYPE_PASSWORD },
    .{ .size = 160, .type_byte = CREDENTIAL_CRYPTO_TYPE_ARGON2ID },
    .{ .size = 4096, .type_byte = CREDENTIAL_CRYPTO_TYPE_WEBAUTHN },
};

pub const CredentialCryptoCaseStats = struct {
    id_kind: CredentialCryptoIdKind,
    size: usize,
    samples: usize,
    seal_p50_ns: u64,
    seal_p99_ns: u64,
    seal_open_p50_ns: u64,
    seal_open_p99_ns: u64,
    open_p50_ns: u64,
    open_p99_ns: u64,
    batch_mean_ns: u64,
    alloc_delta_bytes: ?i64,
};

pub const CredentialCryptoStats = struct {
    cases: [credential_crypto_cases.len * 2]CredentialCryptoCaseStats,
    clock_pair_p50_ns: u64,
    clock_pair_p99_ns: u64,
    clock_pair_max_ns: u64,
    alloc_probe_delta_bytes: ?i64,
};

fn credentialId(kind: CredentialCryptoIdKind, buf: *[credential_crypto.IDENTITY_ID_MAX]u8) []const u8 {
    switch (kind) {
        .typical => {
            @memcpy(
                buf[0..CREDENTIAL_CRYPTO_ID_TYPICAL.len],
                CREDENTIAL_CRYPTO_ID_TYPICAL,
            );
            return buf[0..CREDENTIAL_CRYPTO_ID_TYPICAL.len];
        },
        .longest => {
            @memcpy(
                buf[0..CREDENTIAL_CRYPTO_ID_TYPICAL.len],
                CREDENTIAL_CRYPTO_ID_TYPICAL,
            );
            @memset(buf[CREDENTIAL_CRYPTO_ID_TYPICAL.len..], 'x');
            return buf[0..credential_crypto.IDENTITY_ID_MAX];
        },
    }
}

fn credentialKey(
    buf: *[credential_crypto.CREDENTIAL_KEY_MAX]u8,
    id: []const u8,
    type_byte: u8,
) []const u8 {
    std.debug.assert(id.len + 2 <= buf.len);
    @memcpy(buf[0..id.len], id);
    buf[id.len] = 0;
    buf[id.len + 1] = type_byte;
    return buf[0 .. id.len + 2];
}

/// Read the thread's jemalloc allocated-byte counter, or null when the
/// platform does not expose mallctl.
fn threadAllocatedBytes() ?u64 {
    if (comptime builtin.os.tag != .freebsd) return null;
    const c = struct {
        extern "c" fn mallctl(
            name: [*:0]const u8,
            oldp: ?*anyopaque,
            oldlenp: *usize,
            newp: ?*anyopaque,
            newlen: usize,
        ) c_int;
    };
    var value: u64 = 0;
    var len: usize = @sizeOf(u64);
    if (c.mallctl("thread.allocated", &value, &len, null, 0) != 0) return null;
    return value;
}

fn percentileIndex(n: usize, pct: usize) usize {
    std.debug.assert(n > 0 and pct <= 100);
    const rank = (n * pct + 99) / 100;
    return @min(n - 1, rank -| 1);
}

fn percentileNs(sorted: []const u64, pct: usize) u64 {
    return sorted[percentileIndex(sorted.len, pct)];
}

const ClockPairStats = struct {
    p50_ns: u64,
    p99_ns: u64,
    max_ns: u64,
};

fn measureClockPair(allocator: std.mem.Allocator, samples_n: usize) !ClockPairStats {
    std.debug.assert(samples_n > 0);
    const samples = try allocator.alloc(u64, samples_n);
    defer allocator.free(samples);
    for (samples) |*sample| {
        const first = try monotonicNs();
        const second = try monotonicNs();
        sample.* = second - first;
    }
    std.mem.sort(u64, samples, {}, lessThanU64);
    return .{
        .p50_ns = percentileNs(samples, 50),
        .p99_ns = percentileNs(samples, 99),
        .max_ns = samples[samples.len - 1],
    };
}

fn measureCredentialCryptoCase(
    ring: *const credential_crypto.KeyRing,
    key_id: u32,
    id_kind: CredentialCryptoIdKind,
    case: CredentialCryptoCase,
    samples_n: usize,
    seal_open_samples: []u64,
    open_samples: []u64,
    seal_samples: []u64,
) !CredentialCryptoCaseStats {
    std.debug.assert(samples_n > 0);
    std.debug.assert(seal_open_samples.len >= samples_n);
    std.debug.assert(open_samples.len >= samples_n);
    std.debug.assert(seal_samples.len >= samples_n);

    var id_buf: [credential_crypto.IDENTITY_ID_MAX]u8 = undefined;
    const id = credentialId(id_kind, &id_buf);
    var key_buf: [credential_crypto.CREDENTIAL_KEY_MAX]u8 = undefined;
    const lmdb_key = credentialKey(&key_buf, id, case.type_byte);
    var plaintext: [credential_crypto.PLAINTEXT_MAX]u8 = undefined;
    for (&plaintext, 0..) |*byte, i| byte.* = @truncate(i *% 31 +% 7);
    defer crypto.secureZero(&plaintext);
    const source = plaintext[0..case.size];
    var work: credential_crypto.Work = .{};
    defer work.wipe();

    var warmup_i: usize = 0;
    while (warmup_i < 64) : (warmup_i += 1) {
        const sealed = try credential_crypto.seal(
            ring,
            key_id,
            source,
            credential_crypto.NS_CREDENTIALS,
            lmdb_key,
            &work.record,
        );
        const opened = try credential_crypto.open(
            ring,
            sealed,
            credential_crypto.NS_CREDENTIALS,
            lmdb_key,
            &work.plain,
        );
        if (!std.mem.eql(u8, opened, source)) return error.OpenMismatch;
    }

    const allocated_before = threadAllocatedBytes();
    for (0..samples_n) |i| {
        const t0 = try monotonicNs();
        const sealed = try credential_crypto.seal(
            ring,
            key_id,
            source,
            credential_crypto.NS_CREDENTIALS,
            lmdb_key,
            &work.record,
        );
        const t1 = try monotonicNs();
        const opened = try credential_crypto.open(
            ring,
            sealed,
            credential_crypto.NS_CREDENTIALS,
            lmdb_key,
            &work.plain,
        );
        const t2 = try monotonicNs();
        if (opened.len != case.size) return error.OpenLength;
        std.mem.doNotOptimizeAway(opened.ptr);
        seal_samples[i] = t1 - t0;
        open_samples[i] = t2 - t1;
        seal_open_samples[i] = t2 - t0;
    }
    const allocated_after = threadAllocatedBytes();
    const alloc_delta: ?i64 = if (allocated_before != null and allocated_after != null)
        @as(i64, @intCast(allocated_after.?)) - @as(i64, @intCast(allocated_before.?))
    else
        null;

    const batch_iterations = @max(1, samples_n / 10);
    const batch_start = try monotonicNs();
    for (0..batch_iterations) |_| {
        const sealed = try credential_crypto.seal(
            ring,
            key_id,
            source,
            credential_crypto.NS_CREDENTIALS,
            lmdb_key,
            &work.record,
        );
        const opened = try credential_crypto.open(
            ring,
            sealed,
            credential_crypto.NS_CREDENTIALS,
            lmdb_key,
            &work.plain,
        );
        if (opened.len != case.size) return error.OpenLength;
        std.mem.doNotOptimizeAway(opened.ptr);
    }
    const batch_end = try monotonicNs();

    std.mem.sort(u64, seal_samples[0..samples_n], {}, lessThanU64);
    std.mem.sort(u64, open_samples[0..samples_n], {}, lessThanU64);
    std.mem.sort(u64, seal_open_samples[0..samples_n], {}, lessThanU64);
    return .{
        .id_kind = id_kind,
        .size = case.size,
        .samples = samples_n,
        .seal_p50_ns = percentileNs(seal_samples[0..samples_n], 50),
        .seal_p99_ns = percentileNs(seal_samples[0..samples_n], 99),
        .seal_open_p50_ns = percentileNs(seal_open_samples[0..samples_n], 50),
        .seal_open_p99_ns = percentileNs(seal_open_samples[0..samples_n], 99),
        .open_p50_ns = percentileNs(open_samples[0..samples_n], 50),
        .open_p99_ns = percentileNs(open_samples[0..samples_n], 99),
        .batch_mean_ns = (batch_end - batch_start) / batch_iterations,
        .alloc_delta_bytes = alloc_delta,
    };
}

fn measureCredentialCrypto(
    allocator: std.mem.Allocator,
    small_samples: usize,
    large_samples: usize,
) !CredentialCryptoStats {
    std.debug.assert(small_samples > 0 and large_samples > 0);
    var ring: credential_crypto.KeyRing = .{};
    defer ring.wipe();
    var key: [credential_crypto.KEY_BYTES]u8 = undefined;
    defer crypto.secureZero(&key);
    for (&key, 0..) |*byte, i| byte.* = @truncate(i *% 13 +% 7);
    const key_id: u32 = 0x01020304;
    try ring.add(key_id, &key);
    ring.active_key_id = key_id;

    const max_samples = @max(small_samples, large_samples);
    const seal_open_samples = try allocator.alloc(u64, max_samples);
    defer allocator.free(seal_open_samples);
    const open_samples = try allocator.alloc(u64, max_samples);
    defer allocator.free(open_samples);
    const seal_samples = try allocator.alloc(u64, max_samples);
    defer allocator.free(seal_samples);

    const probe_before = threadAllocatedBytes();
    const probe_after = threadAllocatedBytes();
    const alloc_probe_delta: ?i64 = if (probe_before != null and probe_after != null)
        @as(i64, @intCast(probe_after.?)) - @as(i64, @intCast(probe_before.?))
    else
        null;

    var stats: CredentialCryptoStats = undefined;
    var case_index: usize = 0;
    for ([_]CredentialCryptoIdKind{ .typical, .longest }) |id_kind| {
        for (credential_crypto_cases) |case| {
            const samples_n = if (case.size > 160) large_samples else small_samples;
            stats.cases[case_index] = try measureCredentialCryptoCase(
                &ring,
                key_id,
                id_kind,
                case,
                samples_n,
                seal_open_samples,
                open_samples,
                seal_samples,
            );
            case_index += 1;
        }
    }
    std.debug.assert(case_index == stats.cases.len);

    const clock = try measureClockPair(allocator, @min(small_samples, 100_000));
    stats.clock_pair_p50_ns = clock.p50_ns;
    stats.clock_pair_p99_ns = clock.p99_ns;
    stats.clock_pair_max_ns = clock.max_ns;
    stats.alloc_probe_delta_bytes = alloc_probe_delta;
    return stats;
}

fn writeCredentialCryptoReport(
    out: *std.Io.Writer,
    stats: *const CredentialCryptoStats,
) !void {
    try out.print(
        "\ncredential crypto: clock pair p50={d} ns p99={d} ns max={d} ns",
        .{
            stats.clock_pair_p50_ns,
            stats.clock_pair_p99_ns,
            stats.clock_pair_max_ns,
        },
    );
    if (stats.alloc_probe_delta_bytes) |delta| {
        try out.print(" allocation_probe_delta_bytes={d}", .{delta});
    } else {
        try out.print(" allocation_probe_delta_bytes=unknown", .{});
    }
    try out.print(
        "\nid_kind   size   samples  seal_p50_us seal_open_p50_us seal_open_p99_us " ++
            "open_p50_us open_p99_us batch_mean_us alloc_delta_bytes\n",
        .{},
    );
    for (stats.cases, 0..) |c, i| {
        if ((i % credential_crypto_cases.len) == 0 and i > 0) {
            try out.print("\n", .{});
        }
        try out.print(
            "{s:<9} {d:>5} {d:>9} {d:>11.3} {d:>16.3} {d:>16.3} {d:>11.3} {d:>11.3} " ++
                "{d:>13.3}",
            .{
                @tagName(c.id_kind),
                c.size,
                c.samples,
                @as(f64, @floatFromInt(c.seal_p50_ns)) / 1e3,
                @as(f64, @floatFromInt(c.seal_open_p50_ns)) / 1e3,
                @as(f64, @floatFromInt(c.seal_open_p99_ns)) / 1e3,
                @as(f64, @floatFromInt(c.open_p50_ns)) / 1e3,
                @as(f64, @floatFromInt(c.open_p99_ns)) / 1e3,
                @as(f64, @floatFromInt(c.batch_mean_ns)) / 1e3,
            },
        );
        if (c.alloc_delta_bytes) |delta| {
            try out.print(" {d}\n", .{delta});
        } else {
            try out.print(" unknown\n", .{});
        }
    }
    try out.print("credential_crypto", .{});
    for (stats.cases) |c| {
        try out.print(
            " id_kind={s} size={d} samples={d} seal_p50_us={d:.3} seal_p99_us={d:.3} " ++
                "seal_open_p50_us={d:.3} seal_open_p99_us={d:.3} open_p50_us={d:.3} " ++
                "open_p99_us={d:.3} batch_mean_us={d:.3}",
            .{
                @tagName(c.id_kind),
                c.size,
                c.samples,
                @as(f64, @floatFromInt(c.seal_p50_ns)) / 1e3,
                @as(f64, @floatFromInt(c.seal_p99_ns)) / 1e3,
                @as(f64, @floatFromInt(c.seal_open_p50_ns)) / 1e3,
                @as(f64, @floatFromInt(c.seal_open_p99_ns)) / 1e3,
                @as(f64, @floatFromInt(c.open_p50_ns)) / 1e3,
                @as(f64, @floatFromInt(c.open_p99_ns)) / 1e3,
                @as(f64, @floatFromInt(c.batch_mean_ns)) / 1e3,
            },
        );
        if (c.alloc_delta_bytes) |delta| {
            try out.print(" alloc_delta_bytes={d}", .{delta});
        } else {
            try out.print(" alloc_delta_bytes=unknown", .{});
        }
    }
    try out.print(
        " clock_pair_ns_p50={d} clock_pair_ns_p99={d} clock_pair_ns_max={d}\n",
        .{
            stats.clock_pair_p50_ns,
            stats.clock_pair_p99_ns,
            stats.clock_pair_max_ns,
        },
    );
}

fn credentialCryptoMain(allocator: std.mem.Allocator) u8 {
    const stats = measureCredentialCrypto(
        allocator,
        CREDENTIAL_CRYPTO_SMALL_SAMPLES,
        CREDENTIAL_CRYPTO_LARGE_SAMPLES,
    ) catch |err| {
        std.debug.print("credential crypto measurement failed: {s}\n", .{@errorName(err)});
        return 1;
    };
    var out_buf: [16384]u8 = undefined;
    var fw = std.fs.File.stdout().writerStreaming(&out_buf);
    const out = &fw.interface;
    writeCredentialCryptoReport(out, &stats) catch |err| {
        std.debug.print("identityd-bench: stdout: {s}\n", .{@errorName(err)});
        return 1;
    };
    out.flush() catch |err| {
        std.debug.print("identityd-bench: stdout flush: {s}\n", .{@errorName(err)});
        return 1;
    };
    return 0;
}

const Inflight = struct {
    used: bool = false,
    id: u32 = 0,
    start_ns: u64 = 0,
    op: Op = .get,
    /// create_delete: 0 while the create is in flight, 1 for the delete.
    phase: u8 = 0,
    /// Key used by the request (create_delete id, read key).
    key: u64 = 0,
};

const IdleConn = struct {
    fd: posix.fd_t = -1,
    tls: ?*tls.ClientConn = null,
    tls_ready: bool = false,
    write_armed: bool = false,
    tls_read_want_write: bool = false,
    handshake_start_ns: u64 = 0,
    /// Stable scratch buffer for draining an idle TLS connection.
    read_buf: [256]u8 = undefined,
};

fn setNonBlocking(fd: posix.fd_t) !void {
    var fl = try posix.fcntl(fd, posix.F.GETFL, 0);
    fl |= 1 << @bitOffsetOf(posix.O, "NONBLOCK");
    _ = try posix.fcntl(fd, posix.F.SETFL, fl);
}

fn connectUnixNonBlockingOnce(socket_path: []const u8) !posix.fd_t {
    const addr = try std.net.Address.initUnix(socket_path);
    const fd = try posix.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    errdefer posix.close(fd);
    try posix.connect(fd, &addr.any, addr.getOsSockLen());
    try setNonBlocking(fd);
    return fd;
}

/// A full listen queue refuses or blocks a connect transiently; every
/// other setup error is final. `failed_attempts` is one-based.
fn connectShouldRetry(err: anyerror, failed_attempts: u32) bool {
    if (failed_attempts >= CONNECT_RETRIES_MAX) return false;
    return switch (err) {
        error.ConnectionRefused, error.WouldBlock => true,
        else => false,
    };
}

fn connectUnixNonBlocking(socket_path: []const u8, retries: *u64) !posix.fd_t {
    var attempts: u32 = 0;
    while (true) {
        attempts += 1;
        const fd = connectUnixNonBlockingOnce(socket_path) catch |err| {
            if (!connectShouldRetry(err, attempts)) return err;
            retries.* += 1;
            // This pause paces connection setup only; the measured loop never sleeps.
            std.Thread.sleep(CONNECT_RETRY_PAUSE_NS);
            continue;
        };
        return fd;
    }
}

/// TCP_NODELAY from `<netinet/tcp.h>`.
const TCP_NODELAY: u32 = 1;

fn setTcpNoDelay(fd: posix.fd_t) !void {
    const one: c_int = 1;
    try posix.setsockopt(fd, posix.IPPROTO.TCP, TCP_NODELAY, std.mem.asBytes(&one));
}

fn connectTcpBlockingOnce(cfg: *const Config) !posix.fd_t {
    var last_err: anyerror = error.ConnectionRefused;
    for (cfg.tls_addrs) |addr| {
        const fd = posix.socket(
            addr.any.family,
            posix.SOCK.STREAM | posix.SOCK.CLOEXEC,
            0,
        ) catch |err| {
            last_err = err;
            continue;
        };
        setTcpNoDelay(fd) catch |err| {
            posix.close(fd);
            last_err = err;
            continue;
        };
        posix.connect(fd, &addr.any, addr.getOsSockLen()) catch |err| {
            posix.close(fd);
            last_err = err;
            continue;
        };
        return fd;
    }
    return last_err;
}

fn connectTcpBlocking(cfg: *const Config, retries: *u64) !posix.fd_t {
    var attempts: u32 = 0;
    while (true) {
        attempts += 1;
        const fd = connectTcpBlockingOnce(cfg) catch |err| {
            if (!connectShouldRetry(err, attempts)) return err;
            retries.* += 1;
            // Connection setup pacing only; the measured loop never sleeps.
            std.Thread.sleep(CONNECT_RETRY_PAUSE_NS);
            continue;
        };
        return fd;
    }
}

const Conn = struct {
    index: usize = 0,
    fd: posix.fd_t = -1,
    dead: bool = false,
    write_armed: bool = false,
    tls: ?*tls.ClientConn = null,
    tls_ready: bool = false,
    tls_chunk: []u8 = &.{},
    tls_chunk_len: usize = 0,
    tls_chunk_off: usize = 0,
    tls_read_want_write: bool = false,
    tls_write_want_read: bool = false,
    handshake_start_ns: u64 = 0,
    read_buf: []u8 = &.{},
    read_len: usize = 0,
    write_buf: []u8 = &.{},
    write_start: usize = 0,
    write_end: usize = 0,
    inflight: []Inflight = &.{},
    inflight_n: usize = 0,
    next_id: u32 = 1,
    read_key: u64 = 0,
    cd_key: u64 = 0,

    /// Drop the first `n` parsed input bytes.
    fn discardRead(self: *Conn, n: usize) void {
        if (n == 0) return;
        const rest = self.read_len - n;
        if (rest > 0) std.mem.copyForwards(
            u8,
            self.read_buf[0..rest],
            self.read_buf[n..self.read_len],
        );
        self.read_len = rest;
    }
};

const OP_COUNT = std.meta.fields(Op).len;

const Worker = struct {
    index: usize,
    cfg: *const Config,
    allocator: std.mem.Allocator,

    ep: born.EvPort,
    conns: []Conn,
    idle_conns: []IdleConn,
    idle_closed: u64 = 0,
    target: u64,
    issued: u64 = 0,
    answered: u64 = 0,
    /// Replies that completed a request with no protocol or other error.
    succeeded: u64 = 0,
    /// Successful create_delete pairs (2 writes each).
    cd_pairs: u64 = 0,
    /// Next `delete_edges` key, shared by all workers so every preloaded
    /// identity is deleted exactly once. Monotonic ordering suffices: only
    /// uniqueness of the returned values matters.
    delete_next: *std.atomic.Value(u64),
    rng: std.Random.DefaultPrng,

    hist: Histogram = .{},
    hist_by_op: [OP_COUNT]Histogram = @splat(.{}),
    handshake_hist: Histogram = .{},
    handshakes: u64 = 0,
    handshake_errors: u64 = 0,
    handshake_reason: []const u8 = "",
    errors: [ERR_KINDS]u64 = @splat(0),
    connect_retries: u64 = 0,
    idle_open_ns: u64 = 0,
    idle_start_ns: u64 = 0,
    idle_done_ns: u64 = 0,
    measurement_started: bool = false,
    run_error: ?anyerror = null,
    started_ns: u64 = 0,
    elapsed_ns: u64 = 0,
    cpu_start_ns: u64 = 0,
    cpu_ns: u64 = 0,

    fn errorTotal(self: *const Worker) u64 {
        var t: u64 = 0;
        for (self.errors) |e| t += e;
        return t;
    }

    // -- Socket setup --

    fn openConns(self: *Worker) !void {
        if (self.cfg.tls_target != null) return self.openConnsTls();
        for (self.conns, 0..) |*conn, ci| {
            conn.index = ci;
            conn.fd = connectUnixNonBlocking(
                self.cfg.socket_path,
                &self.connect_retries,
            ) catch |err| {
                std.debug.print(
                    "thread {d}: connect {d}: {s}\n",
                    .{ self.index, ci, @errorName(err) },
                );
                return err;
            };
            conn.inflight = try self.allocator.alloc(Inflight, self.cfg.depth);
            @memset(conn.inflight, .{});
            conn.read_buf = try self.allocator.alloc(u8, protocol.MAX_WIRE_LEN);
            conn.write_buf = try self.allocator.alloc(u8, 4096);
            self.ep.monitorRead(conn.fd, @ptrCast(@as(*anyopaque, conn)));
        }
        var idle_start_ns: u64 = 0;
        for (self.idle_conns, 0..) |*idle, ii| {
            if (ii == 0) idle_start_ns = try monotonicNs();
            idle.fd = connectUnixNonBlocking(
                self.cfg.socket_path,
                &self.connect_retries,
            ) catch |err| {
                std.debug.print(
                    "thread {d}: idle connect {d}: {s}\n",
                    .{ self.index, ii, @errorName(err) },
                );
                return err;
            };
            if (ii + 1 == self.idle_conns.len) {
                self.idle_open_ns = (try monotonicNs()) - idle_start_ns;
            }
            self.ep.monitorRead(idle.fd, @ptrCast(@as(*anyopaque, idle)));
        }
    }

    fn openConnsTls(self: *Worker) !void {
        const tls_client = self.cfg.tls_client orelse return error.TlsNotConfigured;
        if (self.cfg.tls_addrs.len == 0) return error.TlsNotResolved;
        for (self.conns, 0..) |*conn, ci| {
            conn.index = ci;
            conn.fd = connectTcpBlocking(self.cfg, &self.connect_retries) catch |err| {
                std.debug.print("thread {d}: connect {d}: {s}\n", .{
                    self.index, ci, @errorName(err),
                });
                return err;
            };
            try setNonBlocking(conn.fd);
            conn.inflight = try self.allocator.alloc(Inflight, self.cfg.depth);
            @memset(conn.inflight, .{});
            conn.read_buf = try self.allocator.alloc(u8, protocol.MAX_WIRE_LEN);
            conn.write_buf = try self.allocator.alloc(u8, 4096);
            conn.tls_chunk = try self.allocator.alloc(u8, tls.CHUNK_SIZE);
            conn.tls = tls_client.newConn(conn.fd) catch |err| {
                std.debug.print("thread {d}: tls conn {d}: {s}\n", .{
                    self.index, ci, @errorName(err),
                });
                return err;
            };
            self.ep.monitorRead(conn.fd, @ptrCast(@as(*anyopaque, conn)));
            try self.tlsStartConnHandshake(conn);
        }
        if (self.idle_conns.len > 0) self.idle_start_ns = try monotonicNs();
        for (self.idle_conns, 0..) |*idle, ii| {
            idle.fd = connectTcpBlocking(self.cfg, &self.connect_retries) catch |err| {
                std.debug.print("thread {d}: idle connect {d}: {s}\n", .{
                    self.index, ii, @errorName(err),
                });
                return err;
            };
            try setNonBlocking(idle.fd);
            idle.tls = tls_client.newConn(idle.fd) catch |err| {
                std.debug.print("thread {d}: idle tls {d}: {s}\n", .{
                    self.index, ii, @errorName(err),
                });
                return err;
            };
            self.ep.monitorRead(idle.fd, @ptrCast(@as(*anyopaque, idle)));
            try self.tlsStartIdleHandshake(idle);
        }
        try self.tlsHandshakeLoop();
        if (self.handshake_errors > 0) return error.TlsHandshakeFailed;
        if (self.idle_start_ns > 0 and self.idle_done_ns >= self.idle_start_ns) {
            self.idle_open_ns = self.idle_done_ns - self.idle_start_ns;
        }
    }

    fn tlsStartConnHandshake(self: *Worker, conn: *Conn) !void {
        conn.handshake_start_ns = try monotonicNs();
        try self.tlsHandshakeStepConn(conn);
    }

    fn tlsHandshakeStepConn(self: *Worker, conn: *Conn) !void {
        const tc = conn.tls orelse return;
        if (conn.tls_ready or conn.dead) return;
        const step = tc.handshake() catch |err| {
            self.tlsConnHandshakeFailed(conn, err);
            return;
        };
        switch (step) {
            .done => try self.tlsFinishConnHandshake(conn),
            .want_read => self.tlsHandshakeWantRead(conn.fd, &conn.write_armed),
            .want_write => self.tlsHandshakeWantWrite(
                conn.fd,
                @ptrCast(@as(*anyopaque, conn)),
                &conn.write_armed,
            ),
        }
    }

    fn tlsFinishConnHandshake(self: *Worker, conn: *Conn) !void {
        conn.tls_ready = true;
        if (conn.write_armed) {
            self.ep.cancelWrite(conn.fd);
            conn.write_armed = false;
        }
        const now = try monotonicNs();
        if (conn.handshake_start_ns != 0 and now >= conn.handshake_start_ns) {
            const us = @max(1, (now - conn.handshake_start_ns + 999) / 1000);
            self.handshake_hist.record(us);
            self.handshakes += 1;
        }
    }

    fn tlsConnHandshakeFailed(self: *Worker, conn: *Conn, err: anyerror) void {
        if (conn.tls) |tc| {
            self.handshake_reason = if (tc.last_failure != null)
                tc.failureReason()
            else
                @errorName(err);
        } else {
            self.handshake_reason = @errorName(err);
        }
        self.handshake_errors += 1;
        self.killConn(conn, ERR_IO);
    }

    fn tlsStartIdleHandshake(self: *Worker, idle: *IdleConn) !void {
        idle.handshake_start_ns = try monotonicNs();
        try self.tlsHandshakeStepIdle(idle);
    }

    fn tlsHandshakeStepIdle(self: *Worker, idle: *IdleConn) !void {
        const tc = idle.tls orelse return;
        if (idle.tls_ready) return;
        const step = tc.handshake() catch |err| {
            self.tlsIdleHandshakeFailed(idle, err);
            return;
        };
        switch (step) {
            .done => try self.tlsFinishIdleHandshake(idle),
            .want_read => self.tlsHandshakeWantRead(idle.fd, &idle.write_armed),
            .want_write => self.tlsHandshakeWantWrite(
                idle.fd,
                @ptrCast(@as(*anyopaque, idle)),
                &idle.write_armed,
            ),
        }
    }

    fn tlsFinishIdleHandshake(self: *Worker, idle: *IdleConn) !void {
        idle.tls_ready = true;
        if (idle.write_armed) {
            self.ep.cancelWrite(idle.fd);
            idle.write_armed = false;
        }
        const now = try monotonicNs();
        if (idle.handshake_start_ns != 0 and now >= idle.handshake_start_ns) {
            const us = @max(1, (now - idle.handshake_start_ns + 999) / 1000);
            self.handshake_hist.record(us);
            self.handshakes += 1;
        }
        self.idle_done_ns = now;
    }

    fn tlsIdleHandshakeFailed(self: *Worker, idle: *IdleConn, err: anyerror) void {
        if (idle.tls) |tc| {
            self.handshake_reason = if (tc.last_failure != null)
                tc.failureReason()
            else
                @errorName(err);
        } else {
            self.handshake_reason = @errorName(err);
        }
        self.handshake_errors += 1;
        self.closeIdle(idle, false);
    }

    fn tlsHandshakeWantRead(self: *Worker, fd: posix.fd_t, armed: *bool) void {
        if (!armed.*) return;
        self.ep.cancelWrite(fd);
        armed.* = false;
    }

    fn tlsHandshakeWantWrite(
        self: *Worker,
        fd: posix.fd_t,
        udata_ptr: *anyopaque,
        armed: *bool,
    ) void {
        if (armed.*) return;
        self.ep.wantWrite(fd, udata_ptr);
        armed.* = true;
    }

    fn tlsHandshakePending(self: *const Worker) usize {
        var n: usize = 0;
        for (self.conns) |*conn| {
            if (!conn.dead and conn.tls != null and !conn.tls_ready) n += 1;
        }
        for (self.idle_conns) |*idle| {
            if (idle.fd >= 0 and idle.tls != null and !idle.tls_ready) n += 1;
        }
        return n;
    }

    fn tlsHandshakeLoop(self: *Worker) !void {
        var events: [64]born.Event = undefined;
        while (self.tlsHandshakePending() > 0) {
            const n = try self.ep.wait(&events, null);
            for (events[0..n]) |ev| {
                if (ev.wake) continue;
                const udata = ev.udata orelse continue;
                if (self.idleFromUdata(udata)) |idle| {
                    if (idle.fd < 0 or idle.tls == null or idle.tls_ready) continue;
                    if (ev.err) {
                        self.tlsIdleHandshakeFailed(idle, error.HandshakeFailed);
                        continue;
                    }
                    if (ev.writable) idle.write_armed = false;
                    if (ev.writable or ev.readable or ev.eof) {
                        try self.tlsHandshakeStepIdle(idle);
                    }
                    continue;
                }
                const conn: *Conn = @ptrCast(@alignCast(udata));
                if (conn.dead or conn.tls == null or conn.tls_ready) continue;
                if (ev.err) {
                    self.tlsConnHandshakeFailed(conn, error.HandshakeFailed);
                    continue;
                }
                if (ev.writable) conn.write_armed = false;
                if (ev.writable or ev.readable or ev.eof) {
                    try self.tlsHandshakeStepConn(conn);
                }
            }
        }
    }

    fn releaseConnTls(self: *Worker, conn: *Conn) void {
        if (conn.tls) |tc| {
            tc.destroy();
            conn.tls = null;
        }
        if (conn.tls_chunk.len > 0) {
            if (self.cfg.workload.usesVerify()) std.crypto.secureZero(u8, conn.tls_chunk);
            self.allocator.free(conn.tls_chunk);
            conn.tls_chunk = &.{};
        }
        conn.tls_ready = false;
        conn.tls_chunk_len = 0;
        conn.tls_chunk_off = 0;
        conn.tls_read_want_write = false;
        conn.tls_write_want_read = false;
    }

    fn closeAll(self: *Worker) void {
        for (self.conns) |*conn| {
            if (conn.fd >= 0) posix.close(conn.fd);
            conn.fd = -1;
            conn.dead = true;
            self.releaseConnTls(conn);
        }
        for (self.idle_conns) |*idle| self.closeIdle(idle, false);
    }

    fn deinit(self: *Worker) void {
        self.closeAll();
        for (self.conns) |*conn| {
            if (conn.inflight.len > 0) self.allocator.free(conn.inflight);
            if (conn.read_buf.len > 0) self.allocator.free(conn.read_buf);
            if (conn.write_buf.len > 0) {
                if (self.cfg.workload.usesVerify()) std.crypto.secureZero(u8, conn.write_buf);
                self.allocator.free(conn.write_buf);
            }
            if (conn.tls_chunk.len > 0) {
                if (self.cfg.workload.usesVerify()) std.crypto.secureZero(u8, conn.tls_chunk);
                self.allocator.free(conn.tls_chunk);
                conn.tls_chunk = &.{};
            }
            if (conn.tls) |tc| {
                tc.destroy();
                conn.tls = null;
            }
        }
        self.allocator.free(self.conns);
        self.allocator.free(self.idle_conns);
        self.ep.deinit();
    }

    // -- Request issuing --

    /// Ensure `needed` free bytes at the write end, compacting or growing.
    /// Growth copies pending bytes explicitly so the old backing store can
    /// be wiped when it may hold passwords.
    fn ensureWriteSpace(self: *Worker, conn: *Conn, needed: usize) !void {
        if (conn.write_buf.len - conn.write_end >= needed) return;
        const pending = conn.write_end - conn.write_start;
        if (conn.write_start > 0) {
            std.mem.copyForwards(
                u8,
                conn.write_buf[0..pending],
                conn.write_buf[conn.write_start..conn.write_end],
            );
            conn.write_start = 0;
            conn.write_end = pending;
        }
        if (conn.write_buf.len - conn.write_end >= needed) return;

        const grown = try self.allocator.alloc(u8, pending + needed);
        std.mem.copyForwards(
            u8,
            grown[0..pending],
            conn.write_buf[conn.write_start..conn.write_end],
        );
        if (self.cfg.workload.usesVerify()) std.crypto.secureZero(u8, conn.write_buf);
        self.allocator.free(conn.write_buf);
        conn.write_buf = grown;
        conn.write_start = 0;
        conn.write_end = pending;
    }

    fn pickOp(self: *Worker) Op {
        return switch (self.cfg.workload) {
            .single => |op| op,
            .mix => |entries| {
                const roll = self.rng.random().uintLessThan(u16, 100);
                var acc: u16 = 0;
                for (entries) |e| {
                    acc += e.weight;
                    if (roll < acc) return e.op;
                }
                return entries[entries.len - 1].op;
            },
        };
    }

    /// Queue one request on `conn`. Caller checked a slot is free and the
    /// quota is not exhausted. `phase`/`key` select the operation details.
    fn queueRequest(self: *Worker, conn: *Conn, op: Op, phase: u8, key: u64) !void {
        var pbuf: [256]u8 = undefined;
        defer if (op == .verify or op == .set_password) std.crypto.secureZero(u8, pbuf[0..]);
        const payload = try encodePayload(&pbuf, op, self.cfg, self.index, conn.index, key, phase);
        const tag = requestTag(op, phase);
        const needed = protocol.HEADER_LEN + payload.len;
        // Grow the write buffer if a burst of frames does not fit.
        if (conn.write_buf.len - conn.write_end < needed) {
            try self.ensureWriteSpace(conn, needed);
        }
        const id = conn.next_id;
        conn.next_id +%= 1;
        const out = conn.write_buf[conn.write_end..][0..needed];
        protocol.encodeHeader(out[0..protocol.HEADER_LEN], id, tag, payload.len);
        @memcpy(out[protocol.HEADER_LEN..], payload);
        conn.write_end += needed;

        const start_ns = try monotonicNs();
        for (conn.inflight) |*slot| {
            if (!slot.used) {
                slot.* = .{
                    .used = true,
                    .id = id,
                    .start_ns = start_ns,
                    .op = op,
                    .phase = phase,
                    .key = key,
                };
                break;
            }
        } else unreachable;
        conn.inflight_n += 1;
        self.issued += 1;
    }

    /// The next fresh request for this connection: mix roll or the fixed
    /// op, with a round-robin read key or the next create_delete key.
    fn issueNext(self: *Worker, conn: *Conn) !bool {
        if (self.issued >= self.target or conn.inflight_n >= self.cfg.depth) return false;
        if (self.cfg.duration_ms > 0 and
            (try monotonicNs()) -| self.started_ns >=
                self.cfg.duration_ms *| std.time.ns_per_ms)
        {
            return false;
        }
        const op = self.pickOp();
        switch (op) {
            .create_delete => {
                const key = conn.cd_key;
                conn.cd_key += 1;
                try self.queueRequest(conn, op, 0, key);
            },
            .delete_edges => {
                const key = self.delete_next.fetchAdd(1, .monotonic);
                std.debug.assert(key < self.cfg.requests);
                try self.queueRequest(conn, op, 0, key);
            },
            .add_edge_new, .set_password => {
                const key = conn.read_key;
                conn.read_key +%= 1;
                const k = if (op == .set_password and self.cfg.preload > 0)
                    key % self.cfg.preload
                else
                    key;
                try self.queueRequest(conn, op, 0, k);
            },
            .verify, .get_scram_credential => {
                const key = conn.read_key;
                conn.read_key +%= 1;
                try self.queueRequest(conn, op, 0, key % self.cfg.passwords);
            },
            .verify_totp => {
                const key = conn.read_key;
                conn.read_key +%= 1;
                try self.queueRequest(conn, op, 0, key % self.cfg.totp);
            },
            else => {
                const key = conn.read_key;
                conn.read_key +%= 1;
                const k = if (self.cfg.preload > 0) key % self.cfg.preload else key;
                try self.queueRequest(conn, op, 0, k);
            },
        }
        return true;
    }

    /// Top up a connection's pipeline, then push the write buffer out.
    /// An issue error (encode/OOM) is counted and closes the connection.
    fn fillAndFlush(self: *Worker, conn: *Conn) void {
        while (true) {
            const more = self.issueNext(conn) catch |err| {
                std.debug.print(
                    "thread {d}: conn {d}: issue: {s}\n",
                    .{ self.index, conn.index, @errorName(err) },
                );
                self.killConn(conn, ERR_IO);
                return;
            };
            if (!more) break;
        }
        self.flush(conn);
    }

    fn flush(self: *Worker, conn: *Conn) void {
        if (conn.dead) return;
        if (conn.tls) |tc| {
            self.flushTls(conn, tc);
            return;
        }
        self.flushUnix(conn);
    }

    fn flushUnix(self: *Worker, conn: *Conn) void {
        while (conn.write_start < conn.write_end) {
            const outgoing = conn.write_buf[conn.write_start..conn.write_end];
            const n = posix.send(
                conn.fd,
                outgoing,
                posix.MSG.NOSIGNAL,
            ) catch |err| switch (err) {
                error.WouldBlock => {
                    self.ep.wantWrite(conn.fd, @ptrCast(conn));
                    conn.write_armed = true;
                    return;
                },
                else => {
                    self.killConn(conn, ERR_IO);
                    return;
                },
            };
            if (self.cfg.workload.usesVerify()) std.crypto.secureZero(u8, outgoing[0..n]);
            conn.write_start += n;
        }
        conn.write_start = 0;
        conn.write_end = 0;
        if (conn.write_armed) {
            self.ep.cancelWrite(conn.fd);
            conn.write_armed = false;
        }
    }

    fn flushTls(self: *Worker, conn: *Conn, tc: *tls.ClientConn) void {
        while (true) {
            if (conn.tls_chunk_len == 0) {
                if (conn.write_start >= conn.write_end) break;
                const pending = conn.write_end - conn.write_start;
                const n = @min(pending, tls.CHUNK_SIZE);
                const src = conn.write_buf[conn.write_start..][0..n];
                @memcpy(conn.tls_chunk[0..n], src);
                if (self.cfg.workload.usesVerify()) std.crypto.secureZero(u8, src);
                conn.write_start += n;
                if (conn.write_start == conn.write_end) {
                    conn.write_start = 0;
                    conn.write_end = 0;
                }
                conn.tls_chunk_len = n;
                conn.tls_chunk_off = 0;
            }
            const slice = conn.tls_chunk[conn.tls_chunk_off..conn.tls_chunk_len];
            const step = tc.writeSome(slice) catch {
                self.killConn(conn, ERR_IO);
                return;
            };
            switch (step) {
                .written => |n| {
                    if (self.cfg.workload.usesVerify()) {
                        std.crypto.secureZero(u8, slice[0..n]);
                    }
                    conn.tls_chunk_off += n;
                    if (conn.tls_chunk_off == conn.tls_chunk_len) {
                        conn.tls_chunk_len = 0;
                        conn.tls_chunk_off = 0;
                    }
                },
                .want_write => {
                    if (!conn.write_armed) {
                        self.ep.wantWrite(conn.fd, @ptrCast(conn));
                        conn.write_armed = true;
                    }
                    return;
                },
                .want_read => {
                    conn.tls_write_want_read = true;
                    return;
                },
            }
        }
        if (conn.write_armed and !conn.tls_read_want_write) {
            self.ep.cancelWrite(conn.fd);
            conn.write_armed = false;
        }
    }

    // -- Reply handling --

    fn onWritable(self: *Worker, conn: *Conn) void {
        conn.write_armed = false; // one-shot interest consumed
        if (conn.tls != null and conn.tls_read_want_write) {
            conn.tls_read_want_write = false;
            self.onReadable(conn) catch {
                self.killConn(conn, ERR_IO);
                return;
            };
            if (conn.dead) return;
        }
        self.flush(conn);
    }

    fn parseBufferedReplies(self: *Worker, conn: *Conn, pos: *usize) !bool {
        while (true) {
            const frame = protocol.parseFrame(conn.read_buf[pos.*..conn.read_len]) catch {
                self.killConn(conn, ERR_MISMATCH);
                return false;
            } orelse break;
            try self.handleReply(conn, frame);
            pos.* += frame.consumed;
            if (conn.dead) return false;
        }
        conn.discardRead(pos.*);
        pos.* = 0;
        return true;
    }

    fn onReadable(self: *Worker, conn: *Conn) !void {
        if (conn.tls) |tc| {
            try self.onReadableTls(conn, tc);
            return;
        }
        var pos: usize = 0;
        while (true) {
            if (!try self.parseBufferedReplies(conn, &pos)) return;
            // A full buffer that still holds no complete frame means the
            // peer sent something larger than the protocol maximum.
            if (conn.read_len == conn.read_buf.len) {
                self.killConn(conn, ERR_IO);
                return;
            }
            const n = posix.read(conn.fd, conn.read_buf[conn.read_len..]) catch |err| switch (err) {
                error.WouldBlock => break,
                else => {
                    self.killConn(conn, ERR_IO);
                    return;
                },
            };
            if (n == 0) {
                self.killConn(conn, ERR_IO);
                return;
            }
            conn.read_len += n;
        }
        self.fillAndFlush(conn);
    }

    fn onReadableTls(self: *Worker, conn: *Conn, tc: *tls.ClientConn) !void {
        conn.tls_write_want_read = false;
        var pos: usize = 0;
        while (true) {
            if (!try self.parseBufferedReplies(conn, &pos)) return;
            if (conn.read_len == conn.read_buf.len) {
                self.killConn(conn, ERR_IO);
                return;
            }
            const step = tc.read(conn.read_buf[conn.read_len..]) catch {
                self.killConn(conn, ERR_IO);
                return;
            };
            switch (step) {
                .data => |n| conn.read_len += n,
                .want_read => break,
                .want_write => {
                    conn.tls_read_want_write = true;
                    if (!conn.write_armed) {
                        self.ep.wantWrite(conn.fd, @ptrCast(conn));
                        conn.write_armed = true;
                    }
                    break;
                },
                .closed => {
                    self.killConn(conn, ERR_IO);
                    return;
                },
            }
        }
        self.fillAndFlush(conn);
    }

    /// Finish a measured request: record latency, free the slot, count
    /// the reply outcome.
    fn complete(
        self: *Worker,
        conn: *Conn,
        s: *Inflight,
        frame: protocol.ParsedFrame,
        now: u64,
    ) void {
        self.hist.record((now - s.start_ns + 999) / 1000);
        self.hist_by_op[@intFromEnum(s.op)].record((now - s.start_ns + 999) / 1000);
        s.used = false;
        conn.inflight_n -= 1;
        self.answered += 1;
        switch (frame.tag) {
            .err => {
                const code: u8 = if (frame.payload.len > 0) frame.payload[0] else 0;
                self.errors[errCodeIndex(code)] += 1;
            },
            .bool_result => {
                if (frame.payload.len != 1) {
                    self.errors[ERR_MISMATCH] += 1;
                } else if (s.op != .verify) {
                    self.succeeded += 1;
                } else if (frame.payload[0] == 1) {
                    self.succeeded += 1;
                } else if (frame.payload[0] == 0) {
                    self.errors[ERR_VERIFY_FALSE] += 1;
                } else {
                    self.errors[ERR_MISMATCH] += 1;
                }
            },
            .ok, .identity_result, .id_list_result, .scram_credential_result => {
                self.succeeded += 1;
                if (s.op == .create_delete) self.cd_pairs += 1;
            },
            else => self.errors[ERR_MISMATCH] += 1,
        }
    }

    /// Send the delete half of a create_delete pair on the slot the
    /// create occupied. The pair is one measured request, so this does
    /// not consume quota; its latency keeps the create's start time.
    fn sendDelete(self: *Worker, conn: *Conn, s: *Inflight) void {
        var pbuf: [256]u8 = undefined;
        const payload = encodePayload(
            &pbuf,
            .create_delete,
            self.cfg,
            self.index,
            conn.index,
            s.key,
            1,
        ) catch {
            self.killConn(conn, ERR_IO);
            return;
        };
        const needed = protocol.HEADER_LEN + payload.len;
        if (conn.write_buf.len - conn.write_end < needed) {
            self.ensureWriteSpace(conn, needed) catch {
                self.killConn(conn, ERR_IO);
                return;
            };
        }
        s.phase = 1;
        s.id = conn.next_id;
        conn.next_id +%= 1;
        const out = conn.write_buf[conn.write_end..][0..needed];
        protocol.encodeHeader(out[0..protocol.HEADER_LEN], s.id, .delete_identity, payload.len);
        @memcpy(out[protocol.HEADER_LEN..], payload);
        conn.write_end += needed;
    }

    fn handleReply(self: *Worker, conn: *Conn, frame: protocol.ParsedFrame) !void {
        const now = try monotonicNs();
        var slot: ?*Inflight = null;
        for (conn.inflight) |*s| {
            if (s.used and s.id == frame.request_id) {
                slot = s;
                break;
            }
        }
        const s = slot orelse {
            self.errors[ERR_MISMATCH] += 1;
            self.answered += 1;
            return;
        };
        // A created identity is deleted by the same measured request:
        // keep the slot and send the delete half.
        if (s.op == .create_delete and s.phase == 0 and frame.tag == .ok) {
            self.sendDelete(conn, s);
            return;
        }
        self.complete(conn, s, frame, now);
    }

    /// Count the connection's outstanding requests as errors and close it.
    fn killConn(self: *Worker, conn: *Conn, err_kind: usize) void {
        if (conn.dead) return;
        conn.dead = true;
        for (conn.inflight) |*s| {
            if (s.used) {
                s.used = false;
                self.errors[err_kind] += 1;
                self.answered += 1;
            }
        }
        conn.inflight_n = 0;
        if (self.cfg.workload.usesVerify()) std.crypto.secureZero(u8, conn.write_buf);
        if (conn.fd >= 0) self.ep.purgeFd(conn.fd);
        self.releaseConnTls(conn);
        if (conn.fd >= 0) posix.close(conn.fd);
        conn.fd = -1;
    }

    /// The idle connection whose event user pointer is `udata`, or null
    /// when the pointer belongs to a measured connection. Idle elements
    /// are contiguous and only their element addresses are registered.
    fn idleFromUdata(self: *Worker, udata: *anyopaque) ?*IdleConn {
        if (self.idle_conns.len == 0) return null;
        const addr = @intFromPtr(udata);
        const start = @intFromPtr(self.idle_conns.ptr);
        const end = start + self.idle_conns.len * @sizeOf(IdleConn);
        if (addr < start or addr >= end) return null;
        return @ptrCast(@alignCast(udata));
    }

    fn closeIdle(self: *Worker, idle: *IdleConn, count_closed: bool) void {
        if (idle.fd < 0) return;
        if (idle.tls) |tc| {
            tc.destroy();
            idle.tls = null;
        }
        idle.tls_ready = false;
        idle.write_armed = false;
        idle.tls_read_want_write = false;
        self.ep.purgeFd(idle.fd);
        posix.close(idle.fd);
        idle.fd = -1;
        if (count_closed) self.idle_closed += 1;
    }

    fn onIdleTlsRead(self: *Worker, idle: *IdleConn, tc: *tls.ClientConn) void {
        for (0..IDLE_READS_PER_EVENT_MAX) |_| {
            const step = tc.read(&idle.read_buf) catch {
                self.closeIdle(idle, true);
                return;
            };
            switch (step) {
                .data => continue,
                .want_read => return,
                .want_write => {
                    idle.tls_read_want_write = true;
                    if (!idle.write_armed) {
                        self.ep.wantWrite(idle.fd, @ptrCast(@as(*anyopaque, idle)));
                        idle.write_armed = true;
                    }
                    return;
                },
                .closed => {
                    self.closeIdle(idle, true);
                    return;
                },
            }
        }
    }

    /// Drain the small amount of unexpected input an idle connection can
    /// receive; count and close it when the server closes it.
    fn onIdleEvent(self: *Worker, idle: *IdleConn, ev: *const born.Event) void {
        if (idle.fd < 0) return;
        if (ev.err) {
            self.closeIdle(idle, true);
            return;
        }
        if (idle.tls) |tc| {
            if (ev.writable) idle.write_armed = false;
            if (!idle.tls_ready) return;
            if (idle.tls_read_want_write) {
                idle.tls_read_want_write = false;
                self.onIdleTlsRead(idle, tc);
                return;
            }
            if (!ev.readable and !ev.eof) return;
            self.onIdleTlsRead(idle, tc);
            return;
        }
        if (!ev.readable and !ev.eof) return;
        var buf: [256]u8 = undefined;
        for (0..IDLE_READS_PER_EVENT_MAX) |_| {
            const n = posix.read(idle.fd, &buf) catch |err| switch (err) {
                error.WouldBlock => return,
                else => {
                    self.closeIdle(idle, true);
                    return;
                },
            };
            if (n == 0) {
                self.closeIdle(idle, true);
                return;
            }
        }
    }

    fn anyAlive(self: *const Worker) bool {
        for (self.conns) |*conn| {
            if (!conn.dead) return true;
        }
        return false;
    }

    /// A queued frame not yet pushed to the kernel. At the end of a run
    /// the last create_delete deletes must still reach the server.
    fn pendingWrites(self: *const Worker) bool {
        for (self.conns) |*conn| {
            if (conn.dead) continue;
            if (conn.write_end > conn.write_start or conn.tls_chunk_len != 0) return true;
        }
        return false;
    }

    // -- Loop --

    fn run(self: *Worker) !void {
        defer self.closeAll();
        try self.openConns();
        self.started_ns = try monotonicNs();
        self.cpu_start_ns = try threadCpuNs();
        self.measurement_started = true;
        for (self.conns) |*conn| self.fillAndFlush(conn);

        var events: [64]born.Event = undefined;
        const dur_ns: u64 = self.cfg.duration_ms *| std.time.ns_per_ms;
        while ((self.answered < self.target or self.pendingWrites()) and self.anyAlive()) {
            var timeout_ms: ?i32 = null;
            if (dur_ns > 0) {
                const elapsed_ns = (try monotonicNs()) -| self.started_ns;
                if (elapsed_ns >= dur_ns and self.answered >= self.issued) break;
                const rem_ns = dur_ns -| elapsed_ns;
                const rem_ms: u64 = (rem_ns + std.time.ns_per_ms - 1) / std.time.ns_per_ms;
                timeout_ms = @intCast(@min(@max(rem_ms, 1), 60_000));
            }
            const n = try self.ep.wait(&events, timeout_ms);
            for (events[0..n]) |ev| {
                if (ev.wake) continue;
                const udata = ev.udata orelse continue;
                if (self.idleFromUdata(udata)) |idle| {
                    self.onIdleEvent(idle, &ev);
                    continue;
                }
                const conn: *Conn = @ptrCast(@alignCast(udata));
                if (conn.dead or conn.fd < 0) continue;
                if (ev.err) {
                    self.killConn(conn, ERR_IO);
                    continue;
                }
                if (ev.writable) self.onWritable(conn);
                if (!conn.dead and (ev.readable or ev.eof)) try self.onReadable(conn);
            }
        }
        self.elapsed_ns = (try monotonicNs()) - self.started_ns;
        self.cpu_ns = (try threadCpuNs()) -| self.cpu_start_ns;
    }
};

// ============================================================================
// Preload (blocking; runs before the measured phase)
// ============================================================================

/// One preload request: its tag and payload (inside the caller's buffer).
const PreloadRequest = struct { tag: protocol.Tag, payload: []const u8 };

fn request(tag: protocol.Tag, payload: []const u8) PreloadRequest {
    return .{ .tag = tag, .payload = payload };
}

fn connectBlocking(socket_path: []const u8) !posix.fd_t {
    const addr = try std.net.Address.initUnix(socket_path);
    const fd = try posix.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    errdefer posix.close(fd);
    try posix.connect(fd, &addr.any, addr.getOsSockLen());
    return fd;
}

/// Blocking preload connection: a Unix socket or a TLS 1.3 client with one
/// stable output chunk for each frame. Preload runs before measurement.
const PreloadConn = struct {
    allocator: std.mem.Allocator,
    fd: posix.fd_t = -1,
    tls_conn: ?*tls.ClientConn = null,
    tls_chunk: []u8 = &.{},

    fn connect(allocator: std.mem.Allocator, cfg: *const Config) !PreloadConn {
        if (cfg.tls_target != null) {
            const tls_client = cfg.tls_client orelse return error.TlsNotConfigured;
            var retries: u64 = 0;
            const fd = try connectTcpBlocking(cfg, &retries);
            errdefer posix.close(fd);
            const tc = try tls_client.newConn(fd);
            errdefer tc.destroy();
            var guard: usize = 0;
            while (true) {
                guard += 1;
                if (guard > 64) return error.TlsHandshakeStalled;
                switch (try tc.handshake()) {
                    .done => break,
                    .want_read, .want_write => continue,
                }
            }
            const chunk = try allocator.alloc(u8, tls.CHUNK_SIZE);
            return .{
                .allocator = allocator,
                .fd = fd,
                .tls_conn = tc,
                .tls_chunk = chunk,
            };
        }
        const fd = try connectBlocking(cfg.socket_path);
        return .{ .allocator = allocator, .fd = fd };
    }

    fn close(self: *PreloadConn) void {
        if (self.tls_conn) |tc| {
            tc.destroy();
            self.tls_conn = null;
        }
        if (self.tls_chunk.len > 0) {
            std.crypto.secureZero(u8, self.tls_chunk);
            self.allocator.free(self.tls_chunk);
            self.tls_chunk = &.{};
        }
        if (self.fd >= 0) {
            posix.close(self.fd);
            self.fd = -1;
        }
    }

    fn writeFrame(
        self: *PreloadConn,
        request_id: u32,
        tag: protocol.Tag,
        payload: []const u8,
    ) !void {
        if (self.tls_conn) |tc| {
            if (payload.len > protocol.MAX_PAYLOAD_LEN) return error.FrameTooLarge;
            const total = protocol.HEADER_LEN + payload.len;
            if (total > self.tls_chunk.len) return error.FrameTooLarge;
            var header: [protocol.HEADER_LEN]u8 = undefined;
            protocol.encodeHeader(&header, request_id, tag, payload.len);
            @memcpy(self.tls_chunk[0..protocol.HEADER_LEN], &header);
            @memcpy(self.tls_chunk[protocol.HEADER_LEN..total], payload);
            defer std.crypto.secureZero(u8, self.tls_chunk[0..total]);
            var off: usize = 0;
            var guard: usize = 0;
            while (off < total) {
                guard += 1;
                if (guard > 64) return error.TlsWriteStalled;
                switch (try tc.writeSome(self.tls_chunk[off..total])) {
                    .written => |n| off += n,
                    .want_write, .want_read => continue,
                }
            }
            return;
        }
        try protocol.writeFrameFd(self.fd, request_id, tag, payload);
    }

    fn readTlsExact(self: *PreloadConn, buf: []u8) !bool {
        const tc = self.tls_conn orelse return false;
        var total: usize = 0;
        var guard: usize = 0;
        while (total < buf.len) {
            guard += 1;
            if (guard > 256) return error.TlsReadStalled;
            switch (try tc.read(buf[total..])) {
                .data => |n| total += n,
                .want_read, .want_write => continue,
                .closed => return false,
            }
        }
        return true;
    }

    fn readFrame(self: *PreloadConn, allocator: std.mem.Allocator) !?protocol.Frame {
        if (self.tls_conn == null) return protocol.readFrameFd(allocator, self.fd);
        var prefix: [protocol.LEN_PREFIX]u8 = undefined;
        if (!try self.readTlsExact(&prefix)) return null;
        const len = std.mem.readInt(u32, &prefix, .little);
        if (len < protocol.MIN_FRAME_LEN) return error.FrameTooShort;
        if (len > protocol.MAX_FRAME_LEN) return error.FrameTooLarge;
        const raw = try allocator.alloc(u8, len);
        if (!try self.readTlsExact(raw)) {
            allocator.free(raw);
            return null;
        }
        return .{
            .request_id = std.mem.readInt(u32, raw[0..4], .little),
            .tag = @enumFromInt(raw[4]),
            .payload = raw[5..],
            .raw = raw,
        };
    }
};

/// Send `total` requests built by `source.encode(index, buf)` over one
/// blocking connection, at most `window` in flight. Any error reply aborts
/// the preload, except `busy` when `busy_retries` is passed: the request is
/// sent again and counted, up to PRELOAD_BUSY_RETRIES_MAX.
fn pipelineRpc(
    conn: *PreloadConn,
    allocator: std.mem.Allocator,
    total: u64,
    source: anytype,
    window: u64,
    busy_retries: ?*u64,
) !void {
    var pbuf: [512]u8 = undefined;
    defer std.crypto.secureZero(u8, pbuf[0..]);
    var sent: u64 = 0;
    var done: u64 = 0;
    while (done < total) {
        while (sent < total and sent - done < window) : (sent += 1) {
            const req = try source.encode(sent, &pbuf);
            try conn.writeFrame(@truncate(sent), req.tag, req.payload);
        }
        var frame = (try conn.readFrame(allocator)) orelse return error.EndOfStream;
        defer {
            std.crypto.secureZero(u8, frame.raw);
            frame.deinit(allocator);
        }
        if (frame.tag == .err) {
            var dec = protocol.FieldDecoder.init(frame.payload);
            const code = dec.readU8() catch 0;
            const msg = dec.readStr() catch "";
            const rid = frame.request_id;
            if (busy_retries) |retries| {
                if (code == @intFromEnum(protocol.ErrorCode.busy)) {
                    if (retries.* == PRELOAD_BUSY_RETRIES_MAX) {
                        std.debug.print("preload busy retry limit reached\n", .{});
                        return error.PreloadFailed;
                    }
                    retries.* += 1;
                    const retry_req = try source.encode(rid, &pbuf);
                    try conn.writeFrame(rid, retry_req.tag, retry_req.payload);
                    continue;
                }
            }
            std.debug.print("preload request {d} failed: code {d} {s}\n", .{ rid, code, msg });
            return error.PreloadFailed;
        }
        done += 1;
    }
}

/// The read-workload preload as an indexed request sequence: the root
/// entity, then each group entity and its edge to the root, then each
/// identity and its membership edge. Group entities are service-account
/// identities: only those keep caller-chosen ids.
const GraphPreload = struct {
    cfg: *const Config,

    fn total(self: GraphPreload) u64 {
        return 1 + 2 * self.cfg.groups() + 2 * self.cfg.preload;
    }

    fn encode(self: GraphPreload, index: u64, out: []u8) !PreloadRequest {
        var kb: [BENCH_KEY_BUF_LEN]u8 = undefined;
        var gb: [BENCH_KEY_BUF_LEN]u8 = undefined;
        if (index == 0) {
            const payload = try encodeCreateIdentity(out, ROOT_GROUP, null);
            return request(.create_identity, payload);
        }
        const groups = self.cfg.groups();
        const g_index = index - 1;
        if (g_index < 2 * groups) {
            const gid = groupId(&gb, g_index / 2);
            if (g_index % 2 == 0) {
                const payload = try encodeCreateIdentity(out, gid, null);
                return request(.create_identity, payload);
            }
            return request(.add_edge, try encodeAddEdge(out, gid, ROOT_GROUP));
        }
        const i_index = g_index - 2 * groups;
        const i = i_index / 2;
        const id = preId(&kb, i);
        if (i_index % 2 == 0) {
            var eb: [BENCH_KEY_BUF_LEN]u8 = undefined;
            return request(.create_identity, try encodeCreateIdentity(out, id, preEmail(&eb, i)));
        }
        return request(.add_edge, try encodeAddEdge(out, id, groupId(&gb, i % groups)));
    }
};

/// Passwords for the first `cfg.passwords` graph-preload identities.
const PasswordPreload = struct {
    cfg: *const Config,

    fn total(self: PasswordPreload) u64 {
        return self.cfg.passwords;
    }

    fn encode(_: PasswordPreload, index: u64, out: []u8) !PreloadRequest {
        var kb: [BENCH_KEY_BUF_LEN]u8 = undefined;
        var pb: [BENCH_KEY_BUF_LEN]u8 = undefined;
        const password = benchPassword(&pb, index);
        defer std.crypto.secureZero(u8, pb[0..password.len]);
        const payload = try encodePasswordPayload(out, preId(&kb, index), password);
        return request(.set_password, payload);
    }
};

/// TOTP credentials for the first `cfg.totp` graph-preload identities.
const TotpPreload = struct {
    cfg: *const Config,

    fn total(self: TotpPreload) u64 {
        return self.cfg.totp;
    }

    fn encode(_: TotpPreload, index: u64, out: []u8) !PreloadRequest {
        var kb: [BENCH_KEY_BUF_LEN]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(out);
        var enc = protocol.FieldEncoder.init(fba.allocator());
        try enc.writeStr(preId(&kb, index));
        try enc.writeOptionalStr(null);
        return request(.set_totp, enc.buf.items);
    }
};

/// `delete_edges` preload for identities `first .. first + count`: each
/// identity, then its `edges` edges to the shared targets.
const DeleteEdgesPreload = struct {
    first: u64,
    count: u64,
    edges: u64,

    fn total(self: DeleteEdgesPreload) u64 {
        return self.count * (self.edges + 1);
    }

    fn encode(self: DeleteEdgesPreload, index: u64, out: []u8) !PreloadRequest {
        var kb: [BENCH_KEY_BUF_LEN]u8 = undefined;
        var tb: [BENCH_KEY_BUF_LEN]u8 = undefined;
        const entity = self.first + index / (self.edges + 1);
        const r = index % (self.edges + 1);
        const id = deId(&kb, entity);
        if (r == 0) return request(.create_identity, try encodeCreateIdentity(out, id, null));
        return request(.add_edge, try encodeAddEdge(out, id, targetId(&tb, r - 1)));
    }
};

fn deleteEdgesPreloadThread(
    allocator: std.mem.Allocator,
    cfg: *const Config,
    part: DeleteEdgesPreload,
    result: *?anyerror,
) void {
    var conn = PreloadConn.connect(allocator, cfg) catch |err| {
        result.* = err;
        return;
    };
    defer conn.close();
    pipelineRpc(&conn, allocator, part.total(), part, PRELOAD_WINDOW, null) catch |err| {
        result.* = err;
    };
}

/// Create `cfg.requests` identities with `cfg.edges_per_entity` edges
/// each, split over `cfg.threads` connections.
fn preloadDeleteEdges(allocator: std.mem.Allocator, cfg: *const Config) !void {
    const n: u64 = cfg.threads;
    const threads = try allocator.alloc(std.Thread, cfg.threads);
    defer allocator.free(threads);
    const results = try allocator.alloc(?anyerror, cfg.threads);
    defer allocator.free(results);
    @memset(results, null);

    var spawned: usize = 0;
    defer for (threads[0..spawned]) |t| t.join();
    for (threads, 0..) |*t, i| {
        const first = cfg.requests * i / n;
        const part = DeleteEdgesPreload{
            .first = first,
            .count = cfg.requests * (i + 1) / n - first,
            .edges = cfg.edges_per_entity,
        };
        const args = .{ allocator, cfg, part, &results[i] };
        t.* = try std.Thread.spawn(.{}, deleteEdgesPreloadThread, args);
        spawned += 1;
    }
    for (threads[0..spawned]) |t| t.join();
    spawned = 0;
    for (results) |r| if (r) |err| return err;
    const edges = cfg.edges_per_entity;
    std.debug.print("preloaded {d} identities with {d} edges each\n", .{ cfg.requests, edges });
}

fn encodeCreateIdentity(out: []u8, id: []const u8, email: ?[]const u8) ![]const u8 {
    var fba = std.heap.FixedBufferAllocator.init(out);
    var enc = protocol.FieldEncoder.init(fba.allocator());
    try enc.writeStr(id);
    try enc.writeStr("Bench User");
    try enc.writeOptionalStr(email);
    try enc.writeU8(1); // service_account: caller-chosen id
    try enc.writeU8(0);
    try enc.writeU64(0);
    try enc.writeU64(0);
    return enc.buf.items;
}

fn encodeAddEdge(out: []u8, from: []const u8, to: []const u8) ![]const u8 {
    var fba = std.heap.FixedBufferAllocator.init(out);
    var enc = protocol.FieldEncoder.init(fba.allocator());
    try enc.writeStr(from);
    try enc.writeStr(EDGE_TYPE);
    try enc.writeStr(to);
    try enc.writeStr("");
    return enc.buf.items;
}

/// Create `cfg.preload` identities with emails, `cfg.groups()` groups
/// under one root group, member_of edges so the read workloads hit real
/// data, and passwords on the first `cfg.passwords` identities. Blocking;
/// errors abort the run. Returns busy replies retried while loading passwords.
fn preload(allocator: std.mem.Allocator, cfg: *const Config) !u64 {
    var conn = try PreloadConn.connect(allocator, cfg);
    defer conn.close();
    const source = GraphPreload{ .cfg = cfg };
    try pipelineRpc(&conn, allocator, source.total(), source, PRELOAD_WINDOW, null);
    var busy_retries: u64 = 0;
    if (cfg.passwords > 0) {
        const passwords = PasswordPreload{ .cfg = cfg };
        try pipelineRpc(
            &conn,
            allocator,
            passwords.total(),
            passwords,
            PASSWORD_PRELOAD_WINDOW,
            &busy_retries,
        );
    }
    if (cfg.totp > 0) {
        const totp = TotpPreload{ .cfg = cfg };
        try pipelineRpc(
            &conn,
            allocator,
            totp.total(),
            totp,
            PASSWORD_PRELOAD_WINDOW,
            &busy_retries,
        );
    }
    std.debug.print("preloaded {d} identities, {d} groups\n", .{ cfg.preload, cfg.groups() });
    return busy_retries;
}

// ============================================================================
// main
// ============================================================================

fn runPreload(allocator: std.mem.Allocator, cfg: *const Config) !u64 {
    if (cfg.preload_mode == .existing) return 0;
    if (cfg.workload.usesDeleteEdges()) {
        try preloadDeleteEdges(allocator, cfg);
        return 0;
    }
    if (cfg.preload > 0) return preload(allocator, cfg);
    return 0;
}

fn threadMain(w: *Worker) void {
    w.run() catch |err| {
        w.run_error = err;
        std.debug.print("thread {d}: {s}\n", .{ w.index, @errorName(err) });
    };
}

const RunStats = struct {
    hist: Histogram = .{},
    op_hists: [OP_COUNT]Histogram = @splat(.{}),
    handshake_hist: Histogram = .{},
    handshakes: u64 = 0,
    handshake_errors: u64 = 0,
    errors: [ERR_KINDS]u64 = @splat(0),
    elapsed_ns: u64 = 0,
    cpu_ns: u64 = 0,
    cpu_us_per_req: f64 = 0,
    answered: u64 = 0,
    succeeded: u64 = 0,
    cd_pairs: u64 = 0,
    err_total: u64 = 0,
    preload_busy_retries: u64 = 0,
    idle_closed: u64 = 0,
    idle_open_ns: u64 = 0,
    connect_retries: u64 = 0,
    seconds: f64 = 0,
    rps: f64 = 0,
    writes_per_s: f64 = 0,
    edges_per_s: f64 = 0,
};

fn mergeStats(cfg: *const Config, workers: []Worker) RunStats {
    var stats: RunStats = .{};
    for (workers) |*w| {
        stats.hist.merge(&w.hist);
        for (0..OP_COUNT) |oi| stats.op_hists[oi].merge(&w.hist_by_op[oi]);
        stats.handshake_hist.merge(&w.handshake_hist);
        stats.handshakes += w.handshakes;
        stats.handshake_errors += w.handshake_errors;
        for (&stats.errors, w.errors) |*e, we| e.* += we;
        if (w.elapsed_ns > stats.elapsed_ns) stats.elapsed_ns = w.elapsed_ns;
        stats.cpu_ns += w.cpu_ns;
        stats.answered += w.answered;
        stats.succeeded += w.succeeded;
        stats.cd_pairs += w.cd_pairs;
        stats.idle_closed += w.idle_closed;
        stats.connect_retries += w.connect_retries;
        if (w.idle_open_ns > stats.idle_open_ns) stats.idle_open_ns = w.idle_open_ns;
    }
    for (stats.errors) |e| stats.err_total += e;
    stats.seconds = @as(f64, @floatFromInt(stats.elapsed_ns)) / 1e9;
    if (stats.seconds > 0) {
        stats.rps = @as(f64, @floatFromInt(stats.succeeded)) / stats.seconds;
        stats.writes_per_s = @as(f64, @floatFromInt(2 * stats.cd_pairs)) / stats.seconds;
        stats.edges_per_s = stats.rps * @as(f64, @floatFromInt(cfg.edges_per_entity));
    }
    if (stats.answered > 0) {
        const cpu = @as(f64, @floatFromInt(stats.cpu_ns)) / 1000.0;
        stats.cpu_us_per_req = cpu / @as(f64, @floatFromInt(stats.answered));
    }
    return stats;
}

fn writeHumanReport(out: *std.Io.Writer, cfg: *const Config, stats: *const RunStats) !void {
    try out.print(
        \\
        \\workload       threads  conns  depth  requests    seconds        rps
        \\{s:<14} {d:>7} {d:>6} {d:>6} {d:>10} {d:>10.3} {d:>10.0}
        \\p50_us={d} p99_us={d} p999_us={d} max_us={d}
        \\
    , .{
        cfg.workload.name(),
        cfg.threads,
        cfg.connections,
        cfg.depth,
        stats.answered,
        stats.seconds,
        stats.rps,
        stats.hist.percentile(50),
        stats.hist.percentile(99),
        stats.hist.percentile(99.9),
        stats.hist.max_us,
    });
    try out.print(
        "bench_cpu_ms={d:.3} bench_cpu_us_per_req={d:.3}\n",
        .{
            @as(f64, @floatFromInt(stats.cpu_ns)) / 1e6,
            stats.cpu_us_per_req,
        },
    );
    if (cfg.tls_target != null) {
        try out.print(
            "tls_handshakes={d} tls_handshake_errors={d} " ++
                "tls_handshake_ms_p50={d:.3} p99={d:.3} max={d:.3}\n",
            .{
                stats.handshakes,
                stats.handshake_errors,
                @as(f64, @floatFromInt(stats.handshake_hist.percentile(50))) / 1000.0,
                @as(f64, @floatFromInt(stats.handshake_hist.percentile(99))) / 1000.0,
                @as(f64, @floatFromInt(stats.handshake_hist.max_us)) / 1000.0,
            },
        );
    }
    if (cfg.workload.usesCreateDelete()) {
        try out.print("writes_per_s={d:.0}\n", .{stats.writes_per_s});
    }
    if (cfg.workload.usesDeleteEdges()) {
        try out.print(
            "edges_per_entity={d} edges_deleted_per_s={d:.0}\n",
            .{ cfg.edges_per_entity, stats.edges_per_s },
        );
    }
    if (cfg.idle > 0) {
        try out.print(
            "idle_connections={d} idle_closed={d} idle_open_ms={d:.3}\n",
            .{ cfg.idle, stats.idle_closed, @as(f64, @floatFromInt(stats.idle_open_ns)) / 1e6 },
        );
    }
    if (stats.connect_retries > 0) {
        try out.print("connect_retries={d}\n", .{stats.connect_retries});
    }
    try out.print("errors={d}", .{stats.err_total});
    for (stats.errors, 0..) |e, i| {
        if (e > 0) try out.print(" {s}={d}", .{ errorName(i), e });
    }
    try out.print("\n", .{});
}

fn writeMachineReport(out: *std.Io.Writer, cfg: *const Config, stats: *const RunStats) !void {
    try out.print(
        "run workload={s} threads={d} connections={d} depth={d} requests={d} " ++
            "seconds={d:.3} rps={d:.0} p50_us={d} p99_us={d} p999_us={d} max_us={d}",
        .{
            cfg.workload.name(),
            cfg.threads,
            cfg.connections,
            cfg.depth,
            stats.answered,
            stats.seconds,
            stats.rps,
            stats.hist.percentile(50),
            stats.hist.percentile(99),
            stats.hist.percentile(99.9),
            stats.hist.max_us,
        },
    );
    if (cfg.workload.usesCreateDelete()) {
        try out.print(" writes_per_s={d:.0}", .{stats.writes_per_s});
    }
    if (cfg.workload.usesDeleteEdges()) {
        try out.print(
            " edges_per_entity={d} edges_deleted_per_s={d:.0}",
            .{ cfg.edges_per_entity, stats.edges_per_s },
        );
    }
    try out.print(
        " idle_connections={d} idle_closed={d} idle_open_ms={d:.3} " ++
            "connect_retries={d} preload_busy_retries={d} errors={d}",
        .{
            cfg.idle,
            stats.idle_closed,
            @as(f64, @floatFromInt(stats.idle_open_ns)) / 1e6,
            stats.connect_retries,
            stats.preload_busy_retries,
            stats.err_total,
        },
    );
    for (stats.errors, 0..) |e, i| {
        try out.print(" err_{s}={d}", .{ errorName(i), e });
    }
    try out.print(
        " bench_cpu_ms={d:.3} bench_cpu_us_per_req={d:.3}",
        .{
            @as(f64, @floatFromInt(stats.cpu_ns)) / 1e6,
            stats.cpu_us_per_req,
        },
    );
    if (cfg.tls_target != null) {
        try out.print(
            " tls_handshakes={d} tls_handshake_errors={d} " ++
                "tls_handshake_ms_p50={d:.3} tls_handshake_ms_p99={d:.3} " ++
                "tls_handshake_ms_max={d:.3}",
            .{
                stats.handshakes,
                stats.handshake_errors,
                @as(f64, @floatFromInt(stats.handshake_hist.percentile(50))) / 1000.0,
                @as(f64, @floatFromInt(stats.handshake_hist.percentile(99))) / 1000.0,
                @as(f64, @floatFromInt(stats.handshake_hist.max_us)) / 1000.0,
            },
        );
    }
    try out.print("\n", .{});
    for (0..OP_COUNT) |oi| {
        const oh = &stats.op_hists[oi];
        if (oh.count == 0) continue;
        const op_val: Op = @enumFromInt(oi);
        try out.print(
            "op_detail op={s} samples={d} p50_us={d} p99_us={d} p999_us={d}\n",
            .{ @tagName(op_val), oh.count, oh.percentile(50), oh.percentile(99), oh.percentile(99.9) },
        );
    }
}

fn writeReport(out: *std.Io.Writer, cfg: *const Config, stats: *const RunStats) !void {
    try writeHumanReport(out, cfg, stats);
    try writeMachineReport(out, cfg, stats);
}

test "bench duration-ms and key-offset parse and mix report per-op percentiles" {
    const alloc = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const args = [_][]const u8{
        "--socket",
        "/tmp/unused.sock",
        "--workload",
        "mix:add_edge_new=50,get=50",
        "--duration-ms",
        "6000",
        "--key-offset",
        "5000000",
        "--preload",
        "1000000",
        "--preload-mode",
        "existing",
    };
    var cfg = try parseArgs(arena.allocator(), &args);
    try std.testing.expectEqual(@as(u64, 6000), cfg.duration_ms);
    try std.testing.expectEqual(@as(u64, 5_000_000), cfg.key_offset);
    _ = &cfg;

    var stats = RunStats{ .seconds = 6.0, .err_total = 0 };
    for (0..100) |i| {
        stats.op_hists[@intFromEnum(Op.get)].record(@intCast(10 + i));
        stats.op_hists[@intFromEnum(Op.add_edge_new)].record(@intCast(200 + i));
    }
    var buf: [8192]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeReport(&w, &cfg, &stats);
    const text = w.buffered();
    try std.testing.expect(std.mem.indexOf(u8, text, "op_detail op=add_edge_new samples=100") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "op_detail op=get samples=100") != null);
}

fn initWorker(
    w: *Worker,
    allocator: std.mem.Allocator,
    cfg: *const Config,
    index: usize,
    delete_next: *std.atomic.Value(u64),
) !void {
    var ep = try born.EvPort.init(allocator);
    errdefer ep.deinit();
    const conns = try allocator.alloc(Conn, cfg.connections);
    errdefer allocator.free(conns);
    const n_threads: usize = cfg.threads;
    const n_threads64: u64 = cfg.threads;
    const idle_len64 = cfg.idle / n_threads64 +
        @intFromBool(@as(u64, @intCast(index)) < cfg.idle % n_threads64);
    const idle_len: usize = @intCast(idle_len64);
    const idle_conns = try allocator.alloc(IdleConn, idle_len);
    errdefer allocator.free(idle_conns);
    w.* = .{
        .index = index,
        .cfg = cfg,
        .allocator = allocator,
        .ep = ep,
        .conns = conns,
        .idle_conns = idle_conns,
        .target = if (cfg.duration_ms > 0)
            std.math.maxInt(u64)
        else
            cfg.requests / n_threads + @intFromBool(index < cfg.requests % n_threads),
        .delete_next = delete_next,
        .rng = std.Random.DefaultPrng.init(0x9e3779b97f4a7c15 +% index),
    };
    @memset(w.conns, .{});
    for (w.conns) |*c| c.read_key = cfg.key_offset;
    @memset(w.idle_conns, .{});
}

fn initWorkers(
    allocator: std.mem.Allocator,
    cfg: *const Config,
    workers: []Worker,
    delete_next: *std.atomic.Value(u64),
) !void {
    var initialized: usize = 0;
    errdefer for (workers[0..initialized]) |*w| w.deinit();
    for (workers, 0..) |*w, i| {
        try initWorker(w, allocator, cfg, i, delete_next);
        initialized += 1;
    }
}

fn deinitWorkers(workers: []Worker) void {
    for (workers) |*w| w.deinit();
}

const WorkerFailureKind = enum { setup, measured };

fn classifyWorkerFailure(run_error: ?anyerror, measurement_started: bool) ?WorkerFailureKind {
    if (run_error == null) return null;
    return if (measurement_started) .measured else .setup;
}

fn reportWorkerFailures(workers: []const Worker) bool {
    var failed = false;
    for (workers) |*w| {
        const err = w.run_error orelse continue;
        failed = true;
        const kind = classifyWorkerFailure(w.run_error, w.measurement_started) orelse continue;
        switch (kind) {
            .setup => {
                if (w.handshake_errors > 0) {
                    std.debug.print(
                        "bench setup failed: thread {d}: {s}; " ++
                            "tls_handshake_errors={d} reason={s}\n",
                        .{ w.index, @errorName(err), w.handshake_errors, w.handshake_reason },
                    );
                } else {
                    std.debug.print(
                        "bench setup failed: thread {d}: {s}; measured run did not start\n",
                        .{ w.index, @errorName(err) },
                    );
                }
            },
            .measured => {
                if (w.handshake_errors > 0) {
                    std.debug.print(
                        "bench measured run failed: thread {d}: {s} " ++
                            "tls_handshake_errors={d} reason={s}\n",
                        .{ w.index, @errorName(err), w.handshake_errors, w.handshake_reason },
                    );
                } else {
                    std.debug.print(
                        "bench measured run failed: thread {d}: {s}\n",
                        .{ w.index, @errorName(err) },
                    );
                }
            },
        }
    }
    return failed;
}

fn spawnAndJoinWorkers(workers: []Worker, threads: []std.Thread) !void {
    var spawned: usize = 0;
    for (workers, threads) |*w, *t| {
        t.* = std.Thread.spawn(.{}, threadMain, .{w}) catch |err| {
            for (threads[0..spawned]) |started| started.join();
            return err;
        };
        spawned += 1;
    }
    for (threads) |t| t.join();
}

fn allocationFailure() u8 {
    std.debug.print("identityd-bench: OutOfMemory\n", .{});
    return 1;
}

fn printUsage(out: *std.Io.Writer) !void {
    try out.writeAll(usage_text);
}

fn cryptoCostMain(config: *const Config) u8 {
    const samples = measureCryptoCost(config) catch |err| {
        std.debug.print("crypto cost measurement failed: {s}\n", .{@errorName(err)});
        return 1;
    };
    const stats = summarizeCryptoCost(&samples);
    var out_buf: [4096]u8 = undefined;
    var fw = std.fs.File.stdout().writerStreaming(&out_buf);
    const out = &fw.interface;
    writeCryptoCostReport(out, config.crypto_runs, &stats) catch |err| {
        std.debug.print("identityd-bench: stdout: {s}\n", .{@errorName(err)});
        return 1;
    };
    out.flush() catch |err| {
        std.debug.print("identityd-bench: stdout flush: {s}\n", .{@errorName(err)});
        return 1;
    };
    return 0;
}

fn descriptorLimitStage(config: *const Config) bool {
    const limit = raiseDescriptorLimit();
    const needed = descriptorRequirement(config.threads, config.connections, config.idle);
    if (needed <= limit) return true;
    std.debug.print(
        "descriptor limit too low: need {d} descriptors " ++
            "(connections plus idle plus 64), limit is {d}\n",
        .{ needed, limit },
    );
    return false;
}

fn preloadStage(allocator: std.mem.Allocator, config: *const Config, busy_retries: *u64) bool {
    busy_retries.* = runPreload(allocator, config) catch |err| {
        std.debug.print("preload failed: {s}\n", .{@errorName(err)});
        return false;
    };
    return true;
}

fn realMain(allocator: std.mem.Allocator) u8 {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // The arena is confined to main-thread data; worker and preload threads
    // allocate from the thread-safe parent allocator.
    const argv = std.process.argsAlloc(a) catch return allocationFailure();
    var config = parseArgs(a, argv[1..]) catch |err| switch (err) {
        error.OutOfMemory => return allocationFailure(),
        error.Help => {
            var help_buf: [1024]u8 = undefined;
            var help_fw = std.fs.File.stdout().writerStreaming(&help_buf);
            const out = &help_fw.interface;
            printUsage(out) catch |write_err| {
                std.debug.print("identityd-bench: stdout: {s}\n", .{@errorName(write_err)});
                return 1;
            };
            out.flush() catch |write_err| {
                std.debug.print("identityd-bench: stdout flush: {s}\n", .{@errorName(write_err)});
                return 1;
            };
            return 0;
        },
        error.InvalidArgs => {
            if (diag_len > 0) std.debug.print("{s}\n", .{diag()});
            std.debug.print("{s}", .{usage_text});
            return 2;
        },
    };
    if (config.credential_crypto) return credentialCryptoMain(allocator);
    if (config.crypto_cost) return cryptoCostMain(&config);
    var tls_client: ?*tls.ClientConfig = null;
    if (config.tls_target) |target| {
        config.tls_addrs = resolveTlsAddresses(a, target) catch |err| {
            std.debug.print("cannot resolve {s}: {s}\n", .{ target.host, @errorName(err) });
            return 1;
        };
        const tc = allocator.create(tls.ClientConfig) catch return allocationFailure();
        tc.* = tls.ClientConfig.init(allocator, .{
            .cert_file = config.tls_cert,
            .cert_key = config.tls_key,
            .ca_bundle = config.tls_ca,
            .host = target.host,
        }) catch |err| {
            allocator.destroy(tc);
            std.debug.print("TLS client configuration failed: {s}\n", .{@errorName(err)});
            return 1;
        };
        tls_client = tc;
        config.tls_client = tc;
    }
    defer if (tls_client) |tc| {
        tc.deinit();
        allocator.destroy(tc);
    };
    if (!descriptorLimitStage(&config)) return 1;
    var preload_busy_retries: u64 = 0;
    if (!preloadStage(allocator, &config, &preload_busy_retries)) return 1;

    const workers = a.alloc(Worker, config.threads) catch return allocationFailure();
    const threads = a.alloc(std.Thread, config.threads) catch return allocationFailure();
    var delete_next = std.atomic.Value(u64).init(0);
    initWorkers(allocator, &config, workers, &delete_next) catch |err| {
        std.debug.print("worker setup failed: {s}\n", .{@errorName(err)});
        return 1;
    };
    defer deinitWorkers(workers);
    spawnAndJoinWorkers(workers, threads) catch |err| {
        std.debug.print("worker spawn failed: {s}\n", .{@errorName(err)});
        return 1;
    };
    if (reportWorkerFailures(workers)) return 1;

    var stats = mergeStats(&config, workers);
    stats.preload_busy_retries = preload_busy_retries;
    var out_buf: [4096]u8 = undefined;
    var fw = std.fs.File.stdout().writerStreaming(&out_buf);
    const stdout = &fw.interface;
    writeReport(stdout, &config, &stats) catch |err| {
        std.debug.print("identityd-bench: stdout: {s}\n", .{@errorName(err)});
        return 1;
    };
    stdout.flush() catch |err| {
        std.debug.print("identityd-bench: stdout flush: {s}\n", .{@errorName(err)});
        return 1;
    };
    if (stats.succeeded == 0 or stats.elapsed_ns == 0) {
        std.debug.print(
            "bench run incomplete: successes={d} errors={d} elapsed_ns={d}\n",
            .{ stats.succeeded, stats.err_total, stats.elapsed_ns },
        );
        return 1;
    }
    return 0;
}

fn exitCode(run_code: u8, leaked: bool) u8 {
    return if (leaked) 1 else run_code;
}

pub fn main() u8 {
    if (builtin.mode == .Debug) {
        var debug_allocator = std.heap.DebugAllocator(.{}).init;
        const code = realMain(debug_allocator.allocator());
        const leaked = debug_allocator.deinit() == .leak;
        if (leaked) std.debug.print("error: memory leak\n", .{});
        return exitCode(code, leaked);
    } else {
        return realMain(std.heap.smp_allocator);
    }
}

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;

fn testArgs(comptime items: []const []const u8) []const []const u8 {
    return items;
}

fn testSocketPair() ![2]posix.fd_t {
    var fds: [2]posix.fd_t = undefined;
    const kind = posix.SOCK.STREAM | posix.SOCK.CLOEXEC;
    if (std.c.socketpair(posix.AF.UNIX, kind, 0, &fds) != 0) {
        return error.SocketPairFailed;
    }
    return fds;
}

test "parseArgs: required socket and defaults" {
    const cfg = try parseArgs(testing.allocator, testArgs(&.{ "--socket", "/tmp/x.sock" }));
    try testing.expectEqualStrings("/tmp/x.sock", cfg.socket_path);
    try testing.expectEqual(@as(u16, 1), cfg.threads);
    try testing.expectEqual(@as(u16, 1), cfg.connections);
    try testing.expectEqual(@as(u16, 1), cfg.depth);
    try testing.expectEqual(@as(u64, 1000), cfg.requests);
    try testing.expectEqual(@as(u64, 0), cfg.preload);
    try testing.expect(std.meta.activeTag(cfg.workload) == .single and cfg.workload.single == .get);
}

test "parseArgs: every option" {
    const cfg = try parseArgs(testing.allocator, testArgs(&.{
        "--socket",      "/tmp/x.sock", "--threads", "4",
        "--connections", "16",          "--depth",   "32",
        "--requests",    "50000",       "--preload", "2000",
        "--workload",    "has_path",
    }));
    try testing.expectEqual(@as(u16, 4), cfg.threads);
    try testing.expectEqual(@as(u16, 16), cfg.connections);
    try testing.expectEqual(@as(u16, 32), cfg.depth);
    try testing.expectEqual(@as(u64, 50000), cfg.requests);
    try testing.expectEqual(@as(u64, 2000), cfg.preload);
    try testing.expect(cfg.workload.single == .has_path);
}

test "parseArgs: missing socket, bad numbers, unknown flags" {
    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{})));
    try testing.expectEqualStrings("--socket or --tls is required", diag());
    try testing.expectError(error.InvalidArgs, parseArgs(
        testing.allocator,
        testArgs(&.{ "--socket", "/tmp/x", "--threads", "abc" }),
    ));
    try testing.expectError(error.InvalidArgs, parseArgs(
        testing.allocator,
        testArgs(&.{ "--socket", "/tmp/x", "--bogus", "1" }),
    ));
    try testing.expectError(error.InvalidArgs, parseArgs(
        testing.allocator,
        testArgs(&.{ "--socket", "/tmp/x", "--threads", "0" }),
    ));
    try testing.expectError(
        error.InvalidArgs,
        parseArgs(testing.allocator, testArgs(&.{"--socket"})),
    );
}

test "parseTlsTarget accepts IP, IPv6 and host forms" {
    const v4 = parseTlsTarget("127.0.0.1:9600").?;
    try testing.expectEqualStrings("127.0.0.1", v4.host);
    try testing.expectEqual(@as(u16, 9600), v4.port);
    const host = parseTlsTarget("localhost:443").?;
    try testing.expectEqualStrings("localhost", host.host);
    try testing.expectEqual(@as(u16, 443), host.port);
    const v6 = parseTlsTarget("[::1]:8443").?;
    try testing.expectEqualStrings("::1", v6.host);
    try testing.expectEqual(@as(u16, 8443), v6.port);

    const bad = [_][]const u8{
        "",            ":443",        "127.0.0.1",
        "127.0.0.1:",  "127.0.0.1:0", "127.0.0.1:65536",
        "127.0.0.1:x", "::1:443",     "[]:443",
        "[::1]",       "[::1]:",      "[::1]:0",
    };
    for (bad) |text| try testing.expect(parseTlsTarget(text) == null);
}

test "parseArgs: tls endpoint and required files" {
    const cfg = try parseArgs(testing.allocator, testArgs(&.{
        "--tls",      "127.0.0.1:9600",
        "--tls-cert", "/certs/client.pem",
        "--tls-key",  "/certs/client.key",
        "--tls-ca",   "/certs/ca.pem",
    }));
    const target = cfg.tls_target.?;
    try testing.expectEqualStrings("127.0.0.1", target.host);
    try testing.expectEqual(@as(u16, 9600), target.port);
    try testing.expectEqualStrings("/certs/client.pem", cfg.tls_cert);
    try testing.expectEqualStrings("/certs/client.key", cfg.tls_key);
    try testing.expectEqualStrings("/certs/ca.pem", cfg.tls_ca);
    try testing.expectEqualStrings("", cfg.socket_path);

    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--tls", "127.0.0.1:9600", "--tls-cert", "/c", "--tls-key", "/k",
    })));
    try testing.expectEqualStrings("--tls-ca is required with --tls", diag());
    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--tls", "127.0.0.1:9600", "--tls-key", "/k", "--tls-ca", "/ca",
    })));
    try testing.expectEqualStrings("--tls-cert is required with --tls", diag());
    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--tls", "127.0.0.1:9600", "--tls-cert", "/c", "--tls-ca", "/ca",
    })));
    try testing.expectEqualStrings("--tls-key is required with --tls", diag());

    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x", "--tls", "127.0.0.1:9600",
    })));
    try testing.expectEqualStrings("--socket and --tls are mutually exclusive", diag());
    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x", "--tls-cert", "/c",
    })));
    try testing.expectEqualStrings(
        "--tls-cert, --tls-key and --tls-ca require --tls",
        diag(),
    );
    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--tls",    "127.0.0.1:bad", "--tls-cert", "/c", "--tls-key", "/k",
        "--tls-ca", "/ca",
    })));
    try testing.expectEqualStrings("bad value '127.0.0.1:bad' for --tls: want HOST:PORT", diag());
}

test "parseArgs: help is its own outcome" {
    try testing.expectError(
        error.Help,
        parseArgs(testing.allocator, testArgs(&.{"--help"})),
    );
    try testing.expectError(
        error.Help,
        parseArgs(testing.allocator, testArgs(&.{ "--socket", "/tmp/x", "--help" })),
    );
}

test "parseArgs: passwords bounds and defaults" {
    const cfg = try parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x.sock", "--preload", "100", "--passwords", "64",
    }));
    try testing.expectEqual(@as(u64, 64), cfg.passwords);

    const get_defaulted = try parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x.sock", "--preload", "100", "--workload", "get",
    }));
    try testing.expectEqual(@as(u64, 0), get_defaulted.passwords);

    const verify_defaulted = try parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x.sock", "--preload", "100", "--workload", "verify",
    }));
    try testing.expectEqual(@as(u64, 100), verify_defaulted.passwords);

    const verify_capped = try parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x.sock", "--preload", "300", "--workload", "verify",
    }));
    try testing.expectEqual(@as(u64, 256), verify_capped.passwords);

    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x", "--preload", "100", "--passwords", "0",
    })));
    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x", "--preload", "100", "--passwords", "101",
    })));
    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x", "--passwords", "1",
    })));

    const verify_cfg = try parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x.sock", "--preload", "1", "--workload", "verify",
    }));
    try testing.expect(verify_cfg.workload.usesVerify());

    const scram_defaulted = try parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x.sock", "--preload", "100", "--workload", "get_scram_credential",
    }));
    try testing.expectEqual(@as(u64, 100), scram_defaulted.passwords);
    try testing.expect(scram_defaulted.workload.usesPasswords());

    const scram_capped = try parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x.sock", "--preload", "300", "--workload", "get_scram_credential",
    }));
    try testing.expectEqual(@as(u64, 256), scram_capped.passwords);

    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x.sock", "--workload", "get_scram_credential",
    })));

    const totp_defaulted = try parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x.sock", "--preload", "100", "--workload", "verify_totp",
    }));
    try testing.expectEqual(@as(u64, 100), totp_defaulted.totp);
    try testing.expectEqual(@as(u64, 0), totp_defaulted.passwords);
    try testing.expect(totp_defaulted.workload.usesVerifyTotp());

    const totp_capped = try parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x.sock", "--preload", "300", "--workload", "verify_totp",
    }));
    try testing.expectEqual(@as(u64, 256), totp_capped.totp);

    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x.sock", "--preload", "10", "--totp", "0",
    })));
    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x.sock", "--preload", "10", "--totp", "11",
    })));
    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x.sock", "--totp", "1",
    })));
    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x.sock", "--workload", "verify_totp",
    })));
}

test "parseWorkload: mix accepts a verify weight" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const w = try parseWorkload(arena.allocator(), "mix:get=99,verify=1");
    try testing.expectEqual(@as(usize, 2), w.mix.len);
    try testing.expect(w.mix[0].op == .get and w.mix[0].weight == 99);
    try testing.expect(w.mix[1].op == .verify and w.mix[1].weight == 1);
    try testing.expect(w.usesVerify());
}

test "parseArgs: crypto cost mode and bounds" {
    const cfg = try parseArgs(testing.allocator, testArgs(&.{
        "--crypto-cost",
        "--runs",
        "5",
        "--argon2-memory-kib",
        "1024",
        "--argon2-iterations",
        "1",
        "--argon2-parallelism",
        "1",
        "--scram-iterations",
        "4096",
    }));
    try testing.expect(cfg.crypto_cost);
    try testing.expectEqual(@as(u32, 5), cfg.crypto_runs);
    try testing.expectEqual(@as(u32, 1024), cfg.argon2_memory_kib);
    try testing.expectEqual(@as(u32, 1), cfg.argon2_iterations);
    try testing.expectEqual(@as(u24, 1), cfg.argon2_parallelism);
    try testing.expectEqual(@as(u32, 4096), cfg.scram_iterations);

    const defaulted = try parseArgs(testing.allocator, testArgs(&.{"--crypto-cost"}));
    try testing.expectEqual(CRYPTO_RUNS_DEFAULT, defaulted.crypto_runs);
    try testing.expectEqual(@as(u32, 19456), defaulted.argon2_memory_kib);
    try testing.expectEqual(@as(u32, 2), defaulted.argon2_iterations);
    try testing.expectEqual(@as(u24, 1), defaulted.argon2_parallelism);
    try testing.expectEqual(crypto.DEFAULT_ITERATIONS, defaulted.scram_iterations);

    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--crypto-cost", "--runs", "0",
    })));
    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--crypto-cost", "--runs", "1001",
    })));
    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--crypto-cost", "--argon2-memory-kib", "7",
    })));
    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--crypto-cost", "--argon2-iterations", "17",
    })));
    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--crypto-cost", "--argon2-parallelism", "9",
    })));
    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--crypto-cost", "--scram-iterations", "0",
    })));
}

test "crypto cost report uses sample medians and rates" {
    const odd_ms = [_]u64{ 3_000_000, 1_000_000, 2_000_000 };
    const even_ms = [_]u64{ 4_000_000, 1_000_000, 3_000_000, 2_000_000 };
    const odd_us = [_]u64{ 3_000, 1_000, 2_000 };

    const argon_hash = summarizeSamples(odd_ms[0..]);
    try testing.expectEqual(@as(u64, 2_000_000), argon_hash.median_ns);
    try testing.expectEqual(@as(u64, 1_000_000), argon_hash.min_ns);
    try testing.expectEqual(@as(u64, 3_000_000), argon_hash.max_ns);
    try testing.expectEqual(@as(f64, 500), argon_hash.per_s);

    const argon_verify = summarizeSamples(even_ms[0..]);
    try testing.expectEqual(@as(u64, 2_500_000), argon_verify.median_ns);
    try testing.expectEqual(@as(f64, 400), argon_verify.per_s);

    const scram = summarizeSamples(odd_ms[0..]);
    const totp = summarizeSamples(odd_us[0..]);
    const stats: CryptoCostStats = .{
        .argon2_hash = argon_hash,
        .argon2_verify = argon_verify,
        .scram_derive = scram,
        .scram_verify = scram,
        .totp_verify = totp,
    };
    var buf: [8192]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buf);
    try writeCryptoCostReport(&writer, 4, &stats);
    const text = writer.buffered();
    try testing.expect(std.mem.indexOf(u8, text, "argon2_hash_ms_p50=2.000") != null);
    try testing.expect(std.mem.indexOf(u8, text, "argon2_hash_per_s=500") != null);
    try testing.expect(std.mem.indexOf(u8, text, "argon2_verify_ms_p50=2.500") != null);
    try testing.expect(std.mem.indexOf(u8, text, "argon2_verify_per_s=400") != null);
    try testing.expect(std.mem.indexOf(u8, text, "totp_verify_us_p50=2.000") != null);
    try testing.expect(std.mem.indexOf(u8, text, "totp_verify_per_s=500000") != null);
}

test "parseArgs: credential crypto mode" {
    const cfg = try parseArgs(testing.allocator, testArgs(&.{"--credential-crypto"}));
    try testing.expect(cfg.credential_crypto);
    try testing.expect(!cfg.crypto_cost);
    try testing.expectError(error.InvalidArgs, parseArgs(
        testing.allocator,
        testArgs(&.{ "--credential-crypto", "--crypto-cost" }),
    ));
    try testing.expectEqualStrings(
        "--crypto-cost and --credential-crypto are mutually exclusive",
        diag(),
    );
}

test "credential crypto ids and keys cover typical and maximum AAD" {
    var id_buf: [credential_crypto.IDENTITY_ID_MAX]u8 = undefined;
    const typical = credentialId(.typical, &id_buf);
    try testing.expectEqual(@as(usize, 31), typical.len);
    const longest = credentialId(.longest, &id_buf);
    try testing.expectEqual(credential_crypto.IDENTITY_ID_MAX, longest.len);

    var key_buf: [credential_crypto.CREDENTIAL_KEY_MAX]u8 = undefined;
    const key = credentialKey(&key_buf, longest, CREDENTIAL_CRYPTO_TYPE_ARGON2ID);
    try testing.expectEqual(credential_crypto.CREDENTIAL_KEY_MAX, key.len);
    try testing.expectEqual(@as(u8, 0), key[longest.len]);
    try testing.expectEqual(CREDENTIAL_CRYPTO_TYPE_ARGON2ID, key[longest.len + 1]);

    var header: [credential_crypto.HEADER_LEN]u8 = @splat(0);
    var aad_buf: [credential_crypto.AAD_MAX]u8 = undefined;
    const aad = try credential_crypto.buildAad(
        &aad_buf,
        credential_crypto.NS_CREDENTIALS,
        key,
        &header,
    );
    try testing.expectEqual(credential_crypto.AAD_MAX, aad.len);
}

test "credential crypto measurement reports percentiles, allocation delta and clock cost" {
    const stats = try measureCredentialCrypto(testing.allocator, 64, 16);
    try testing.expectEqual(@as(usize, 8), stats.cases.len);
    for (stats.cases) |c| {
        try testing.expectEqual(if (c.size > 160) @as(usize, 16) else @as(usize, 64), c.samples);
        try testing.expect(c.seal_open_p50_ns > 0);
        try testing.expect(c.open_p99_ns >= c.open_p50_ns);
        try testing.expect(c.seal_p99_ns >= c.seal_p50_ns);
        try testing.expect(c.batch_mean_ns > 0);
        if (c.alloc_delta_bytes) |delta| {
            try testing.expectEqual(@as(i64, 0), delta);
        }
    }
    try testing.expect(stats.clock_pair_p50_ns > 0);
    try testing.expect(stats.clock_pair_p99_ns >= stats.clock_pair_p50_ns);
    if (stats.alloc_probe_delta_bytes) |delta| {
        try testing.expectEqual(@as(i64, 0), delta);
    }

    var buf: [16384]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buf);
    try writeCredentialCryptoReport(&writer, &stats);
    const text = writer.buffered();
    try testing.expect(std.mem.indexOf(u8, text, "id_kind=typical size=28") != null);
    try testing.expect(std.mem.indexOf(u8, text, "id_kind=longest size=4096") != null);
    try testing.expect(std.mem.indexOf(u8, text, "clock_pair_ns_p50=") != null);
    try testing.expect(std.mem.indexOf(u8, text, "alloc_delta_bytes=0") != null);
}

test "parseArgs: idle connections" {
    const cfg = try parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x.sock", "--idle", "2000",
    }));
    try testing.expectEqual(@as(u64, 2000), cfg.idle);

    const defaulted = try parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x.sock",
    }));
    try testing.expectEqual(@as(u64, 0), defaulted.idle);

    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x", "--idle", "bogus",
    })));
}

test "connect retry decision is bounded and selective" {
    try testing.expect(connectShouldRetry(error.ConnectionRefused, 1));
    try testing.expect(connectShouldRetry(error.WouldBlock, 1));
    try testing.expect(connectShouldRetry(error.ConnectionRefused, CONNECT_RETRIES_MAX - 1));
    try testing.expect(!connectShouldRetry(error.ConnectionRefused, CONNECT_RETRIES_MAX));
    try testing.expect(!connectShouldRetry(error.WouldBlock, CONNECT_RETRIES_MAX));
    try testing.expect(!connectShouldRetry(error.FileNotFound, 1));
    try testing.expect(!connectShouldRetry(error.ConnectionResetByPeer, 1));
    try testing.expect(!connectShouldRetry(error.OutOfMemory, 1));
}

test "worker failures before measurement are setup failures" {
    try testing.expectEqual(
        @as(?WorkerFailureKind, .setup),
        classifyWorkerFailure(error.ConnectionRefused, false),
    );
    try testing.expectEqual(
        @as(?WorkerFailureKind, .measured),
        classifyWorkerFailure(error.ConnectionRefused, true),
    );
    try testing.expectEqual(
        @as(?WorkerFailureKind, null),
        classifyWorkerFailure(null, false),
    );
}

test "descriptor requirement arithmetic includes the reserve" {
    try testing.expectEqual(@as(u64, 2 * 4 + 2000 + 64), descriptorRequirement(2, 4, 2000));
    try testing.expect(descriptorsFit(2072, 2, 4, 2000));
    try testing.expect(!descriptorsFit(2071, 2, 4, 2000));
    try testing.expectEqual(@as(u64, 65), descriptorRequirement(1, 1, 0));
    try testing.expectEqual(
        std.math.maxInt(u64),
        descriptorRequirement(65535, 65535, std.math.maxInt(u64)),
    );
}

test "idle connections spread over workers" {
    const cfg = Config{
        .socket_path = "/tmp/x.sock",
        .threads = 3,
        .connections = 1,
        .idle = 8,
    };
    var delete_next = std.atomic.Value(u64).init(0);
    const workers = try testing.allocator.alloc(Worker, cfg.threads);
    defer testing.allocator.free(workers);
    try initWorkers(testing.allocator, &cfg, workers, &delete_next);
    defer deinitWorkers(workers);

    try testing.expectEqual(@as(usize, 3), workers[0].idle_conns.len);
    try testing.expectEqual(@as(usize, 3), workers[1].idle_conns.len);
    try testing.expectEqual(@as(usize, 2), workers[2].idle_conns.len);
}

test "an idle connection EOF is counted once" {
    const cfg = Config{};
    const empty_conns = try testing.allocator.alloc(Conn, 0);
    defer testing.allocator.free(empty_conns);
    var idle_storage = [_]IdleConn{.{}};
    var delete_next = std.atomic.Value(u64).init(0);
    var w: Worker = .{
        .index = 0,
        .cfg = &cfg,
        .allocator = testing.allocator,
        .ep = try born.EvPort.init(testing.allocator),
        .conns = empty_conns,
        .idle_conns = idle_storage[0..],
        .target = 0,
        .delete_next = &delete_next,
        .rng = std.Random.DefaultPrng.init(0),
    };
    defer w.ep.deinit();

    const fds = try testSocketPair();
    idle_storage[0].fd = fds[0];
    defer if (idle_storage[0].fd >= 0) posix.close(idle_storage[0].fd);
    w.ep.monitorRead(fds[0], @ptrCast(@as(*anyopaque, &idle_storage[0])));
    posix.close(fds[1]);
    const ev: born.Event = .{ .readable = true, .eof = true };
    w.onIdleEvent(&idle_storage[0], &ev);
    try testing.expectEqual(@as(posix.fd_t, -1), idle_storage[0].fd);
    try testing.expectEqual(@as(u64, 1), w.idle_closed);

    w.onIdleEvent(&idle_storage[0], &ev);
    try testing.expectEqual(@as(u64, 1), w.idle_closed);
}

test "report output tolerates zero successes" {
    const cfg = Config{};
    var stats: RunStats = .{ .elapsed_ns = 1_000_000 };
    stats.seconds = 0.001;
    var buf: [4096]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buf);
    try writeReport(&writer, &cfg, &stats);
    const text = writer.buffered();
    try testing.expect(std.mem.indexOf(u8, text, "rps") != null);
    try testing.expect(std.mem.indexOf(u8, text, "errors=0") != null);
    try testing.expect(std.mem.indexOf(u8, text, "preload_busy_retries=0") != null);
    try testing.expect(std.mem.indexOf(u8, text, "idle_connections=0") != null);
    try testing.expect(std.mem.indexOf(u8, text, "idle_closed=0") != null);
    try testing.expect(std.mem.indexOf(u8, text, "idle_open_ms=0.000") != null);
    try testing.expect(std.mem.indexOf(u8, text, "connect_retries=0") != null);
    try testing.expect(std.mem.indexOf(u8, text, "err_verify_false=0") != null);
    try testing.expect(std.mem.indexOf(u8, text, "nan") == null);
    try testing.expect(std.mem.indexOf(u8, text, "inf") == null);
}

test "report output includes connect retries and idle open time" {
    const cfg = Config{ .idle = 5 };
    var stats: RunStats = .{
        .elapsed_ns = 1_000_000,
        .idle_open_ns = 12_345_678,
        .connect_retries = 7,
    };
    stats.seconds = 0.001;
    var buf: [4096]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buf);
    try writeReport(&writer, &cfg, &stats);
    const text = writer.buffered();
    try testing.expect(std.mem.indexOf(u8, text, "idle_open_ms=12.346") != null);
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, text, "connect_retries=7"));
    try testing.expect(std.mem.indexOf(u8, text, "idle_connections=5") != null);
}

test "parseWorkload: single names and verify" {
    var w = try parseWorkload(testing.allocator, "get");
    try testing.expect(w.single == .get);
    w = try parseWorkload(testing.allocator, "verify");
    try testing.expect(w.usesVerify());
    try testing.expect(w.usesPasswords());
    try testing.expect(!w.usesVerifyTotp());
    w = try parseWorkload(testing.allocator, "get_scram_credential");
    try testing.expect(w.single == .get_scram_credential);
    try testing.expect(w.usesPasswords());
    try testing.expect(!w.usesVerify());
    w = try parseWorkload(testing.allocator, "verify_totp");
    try testing.expect(w.single == .verify_totp);
    try testing.expect(w.usesVerifyTotp());
    try testing.expect(!w.usesPasswords());
    try testing.expectError(error.InvalidArgs, parseWorkload(testing.allocator, "frobnicate"));
}

test "parseWorkload: mix weights must sum to 100" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const w = try parseWorkload(a, "mix:get=90,has_edge=8,create_delete=2");
    const entries = w.mix;
    try testing.expectEqual(@as(usize, 3), entries.len);
    try testing.expect(entries[0].op == .get and entries[0].weight == 90);
    try testing.expect(entries[1].op == .has_edge and entries[1].weight == 8);
    try testing.expect(entries[2].op == .create_delete and entries[2].weight == 2);
    try testing.expect(!w.usesVerify());

    try testing.expectError(error.InvalidArgs, parseWorkload(a, "mix:get=90,has_edge=8"));
    try testing.expectEqualStrings("mix weights sum to 98, want 100", diag());
    try testing.expectError(error.InvalidArgs, parseWorkload(a, "mix:get=abc"));
    try testing.expectError(error.InvalidArgs, parseWorkload(a, "mix:bogus=100"));
    try testing.expectError(error.InvalidArgs, parseWorkload(a, "mix:"));
}

test "mix with a positive verify weight reports usesVerify" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const w = try parseWorkload(arena.allocator(), "mix:get=90,verify=10");
    try testing.expect(w.usesVerify());
}

test "encodePayload: credential reads and TOTP requests" {
    var cfg = Config{ .preload = 100, .passwords = 16, .totp = 16 };
    var buf: [256]u8 = undefined;

    const gp = try encodePayload(&buf, .get_scram_credential, &cfg, 0, 0, 42, 0);
    var dec = protocol.FieldDecoder.init(gp);
    try testing.expectEqualStrings("svc:bench-pre-00000042", try dec.readStr());
    try testing.expectEqual(@as(usize, 0), dec.remaining().len);
    try testing.expectEqual(protocol.Tag.get_scram_credential, requestTag(.get_scram_credential, 0));

    const tp = try encodePayload(&buf, .verify_totp, &cfg, 0, 0, 42, 0);
    dec = protocol.FieldDecoder.init(tp);
    try testing.expectEqualStrings("svc:bench-pre-00000042", try dec.readStr());
    try testing.expectEqualStrings("000000", try dec.readStr());
    try testing.expectEqual(@as(usize, 0), dec.remaining().len);
    try testing.expectEqual(protocol.Tag.verify_totp, requestTag(.verify_totp, 0));
}

test "encodePayload shapes match the server decoders" {
    var cfg = Config{ .preload = 100 };
    var buf: [256]u8 = undefined;

    const gp = try encodePayload(&buf, .get, &cfg, 0, 0, 42, 0);
    var dec = protocol.FieldDecoder.init(gp);
    try testing.expectEqualStrings("svc:bench-pre-00000042", try dec.readStr());

    const ep = try encodePayload(&buf, .email, &cfg, 0, 0, 42, 0);
    dec = protocol.FieldDecoder.init(ep);
    try testing.expectEqualStrings("pre00000042@bench.invalid", try dec.readStr());

    const hp = try encodePayload(&buf, .has_edge, &cfg, 0, 0, 65, 0);
    dec = protocol.FieldDecoder.init(hp);
    try testing.expectEqualStrings("svc:bench-pre-00000065", try dec.readStr());
    try testing.expectEqualStrings("member_of", try dec.readStr());
    try testing.expectEqualStrings("svc:bench-grp-000000", try dec.readStr());
}

test "verify password and request wire bytes" {
    var pb: [BENCH_KEY_BUF_LEN]u8 = undefined;
    try testing.expectEqualStrings("bench-password-12", benchPassword(&pb, 12));

    var cfg = Config{ .preload = 100, .passwords = 64 };
    var pbuf: [256]u8 = undefined;
    const payload = try encodePayload(&pbuf, .verify, &cfg, 0, 0, 12, 0);
    const expected_payload =
        "\x16\x00svc:bench-pre-00000012" ++
        "\x11\x00bench-password-12";
    try testing.expectEqualStrings(expected_payload, payload);

    var frame_buf: [128]u8 = undefined;
    protocol.encodeHeader(frame_buf[0..protocol.HEADER_LEN], 42, .verify_password, payload.len);
    @memcpy(frame_buf[protocol.HEADER_LEN..][0..payload.len], payload);
    const wire = frame_buf[0 .. protocol.HEADER_LEN + payload.len];
    const expected_wire =
        "\x30\x00\x00\x00" ++
        "\x2a\x00\x00\x00" ++
        "\x41" ++ expected_payload;
    try testing.expectEqualStrings(expected_wire, wire);
}

test "encodePayload: has_path and create_delete phases" {
    var cfg = Config{ .preload = 100 };
    var buf: [256]u8 = undefined;

    const pp = try encodePayload(&buf, .has_path, &cfg, 0, 0, 7, 0);
    var dec = protocol.FieldDecoder.init(pp);
    try testing.expectEqualStrings("svc:bench-pre-00000007", try dec.readStr());
    try testing.expectEqualStrings("svc:bench-root", try dec.readStr());
    try testing.expectEqualStrings("member_of", try dec.readStr());
    try testing.expectEqual(@as(u8, 4), try dec.readU8());
    try testing.expectEqual(@as(usize, 0), dec.remaining().len);

    const cp = try encodePayload(&buf, .create_delete, &cfg, 3, 0, 11, 0);
    dec = protocol.FieldDecoder.init(cp);
    try testing.expectEqualStrings("svc:bench-cd-3-0-0000000011", try dec.readStr());
    _ = try dec.readStr(); // display name
    try testing.expect((try dec.readOptionalStr()) == null);
    _ = try dec.readU8();
    _ = try dec.readU8();
    _ = try dec.readU64();
    _ = try dec.readU64();
    try testing.expectEqual(@as(usize, 0), dec.remaining().len);

    const dp = try encodePayload(&buf, .create_delete, &cfg, 3, 0, 11, 1);
    dec = protocol.FieldDecoder.init(dp);
    try testing.expectEqualStrings("svc:bench-cd-3-0-0000000011", try dec.readStr());
}

test "parseArgs: delete_edges options and their limits" {
    const cfg = try parseArgs(testing.allocator, testArgs(&.{
        "--socket",           "/tmp/x.sock", "--workload",     "delete_edges",
        "--edges-per-entity", "1025",        "--preload-mode", "existing",
    }));
    try testing.expect(cfg.workload.single == .delete_edges);
    try testing.expectEqual(@as(u32, 1025), cfg.edges_per_entity);
    try testing.expectEqual(PreloadMode.existing, cfg.preload_mode);

    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x", "--edges-per-entity", "65537",
    })));
    try testing.expectError(error.InvalidArgs, parseArgs(testing.allocator, testArgs(&.{
        "--socket", "/tmp/x", "--preload-mode", "maybe",
    })));
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    try testing.expectError(error.InvalidArgs, parseArgs(arena.allocator(), testArgs(&.{
        "--socket", "/tmp/x", "--workload", "mix:get=50,delete_edges=50",
    })));
    try testing.expectEqualStrings("delete_edges cannot be part of a mix", diag());
}

test "delete_edges preload: one create then the edges of each identity" {
    const part = DeleteEdgesPreload{ .first = 10, .count = 2, .edges = 3 };
    try testing.expectEqual(@as(u64, 8), part.total());
    var buf: [512]u8 = undefined;

    const first = try part.encode(0, &buf);
    try testing.expectEqual(protocol.Tag.create_identity, first.tag);
    var dec = protocol.FieldDecoder.init(first.payload);
    try testing.expectEqualStrings("svc:bench-de-0000000010", try dec.readStr());

    const edge = try part.encode(3, &buf);
    try testing.expectEqual(protocol.Tag.add_edge, edge.tag);
    dec = protocol.FieldDecoder.init(edge.payload);
    try testing.expectEqualStrings("svc:bench-de-0000000010", try dec.readStr());
    try testing.expectEqualStrings("member_of", try dec.readStr());
    try testing.expectEqualStrings("svc:bench-tgt-000002", try dec.readStr());

    const second = try part.encode(4, &buf);
    try testing.expectEqual(protocol.Tag.create_identity, second.tag);
    dec = protocol.FieldDecoder.init(second.payload);
    try testing.expectEqualStrings("svc:bench-de-0000000011", try dec.readStr());

    // The measured request deletes the same identity.
    const cfg = Config{};
    const del = try encodePayload(&buf, .delete_edges, &cfg, 0, 0, 11, 0);
    dec = protocol.FieldDecoder.init(del);
    try testing.expectEqualStrings("svc:bench-de-0000000011", try dec.readStr());
    try testing.expectEqual(protocol.Tag.delete_identity, requestTag(.delete_edges, 0));
}

test "graph preload: request sequence covers groups, identities and edges" {
    const cfg = Config{ .preload = 128 };
    const source = GraphPreload{ .cfg = &cfg };
    try testing.expectEqual(@as(u64, 1 + 2 * 2 + 2 * 128), source.total());
    var buf: [512]u8 = undefined;
    try testing.expectEqual(protocol.Tag.create_identity, (try source.encode(0, &buf)).tag);
    try testing.expectEqual(protocol.Tag.create_identity, (try source.encode(1, &buf)).tag);
    try testing.expectEqual(protocol.Tag.add_edge, (try source.encode(2, &buf)).tag);
    const ident = try source.encode(5, &buf);
    try testing.expectEqual(protocol.Tag.create_identity, ident.tag);
    var dec = protocol.FieldDecoder.init(ident.payload);
    try testing.expectEqualStrings("svc:bench-pre-00000000", try dec.readStr());
    const last = try source.encode(source.total() - 1, &buf);
    try testing.expectEqual(protocol.Tag.add_edge, last.tag);
    dec = protocol.FieldDecoder.init(last.payload);
    try testing.expectEqualStrings("svc:bench-pre-00000127", try dec.readStr());
}

test "totp preload sends set_totp with a generated secret" {
    const cfg = Config{ .totp = 3 };
    const source = TotpPreload{ .cfg = &cfg };
    try testing.expectEqual(@as(u64, 3), source.total());
    var buf: [512]u8 = undefined;
    const req = try source.encode(1, &buf);
    try testing.expectEqual(protocol.Tag.set_totp, req.tag);
    var dec = protocol.FieldDecoder.init(req.payload);
    try testing.expectEqualStrings("svc:bench-pre-00000001", try dec.readStr());
    try testing.expect((try dec.readOptionalStr()) == null);
    try testing.expectEqual(@as(usize, 0), dec.remaining().len);
}

test "scram credential and TOTP bool replies complete" {
    const cfg = Config{};
    var w: Worker = .{
        .index = 0,
        .cfg = &cfg,
        .allocator = testing.allocator,
        .ep = undefined,
        .conns = undefined,
        .idle_conns = undefined,
        .target = 1,
        .delete_next = undefined,
        .rng = undefined,
    };
    var conn: Conn = .{ .inflight_n = 1 };
    var slot: Inflight = .{ .used = true, .op = .get_scram_credential };
    var frame: protocol.ParsedFrame = .{
        .request_id = 1,
        .tag = .scram_credential_result,
        .payload = "",
        .consumed = 0,
    };
    w.complete(&conn, &slot, frame, 1000);
    try testing.expectEqual(@as(u64, 1), w.succeeded);

    slot = .{ .used = true, .op = .verify_totp };
    conn.inflight_n = 1;
    const false_payload = [_]u8{0};
    frame.tag = .bool_result;
    frame.payload = &false_payload;
    w.complete(&conn, &slot, frame, 2000);
    try testing.expectEqual(@as(u64, 2), w.succeeded);
    try testing.expectEqual(@as(u64, 0), w.errors[ERR_VERIFY_FALSE]);
}

test "a false verify reply is an error, a true reply succeeds" {
    const cfg = Config{};
    var w: Worker = .{
        .index = 0,
        .cfg = &cfg,
        .allocator = testing.allocator,
        .ep = undefined,
        .conns = undefined,
        .idle_conns = undefined,
        .target = 1,
        .delete_next = undefined,
        .rng = undefined,
    };
    var conn: Conn = .{ .inflight_n = 1 };
    var slot: Inflight = .{ .used = true, .op = .verify };

    const false_payload = [_]u8{0};
    var frame: protocol.ParsedFrame = .{
        .request_id = 1,
        .tag = .bool_result,
        .payload = &false_payload,
        .consumed = 0,
    };
    w.complete(&conn, &slot, frame, 1000);
    try testing.expectEqual(@as(u64, 0), w.succeeded);
    try testing.expectEqual(@as(u64, 1), w.errors[ERR_VERIFY_FALSE]);

    slot.used = true;
    conn.inflight_n = 1;
    const true_payload = [_]u8{1};
    frame.payload = &true_payload;
    w.complete(&conn, &slot, frame, 2000);
    try testing.expectEqual(@as(u64, 1), w.succeeded);
    try testing.expectEqual(@as(u64, 1), w.errors[ERR_VERIFY_FALSE]);
}

const BenchPki = struct {
    tmp: testing.TmpDir,
    dir: []const u8,
    alloc: std.mem.Allocator,

    fn init(alloc: std.mem.Allocator) !BenchPki {
        var tmp = testing.tmpDir(.{});
        errdefer tmp.cleanup();
        var path_buf: [std.fs.max_path_bytes]u8 = undefined;
        const real = try tmp.dir.realpath(".", &path_buf);
        const dir = try alloc.dupe(u8, real);
        errdefer alloc.free(dir);
        const child = try std.process.Child.run(.{
            .allocator = alloc,
            .argv = &.{ "sh", build_options.pki_gen_script, dir, "test" },
        });
        defer alloc.free(child.stdout);
        defer alloc.free(child.stderr);
        switch (child.term) {
            .Exited => |code| if (code != 0) return error.PkiGenFailed,
            else => return error.PkiGenFailed,
        }
        return .{ .tmp = tmp, .dir = dir, .alloc = alloc };
    }

    fn path(self: *const BenchPki, alloc: std.mem.Allocator, name: []const u8) ![]u8 {
        return std.fs.path.join(alloc, &.{ self.dir, name });
    }

    fn combine(
        self: *const BenchPki,
        alloc: std.mem.Allocator,
        out_name: []const u8,
        inputs: []const []const u8,
    ) !void {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(alloc);
        for (inputs) |name| {
            const file_path = try self.path(alloc, name);
            defer alloc.free(file_path);
            const bytes = try std.fs.cwd().readFileAlloc(alloc, file_path, 1 << 20);
            defer alloc.free(bytes);
            try out.appendSlice(alloc, bytes);
        }
        try self.tmp.dir.writeFile(.{ .sub_path = out_name, .data = out.items });
    }

    fn deinit(self: *BenchPki) void {
        self.alloc.free(self.dir);
        self.tmp.cleanup();
    }
};

const test_tls_clients = [_]tls.ClientIdentity{
    .{ .name = "test", .cert_uri = "identityd:client/test", .index = 0 },
};

const FakeServerMode = enum { serve, reject };

const FakeServer = struct {
    alloc: std.mem.Allocator,
    config: ?*tls.TlsConfig,
    mode: FakeServerMode,
    expected: usize,
    listener: born.socket.Listener,
    listener_open: bool = true,
    ep: born.EvPort,
    stop_fds: [2]posix.fd_t,
    accept_thread: ?std.Thread = null,
    handlers: [8]std.Thread = undefined,
    handler_count: usize = 0,
    accepted: usize = 0,
    failed: std.atomic.Value(bool) = .init(false),
    requests: std.atomic.Value(u64) = .init(0),

    const UD_LISTENER: usize = 1;
    const UD_STOP: usize = 2;

    fn init(
        self: *FakeServer,
        alloc: std.mem.Allocator,
        config: ?*tls.TlsConfig,
        mode: FakeServerMode,
        expected: usize,
    ) !void {
        const addr = try born.socket.Address.parseIp4("127.0.0.1", 0);
        var listener = try born.socket.Listener.openTcp(alloc, addr, .{});
        errdefer listener.close();
        var ep = try born.EvPort.init(alloc);
        errdefer ep.deinit();
        const stop_fds = try posix.pipe2(.{ .NONBLOCK = true, .CLOEXEC = true });
        errdefer {
            posix.close(stop_fds[0]);
            posix.close(stop_fds[1]);
        }
        self.* = .{
            .alloc = alloc,
            .config = config,
            .mode = mode,
            .expected = expected,
            .listener = listener,
            .ep = ep,
            .stop_fds = stop_fds,
        };
        try self.listener.register(&self.ep, @ptrFromInt(UD_LISTENER));
        self.ep.monitorRead(self.stop_fds[0], @ptrFromInt(UD_STOP));
        self.accept_thread = try std.Thread.spawn(.{}, acceptMain, .{self});
    }

    fn port(self: *const FakeServer) u16 {
        const addr = self.listener.localAddress() catch return 0;
        if (addr.any.family == posix.AF.INET) {
            return std.mem.bigToNative(u16, addr.in.port);
        }
        return 0;
    }

    fn stop(self: *FakeServer) void {
        if (self.accept_thread == null) return;
        _ = posix.write(self.stop_fds[1], "x") catch {};
        self.accept_thread.?.join();
        self.accept_thread = null;
    }

    fn deinit(self: *FakeServer) void {
        if (self.accept_thread != null) self.stop();
        if (self.listener_open) {
            self.listener.close();
            self.listener_open = false;
        }
        posix.close(self.stop_fds[0]);
        posix.close(self.stop_fds[1]);
        self.ep.deinit();
    }

    fn acceptMain(self: *FakeServer) void {
        var events: [8]born.Event = undefined;
        while (self.accepted < self.expected and !self.failed.load(.acquire)) {
            const n = self.ep.wait(&events, null) catch {
                self.failed.store(true, .release);
                break;
            };
            var saw_stop = false;
            for (events[0..n]) |ev| {
                if (ev.wake) continue;
                const ud = @intFromPtr(ev.udata);
                if (ud == UD_STOP) {
                    saw_stop = true;
                    break;
                }
                if (ud != UD_LISTENER or ev.err) continue;
                self.listener.hintReadable(ev);
                while (true) {
                    var stream: born.socket.PlainNb = .{};
                    const result = self.listener.acceptNb(&stream, null) catch {
                        self.failed.store(true, .release);
                        saw_stop = true;
                        break;
                    };
                    if (result == .want_accept) break;
                    const fd = stream.handle();
                    stream.sock = -1;
                    if (!setBlocking(fd)) {
                        posix.close(fd);
                        self.failed.store(true, .release);
                        saw_stop = true;
                        break;
                    }
                    if (self.handler_count >= self.handlers.len) {
                        posix.close(fd);
                        self.failed.store(true, .release);
                        saw_stop = true;
                        break;
                    }
                    self.handlers[self.handler_count] = std.Thread.spawn(
                        .{},
                        handleThread,
                        .{ self, fd },
                    ) catch {
                        posix.close(fd);
                        self.failed.store(true, .release);
                        saw_stop = true;
                        break;
                    };
                    self.handler_count += 1;
                    self.accepted += 1;
                    if (self.accepted >= self.expected) break;
                }
                if (saw_stop or self.accepted >= self.expected) break;
            }
            if (saw_stop) break;
        }
        if (self.listener_open) {
            self.listener.close();
            self.listener_open = false;
        }
        for (self.handlers[0..self.handler_count]) |t| t.join();
    }

    fn setBlocking(fd: posix.fd_t) bool {
        var flags = posix.fcntl(fd, posix.F.GETFL, 0) catch return false;
        flags &= ~(@as(usize, 1) << @bitOffsetOf(posix.O, "NONBLOCK"));
        _ = posix.fcntl(fd, posix.F.SETFL, flags) catch return false;
        return true;
    }

    fn runHandler(self: *FakeServer, fd: posix.fd_t) void {
        defer posix.close(fd);
        if (self.mode == .reject) return;
        const config = self.config orelse {
            self.failed.store(true, .release);
            return;
        };
        const conn = config.newConn(fd) catch {
            self.failed.store(true, .release);
            return;
        };
        defer conn.destroy();
        var guard: usize = 0;
        while (true) {
            guard += 1;
            if (guard > 100) {
                self.failed.store(true, .release);
                return;
            }
            switch (conn.handshake() catch {
                self.failed.store(true, .release);
                return;
            }) {
                .done => break,
                .want_read, .want_write => continue,
            }
        }
        conn.authorize() catch {
            self.failed.store(true, .release);
            return;
        };
        self.serveConnection(conn);
    }

    fn serveConnection(self: *FakeServer, conn: *tls.ServerConn) void {
        var read_buf: [protocol.MAX_WIRE_LEN]u8 = undefined;
        var read_len: usize = 0;
        var chunk: [tls.CHUNK_SIZE]u8 = undefined;
        while (true) {
            var pos: usize = 0;
            while (true) {
                const frame = protocol.parseFrame(read_buf[pos..read_len]) catch {
                    self.failed.store(true, .release);
                    return;
                } orelse break;
                _ = self.requests.fetchAdd(1, .monotonic);
                const tag: protocol.Tag = switch (frame.tag) {
                    .get_identity, .get_group => .identity_result,
                    else => .ok,
                };
                var header: [protocol.HEADER_LEN]u8 = undefined;
                protocol.encodeHeader(&header, frame.request_id, tag, 0);
                self.writeAll(conn, &chunk, &header) catch {
                    self.failed.store(true, .release);
                    return;
                };
                pos += frame.consumed;
            }
            if (pos > 0) {
                std.mem.copyForwards(u8, read_buf[0 .. read_len - pos], read_buf[pos..read_len]);
                read_len -= pos;
            }
            const step = conn.read(read_buf[read_len..]) catch return;
            switch (step) {
                .data => |n| read_len += n,
                .want_read, .want_write => continue,
                .closed => return,
            }
        }
    }

    fn writeAll(
        self: *FakeServer,
        conn: *tls.ServerConn,
        chunk: []u8,
        data: []const u8,
    ) !void {
        _ = self;
        const w = try conn.write(chunk, data);
        if (w.accepted != data.len) return error.PartialAccepted;
        var pending = w.pending;
        var guard: usize = 0;
        while (pending) : (guard += 1) {
            if (guard > 100) return error.WriteStalled;
            const r = try conn.retry(chunk);
            pending = r.pending;
        }
    }
};

fn handleThread(s: *FakeServer, fd: posix.fd_t) void {
    s.runHandler(fd);
}

test "bench TCP connections set TCP_NODELAY" {
    const addr = try born.socket.Address.parseIp4("127.0.0.1", 0);
    var listener = try born.socket.Listener.openTcp(testing.allocator, addr, .{});
    defer listener.close();
    const bound = try listener.localAddress();
    const port = std.mem.bigToNative(u16, bound.in.port);
    const target = TlsTarget{ .host = "127.0.0.1", .port = port };
    const addrs = try resolveTlsAddresses(testing.allocator, target);
    defer testing.allocator.free(addrs);
    const cfg = Config{ .tls_target = target, .tls_addrs = addrs };
    var retries: u64 = 0;
    const fd = try connectTcpBlocking(&cfg, &retries);
    defer posix.close(fd);
    var value: c_int = 0;
    try posix.getsockopt(fd, posix.IPPROTO.TCP, TCP_NODELAY, std.mem.asBytes(&value));
    try testing.expect(value != 0);
}

test "bench TLS worker completes requests and idle handshakes over TCP" {
    var pki = try BenchPki.init(testing.allocator);
    defer pki.deinit();
    try pki.combine(testing.allocator, "server-chain.pem", &.{ "server.pem", "ca-issuing.pem" });
    const server_cert = try pki.path(testing.allocator, "server-chain.pem");
    defer testing.allocator.free(server_cert);
    const server_key = try pki.path(testing.allocator, "server.key");
    defer testing.allocator.free(server_key);
    const ca_issuing = try pki.path(testing.allocator, "ca-issuing.pem");
    defer testing.allocator.free(ca_issuing);
    const ca_root = try pki.path(testing.allocator, "ca-root.pem");
    defer testing.allocator.free(ca_root);
    const client_cert = try pki.path(testing.allocator, "client.pem");
    defer testing.allocator.free(client_cert);
    const client_key = try pki.path(testing.allocator, "client.key");
    defer testing.allocator.free(client_key);

    var server_config = try tls.TlsConfig.init(testing.allocator, .{
        .cert_file = server_cert,
        .cert_key = server_key,
        .ca_bundle = ca_issuing,
        .ktls = .prefer,
        .clients = &test_tls_clients,
    });
    defer server_config.deinit();
    var client_config = try tls.ClientConfig.init(testing.allocator, .{
        .cert_file = client_cert,
        .cert_key = client_key,
        .ca_bundle = ca_root,
        .host = "127.0.0.1",
    });
    defer client_config.deinit();

    var server: FakeServer = undefined;
    try server.init(testing.allocator, &server_config, .serve, 2);
    defer server.deinit();
    const target = TlsTarget{ .host = "127.0.0.1", .port = server.port() };
    const addrs = try resolveTlsAddresses(testing.allocator, target);
    defer testing.allocator.free(addrs);
    var cfg = Config{
        .tls_target = target,
        .tls_cert = client_cert,
        .tls_key = client_key,
        .tls_ca = ca_root,
        .tls_addrs = addrs,
        .tls_client = &client_config,
        .threads = 1,
        .connections = 1,
        .depth = 4,
        .requests = 200,
        .idle = 1,
        .workload = .{ .single = .get },
    };
    var delete_next = std.atomic.Value(u64).init(0);
    var w: Worker = undefined;
    try initWorker(&w, testing.allocator, &cfg, 0, &delete_next);
    defer w.deinit();
    try w.run();
    try testing.expectEqual(@as(u64, 200), w.answered);
    try testing.expectEqual(@as(u64, 200), w.succeeded);
    try testing.expectEqual(@as(u64, 0), w.errorTotal());
    try testing.expectEqual(@as(u64, 2), w.handshakes);
    try testing.expectEqual(@as(u64, 0), w.handshake_errors);
    try testing.expectEqual(@as(u64, 2), w.handshake_hist.count);
    try testing.expect(w.idle_open_ns > 0);

    var worker_slice = [1]Worker{w};
    const stats = mergeStats(&cfg, worker_slice[0..]);
    var buf: [4096]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buf);
    try writeReport(&writer, &cfg, &stats);
    const text = writer.buffered();
    try testing.expect(std.mem.indexOf(u8, text, "tls_handshakes=2") != null);
    try testing.expect(std.mem.indexOf(u8, text, "tls_handshake_errors=0") != null);
    try testing.expect(std.mem.indexOf(u8, text, "bench_cpu_us_per_req=") != null);
    server.stop();
    try testing.expect(!server.failed.load(.acquire));
    try testing.expectEqual(@as(u64, 200), server.requests.load(.monotonic));
}

test "bench TLS preload runs over a real TLS connection" {
    var pki = try BenchPki.init(testing.allocator);
    defer pki.deinit();
    try pki.combine(testing.allocator, "server-chain.pem", &.{ "server.pem", "ca-issuing.pem" });
    const server_cert = try pki.path(testing.allocator, "server-chain.pem");
    defer testing.allocator.free(server_cert);
    const server_key = try pki.path(testing.allocator, "server.key");
    defer testing.allocator.free(server_key);
    const ca_issuing = try pki.path(testing.allocator, "ca-issuing.pem");
    defer testing.allocator.free(ca_issuing);
    const ca_root = try pki.path(testing.allocator, "ca-root.pem");
    defer testing.allocator.free(ca_root);
    const client_cert = try pki.path(testing.allocator, "client.pem");
    defer testing.allocator.free(client_cert);
    const client_key = try pki.path(testing.allocator, "client.key");
    defer testing.allocator.free(client_key);

    var server_config = try tls.TlsConfig.init(testing.allocator, .{
        .cert_file = server_cert,
        .cert_key = server_key,
        .ca_bundle = ca_issuing,
        .ktls = .prefer,
        .clients = &test_tls_clients,
    });
    defer server_config.deinit();
    var client_config = try tls.ClientConfig.init(testing.allocator, .{
        .cert_file = client_cert,
        .cert_key = client_key,
        .ca_bundle = ca_root,
        .host = "127.0.0.1",
    });
    defer client_config.deinit();
    var server: FakeServer = undefined;
    try server.init(testing.allocator, &server_config, .serve, 1);
    defer server.deinit();
    const target = TlsTarget{ .host = "127.0.0.1", .port = server.port() };
    const addrs = try resolveTlsAddresses(testing.allocator, target);
    defer testing.allocator.free(addrs);
    const cfg = Config{
        .tls_target = target,
        .tls_cert = client_cert,
        .tls_key = client_key,
        .tls_ca = ca_root,
        .tls_addrs = addrs,
        .tls_client = &client_config,
        .preload = 4,
    };
    const source = GraphPreload{ .cfg = &cfg };
    try testing.expectEqual(@as(u64, 0), try runPreload(testing.allocator, &cfg));
    server.stop();
    try testing.expect(!server.failed.load(.acquire));
    try testing.expectEqual(source.total(), server.requests.load(.monotonic));
}

test "bench TLS handshake failure is reported and counted" {
    var pki = try BenchPki.init(testing.allocator);
    defer pki.deinit();
    try pki.combine(testing.allocator, "server-chain.pem", &.{ "server.pem", "ca-issuing.pem" });
    const server_cert = try pki.path(testing.allocator, "server-chain.pem");
    defer testing.allocator.free(server_cert);
    const server_key = try pki.path(testing.allocator, "server.key");
    defer testing.allocator.free(server_key);
    const ca_issuing = try pki.path(testing.allocator, "ca-issuing.pem");
    defer testing.allocator.free(ca_issuing);
    const ca_root = try pki.path(testing.allocator, "ca-root.pem");
    defer testing.allocator.free(ca_root);
    const client_cert = try pki.path(testing.allocator, "client.pem");
    defer testing.allocator.free(client_cert);
    const client_key = try pki.path(testing.allocator, "client.key");
    defer testing.allocator.free(client_key);
    var client_config = try tls.ClientConfig.init(testing.allocator, .{
        .cert_file = client_cert,
        .cert_key = client_key,
        .ca_bundle = ca_root,
        .host = "127.0.0.1",
    });
    defer client_config.deinit();
    var server: FakeServer = undefined;
    try server.init(testing.allocator, null, .reject, 1);
    defer server.deinit();
    const target = TlsTarget{ .host = "127.0.0.1", .port = server.port() };
    const addrs = try resolveTlsAddresses(testing.allocator, target);
    defer testing.allocator.free(addrs);
    var cfg = Config{
        .tls_target = target,
        .tls_cert = client_cert,
        .tls_key = client_key,
        .tls_ca = ca_root,
        .tls_addrs = addrs,
        .tls_client = &client_config,
        .threads = 1,
        .connections = 1,
        .requests = 1,
    };
    var delete_next = std.atomic.Value(u64).init(0);
    var w: Worker = undefined;
    try initWorker(&w, testing.allocator, &cfg, 0, &delete_next);
    defer w.deinit();
    try testing.expectError(error.TlsHandshakeFailed, w.run());
    try testing.expectEqual(@as(u64, 0), w.handshakes);
    try testing.expect(w.handshake_errors >= 1);
    try testing.expect(w.handshake_reason.len > 0);
    server.stop();
    try testing.expect(!server.failed.load(.acquire));
}

test "error buckets track protocol.ErrorCode fields" {
    const fields = @typeInfo(protocol.ErrorCode).@"enum".fields;
    try testing.expectEqual(fields.len + 4, ERR_KINDS);
    inline for (fields, 0..) |f, idx| {
        try testing.expectEqual(idx, errCodeIndex(f.value));
        try testing.expectEqualStrings(f.name, errorName(idx));
    }
    // A wire value outside the enum lands in unknown_code.
    try testing.expectEqual(ERR_UNKNOWN, errCodeIndex(200));
    try testing.expectEqualStrings("unknown_code", errorName(ERR_UNKNOWN));
    try testing.expectEqualStrings("io", errorName(ERR_IO));
    try testing.expectEqualStrings("mismatch", errorName(ERR_MISMATCH));
    try testing.expectEqualStrings("verify_false", errorName(ERR_VERIFY_FALSE));
}
