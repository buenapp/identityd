//! # identityd: Identity Database Daemon
//!
//! Reads `identityd.conf`, opens the LMDB environment and serves the wire
//! protocol on the configured Unix socket and optional TLS listener until
//! SIGTERM or SIGINT. SIGHUP reloads TLS files and `audit_read` permissions.
//!
//! Usage:
//!   identityd --config <path>
//!   identityd --help

const std = @import("std");
const builtin = @import("builtin");
const backend_mod = @import("backend");
const born = @import("born");
const config_mod = @import("config");
const crypto = @import("crypto");
const credential_crypto = @import("credential_crypto");
const credential_key = @import("credential_key");
const credential_store_mod = @import("credential_store");
const audit_store = @import("audit_store");
const lmdb_mod = @import("lmdb_backend");
const server_mod = @import("server");
const stack_guard = @import("stack_guard");
const tls = @import("tls");
const tls_reload = @import("tls_reload");
const restore_guard = @import("restore_guard");
const restore_trace = @import("restore_trace");

const LmdbBackend = lmdb_mod.LmdbBackend;
const Server = server_mod.Daemon(LmdbBackend);
const CredentialStore = credential_store_mod.CredentialStore(LmdbBackend);
const AuditStore = audit_store.AuditStore(LmdbBackend);

/// Largest configuration file accepted.
const MAX_CONFIG_BYTES = 1024 * 1024;

comptime {
    std.debug.assert(config_mod.ARGON2_MEMORY_KIB_LIMIT == crypto.ARGON2_MAX_MEMORY_KIB);
    std.debug.assert(config_mod.ARGON2_ITERATIONS_LIMIT == crypto.ARGON2_MAX_ITERATIONS);
    std.debug.assert(config_mod.ARGON2_PARALLELISM_LIMIT == crypto.ARGON2_MAX_PARALLELISM);
    std.debug.assert(config_mod.SCRAM_ITERATIONS_DEFAULT == crypto.DEFAULT_ITERATIONS);
    std.debug.assert(config_mod.SCRAM_ITERATIONS_MIN == crypto.DEFAULT_ITERATIONS);
    std.debug.assert(config_mod.SCRAM_ITERATIONS_LIMIT == crypto.SCRAM_ITERATIONS_MAX);
}

pub const RunOptions = struct {
    config: config_mod.Config,
    config_path: []const u8 = "",
    pid_file: ?[]const u8 = null,
};

pub const Options = union(enum) {
    help,
    run: RunOptions,
};

pub const LoadError = error{ Usage, ConfigUnreadable, ConfigInvalid, OutOfMemory };

const PID_FILE_ATTEMPTS_MAX: u8 = 8;
const PidOpenHook = if (builtin.is_test) ?*const fn ([]const u8, std.posix.fd_t) void else void;
var pid_before_fstat_hook: PidOpenHook = if (builtin.is_test) null else {};
var pid_open_hook: PidOpenHook = if (builtin.is_test) null else {};

/// Daemon-owned pid file. The descriptor is kept open for the process
/// lifetime so another daemon's path replacement is detected by inode.
/// A zero link count after open (a predecessor unlinked it between open and
/// fstat) retries; a path with more than one link is refused. After locking,
/// the path inode is compared with the descriptor; a predecessor that
/// unlinks and closes between open and lock causes a bounded retry. If a
/// predecessor still holds the lock, create returns PidFileInUse, the daemon
/// prints `pid file <path>: PidFileInUse` and exits 1, and the operator
/// retries the start command.
pub const PidFile = struct {
    fd: std.posix.fd_t = -1,
    path: []const u8 = "",
    dev: std.posix.dev_t = 0,
    ino: std.posix.ino_t = 0,
    active: bool = false,

    pub fn create(path: []const u8) !PidFile {
        var attempt: u8 = 0;
        while (attempt < PID_FILE_ATTEMPTS_MAX) : (attempt += 1) {
            const flags: std.posix.O = .{
                .ACCMODE = .RDWR,
                .CREAT = true,
                .NOFOLLOW = true,
                .CLOEXEC = true,
            };
            const fd = std.posix.open(path, flags, 0o644) catch |err| return err;
            var keep_fd = false;
            defer if (!keep_fd) std.posix.close(fd);
            if (builtin.is_test) {
                if (pid_before_fstat_hook) |hook| hook(path, fd);
            }
            const st = try std.posix.fstat(fd);
            if ((@as(u32, @intCast(st.mode)) & std.posix.S.IFMT) != std.posix.S.IFREG) {
                return error.NotRegular;
            }
            if (st.nlink == 0) continue;
            if (st.nlink > 1) return error.MultipleLinks;
            if (builtin.is_test) {
                if (pid_open_hook) |hook| hook(path, fd);
            }
            var fl = std.c.Flock{
                .start = 0,
                .len = 0,
                .pid = 0,
                .type = std.c.F.WRLCK,
                .whence = 0,
                .sysid = 0,
            };
            _ = std.posix.fcntl(fd, std.c.F.SETLK, @intFromPtr(&fl)) catch |err| switch (err) {
                error.Locked => return error.PidFileInUse,
                else => return err,
            };
            const current = std.posix.fstatat(
                std.posix.AT.FDCWD,
                path,
                std.posix.AT.SYMLINK_NOFOLLOW,
            ) catch |err| switch (err) {
                error.FileNotFound => continue,
                else => return err,
            };
            if (current.dev != st.dev or current.ino != st.ino) continue;
            try std.posix.fchmod(fd, 0o644);
            try std.posix.ftruncate(fd, 0);
            var buf: [32]u8 = undefined;
            const text = try std.fmt.bufPrint(&buf, "{d}\n", .{std.c.getpid()});
            var off: usize = 0;
            while (off < text.len) {
                const n = try std.posix.write(fd, text[off..]);
                if (n == 0) return error.WriteZero;
                off += n;
            }
            try std.posix.fsync(fd);
            keep_fd = true;
            return .{
                .fd = fd,
                .path = path,
                .dev = st.dev,
                .ino = st.ino,
                .active = true,
            };
        }
        return error.PidFileRace;
    }

    /// Unlink only when the path still names the inode this process created,
    /// then close the descriptor. A replacement's file is never removed.
    pub fn cleanup(self: *PidFile) void {
        if (!self.active) return;
        self.active = false;
        const fd = self.fd;
        self.fd = -1;
        defer if (fd >= 0) std.posix.close(fd);
        const st = std.posix.fstatat(
            std.posix.AT.FDCWD,
            self.path,
            std.posix.AT.SYMLINK_NOFOLLOW,
        ) catch |err| switch (err) {
            error.FileNotFound => return,
            else => {
                std.log.warn("pid file {s}: stat failed: {s}", .{ self.path, @errorName(err) });
                return;
            },
        };
        if (st.dev != self.dev or st.ino != self.ino) return;
        std.posix.unlink(self.path) catch |err| switch (err) {
            error.FileNotFound => {},
            else => std.log.warn("pid file {s}: unlink failed: {s}", .{
                self.path,
                @errorName(err),
            }),
        };
    }
};

/// Interpret the command line (`args[0]` is the program name) and load the
/// configuration file. On error `message` describes it for the user. All
/// memory comes from `arena`.
pub fn loadOptions(
    arena: std.mem.Allocator,
    args: []const []const u8,
    message: *[]const u8,
) LoadError!Options {
    var config_path: ?[]const u8 = null;
    var pid_file: ?[]const u8 = null;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) return .help;
        if (std.mem.eql(u8, arg, "--config")) {
            i += 1;
            if (i >= args.len) {
                message.* = "--config requires a path";
                return error.Usage;
            }
            config_path = args[i];
            continue;
        }
        if (std.mem.eql(u8, arg, "--pid-file")) {
            i += 1;
            if (i >= args.len) {
                message.* = "--pid-file requires a path";
                return error.Usage;
            }
            if (args[i].len == 0) {
                message.* = "--pid-file requires a path";
                return error.Usage;
            }
            pid_file = args[i];
            continue;
        }
        message.* = try std.fmt.allocPrint(arena, "unknown argument: {s}", .{arg});
        return error.Usage;
    }

    const path = config_path orelse {
        message.* = "missing --config <path>";
        return error.Usage;
    };

    const text = std.fs.cwd().readFileAlloc(arena, path, MAX_CONFIG_BYTES) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        message.* = try std.fmt.allocPrint(arena, "{s}: {s}", .{ path, @errorName(err) });
        return error.ConfigUnreadable;
    };

    var diag = config_mod.Diagnostic{};
    const config = config_mod.parse(arena, text, &diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        message.* = if (diag.line > 0)
            try std.fmt.allocPrint(arena, "{s}:{d}: {s}", .{ path, diag.line, diag.message })
        else
            try std.fmt.allocPrint(arena, "{s}: {s}", .{ path, @errorName(err) });
        return error.ConfigInvalid;
    };
    var vdiag = config_mod.Diagnostic{};
    config_mod.validate(arena, &config, &vdiag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        message.* = try std.fmt.allocPrint(arena, "{s}: {s}", .{ path, vdiag.message });
        return error.ConfigInvalid;
    };
    return .{ .run = .{
        .config = config,
        .config_path = path,
        .pid_file = pid_file,
    } };
}

/// Make SIGHUP harmless from the first statements of main. On kqueue
/// platforms born.blockSignals is a no-op, so the disposition is set to
/// SIG_IGN until watchHangup installs EVFILT_SIGNAL; on epoll platforms
/// SIGHUP is blocked in the main thread so signalfd can receive it and all
/// later threads inherit the mask.
fn guardStartupHangup() bool {
    if (builtin.os.tag == .windows) return true;
    const sa = std.posix.Sigaction{
        .handler = .{ .handler = std.posix.SIG.IGN },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.HUP, &sa, null);
    born.blockSignals(&.{.hangup}) catch |err| {
        std.log.err("blocking SIGHUP failed: {s}", .{@errorName(err)});
        return false;
    };
    return true;
}

fn mainWithAllocator(allocator: std.mem.Allocator) u8 {
    var early_ep: ?born.EvPort = born.EvPort.init(allocator) catch |err| {
        std.log.err("initializing signal event port failed: {s}", .{@errorName(err)});
        return 1;
    };
    defer if (early_ep) |*ep| ep.deinit();
    server_mod.watchHangup(&early_ep.?) catch |err| {
        std.log.err("watching SIGHUP failed: {s}", .{@errorName(err)});
        return 1;
    };
    return realMain(allocator, &early_ep);
}

fn realMain(allocator: std.mem.Allocator, early_ep: *?born.EvPort) u8 {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const raw_args = std.process.argsAlloc(arena) catch {
        std.log.err("out of memory", .{});
        return 1;
    };
    const args = arena.alloc([]const u8, raw_args.len) catch {
        std.log.err("out of memory", .{});
        return 1;
    };
    for (args, raw_args) |*dst, src| dst.* = src;

    var message: []const u8 = "";
    const options = loadOptions(arena, args, &message) catch |err| {
        if (err == error.OutOfMemory) message = "out of memory";
        std.debug.print("identityd: {s}\n", .{message});
        if (err == error.Usage) std.debug.print("use --help for usage\n", .{});
        return 1;
    };

    switch (options) {
        .help => {
            printUsage() catch return 1;
            return 0;
        },
        .run => |run_options| {
            run(allocator, arena, run_options, early_ep) catch {
                return 1;
            };
            return 0;
        },
    }
}

fn exitCode(run_code: u8, leaked: bool) u8 {
    return if (leaked) 1 else run_code;
}

pub fn main() u8 {
    if (!guardStartupHangup()) return 1;
    if (!stack_guard.seeded()) {
        std.log.err("stack protector guard is not randomized", .{});
        return 1;
    }
    if (builtin.mode == .Debug) {
        var debug_allocator = std.heap.DebugAllocator(.{}).init;
        const code = mainWithAllocator(debug_allocator.allocator());
        const leaked = debug_allocator.deinit() == .leak;
        if (leaked) std.log.err("memory leak", .{});
        return exitCode(code, leaked);
    } else {
        return mainWithAllocator(std.heap.smp_allocator);
    }
}

fn serverOptions(
    arena: std.mem.Allocator,
    config: *const config_mod.Config,
    threads: *const config_mod.Resolved,
    tls_runtime: ?*tls_reload.Runtime,
    ring: *const credential_crypto.KeyRing,
) !server_mod.Options {
    // validate already required at least one uid, so this list is not
    // empty. The client index is kept so Unix and TLS peers name the same
    // `[client.<name>]` section.
    var clients: std.ArrayList(server_mod.UidClient) = .empty;
    for (config.clients, 0..) |client, i| {
        if (client.uid) |uid| {
            try clients.append(arena, .{ .uid = uid, .index = @intCast(i) });
        }
    }
    const backup_clients = try arena.alloc(bool, config.clients.len);
    const audit_read_clients = try arena.alloc(bool, config.clients.len);
    const audit_expunge_clients = try arena.alloc(bool, config.clients.len);
    const client_names = try arena.alloc([]const u8, config.clients.len);
    for (config.clients, 0..) |client, i| {
        backup_clients[i] = client.backup;
        audit_read_clients[i] = client.audit_read;
        audit_expunge_clients[i] = client.audit_expunge;
        client_names[i] = client.name;
    }
    return .{
        .socket_path = config.server.socket,
        .clients = try clients.toOwnedSlice(arena),
        .backup = .{
            .directory = config.backup.directory,
            .max_write_rate = config.backup.max_write_rate,
            .database_path = config.database.path,
            .key_file_path = config.credentials.key_file,
        },
        .backup_clients = backup_clients,
        .audit_read_clients = audit_read_clients,
        .audit_expunge_clients = audit_expunge_clients,
        .client_names = client_names,
        .listen = config.server.listen,
        .tls_runtime = tls_runtime,
        .handshake_threads = threads.handshake_threads,
        .handshake_queue = config.tls.handshake_queue orelse
            config_mod.HANDSHAKE_QUEUE_DEFAULT,
        .handshake_timeout_ms = config.tls.handshake_timeout_ms orelse
            config_mod.HANDSHAKE_TIMEOUT_MS_DEFAULT,
        .max_tls_connections = threads.max_tls_connections,
        .workers = threads.workers,
        .max_connections = threads.max_connections,
        .crypto_threads = threads.crypto_threads,
        .argon2 = .{
            .memory_kib = config.argon2.memory_kib,
            .iterations = config.argon2.iterations,
            .parallelism = @as(u24, config.argon2.parallelism),
        },
        .ring = ring,
        .scram_iterations = config.scram.iterations,
        .writer = .{
            .batch_max = config.database.writer_batch,
            .dirty_keys_max = config.database.writer_dirty_keys,
            .delete_edges_max = config.database.delete_edges_max,
            .queue_capacity = server_mod.writer_queue_groups * config.database.writer_batch,
            .retention_days = config.audit.retention_days,
        },
    };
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
    const initial = std.posix.getrlimit(.NOFILE) catch |err| {
        std.log.warn("reading RLIMIT_NOFILE failed: {s}", .{@errorName(err)});
        return 0;
    };
    var cur = initial.cur;
    if (initial.cur < initial.max) {
        if (std.posix.setrlimit(.NOFILE, .{ .cur = initial.max, .max = initial.max })) |_| {
            cur = initial.max;
        } else |err| {
            std.log.warn("raising RLIMIT_NOFILE to {d} failed: {s}; keeping {d}", .{
                initial.max,
                @errorName(err),
                initial.cur,
            });
        }
    }
    return rlimitDescriptors(cur);
}

fn logResolveError(
    config: *const config_mod.Config,
    cpus: usize,
    nofile: u64,
    err: config_mod.ResolveError,
) void {
    switch (err) {
        error.TooFewReaders => {
            std.log.err("[database] max_readers must be at least workers + 1", .{});
        },
        error.TooFewDescriptors => {
            const budget = config_mod.descriptorBudget(config, cpus, nofile);
            std.log.err("max_connections {d} needs more descriptors than the limit allows " ++
                "({d} available after reserving {d})", .{
                budget.wanted,
                budget.available,
                budget.reserved,
            });
        },
        error.TlsCapAboveMaxConnections => {
            std.log.err("[tls] max_tls_connections is above the resolved max_connections", .{});
        },
    }
}

/// Physical memory in bytes, or null when it cannot be read. The TLS
/// connection budget falls back to 1 GiB when this is null.
fn physicalMemory() ?u64 {
    return std.process.totalSystemMemory() catch |err| {
        std.log.warn("reading physical memory failed ({s})", .{@errorName(err)});
        return null;
    };
}

/// Build the TLS configuration for a configured TCP listener. The client
/// table keeps each `[client.<name>]` index.
fn loadTlsConfig(
    allocator: std.mem.Allocator,
    arena: std.mem.Allocator,
    config: *const config_mod.Config,
) tls.ConfigError!tls.TlsConfig {
    const cert = config.tls.cert orelse return error.CertChain;
    const key = config.tls.key orelse return error.PrivateKey;
    const client_ca = config.tls.client_ca orelse return error.CaBundle;
    var clients: std.ArrayList(tls.ClientIdentity) = .empty;
    for (config.clients, 0..) |client, i| {
        if (client.cert_uri) |uri| {
            try clients.append(arena, .{
                .name = client.name,
                .cert_uri = uri,
                .index = @intCast(i),
            });
        }
    }
    return tls.TlsConfig.init(allocator, .{
        .cert_file = cert,
        .cert_key = key,
        .ca_bundle = client_ca,
        .crl_file = config.tls.crl,
        .ktls = switch (config.tls.ktls orelse .require) {
            .require => .require,
            .prefer => .prefer,
        },
        .clients = try clients.toOwnedSlice(arena),
    });
}

fn reportKeyLoadFailure(
    path: []const u8,
    err: credential_key.LoadError,
    diag: *const credential_key.Diagnostic,
) void {
    switch (err) {
        error.OwnerMismatch, error.InvalidMode => std.debug.print(
            "identityd: [credentials] key_file {s}: {s}: " ++
                "expected owner {d} mode {s}, actual owner {d} mode {o:0>4}\n",
            .{
                path,
                @errorName(err),
                diag.expected_uid orelse 0,
                diag.expected_mode,
                diag.actual_uid orelse 0,
                diag.actual_mode orelse 0,
            },
        ),
        else => {
            if (diag.line > 0) {
                std.debug.print(
                    "identityd: [credentials] key_file {s}: {s} (line {d}: {s})\n",
                    .{ path, @errorName(err), diag.line, diag.reason },
                );
            } else if (diag.reason.len > 0) {
                std.debug.print(
                    "identityd: [credentials] key_file {s}: {s} ({s})\n",
                    .{ path, @errorName(err), diag.reason },
                );
            } else {
                std.debug.print(
                    "identityd: [credentials] key_file {s}: {s}\n",
                    .{ path, @errorName(err) },
                );
            }
        },
    }
}

fn writeStartupFailure(
    w: *std.Io.Writer,
    err: anyerror,
    diag: *const credential_store_mod.StartupDiagnostic,
    db_path: []const u8,
    key_path: []const u8,
    active_key_id: u32,
) !void {
    switch (err) {
        error.PlaintextDatabase => try w.print(
            "identityd: PlaintextDatabase: database at {s} has user records but no credential " ++
                "check records; it is a plaintext database or its check records were removed; " ++
                "create a new database with a provisioned key (doc/design/credential-encryption.md)\n",
            .{db_path},
        ),
        error.MissingDatabaseKey => try w.print(
            "identityd: MissingDatabaseKey: database check record lists key id {x:0>8} " ++
                "missing from [credentials] key_file {s}; restore its key line\n",
            .{ diag.key_id, key_path },
        ),
        error.CredentialCheckFailed => try w.print(
            "identityd: CredentialCheckFailed: check record for key id {x:0>8} failed ({s})\n",
            .{ diag.key_id, diag.reason },
        ),
        error.CredentialHeaderCorrupt => try w.print(
            "identityd: CredentialHeaderCorrupt: malformed credential key or check record " ++
                "(key id {x:0>8}, {s}); restore a valid backup\n",
            .{ diag.key_id, diag.reason },
        ),
        error.ActiveKeyNotInDatabase => try w.print(
            "identityd: ActiveKeyNotInDatabase: active key id {x:0>8} in {s} is not listed " ++
                "by the database check records\n",
            .{ active_key_id, key_path },
        ),
        else => try w.print("identityd: credential startup check failed: {s} ({s})\n", .{
            @errorName(err),
            diag.reason,
        }),
    }
}

fn reportStartupFailure(
    err: anyerror,
    diag: *const credential_store_mod.StartupDiagnostic,
    db_path: []const u8,
    key_path: []const u8,
    active_key_id: u32,
) void {
    var buf: [256]u8 = undefined;
    const w = std.debug.lockStderrWriter(&buf);
    defer std.debug.unlockStderrWriter();
    writeStartupFailure(w, err, diag, db_path, key_path, active_key_id) catch return;
}

const ring_advice_mlock_eperm =
    "locking memory is not permitted: set allow.mlock in the jail's configuration on the host " ++
    "or check sysctl security.bsd.unprivileged_mlock";
const ring_advice_memlock_limit = "check the memlock resource limit";

/// Choose lock-failure advice from the failed syscall and errno without side effects.
fn ringFailureAdvice(failure: credential_key.SyscallFailure) []const u8 {
    if (!std.mem.eql(u8, failure.call, "mlock")) return "";
    if (failure.errno == .PERM) return ring_advice_mlock_eperm;
    return ring_advice_memlock_limit;
}

fn reportRingFailure(err: anyerror, failure: *const credential_key.SyscallFailure) void {
    const advice = ringFailureAdvice(failure.*);
    if (advice.len == 0) {
        std.log.err(
            "locking the credential key ring failed: {s} ({s}, errno {d})",
            .{ @errorName(err), failure.call, @intFromEnum(failure.errno) },
        );
        return;
    }
    std.log.err(
        "locking the credential key ring failed: {s} ({s}, errno {d}); {s}",
        .{ @errorName(err), failure.call, @intFromEnum(failure.errno), advice },
    );
}

/// Format startup listen failure for the step that failed, without side effects.
fn listenFailureMessage(
    buf: []u8,
    step: server_mod.ListenStep,
    err: anyerror,
    socket_path: []const u8,
    tls_addr: []const u8,
) []const u8 {
    const name = @errorName(err);
    const formatted = switch (step) {
        .unix_socket => if (err == error.AddressInUse)
            std.fmt.bufPrint(buf, "another instance is listening on {s}", .{socket_path})
        else
            std.fmt.bufPrint(buf, "listening on {s} failed: {s}", .{ socket_path, name }),
        .tls_listener => if (err == error.AddressInUse)
            std.fmt.bufPrint(buf, "TLS address {s} is already in use", .{tls_addr})
        else
            std.fmt.bufPrint(buf, "listening on TLS address {s} failed: {s}", .{ tls_addr, name }),
        .writer => std.fmt.bufPrint(buf, "writer startup failed: {s}", .{name}),
        .crypto_pool => std.fmt.bufPrint(buf, "crypto pool startup failed: {s}", .{name}),
        .backup_coordinator => std.fmt.bufPrint(buf, "backup coordinator startup failed: {s}", .{name}),
        .tls_reload => std.fmt.bufPrint(buf, "TLS reload thread startup failed: {s}", .{name}),
        .audit_reload => std.fmt.bufPrint(buf, "audit reload thread startup failed: {s}", .{name}),
        .unix_socket_register => std.fmt.bufPrint(buf, "Unix socket registration failed: {s}", .{name}),
    };
    return formatted catch "startup failure message too long";
}

/// Startup message for a failed TLS configuration, naming the key and file.
fn tlsConfigErrorMessage(
    arena: std.mem.Allocator,
    config: *const config_mod.Config,
    err: tls.ConfigError,
) ![]const u8 {
    const source = tls.ReloadSource{
        .cert_file = config.tls.cert orelse "(unset)",
        .cert_key = config.tls.key orelse "(unset)",
        .ca_bundle = config.tls.client_ca orelse "(unset)",
        .crl_file = config.tls.crl,
    };
    return tls.configErrorMessage(arena, &source, err);
}

pub fn run(
    allocator: std.mem.Allocator,
    arena: std.mem.Allocator,
    run_options: RunOptions,
    early_ep: *?born.EvPort,
) !void {
    const config = run_options.config;
    try born.blockSignals(&.{ .terminate, .interrupt, .hangup });
    const cpus = availableCpus();
    const nofile = raiseDescriptorLimit();
    const physmem = physicalMemory();
    const threads = config_mod.resolve(&config, cpus, nofile, physmem) catch |err| {
        logResolveError(&config, cpus, nofile, err);
        return err;
    };
    std.log.info("{d} CPUs: {d} workers, {d} crypto threads, {d} handshake threads, {d} LMDB readers", .{
        cpus,
        threads.workers,
        threads.crypto_threads,
        threads.handshake_threads,
        threads.max_readers,
    });

    const key_path = config.credentials.key_file orelse {
        std.debug.print(
            "identityd: CredentialKeyRequired: [credentials] key_file is not configured\n",
            .{},
        );
        return error.CredentialKeyRequired;
    };
    credential_key.checkKeyPathOutsideDatabase(
        allocator,
        key_path,
        config.database.path,
    ) catch |err| {
        if (err == error.KeyInsideDatabase) {
            std.debug.print(
                "identityd: [credentials] key_file {s} must be outside database directory {s}\n",
                .{ key_path, config.database.path },
            );
        } else {
            std.log.err("checking [credentials] key_file {s} failed: {s}", .{
                key_path,
                @errorName(err),
            });
        }
        return err;
    };
    var file_ring: credential_crypto.KeyRing = .{};
    defer file_ring.wipe();
    var key_diag: credential_key.Diagnostic = .{};
    credential_key.loadKeyFile(
        allocator,
        key_path,
        @intCast(std.posix.geteuid()),
        &file_ring,
        &key_diag,
    ) catch |err| {
        reportKeyLoadFailure(key_path, err, &key_diag);
        return err;
    };

    var tls_runtime: ?tls_reload.Runtime = null;
    if (config.server.listen != null) {
        const initial = loadTlsConfig(allocator, arena, &config) catch |err| {
            if (err == error.OutOfMemory) {
                std.log.err("out of memory", .{});
                return err;
            }
            const msg = tlsConfigErrorMessage(arena, &config, err) catch {
                std.log.err("TLS configuration error: {s}", .{@errorName(err)});
                return err;
            };
            std.debug.print("identityd: {s}\n", .{msg});
            return err;
        };
        tls_runtime = tls_reload.Runtime.initOwned(allocator, initial) catch |err| {
            if (err == error.OutOfMemory) {
                std.log.err("out of memory", .{});
            } else {
                std.log.err("initializing TLS reload failed: {s}", .{@errorName(err)});
            }
            return err;
        };
    }
    defer if (tls_runtime) |*rt| rt.deinit();

    ensureDatabaseDirectory(config.database.path) catch |err| {
        std.debug.print("identityd: cannot create database directory {s}: {s}\n", .{
            config.database.path,
            @errorName(err),
        });
        return err;
    };

    var guard_path_buf: [std.posix.PATH_MAX]u8 = undefined;
    const db_dir = trimTrailingSlashes(config.database.path);
    const guard_path = std.fmt.bufPrint(&guard_path_buf, "{s}/{s}", .{
        db_dir,
        restore_guard.NAME,
    }) catch {
        std.debug.print(
            "identityd: restore guard path for database directory {s} is too long\n",
            .{config.database.path},
        );
        return error.NameTooLong;
    };
    var guard_diag: restore_guard.Diagnostic = .{};
    var guard = restore_guard.Guard.openAt(
        std.posix.AT.FDCWD,
        guard_path,
        @intCast(std.posix.geteuid()),
        &guard_diag,
    ) catch |err| {
        std.debug.print(
            "identityd: restore guard {s}: {s}: {s} (database directory {s})\n",
            .{ guard_path, @errorName(err), guard_diag.detail(), config.database.path },
        );
        return err;
    };
    var guard_released = false;
    defer if (!guard_released) guard.close();
    guard.lock(.shared, &guard_diag) catch |err| switch (err) {
        error.Locked => {
            std.debug.print(
                "identityd: RestoreInProgress: restore guard {s} for database directory {s} is held by a restore\n",
                .{ guard_path, config.database.path },
            );
            return error.RestoreInProgress;
        },
        else => {
            std.debug.print(
                "identityd: restore guard {s}: {s}: {s} (database directory {s})\n",
                .{ guard_path, @errorName(err), guard_diag.detail(), config.database.path },
            );
            return err;
        },
    };

    std.log.info("argon2id memory {d} KiB, {d} iterations, {d} lanes; SCRAM iterations {d}", .{
        config.argon2.memory_kib,
        config.argon2.iterations,
        config.argon2.parallelism,
        config.scram.iterations,
    });
    std.log.info("opening database at {s}", .{config.database.path});
    var db = LmdbBackend.open(config.database.path, .{
        .max_namespaces = 16,
        .map_size = config.database.map_size,
        .create = true,
        .namespaces = &server_mod.NAMESPACES,
        .max_readers = threads.max_readers,
    }) catch |err| {
        std.log.err("opening database at {s} failed: {s}", .{
            config.database.path,
            @errorName(err),
        });
        return err;
    };
    var db_closed = false;
    defer if (!db_closed) db.close();

    var startup_batch = db.writeBatch() catch |err| {
        std.log.err("starting credential startup transaction failed: {s}", .{@errorName(err)});
        return err;
    };
    var startup: credential_store_mod.Startup = .{};
    var startup_diag: credential_store_mod.StartupDiagnostic = .{};
    CredentialStore.startupIn(
        &startup_batch,
        &file_ring,
        &startup,
        &startup_diag,
    ) catch |err| {
        startup_batch.abort();
        reportStartupFailure(
            err,
            &startup_diag,
            config.database.path,
            key_path,
            file_ring.active_key_id,
        );
        return err;
    };
    if (startup_diag.created_check or startup_diag.created_schema_marker) {
        startup_batch.commit() catch |err| {
            std.log.err("committing the initial credential state failed: {s}", .{
                @errorName(err),
            });
            return err;
        };
    } else {
        startup_batch.abort();
    }

    // Audit startup and restore sidecar consumption run in one place before
    // writer, workers or listeners start (guard already held shared).
    const now_ts = std.posix.clock_gettime(.REALTIME) catch |err| {
        std.log.err("reading the clock for audit startup failed: {s}", .{@errorName(err)});
        return err;
    };
    // Follow directory path symlinks like LMDB and the restore guard do.
    // Sidecar files inside the opened directory still use O_NOFOLLOW.
    const target_dir_fd = std.posix.openat(std.posix.AT.FDCWD, db_dir, .{
        .ACCMODE = .RDONLY,
        .DIRECTORY = true,
        .CLOEXEC = true,
    }, 0) catch |err| {
        std.log.err("opening database directory for restore sidecar check failed: {s}", .{@errorName(err)});
        return err;
    };
    defer std.posix.close(target_dir_fd);
    var restore_diag: restore_trace.Diag = .{};
    _ = restore_trace.runStartup(
        &db,
        target_dir_fd,
        @intCast(std.posix.geteuid()),
        @intCast(@max(now_ts.sec, 0)),
        @intCast(@max(now_ts.nsec, 0)),
        &restore_diag,
    ) catch |err| {
        std.log.err("audit log / restore sidecar startup failed: {s} ({s})", .{
            restore_diag.text(),
            @errorName(err),
        });
        return err;
    };

    var ring_failure: credential_key.SyscallFailure = .{};
    const process_ring = credential_key.initLocked(&ring_failure) catch |err| {
        reportRingFailure(err, &ring_failure);
        return err;
    };
    defer credential_key.wipeAndUnlock(process_ring);
    process_ring.active_key_id = startup.active_key_id;
    for (startup.idsSlice()) |key_id| {
        const key = file_ring.lookup(key_id) orelse {
            std.log.err("verified database key id {x:0>8} missing from key file", .{key_id});
            return error.MissingDatabaseKey;
        };
        process_ring.add(key_id, key) catch |err| {
            std.log.err("building the credential key ring failed: {s}", .{@errorName(err)});
            return err;
        };
    }
    file_ring.wipe();
    var verified_buf: [1024]u8 = undefined;
    var verified_writer: std.Io.Writer = .fixed(&verified_buf);
    verified_writer.print("active={x:0>8} ids=", .{startup.active_key_id}) catch {};
    for (startup.idsSlice(), 0..) |key_id, i| {
        verified_writer.print("{s}{x:0>8}", .{
            if (i == 0) "" else ",",
            key_id,
        }) catch {};
    }
    std.log.info("credential key ring ready: {s}", .{verified_writer.buffered()});

    var pid_file: ?PidFile = null;
    if (run_options.pid_file) |path| {
        pid_file = PidFile.create(path) catch |err| {
            std.debug.print("identityd: pid file {s}: {s}\n", .{ path, @errorName(err) });
            return err;
        };
    }
    var pid_cleaned = false;
    defer if (!pid_cleaned) {
        if (pid_file) |*p| p.cleanup();
    };

    var srv: Server = undefined;
    var options = try serverOptions(
        arena,
        &config,
        &threads,
        if (tls_runtime) |*rt| rt else null,
        process_ring,
    );
    options.event_port = early_ep.*;
    options.config_path = run_options.config_path;
    early_ep.* = null;
    try srv.init(allocator, &db, options);
    var srv_deinitialized = false;
    defer if (!srv_deinitialized) srv.deinit();

    srv.installSignalHandlers() catch |err| {
        std.log.err("installing signal handlers failed: {s}", .{@errorName(err)});
        return err;
    };
    srv.listen() catch |err| {
        var msg_buf: [std.posix.PATH_MAX + 256]u8 = undefined;
        const msg = listenFailureMessage(
            &msg_buf,
            srv.listen_step,
            err,
            config.server.socket,
            config.server.listen orelse "(unconfigured)",
        );
        std.log.err("{s}", .{msg});
        return err;
    };
    std.log.info("identityd ready", .{});
    try srv.serve();
    logRunStats(&srv);
    // Release service resources in shutdown order: daemon finish already
    // stopped listeners, workers, writer and pool; deinit stops the backup
    // coordinator, then the database closes, then the pid file is removed.
    srv.deinit();
    srv_deinitialized = true;
    db.close();
    db_closed = true;
    guard.close();
    guard_released = true;
    if (pid_file) |*p| p.cleanup();
    pid_cleaned = true;
    std.log.info("identityd stopped", .{});
}

fn trimTrailingSlashes(path: []const u8) []const u8 {
    var end = path.len;
    while (end > 1 and path[end - 1] == '/') end -= 1;
    return path[0..end];
}

/// Create a missing database directory with mode 0700, creating parents as
/// before. Existing paths are left untouched, including their mode.
fn ensureDatabaseDirectory(path: []const u8) !void {
    const trimmed = trimTrailingSlashes(path);
    if (trimmed.len == 0) return error.NameTooLong;
    const before = std.posix.fstatat(
        std.posix.AT.FDCWD,
        trimmed,
        std.posix.AT.SYMLINK_NOFOLLOW,
    ) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    if (before != null) return;
    const parent = std.fs.path.dirname(trimmed) orelse ".";
    try std.fs.cwd().makePath(parent);
    std.posix.mkdir(trimmed, 0o700) catch |err| switch (err) {
        error.PathAlreadyExists => return,
        else => return err,
    };
    const fd = try std.posix.openat(
        std.posix.AT.FDCWD,
        trimmed,
        .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true },
        0,
    );
    defer std.posix.close(fd);
    try std.posix.fchmod(fd, 0o700);
}

fn logRunStats(srv: *Server) void {
    for (srv.workers) |*w| {
        const s = w.stats;
        std.log.info("worker {d}: connections={d} requests={d} reads={d} " ++
            "read_allocations={d} batches={d} internal={d} buffers_allocated={d} " ++
            "buffers_peak={d} buffers_retained_bytes={d} tls_accepted={d} " ++
            "tls_eof_errors={d} tls_key_update_failures={d} tls_drained={d} " ++
            "tls_shutdown_failures={d} tls_sent_records={d}", .{
            w.index,
            s.accepted,
            s.requests,
            s.reads,
            s.read_allocations,
            s.batches,
            s.internal_replies,
            w.pool.allocations,
            w.pool.peak_outstanding_buffers,
            w.pool.retained_bytes,
            s.tls_accepted,
            s.tls_eof_errors,
            s.tls_key_update_failures,
            s.tls_drained,
            s.tls_shutdown_failures,
            s.tls_sent_records,
        });
    }
    const groups = srv.writer_core.stats_groups.load(.monotonic);
    const ops = srv.writer_core.stats_ops.load(.monotonic);
    const avg_ops = if (groups > 0)
        @as(f64, @floatFromInt(ops)) / @as(f64, @floatFromInt(groups))
    else
        0.0;
    std.log.info("writer: groups={d} ops={d} avg_group_ops={d:.2} max_group_ops={d} " ++
        "grows={d} audit_cleaned={d} cleanup_txns={d} cleanup_failures={d} " ++
        "filter_rebuilds={d} rebuild_us_total={d} rebuild_us_max={d} guard_persists={d}", .{
        groups,
        ops,
        avg_ops,
        srv.writer_core.stats_group_ops_max.load(.monotonic),
        srv.writer_core.stats_grows.load(.monotonic),
        srv.writer_core.stats_cleanup_records.load(.monotonic),
        srv.writer_core.stats_cleanup_txns.load(.monotonic),
        srv.writer_core.stats_cleanup_failures.load(.monotonic),
        srv.writer_core.stats_filter_rebuilds.load(.monotonic),
        srv.writer_core.stats_filter_rebuild_ns_total.load(.monotonic) / std.time.ns_per_us,
        srv.writer_core.stats_filter_rebuild_ns_max.load(.monotonic) / std.time.ns_per_us,
        srv.writer_core.stats_guard_persists.load(.monotonic),
    });
    const ts = srv.tlsStats();
    if (ts.accepted > 0 or ts.handshakes > 0 or ts.refusals > 0) {
        std.log.info("tls: accepted={d} handshakes={d} refusals={d} timeouts={d} " ++
            "verify_failures={d} crl_failures={d} offload_failures={d} " ++
            "handovers={d} handover_failures={d} pauses={d} rejected_queue={d} " ++
            "rejected_max_tls={d} rejected_max_connections={d} ktls={d} " ++
            "ktls_tx={d} ktls_rx={d} sw={d}", .{
            ts.accepted,
            ts.handshakes,
            ts.refusals,
            ts.timeouts,
            ts.verify_failures,
            ts.crl_failures,
            ts.offload_failures,
            ts.handovers,
            ts.handover_failures,
            ts.pauses,
            ts.rejected_queue,
            ts.rejected_max_tls,
            ts.rejected_max_connections,
            ts.ktls,
            ts.ktls_tx,
            ts.ktls_rx,
            ts.sw,
        });
    }
}

/// CPUs this process may run on: its cpuset on FreeBSD (so a daemon
/// started under `cpuset -l` sizes itself to that set), the online count
/// elsewhere, and 1 when neither can be read.
fn availableCpus() usize {
    if (builtin.os.tag == .freebsd) {
        if (freebsdAffinityCount()) |n| return n;
    }
    return std.Thread.getCpuCount() catch |err| {
        std.log.warn("cannot read the CPU count ({s}); assuming 1", .{@errorName(err)});
        return 1;
    };
}

/// cpuset(2): CPU_LEVEL_WHICH, CPU_WHICH_PID, id -1 is this process.
extern "c" fn cpuset_getaffinity(
    level: c_int,
    which: c_int,
    id: i64,
    size: usize,
    mask: *anyopaque,
) c_int;
const CPU_LEVEL_WHICH: c_int = 3;
const CPU_WHICH_PID: c_int = 2;
/// Larger than any FreeBSD CPU_MAXSIZE (1024 bits).
const CPUSET_WORDS = 64;

fn freebsdAffinityCount() ?usize {
    var mask: [CPUSET_WORDS]u64 = @splat(0);
    const size = @sizeOf(@TypeOf(mask));
    const rc = cpuset_getaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1, size, &mask);
    if (rc != 0) {
        std.log.warn("cpuset_getaffinity failed: errno {d}", .{@intFromEnum(std.posix.errno(-1))});
        return null;
    }
    var n: usize = 0;
    for (mask) |word| n += @popCount(word);
    return if (n == 0) null else n;
}

fn printUsage() !void {
    var buf: [1024]u8 = undefined;
    var stdout = std.fs.File.stdout().writerStreaming(&buf);
    const out = &stdout.interface;
    try out.writeAll(
        \\identityd: identity database daemon
        \\
        \\Usage: identityd --config <path> [--pid-file <path>]
        \\
        \\Options:
        \\  --config <path>     Configuration file (identityd.conf)
        \\  --pid-file <path>   Write and own the service pid file
        \\  --help, -h          Show this help
        \\
    );
    try out.flush();
}

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;

fn tmpPath(buf: []u8, tmp: *testing.TmpDir, name: []const u8) ![]const u8 {
    return backend_mod.testTmpPath(tmp, buf, name);
}

const PidHookAction = enum { replace_once, unlink_once, replace_every };
const PidHookState = struct {
    action: PidHookAction,
    tmp: *testing.TmpDir,
    name: []const u8,
    calls: u32 = 0,
    changes: u32 = 0,

    fn run(self: *PidHookState, path: []const u8, fd: std.posix.fd_t) void {
        _ = fd;
        self.calls += 1;
        const changes_path = switch (self.action) {
            .replace_once, .unlink_once => self.changes == 0,
            .replace_every => true,
        };
        if (!changes_path) return;
        self.changes += 1;
        std.posix.unlink(path) catch {};
        if (self.action == .unlink_once) return;
        self.tmp.dir.writeFile(.{ .sub_path = self.name, .data = "replacement\n" }) catch {};
    }
};
var pid_hook_state: ?*PidHookState = null;
fn testPidOpenHook(path: []const u8, fd: std.posix.fd_t) void {
    if (pid_hook_state) |state| state.run(path, fd);
}

fn pidFileMatchesPath(pf: *const PidFile, path: []const u8) !bool {
    const fd_stat = try std.posix.fstat(pf.fd);
    const path_stat = try std.posix.fstatat(
        std.posix.AT.FDCWD,
        path,
        std.posix.AT.SYMLINK_NOFOLLOW,
    );
    return fd_stat.dev == path_stat.dev and fd_stat.ino == path_stat.ino;
}

test "--config with a valid file loads it" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(.{ .sub_path = "identityd.conf", .data = 
        \\[server]
        \\socket = /tmp/test.sock
        \\max_connections = 8
        \\[database]
        \\path = /tmp/test-db
        \\[client.admin]
        \\uid = 0
        \\
    });
    var buf: [128]u8 = undefined;
    const path = try tmpPath(&buf, &tmp, "identityd.conf");

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var message: []const u8 = "";
    const options = try loadOptions(
        arena.allocator(),
        &.{ "identityd", "--config", path },
        &message,
    );
    const config = options.run.config;
    try testing.expectEqualStrings("/tmp/test.sock", config.server.socket);
    try testing.expectEqual(@as(?u32, 8), config.server.max_connections);
    try testing.expectEqualStrings("/tmp/test-db", config.database.path);
    try testing.expectEqual(@as(usize, 1), config.clients.len);
    try testing.expectEqual(@as(u32, 0), config.clients[0].uid.?);
}

test "--config with a missing file reports the path" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [128]u8 = undefined;
    const path = try tmpPath(&buf, &tmp, "absent.conf");

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var message: []const u8 = "";
    try testing.expectError(error.ConfigUnreadable, loadOptions(
        arena.allocator(),
        &.{ "identityd", "--config", path },
        &message,
    ));
    try testing.expect(std.mem.startsWith(u8, message, path));
    try testing.expect(std.mem.endsWith(u8, message, "FileNotFound"));
}

test "--config with a syntax error reports path:line: message" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(.{ .sub_path = "bad.conf", .data = "[server]\n[database\n" });
    var buf: [128]u8 = undefined;
    const path = try tmpPath(&buf, &tmp, "bad.conf");

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var message: []const u8 = "";
    try testing.expectError(error.ConfigInvalid, loadOptions(
        arena.allocator(),
        &.{ "identityd", "--config", path },
        &message,
    ));
    var expected_buf: [192]u8 = undefined;
    const expected = try std.fmt.bufPrint(&expected_buf, "{s}:2: bad section header", .{path});
    try testing.expectEqualStrings(expected, message);
}

test "stack protector guard is randomized before main" {
    var value = stack_guard.value();
    try testing.expect(stack_guard.seeded());
    try testing.expect(value != stack_guard.compiler_rt_guard);
    if (stack_guard.ownsGuard()) {
        const bytes = std.mem.asBytes(&value);
        try testing.expectEqual(@as(u8, 0), bytes[0]);
        for (bytes[1..]) |b| try testing.expect(b != 0);
    }
}

// A cert_uri-only client before a uid client occupies an earlier
// config.clients index; the Unix client entry keeps the uid client's
// index so both transports identify the same client.
test "serverOptions keeps the config.clients index of a uid client" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var diag = config_mod.Diagnostic{};
    const config = try config_mod.parse(arena.allocator(),
        \\[server]
        \\socket = /run/x.sock
        \\[client.web]
        \\cert_uri = identityd:client/web
        \\[client.admin]
        \\uid = 0
        \\
    , &diag);
    const threads = config_mod.Resolved{
        .workers = 1,
        .crypto_threads = 1,
        .max_readers = 10,
        .max_connections = 8,
        .handshake_threads = 1,
        .max_tls_connections = 8,
        .descriptors_available = 100,
    };
    var ring: credential_crypto.KeyRing = .{};
    defer ring.wipe();
    const options = try serverOptions(arena.allocator(), &config, &threads, null, &ring);
    try testing.expectEqual(@as(usize, 1), options.clients.len);
    try testing.expectEqual(@as(u32, 0), options.clients[0].uid);
    try testing.expectEqual(@as(u32, 1), options.clients[0].index);
    try testing.expectEqual(&ring, options.ring);
}

test "tlsConfigErrorMessage names the key and file for each failure" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var diag = config_mod.Diagnostic{};
    const config = try config_mod.parse(a,
        \\[server]
        \\socket = /run/x.sock
        \\listen = 127.0.0.1:9600
        \\[tls]
        \\cert = /etc/tls/cert.pem
        \\key = /etc/tls/key.pem
        \\client_ca = /etc/tls/ca.pem
        \\crl = /etc/tls/crl.pem
        \\[client.web]
        \\cert_uri = identityd:client/web
        \\uid = 0
        \\
    , &diag);
    const cases = [_]struct { err: tls.ConfigError, want: []const u8 }{
        .{
            .err = error.CertChain,
            .want = "[tls] cert /etc/tls/cert.pem: cannot load the server certificate chain",
        },
        .{
            .err = error.CertNotFound,
            .want = "[tls] cert /etc/tls/cert.pem: no such file",
        },
        .{
            .err = error.CertPermissionDenied,
            .want = "[tls] cert /etc/tls/cert.pem: permission denied",
        },
        .{
            .err = error.CertIsDirectory,
            .want = "[tls] cert /etc/tls/cert.pem: is a directory",
        },
        .{
            .err = error.PrivateKey,
            .want = "[tls] key /etc/tls/key.pem: cannot load the private key",
        },
        .{
            .err = error.KeyNotFound,
            .want = "[tls] key /etc/tls/key.pem: no such file",
        },
        .{
            .err = error.KeyPermissionDenied,
            .want = "[tls] key /etc/tls/key.pem: permission denied",
        },
        .{
            .err = error.KeyIsDirectory,
            .want = "[tls] key /etc/tls/key.pem: is a directory",
        },
        .{
            .err = error.EncryptedKey,
            .want = "[tls] key /etc/tls/key.pem: the key is encrypted, " ++
                "a key without a passphrase is needed",
        },
        .{
            .err = error.KeyMismatch,
            .want = "[tls] key /etc/tls/key.pem and [tls] cert /etc/tls/cert.pem: " ++
                "the key does not match the certificate",
        },
        .{
            .err = error.ServerLeafEku,
            .want = "[tls] cert /etc/tls/cert.pem: server certificate needs an Extended " ++
                "Key Usage extension containing serverAuth",
        },
        .{
            .err = error.CaBundle,
            .want = "[tls] client_ca /etc/tls/ca.pem: cannot load the client CA bundle " ++
                "or its CA name list",
        },
        .{
            .err = error.CaNotFound,
            .want = "[tls] client_ca /etc/tls/ca.pem: no such file",
        },
        .{
            .err = error.CaPermissionDenied,
            .want = "[tls] client_ca /etc/tls/ca.pem: permission denied",
        },
        .{
            .err = error.CaIsDirectory,
            .want = "[tls] client_ca /etc/tls/ca.pem: is a directory",
        },
        .{
            .err = error.CrlRead,
            .want = "[tls] crl /etc/tls/crl.pem: cannot read the CRL file",
        },
        .{
            .err = error.CrlNotFound,
            .want = "[tls] crl /etc/tls/crl.pem: no such file",
        },
        .{
            .err = error.CrlPermissionDenied,
            .want = "[tls] crl /etc/tls/crl.pem: permission denied",
        },
        .{
            .err = error.CrlIsDirectory,
            .want = "[tls] crl /etc/tls/crl.pem: is a directory",
        },
        .{
            .err = error.CrlInvalid,
            .want = "[tls] crl /etc/tls/crl.pem: malformed, missing nextUpdate, or not yet valid",
        },
        .{
            .err = error.CrlExpired,
            .want = "[tls] crl /etc/tls/crl.pem: expired",
        },
        .{
            .err = error.CrlLoad,
            .want = "[tls] crl /etc/tls/crl.pem: cannot add a CRL to the verification store",
        },
        .{
            .err = error.CrlFlags,
            .want = "[tls] crl /etc/tls/crl.pem: cannot set the CRL verification flags",
        },
        .{
            .err = error.KtlsUnsupported,
            .want = "[tls] ktls = require: kernel TLS is unavailable " ++
                "(kern.ipc.tls.enable is 0 or the platform lacks it)",
        },
        .{
            .err = error.HostVerify,
            .want = "[tls] client verification: cannot apply the server host name",
        },
        .{
            .err = error.SslInit,
            .want = "[tls] configuration: cannot initialize the TLS context",
        },
        .{
            .err = error.OutOfMemory,
            .want = "out of memory",
        },
    };
    for (cases) |case| {
        const got = try tlsConfigErrorMessage(a, &config, case.err);
        try testing.expectEqualStrings(case.want, got);
    }
}

test "loadTlsConfig reports a missing certificate file through the startup message" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var diag = config_mod.Diagnostic{};
    const config = try config_mod.parse(a,
        \\[server]
        \\socket = /run/x.sock
        \\listen = 127.0.0.1:9600
        \\[tls]
        \\ktls = prefer
        \\cert = /nonexistent/cert.pem
        \\key = /nonexistent/key.pem
        \\client_ca = /nonexistent/ca.pem
        \\[client.web]
        \\cert_uri = identityd:client/web
        \\uid = 0
        \\
    , &diag);
    try testing.expectError(
        error.CertNotFound,
        loadTlsConfig(testing.allocator, a, &config),
    );
    const msg = try tlsConfigErrorMessage(a, &config, error.CertNotFound);
    try testing.expectEqualStrings(
        "[tls] cert /nonexistent/cert.pem: no such file",
        msg,
    );
}

test "startup failure messages name the path and both plaintext causes" {
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeStartupFailure(
        &w,
        error.PlaintextDatabase,
        &credential_store_mod.StartupDiagnostic{
            .reason = "PlaintextDatabase",
            .user_records = true,
        },
        "/var/db/identityd-test",
        "/etc/identityd/key",
        1,
    );
    const msg = w.buffered();
    try testing.expect(std.mem.indexOf(u8, msg, "PlaintextDatabase") != null);
    try testing.expect(std.mem.indexOf(u8, msg, "/var/db/identityd-test") != null);
    try testing.expect(std.mem.indexOf(u8, msg, "plaintext database") != null);
    try testing.expect(std.mem.indexOf(u8, msg, "check records were removed") != null);
    try testing.expect(std.mem.indexOf(u8, msg, "create a new database") != null);
}

test "startup abort before commit leaves the database new" {
    const MemoryBackend = backend_mod.MemoryBackend;
    const Store = credential_store_mod.CredentialStore(MemoryBackend);
    var db = try MemoryBackend.open("", .{ .namespaces = &server_mod.NAMESPACES });
    defer db.close();
    var ring: credential_crypto.KeyRing = .{};
    defer ring.wipe();
    const key = [_]u8{0x5a} ** credential_crypto.KEY_BYTES;
    try ring.add(0x12345678, &key);
    ring.active_key_id = 0x12345678;

    var out: credential_store_mod.Startup = .{};
    var diag: credential_store_mod.StartupDiagnostic = .{};
    var first = try db.writeBatch();
    try Store.startupIn(&first, &ring, &out, &diag);
    try testing.expect(diag.created_check);
    first.abort();

    var second = try db.writeBatch();
    try Store.startupIn(&second, &ring, &out, &diag);
    try testing.expect(diag.created_check);
    try second.commit();

    var third = try db.writeBatch();
    defer third.abort();
    try Store.startupIn(&third, &ring, &out, &diag);
    try testing.expect(!diag.created_check);
    try testing.expect(!diag.created_schema_marker);
    try testing.expectEqual(@as(u32, 0x12345678), out.active_key_id);
}

test "startup refuses plaintext databases without changing records" {
    const MemoryBackend = backend_mod.MemoryBackend;
    const Store = credential_store_mod.CredentialStore(MemoryBackend);
    var db = try MemoryBackend.open("", .{ .namespaces = &server_mod.NAMESPACES });
    defer db.close();
    try db.put("identities", "user:alice", "identity");
    try db.put(credential_store_mod.NS_CREDENTIALS, "user:alice", "plaintext");
    var ring: credential_crypto.KeyRing = .{};
    defer ring.wipe();
    try ring.add(0x12345678, &([_]u8{0x5a} ** credential_crypto.KEY_BYTES));
    ring.active_key_id = 0x12345678;

    var batch = try db.writeBatch();
    defer batch.abort();
    var out: credential_store_mod.Startup = .{};
    var diag: credential_store_mod.StartupDiagnostic = .{};
    try testing.expectError(error.PlaintextDatabase, Store.startupIn(&batch, &ring, &out, &diag));
    try testing.expect(diag.user_records);
    const identity = (try db.get(testing.allocator, "identities", "user:alice")).?;
    defer testing.allocator.free(identity);
    try testing.expectEqualStrings("identity", identity);
    const credential = (try db.get(
        testing.allocator,
        credential_store_mod.NS_CREDENTIALS,
        "user:alice",
    )).?;
    defer testing.allocator.free(credential);
    try testing.expectEqualStrings("plaintext", credential);
}

test "credential records leave no plaintext markers or key bytes in LMDB files" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [512]u8 = undefined;
    const db_path = try backend_mod.testTmpPath(&tmp, &path_buf, "db");
    var db = try LmdbBackend.open(db_path, .{
        .max_namespaces = 16,
        .map_size = 16 << 20,
        .map_reserve_size = 0,
        .create = true,
        .namespaces = &server_mod.NAMESPACES,
        .max_readers = 8,
    });
    defer db.close();

    var ring: credential_crypto.KeyRing = .{};
    defer ring.wipe();
    var key: [credential_crypto.KEY_BYTES]u8 = undefined;
    for (&key, 0..) |*b, i| b.* = 0xa0 +% @as(u8, @intCast(i));
    try ring.add(0x11223344, &key);
    ring.active_key_id = 0x11223344;
    var work: credential_crypto.Work = .{};
    defer work.wipe();

    var scram_plain: [crypto.CREDENTIAL_LEN]u8 = @splat('s');
    const scram_marker = "SCRAM-MARKER-ABCDEFGHIJK";
    @memcpy(scram_plain[0..scram_marker.len], scram_marker);
    var totp_plain: [credential_store_mod.TOTP_VALUE_LEN]u8 = @splat('t');
    const totp_marker = "TOTP-MARKER-12345678";
    @memcpy(totp_plain[0..totp_marker.len], totp_marker);
    const argon_marker = "$argon2id$v=19$m=64,t=1,p=1$ARGON2-MARKER-SALT$ARGON2-MARKER-HASH";
    var webauthn_plain: [256]u8 = undefined;
    const wa_id = "WEBAUTHN-MARKER-ID";
    const wa_key = "WEBAUTHN-MARKER-KEY";
    std.mem.writeInt(u16, webauthn_plain[0..2], @intCast(wa_id.len), .little);
    @memcpy(webauthn_plain[2..][0..wa_id.len], wa_id);
    const pk_off = 2 + wa_id.len;
    std.mem.writeInt(u16, webauthn_plain[pk_off..][0..2], @intCast(wa_key.len), .little);
    @memcpy(webauthn_plain[pk_off + 2 ..][0..wa_key.len], wa_key);
    const wa_len = pk_off + 2 + wa_key.len;

    var batch = try db.writeBatch();
    try CredentialStore.putEncryptedIn(
        &batch,
        "user:marker",
        .password,
        &scram_plain,
        &ring,
        &work,
    );
    try CredentialStore.putEncryptedIn(
        &batch,
        "user:marker",
        .totp,
        &totp_plain,
        &ring,
        &work,
    );
    try CredentialStore.putEncryptedIn(
        &batch,
        "user:marker",
        .argon2id,
        argon_marker,
        &ring,
        &work,
    );
    try CredentialStore.putEncryptedIn(
        &batch,
        "user:marker",
        .webauthn,
        webauthn_plain[0..wa_len],
        &ring,
        &work,
    );
    try batch.commit();

    const markers = [_][]const u8{ scram_marker, totp_marker, "ARGON2-MARKER-SALT", wa_id, wa_key };
    var dir = try tmp.dir.openDir("db", .{ .iterate = true });
    defer dir.close();
    var it = dir.iterate();
    var files: usize = 0;
    while (try it.next()) |entry| {
        if (entry.kind != .file) continue;
        files += 1;
        var file = try dir.openFile(entry.name, .{});
        defer file.close();
        const data = try file.readToEndAlloc(testing.allocator, 64 * 1024 * 1024);
        defer testing.allocator.free(data);
        for (markers) |marker| {
            try testing.expect(std.mem.indexOf(u8, data, marker) == null);
        }
        try testing.expect(std.mem.indexOf(u8, data, &key) == null);
    }
    try testing.expect(files >= 2);

    // Prove the same search finds a marker in a file that contains it.
    try tmp.dir.writeFile(.{ .sub_path = "control.txt", .data = wa_id });
    var control = try tmp.dir.openFile("control.txt", .{});
    defer control.close();
    const control_data = try control.readToEndAlloc(testing.allocator, 1024);
    defer testing.allocator.free(control_data);
    try testing.expect(std.mem.indexOf(u8, control_data, wa_id) != null);
}

test "argument errors and --help" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var message: []const u8 = "";
    const a = arena.allocator();

    try testing.expect((try loadOptions(a, &.{ "identityd", "--help" }, &message)) == .help);
    try testing.expectError(error.Usage, loadOptions(a, &.{"identityd"}, &message));
    try testing.expectEqualStrings("missing --config <path>", message);
    try testing.expectError(error.Usage, loadOptions(a, &.{ "identityd", "--config" }, &message));
    try testing.expectError(error.Usage, loadOptions(a, &.{ "identityd", "--db", "/x" }, &message));
    try testing.expectEqualStrings("unknown argument: --db", message);
    try testing.expectError(error.Usage, loadOptions(a, &.{
        "identityd", "--config", "/x", "--pid-file",
    }, &message));
    try testing.expectEqualStrings("--pid-file requires a path", message);
}

test "pid file cleanup removes only its own inode" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [256]u8 = undefined;
    const path = try tmpPath(&buf, &tmp, "identityd.pid");
    var pf = try PidFile.create(path);
    var cleaned = false;
    defer if (!cleaned) pf.cleanup();
    const contents = try tmp.dir.readFileAlloc(testing.allocator, "identityd.pid", 128);
    defer testing.allocator.free(contents);
    var expected_buf: [32]u8 = undefined;
    const expected = try std.fmt.bufPrint(&expected_buf, "{d}\n", .{std.c.getpid()});
    try testing.expectEqualStrings(expected, contents);

    // A replacement file at the same path must survive cleanup.
    try tmp.dir.deleteFile("identityd.pid");
    try tmp.dir.writeFile(.{ .sub_path = "identityd.pid", .data = "replacement\n" });
    pf.cleanup();
    cleaned = true;
    const replacement = try tmp.dir.readFileAlloc(testing.allocator, "identityd.pid", 128);
    defer testing.allocator.free(replacement);
    try testing.expectEqualStrings("replacement\n", replacement);
}

test "pid file cleanup unlinks its path on normal shutdown" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [256]u8 = undefined;
    const path = try tmpPath(&buf, &tmp, "identityd.pid");
    var pf = try PidFile.create(path);
    pf.cleanup();
    try testing.expectError(error.FileNotFound, tmp.dir.openFile("identityd.pid", .{}));
}

test "pid file retries after a predecessor replaces the path between open and lock" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [256]u8 = undefined;
    const path = try tmpPath(&buf, &tmp, "identityd.pid");
    var state = PidHookState{ .action = .replace_once, .tmp = &tmp, .name = "identityd.pid" };
    pid_open_hook = testPidOpenHook;
    pid_hook_state = &state;
    defer {
        pid_open_hook = null;
        pid_hook_state = null;
    }
    var pf = try PidFile.create(path);
    var cleaned = false;
    defer if (!cleaned) pf.cleanup();
    try testing.expectEqual(@as(u32, 2), state.calls);
    try testing.expectEqual(@as(u32, 1), state.changes);
    try testing.expect(try pidFileMatchesPath(&pf, path));
    const contents = try tmp.dir.readFileAlloc(testing.allocator, "identityd.pid", 128);
    defer testing.allocator.free(contents);
    var expected_buf: [32]u8 = undefined;
    const expected = try std.fmt.bufPrint(&expected_buf, "{d}\n", .{std.c.getpid()});
    try testing.expectEqualStrings(expected, contents);
    pf.cleanup();
    cleaned = true;
    try testing.expectError(error.FileNotFound, tmp.dir.openFile("identityd.pid", .{}));
}

test "pid file retries after a predecessor unlinks it between open and lock" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [256]u8 = undefined;
    const path = try tmpPath(&buf, &tmp, "identityd.pid");
    var state = PidHookState{ .action = .unlink_once, .tmp = &tmp, .name = "identityd.pid" };
    pid_open_hook = testPidOpenHook;
    pid_hook_state = &state;
    defer {
        pid_open_hook = null;
        pid_hook_state = null;
    }
    var pf = try PidFile.create(path);
    defer pf.cleanup();
    try testing.expectEqual(@as(u32, 2), state.calls);
    try testing.expectEqual(@as(u32, 1), state.changes);
    try testing.expect(try pidFileMatchesPath(&pf, path));
    const contents = try tmp.dir.readFileAlloc(testing.allocator, "identityd.pid", 128);
    defer testing.allocator.free(contents);
    var expected_buf: [32]u8 = undefined;
    const expected = try std.fmt.bufPrint(&expected_buf, "{d}\n", .{std.c.getpid()});
    try testing.expectEqualStrings(expected, contents);
}

test "ring failure advice chooses mlock EPERM, other mlock errno and mmap/madvise advice" {
    // Exhaustive over every posix errno value for each key-ring init call.
    for (std.enums.values(std.posix.E)) |e| {
        const a = ringFailureAdvice(.{ .call = "mlock", .errno = e });
        if (e == .PERM) {
            try testing.expectEqualStrings(ring_advice_mlock_eperm, a);
            try testing.expect(std.mem.indexOf(u8, a, "allow.mlock") != null);
            try testing.expect(std.mem.indexOf(u8, a, "security.bsd.unprivileged_mlock") != null);
            try testing.expect(std.mem.indexOf(u8, a, "memlock") == null);
        } else {
            try testing.expectEqualStrings(ring_advice_memlock_limit, a);
        }

        inline for (.{ "mmap", "madvise" }) |call_name| {
            const b = ringFailureAdvice(.{ .call = call_name, .errno = e });
            try testing.expectEqualStrings("", b);
            try testing.expect(std.mem.indexOf(u8, b, "memlock") == null);
            try testing.expect(std.mem.indexOf(u8, b, "allow.mlock") == null);
        }
    }
}

test "listen failure message covers every step and listener error kinds" {
    const sock = "/tmp/identityd-test.sock";
    const tls_addr = "127.0.0.1:9443";

    for (std.meta.tags(server_mod.ListenStep)) |step| {
        var buf: [256]u8 = undefined;
        const msg = listenFailureMessage(&buf, step, error.OutOfMemory, sock, tls_addr);
        const expected = switch (step) {
            .unix_socket => "listening on /tmp/identityd-test.sock failed: OutOfMemory",
            .tls_listener => "listening on TLS address 127.0.0.1:9443 failed: OutOfMemory",
            .writer => "writer startup failed: OutOfMemory",
            .crypto_pool => "crypto pool startup failed: OutOfMemory",
            .backup_coordinator => "backup coordinator startup failed: OutOfMemory",
            .tls_reload => "TLS reload thread startup failed: OutOfMemory",
            .audit_reload => "audit reload thread startup failed: OutOfMemory",
            .unix_socket_register => "Unix socket registration failed: OutOfMemory",
        };
        try testing.expectEqualStrings(expected, msg);

        switch (step) {
            .unix_socket => try testing.expect(std.mem.indexOf(u8, msg, tls_addr) == null),
            .tls_listener => try testing.expect(std.mem.indexOf(u8, msg, sock) == null),
            else => {
                try testing.expect(std.mem.indexOf(u8, msg, sock) == null);
                try testing.expect(std.mem.indexOf(u8, msg, tls_addr) == null);
            },
        }
    }

    var buf: [256]u8 = undefined;
    try testing.expectEqualStrings(
        "another instance is listening on /tmp/identityd-test.sock",
        listenFailureMessage(&buf, .unix_socket, error.AddressInUse, sock, tls_addr),
    );
    try testing.expectEqualStrings(
        "listening on /tmp/identityd-test.sock failed: AccessDenied",
        listenFailureMessage(&buf, .unix_socket, error.AccessDenied, sock, tls_addr),
    );
    const tls_in_use = listenFailureMessage(&buf, .tls_listener, error.AddressInUse, sock, tls_addr);
    try testing.expectEqualStrings("TLS address 127.0.0.1:9443 is already in use", tls_in_use);
    try testing.expect(std.mem.indexOf(u8, tls_in_use, "another instance") == null);
    try testing.expect(std.mem.indexOf(u8, tls_in_use, sock) == null);
    try testing.expectEqualStrings(
        "listening on TLS address 127.0.0.1:9443 failed: AccessDenied",
        listenFailureMessage(&buf, .tls_listener, error.AccessDenied, sock, tls_addr),
    );
    const tls_unavail = listenFailureMessage(&buf, .tls_listener, error.AddressNotAvailable, sock, "192.0.2.1:9443");
    try testing.expectEqualStrings("listening on TLS address 192.0.2.1:9443 failed: AddressNotAvailable", tls_unavail);
    try testing.expect(std.mem.indexOf(u8, tls_unavail, "AddressNotAvailable") != null);
    try testing.expect(std.mem.indexOf(u8, tls_unavail, "192.0.2.1:9443") != null);
}

test "pid file inode check retries are bounded" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [256]u8 = undefined;
    const path = try tmpPath(&buf, &tmp, "identityd.pid");
    var state = PidHookState{ .action = .replace_every, .tmp = &tmp, .name = "identityd.pid" };
    pid_open_hook = testPidOpenHook;
    pid_hook_state = &state;
    defer {
        pid_open_hook = null;
        pid_hook_state = null;
    }
    try testing.expectError(error.PidFileRace, PidFile.create(path));
    try testing.expectEqual(@as(u32, PID_FILE_ATTEMPTS_MAX), state.calls);
    const contents = try tmp.dir.readFileAlloc(testing.allocator, "identityd.pid", 128);
    defer testing.allocator.free(contents);
    try testing.expectEqualStrings("replacement\n", contents);
}

test "pid file retries when the path is unlinked between open and fstat" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [256]u8 = undefined;
    const path = try tmpPath(&buf, &tmp, "identityd.pid");
    var state = PidHookState{ .action = .unlink_once, .tmp = &tmp, .name = "identityd.pid" };
    pid_before_fstat_hook = testPidOpenHook;
    pid_hook_state = &state;
    defer {
        pid_before_fstat_hook = null;
        pid_hook_state = null;
    }
    var pf = try PidFile.create(path);
    defer pf.cleanup();
    try testing.expectEqual(@as(u32, 2), state.calls);
    try testing.expectEqual(@as(u32, 1), state.changes);
    try testing.expect(try pidFileMatchesPath(&pf, path));
    const contents = try tmp.dir.readFileAlloc(testing.allocator, "identityd.pid", 128);
    defer testing.allocator.free(contents);
    var expected_buf: [32]u8 = undefined;
    const expected = try std.fmt.bufPrint(&expected_buf, "{d}\n", .{std.c.getpid()});
    try testing.expectEqualStrings(expected, contents);
}

test "pid file refuses a path with two links" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [256]u8 = undefined;
    const path = try tmpPath(&buf, &tmp, "identityd.pid");
    var link_buf: [256]u8 = undefined;
    const link_path = try tmpPath(&link_buf, &tmp, "identityd.pid.link");
    try tmp.dir.writeFile(.{ .sub_path = "identityd.pid", .data = "x" });
    try std.posix.link(path, link_path);
    try testing.expectError(error.MultipleLinks, PidFile.create(path));
}

test "pid file lock held by another process reports PidFileInUse" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [256]u8 = undefined;
    const path = try tmpPath(&buf, &tmp, "identityd.pid");
    const ready = try std.posix.pipe();
    const done = try std.posix.pipe();
    const pid = try std.posix.fork();
    if (pid == 0) {
        std.posix.close(ready[0]);
        std.posix.close(done[1]);
        const fd = std.posix.open(path, .{
            .ACCMODE = .RDWR,
            .CREAT = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        }, 0o644) catch std.posix.exit(71);
        var fl = std.c.Flock{
            .start = 0,
            .len = 0,
            .pid = 0,
            .type = std.c.F.WRLCK,
            .whence = 0,
            .sysid = 0,
        };
        _ = std.posix.fcntl(fd, std.c.F.SETLK, @intFromPtr(&fl)) catch std.posix.exit(72);
        _ = std.posix.write(ready[1], "R") catch std.posix.exit(73);
        var byte: [1]u8 = undefined;
        _ = std.posix.read(done[0], &byte) catch 0;
        std.posix.exit(0);
    }
    std.posix.close(ready[1]);
    std.posix.close(done[0]);
    var done_w: std.posix.fd_t = done[1];
    var child_waited = false;
    defer {
        if (done_w >= 0) std.posix.close(done_w);
        if (!child_waited) _ = std.posix.waitpid(pid, 0);
        std.posix.close(ready[0]);
    }
    var ready_byte: [1]u8 = undefined;
    try testing.expectEqual(@as(usize, 1), try std.posix.read(ready[0], &ready_byte));
    try testing.expectError(error.PidFileInUse, PidFile.create(path));

    std.posix.close(done_w);
    done_w = -1;
    _ = std.posix.waitpid(pid, 0);
    child_waited = true;
    var pf = try PidFile.create(path);
    defer pf.cleanup();
    try testing.expect(try pidFileMatchesPath(&pf, path));
}

fn testWriteKeyFile(path: []const u8) !void {
    var key: [credential_crypto.KEY_BYTES]u8 = undefined;
    for (&key, 0..) |*b, i| b.* = 0x30 +% @as(u8, @intCast(i));
    var b64_buf: [std.base64.url_safe_no_pad.Encoder.calcSize(credential_crypto.KEY_BYTES)]u8 = undefined;
    const b64 = std.base64.url_safe_no_pad.Encoder.encode(&b64_buf, &key);
    var text_buf: [256]u8 = undefined;
    const text = try std.fmt.bufPrint(&text_buf, "identityd-key-v1\nactive 12345678\nkey 12345678 raw {s}\n", .{b64});
    const flags: std.posix.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .TRUNC = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    };
    const fd = try std.posix.open(path, flags, 0o600);
    defer std.posix.close(fd);
    try std.posix.fchmod(fd, 0o600);
    var off: usize = 0;
    while (off < text.len) {
        const n = try std.posix.write(fd, text[off..]);
        if (n == 0) return error.WriteZero;
        off += n;
    }
}

fn testDaemonConfig(
    key_path: []const u8,
    db_path: []const u8,
    socket_path: []const u8,
    backup_dir: ?[]const u8,
    clients: []const config_mod.Config.Client,
) config_mod.Config {
    var config = config_mod.Config{};
    config.server.socket = socket_path;
    config.server.workers = 1;
    config.server.crypto_threads = 1;
    config.server.max_connections = 4;
    config.database.path = db_path;
    config.database.map_size = 16 << 20;
    config.credentials.key_file = key_path;
    config.backup.directory = backup_dir;
    config.argon2.memory_kib = 8;
    config.argon2.iterations = 1;
    config.argon2.parallelism = 1;
    config.scram.iterations = 4096;
    config.clients = clients;
    return config;
}

fn pathExistsNoFollow(path: []const u8) bool {
    _ = std.posix.fstatat(std.posix.AT.FDCWD, path, std.posix.AT.SYMLINK_NOFOLLOW) catch return false;
    return true;
}

fn runDaemonFailure(
    config: config_mod.Config,
    pid_file: ?[]const u8,
    out_buf: []u8,
) ![]const u8 {
    const fds = try std.posix.pipe();
    const pid = try std.posix.fork();
    if (pid == 0) {
        std.posix.close(fds[0]);
        std.posix.dup2(fds[1], std.posix.STDERR_FILENO) catch std.posix.exit(99);
        std.posix.close(fds[1]);
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena.deinit();
        var early_ep: ?born.EvPort = null;
        run(std.heap.page_allocator, arena.allocator(), .{
            .config = config,
            .pid_file = pid_file,
        }, &early_ep) catch std.posix.exit(1);
        std.posix.exit(99);
    }
    std.posix.close(fds[1]);
    const waited = waitTestChildExit(pid, 500) orelse {
        std.posix.kill(pid, std.posix.SIG.KILL) catch {};
        _ = std.posix.waitpid(pid, 0);
        std.posix.close(fds[0]);
        return error.DaemonUnexpectedExit;
    };
    var len: usize = 0;
    while (len < out_buf.len) {
        const n = std.posix.read(fds[0], out_buf[len..]) catch 0;
        if (n == 0) break;
        len += n;
    }
    std.posix.close(fds[0]);
    if (!std.posix.W.IFEXITED(waited.status) or std.posix.W.EXITSTATUS(waited.status) != 1) {
        return error.DaemonUnexpectedExit;
    }
    return out_buf[0..len];
}

fn waitTestChildExit(pid: std.posix.pid_t, max_tries: usize) ?std.posix.WaitPidResult {
    var tries: usize = 0;
    while (tries < max_tries) : (tries += 1) {
        const waited = std.posix.waitpid(pid, std.posix.W.NOHANG);
        if (waited.pid != 0) return waited;
        std.Thread.sleep(10 * std.time.ns_per_ms);
    }
    return null;
}

test "daemon takes restore guard before database, backup directory and listener" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var key_buf: [512]u8 = undefined;
    var db_buf: [512]u8 = undefined;
    var backup_buf: [512]u8 = undefined;
    var sock_buf: [512]u8 = undefined;
    var guard_buf: [512]u8 = undefined;
    var sentinel_buf: [512]u8 = undefined;
    var lock_buf: [512]u8 = undefined;
    const key_path = try tmpPath(&key_buf, &tmp, "key");
    const db_path = try tmpPath(&db_buf, &tmp, "db");
    const backup_path = try tmpPath(&backup_buf, &tmp, "backups");
    const sock_path = try tmpPath(&sock_buf, &tmp, "d.sock");
    try testWriteKeyFile(key_path);
    try tmp.dir.makeDir("db");
    try tmp.dir.makeDir("backups");
    {
        var d = try tmp.dir.openDir("db", .{});
        defer d.close();
        try d.chmod(0o700);
    }
    {
        var d = try tmp.dir.openDir("backups", .{});
        defer d.close();
        try d.chmod(0o700);
    }
    try tmp.dir.writeFile(.{ .sub_path = "backups/.tmp-sentinel", .data = "keep" });
    const guard_path = try std.fmt.bufPrint(&guard_buf, "{s}/{s}", .{ db_path, restore_guard.NAME });
    const sentinel = try std.fmt.bufPrint(&sentinel_buf, "{s}/.tmp-sentinel", .{backup_path});
    const backup_lock = try std.fmt.bufPrint(&lock_buf, "{s}/.identityd-backup.lock", .{backup_path});

    var diag: restore_guard.Diagnostic = .{};
    var guard = try restore_guard.Guard.openAt(
        std.posix.AT.FDCWD,
        guard_path,
        @intCast(std.posix.geteuid()),
        &diag,
    );
    defer guard.close();
    try guard.lock(.exclusive, &diag);

    const clients = [_]config_mod.Config.Client{.{
        .name = "test",
        .uid = @intCast(std.posix.geteuid()),
    }};
    const config = testDaemonConfig(key_path, db_path, sock_path, backup_path, &clients);
    var out_buf: [8192]u8 = undefined;
    const message = try runDaemonFailure(config, null, &out_buf);
    try testing.expect(std.mem.indexOf(u8, message, "RestoreInProgress") != null);
    try testing.expect(std.mem.indexOf(u8, message, db_path) != null);
    try testing.expect(std.mem.indexOf(u8, message, restore_guard.NAME) != null);

    var data_buf: [512]u8 = undefined;
    var db_lock_buf: [512]u8 = undefined;
    const data_path = try std.fmt.bufPrint(&data_buf, "{s}/data.mdb", .{db_path});
    const db_lock = try std.fmt.bufPrint(&db_lock_buf, "{s}/lock.mdb", .{db_path});
    try testing.expect(!pathExistsNoFollow(data_path));
    try testing.expect(!pathExistsNoFollow(db_lock));
    try testing.expect(!pathExistsNoFollow(sock_path));
    try testing.expect(!pathExistsNoFollow(backup_lock));
    try testing.expect(pathExistsNoFollow(sentinel));
}

fn runDaemonAndStop(config: config_mod.Config, sock_path: []const u8) !void {
    const pid = try std.posix.fork();
    if (pid == 0) {
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena.deinit();
        var early_ep: ?born.EvPort = null;
        run(std.heap.page_allocator, arena.allocator(), .{ .config = config }, &early_ep) catch
            std.posix.exit(1);
        std.posix.exit(0);
    }
    var reaped = false;
    defer if (!reaped) {
        std.posix.kill(pid, std.posix.SIG.KILL) catch {};
        _ = std.posix.waitpid(pid, 0);
    };
    var tries: usize = 0;
    while (tries < 500 and !pathExistsNoFollow(sock_path)) : (tries += 1) {
        std.Thread.sleep(10 * std.time.ns_per_ms);
    }
    if (!pathExistsNoFollow(sock_path)) return error.DaemonNotReady;
    std.posix.kill(pid, std.posix.SIG.TERM) catch {};
    const waited = std.posix.waitpid(pid, 0);
    reaped = true;
    if (!std.posix.W.IFEXITED(waited.status) or std.posix.W.EXITSTATUS(waited.status) != 0) {
        return error.DaemonExitFailed;
    }
    if (pathExistsNoFollow(sock_path)) return error.SocketNotRemoved;
}

test "daemon creates a missing database directory mode 0700 and preserves existing mode" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var key_buf: [512]u8 = undefined;
    var db_buf: [512]u8 = undefined;
    var sock_buf: [512]u8 = undefined;
    const key_path = try tmpPath(&key_buf, &tmp, "key");
    const db_path = try tmpPath(&db_buf, &tmp, "parent/nested/db");
    const sock_path = try tmpPath(&sock_buf, &tmp, "d.sock");
    try testWriteKeyFile(key_path);
    const clients = [_]config_mod.Config.Client{.{
        .name = "test",
        .uid = @intCast(std.posix.geteuid()),
    }};
    const config = testDaemonConfig(key_path, db_path, sock_path, null, &clients);
    try runDaemonAndStop(config, sock_path);
    const created = try std.posix.fstatat(std.posix.AT.FDCWD, db_path, std.posix.AT.SYMLINK_NOFOLLOW);
    try testing.expectEqual(@as(u32, 0o700), @as(u32, @intCast(created.mode)) & 0o7777);
    try testing.expectEqual(@as(u32, @intCast(std.posix.geteuid())), @as(u32, @intCast(created.uid)));

    var db_dir = try std.fs.openDirAbsolute(db_path, .{});
    defer db_dir.close();
    try db_dir.chmod(0o750);
    try runDaemonAndStop(config, sock_path);
    const kept = try std.posix.fstatat(std.posix.AT.FDCWD, db_path, std.posix.AT.SYMLINK_NOFOLLOW);
    try testing.expectEqual(@as(u32, 0o750), @as(u32, @intCast(kept.mode)) & 0o7777);
    try testing.expectEqual(@as(u32, @intCast(std.posix.geteuid())), @as(u32, @intCast(kept.uid)));
}

test "daemon without a valid key creates no database directory" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var key_buf: [512]u8 = undefined;
    var db_buf: [512]u8 = undefined;
    var sock_buf: [512]u8 = undefined;
    const missing_key = try tmpPath(&key_buf, &tmp, "missing-key");
    const missing_db = try tmpPath(&db_buf, &tmp, "missing-db");
    const sock_path = try tmpPath(&sock_buf, &tmp, "s.sock");
    const clients = [_]config_mod.Config.Client{.{
        .name = "test",
        .uid = @intCast(std.posix.geteuid()),
    }};
    {
        var out_buf: [8192]u8 = undefined;
        const config = testDaemonConfig(missing_key, missing_db, sock_path, null, &clients);
        const message = try runDaemonFailure(config, null, &out_buf);
        try testing.expect(std.mem.indexOf(u8, message, "OpenFailed") != null);
        try testing.expect(!pathExistsNoFollow(missing_db));
    }
    {
        var out_buf: [8192]u8 = undefined;
        var config = testDaemonConfig(missing_key, missing_db, sock_path, null, &clients);
        config.credentials.key_file = null;
        const message = try runDaemonFailure(config, null, &out_buf);
        try testing.expect(std.mem.indexOf(u8, message, "CredentialKeyRequired") != null);
        try testing.expect(!pathExistsNoFollow(missing_db));
    }
}

test "daemon reports clear error when database directory cannot be created" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var key_buf: [512]u8 = undefined;
    var blocker_buf: [512]u8 = undefined;
    var db_buf: [512]u8 = undefined;
    var sock_buf: [512]u8 = undefined;
    const key_path = try tmpPath(&key_buf, &tmp, "key");
    const blocker = try tmpPath(&blocker_buf, &tmp, "blocker");
    const db_path = try std.fmt.bufPrint(&db_buf, "{s}/db", .{blocker});
    const sock_path = try tmpPath(&sock_buf, &tmp, "s.sock");
    try testWriteKeyFile(key_path);
    try tmp.dir.writeFile(.{ .sub_path = "blocker", .data = "x" });
    const clients = [_]config_mod.Config.Client{.{
        .name = "test",
        .uid = @intCast(std.posix.geteuid()),
    }};
    var out_buf: [8192]u8 = undefined;
    const config = testDaemonConfig(key_path, db_path, sock_path, null, &clients);
    const message = try runDaemonFailure(config, null, &out_buf);
    try testing.expect(std.mem.indexOf(u8, message, "cannot create database directory") != null);
    try testing.expect(std.mem.indexOf(u8, message, db_path) != null);
    try testing.expect(!pathExistsNoFollow(sock_path));
}

test "daemon reports clear startup error for a read-only database directory" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var key_buf: [512]u8 = undefined;
    var sock_buf: [512]u8 = undefined;
    const key_path = try tmpPath(&key_buf, &tmp, "key");
    const sock_path = try tmpPath(&sock_buf, &tmp, "ro.sock");
    try testWriteKeyFile(key_path);
    const clients = [_]config_mod.Config.Client{.{
        .name = "test",
        .uid = @intCast(std.posix.geteuid()),
    }};
    try tmp.dir.makeDir("ro-db");
    {
        var d = try tmp.dir.openDir("ro-db", .{});
        defer d.close();
        try d.chmod(0o500);
    }
    defer {
        var d = tmp.dir.openDir("ro-db", .{}) catch null;
        if (d) |*dir| {
            dir.chmod(0o700) catch {};
            dir.close();
        }
    }
    var ro_buf: [512]u8 = undefined;
    const ro_db = try tmpPath(&ro_buf, &tmp, "ro-db");
    var probe_buf: [512]u8 = undefined;
    const probe_path = try std.fmt.bufPrint(&probe_buf, "{s}/.probe", .{ro_db});
    var escalated = false;
    {
        const flags: std.posix.O = .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .EXCL = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        };
        if (std.posix.open(probe_path, flags, 0o600)) |fd| {
            std.posix.close(fd);
            std.posix.unlink(probe_path) catch {};
            escalated = true;
        } else |_| {}
    }
    var out_buf: [8192]u8 = undefined;
    const config = testDaemonConfig(key_path, ro_db, sock_path, null, &clients);
    const message = try runDaemonFailure(config, null, &out_buf);
    try testing.expect(std.mem.indexOf(u8, message, "restore guard") != null);
    try testing.expect(std.mem.indexOf(u8, message, ro_db) != null);
    if (escalated) {
        try testing.expect(std.mem.indexOf(u8, message, "GuardOwnerMismatch") != null);
    } else {
        try testing.expect(std.mem.indexOf(u8, message, "GuardOpenFailed") != null);
        try testing.expect(std.mem.indexOf(u8, message, "read-only or not writable") != null);
    }
    try testing.expect(!pathExistsNoFollow(sock_path));
}

const GuardHookState = struct {
    event_fd: std.posix.fd_t,
    guard_path: []const u8,
    lock_path: []const u8,
    pid_path: []const u8,
};

fn testWriteLockProbe(path: []const u8) u8 {
    const pid = std.posix.fork() catch return 2;
    if (pid == 0) {
        const flags: std.posix.O = .{
            .ACCMODE = .RDWR,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        };
        const fd = std.posix.open(path, flags, 0) catch std.posix.exit(2);
        var fl = std.c.Flock{
            .start = 0,
            .len = 0,
            .pid = 0,
            .type = std.c.F.WRLCK,
            .whence = 0,
            .sysid = 0,
        };
        _ = std.posix.fcntl(fd, std.c.F.SETLK, @intFromPtr(&fl)) catch |err| {
            if (err == error.Locked) std.posix.exit(1);
            std.posix.exit(2);
        };
        std.posix.exit(0);
    }
    const waited = std.posix.waitpid(pid, 0);
    if (!std.posix.W.IFEXITED(waited.status)) return 2;
    return @intCast(std.posix.W.EXITSTATUS(waited.status));
}

fn testGuardHook(ctx: ?*anyopaque, event: restore_guard.TestEvent, fd: std.posix.fd_t) void {
    _ = fd;
    const state: *GuardHookState = @ptrCast(@alignCast(ctx.?));
    if (event != .close) {
        const byte = [_]u8{@intFromEnum(event)};
        _ = std.posix.write(state.event_fd, &byte) catch {};
        return;
    }
    const pid_exists = pathExistsNoFollow(state.pid_path);
    const lmdb_result = testWriteLockProbe(state.lock_path);
    const guard_result = testWriteLockProbe(state.guard_path);
    const record = [_]u8{
        @intFromEnum(restore_guard.TestEvent.close),
        if (pid_exists) 1 else 0,
        if (lmdb_result == 0) 1 else 0,
        if (guard_result == 1) 1 else 0,
    };
    _ = std.posix.write(state.event_fd, &record) catch {};
}

test "daemon guard is opened once, locked once and released after database close before pid cleanup" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var key_buf: [512]u8 = undefined;
    var db_buf: [512]u8 = undefined;
    var sock_buf: [512]u8 = undefined;
    var pid_buf: [512]u8 = undefined;
    var guard_buf: [512]u8 = undefined;
    var lock_buf: [512]u8 = undefined;
    const key_path = try tmpPath(&key_buf, &tmp, "key");
    const db_path = try tmpPath(&db_buf, &tmp, "db");
    const sock_path = try tmpPath(&sock_buf, &tmp, "d.sock");
    const pid_path = try tmpPath(&pid_buf, &tmp, "d.pid");
    try testWriteKeyFile(key_path);
    try tmp.dir.makeDir("db");
    {
        var d = try tmp.dir.openDir("db", .{});
        defer d.close();
        try d.chmod(0o700);
    }
    const guard_path = try std.fmt.bufPrint(&guard_buf, "{s}/{s}", .{ db_path, restore_guard.NAME });
    const lock_path = try std.fmt.bufPrint(&lock_buf, "{s}/lock.mdb", .{db_path});
    const clients = [_]config_mod.Config.Client{.{
        .name = "test",
        .uid = @intCast(std.posix.geteuid()),
    }};
    const config = testDaemonConfig(key_path, db_path, sock_path, null, &clients);
    const events = try std.posix.pipe();
    const pid = try std.posix.fork();
    if (pid == 0) {
        std.posix.close(events[0]);
        var state = GuardHookState{
            .event_fd = events[1],
            .guard_path = guard_path,
            .lock_path = lock_path,
            .pid_path = pid_path,
        };
        restore_guard.test_hook = testGuardHook;
        restore_guard.test_hook_ctx = &state;
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena.deinit();
        var early_ep: ?born.EvPort = null;
        run(std.heap.page_allocator, arena.allocator(), .{
            .config = config,
            .pid_file = pid_path,
        }, &early_ep) catch std.posix.exit(1);
        std.posix.exit(0);
    }
    std.posix.close(events[1]);
    var reaped = false;
    defer if (!reaped) {
        std.posix.kill(pid, std.posix.SIG.KILL) catch {};
        _ = std.posix.waitpid(pid, 0);
        std.posix.close(events[0]);
    };
    var tries: usize = 0;
    while (tries < 500 and !pathExistsNoFollow(sock_path)) : (tries += 1) {
        std.Thread.sleep(10 * std.time.ns_per_ms);
    }
    try testing.expect(pathExistsNoFollow(sock_path));
    const guard_stat = try std.posix.fstatat(std.posix.AT.FDCWD, guard_path, std.posix.AT.SYMLINK_NOFOLLOW);
    try testing.expectEqual(@as(u32, 0o600), @as(u32, @intCast(guard_stat.mode)) & 0o7777);
    try testing.expectEqual(@as(u32, @intCast(std.posix.geteuid())), @as(u32, @intCast(guard_stat.uid)));
    try testing.expect(pathExistsNoFollow(pid_path));

    var diag: restore_guard.Diagnostic = .{};
    var probe = try restore_guard.Guard.openAt(
        std.posix.AT.FDCWD,
        guard_path,
        @intCast(std.posix.geteuid()),
        &diag,
    );
    defer probe.close();
    try testing.expectError(error.Locked, probe.lock(.exclusive, &diag));

    std.posix.kill(pid, std.posix.SIG.TERM) catch {};
    const waited = std.posix.waitpid(pid, 0);
    reaped = true;
    try testing.expect(std.posix.W.IFEXITED(waited.status));
    try testing.expectEqual(@as(u8, 0), std.posix.W.EXITSTATUS(waited.status));
    try testing.expect(!pathExistsNoFollow(sock_path));
    try testing.expect(!pathExistsNoFollow(pid_path));

    var event_buf: [64]u8 = undefined;
    var event_len: usize = 0;
    while (event_len < event_buf.len) {
        const n = std.posix.read(events[0], event_buf[event_len..]) catch 0;
        if (n == 0) break;
        event_len += n;
    }
    std.posix.close(events[0]);
    try testing.expectEqual(@as(usize, 6), event_len);
    try testing.expectEqual(@as(u8, 1), event_buf[0]);
    try testing.expectEqual(@as(u8, 2), event_buf[1]);
    try testing.expectEqual(@as(u8, 3), event_buf[2]);
    try testing.expectEqual(@as(u8, 1), event_buf[3]);
    try testing.expectEqual(@as(u8, 1), event_buf[4]);
    try testing.expectEqual(@as(u8, 1), event_buf[5]);

    try probe.lock(.exclusive, &diag);
    probe.close();
}
