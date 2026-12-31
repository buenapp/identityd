//! # identityd daemon
//!
//! Thread-per-core server on a Unix socket. The daemon runs on the thread
//! that calls `serve`: it owns the listener, the signal watches, the
//! shutdown broadcast pipes, the writer thread, the crypto pool and N
//! workers (`worker.zig`), each on its own thread with its own born event
//! port, slot table and LMDB read transaction.
//!
//! ## Accepting
//!
//! born owns the Unix listener's path lifecycle: a stale socket is
//! replaced, a live listener is `AddressInUse`, and a non-socket path is
//! never removed. On a listener event the daemon accepts until `EAGAIN`
//! and gives each connection to the worker with the fewest connections
//! (ties go to the first worker after the last one chosen, so short
//! sequential connections
//! rotate) through that worker's handoff ring and `wake()`. A worker that
//! failed or finished refuses handoffs and is skipped. A connection is
//! closed at once when the daemon-wide total reaches `max_connections` or
//! no accepting worker has a free slot.
//! `ECONNABORTED` and `EPROTO` (the peer left before the accept) are
//! skipped. On `EMFILE`, `ENFILE`, `ENOBUFS` or `ENOMEM` the daemon stops
//! monitoring the listener; a worker that closes a connection while it is
//! paused wakes the daemon, which resumes it.
//!
//! ## Pause and resume
//!
//! The pause is a store-load handshake with sequentially consistent
//! atomics: the daemon stores `listener_paused` and then sums every
//! worker's `closes_total`; a worker adds to its `closes_total` and then
//! loads `listener_paused`. Either the daemon sees a close that happened
//! after the failed accept (and resumes at once), or the worker sees the
//! pause (and wakes the daemon). No close can be missed.
//!
//! ## Shutdown
//!
//! SIGTERM and SIGINT arrive as born signal events; coalesced deliveries
//! count as one shutdown request each. `requestShutdown` publishes the same
//! requests through an atomic counter and wakes the daemon port. The first
//! request closes the listener, unlinks the socket file and closes the
//! write end of the drain pipe: every worker sees end-of-file at once and
//! drains (`worker.zig`). A later request closes the write end of the abort
//! pipe the same way and every worker closes its connections at once. A
//! finished worker wakes the daemon; once all have finished the daemon
//! joins them, lets the writer apply what is still queued, stops it and
//! the crypto pool.
//!
//! The daemon has no process-wide mutable state; counters live in each
//! worker.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const born = @import("born");
const crypto = @import("crypto");
const credential_crypto = @import("credential_crypto");
const crypto_pool = @import("crypto_pool");
const buffer_pool = @import("buffer_pool");
const writer_mod = @import("writer");
const worker_mod = @import("worker");
const backup_mod = @import("backup");
const backup_service_mod = @import("backup_service");
const backup_file_mod = @import("backup_file");
const backup_validate = @import("backup_validate");
const credential_key = @import("credential_key");
const tls = @import("tls");
const tls_listener = @import("tls_listener");
const tls_reload = @import("tls_reload");
const identity_store_mod = @import("identity_store");
const audit_store = @import("audit_store");
const config_mod = @import("config");
const audit_retention = @import("audit_retention");

const build_options = @import("build_options");

const log = std.log.scoped(.server);
const assert = std.debug.assert;

comptime {
    assert(tls.PEER_BYTES_IPV4 == audit_store.TLS_PEER_BYTES_IPV4);
    assert(tls.PEER_BYTES_IPV6 == audit_store.TLS_PEER_BYTES_IPV6);
    assert(tls.PEER_BYTES_MAX == audit_store.TLS_PEER_BYTES_MAX);
}

/// A failed worker is an error in production. The Zig test runner fails any
/// test that logs at error level, and the failure path has a test, so test
/// builds log it as a warning.
const failure_log = if (builtin.is_test) log.warn else log.err;

const CryptoPool = crypto_pool.CryptoPool;

/// Most workers a daemon runs.
pub const WORKERS_MAX: u16 = 256;

comptime {
    assert(WORKERS_MAX <= writer_mod.LOOPS_MAX);
    assert(WORKERS_MAX <= crypto_pool.LOOPS_MAX);
}

/// Every namespace the server uses; the backend is opened with them.
pub const NAMESPACES = writer_mod.NAMESPACES;

/// Writer queue capacity in full groups (`writer.QUEUE_GROUPS`).
pub const writer_queue_groups = writer_mod.QUEUE_GROUPS;

/// One authorized Unix client: the peer user id that may connect and the
/// index of its `[client.<name>]` section in the daemon's config client
/// list. The connection stores that index as its client identity on
/// every transport.
pub const UidClient = struct {
    uid: u32,
    index: u32,
};

const PeerMatch = struct {
    index: u32,
    uid: u64,
};

/// Result of matching a descriptor's peer against the configured clients.
const PeerLookup = union(enum) {
    client: PeerMatch,
    unknown_uid,
    peer_id_failed: std.posix.E,
};

/// `getpeereid(2)`: the peer's effective uid and gid on a Unix socket.
extern "c" fn getpeereid(fd: posix.fd_t, uid: *posix.uid_t, gid: *posix.gid_t) c_int;

pub const Options = struct {
    /// Path of the Unix socket. Borrowed; must outlive the daemon.
    socket_path: []const u8,
    /// Authorized Unix clients by peer uid, each carrying its
    /// `[client.<name>]` index. Borrowed; must outlive the daemon. At
    /// least one entry: a daemon with no uid mapping refuses every peer,
    /// so it does not start.
    clients: []const UidClient,
    /// Optional TCP listen address (`host:port`). Null keeps the daemon
    /// Unix-only.
    listen: ?[]const u8 = null,
    /// TLS configuration runtime and reload thread when `listen` is set.
    /// Borrowed; must outlive the daemon.
    tls_runtime: ?*tls_reload.Runtime = null,
    /// Pre-created daemon event port, used to watch SIGHUP before config and
    /// TLS files are read. Ownership transfers to Daemon.init on call, even
    /// when init fails.
    event_port: ?born.EvPort = null,
    /// Handshake threads, 1..64. Each owns one balanced TCP listener.
    handshake_threads: u16 = 1,
    /// Accepted, unfinished handshakes across all handshake threads.
    handshake_queue: u32 = 2048,
    /// Handshake deadline in milliseconds from accept.
    handshake_timeout_ms: u32 = 5000,
    /// Unfinished handshakes plus established TLS connections cap.
    max_tls_connections: u32 = 256,
    /// Worker threads, 1..WORKERS_MAX.
    workers: u16 = 1,
    /// Connections across the daemon. Each worker's slot table has
    /// ceil(max_connections / workers) slots.
    max_connections: u32 = 256,
    /// Crypto pool threads, 1..crypto_pool.MAX_THREADS.
    crypto_threads: u8 = 2,
    /// Argon2id cost for password jobs.
    argon2: crypto.Argon2Params = .{},
    /// PBKDF2 iterations in new SCRAM credentials; 0 disables them.
    scram_iterations: u32 = crypto.DEFAULT_ITERATIONS,
    /// Immutable process key ring, built and locked before threads start.
    ring: *const credential_crypto.KeyRing,
    /// Backup directory and pacing configuration. Directory unset disables
    /// backup service startup.
    backup: backup_service_mod.ServiceOptions = .{},
    /// Per-config-client backup permission indexed by client index.
    backup_clients: []const bool = &.{},
    /// Per-config-client initial audit_read permission indexed by client index.
    audit_read_clients: []const bool = &.{},
    /// Per-config-client initial audit_expunge permission indexed by client index.
    audit_expunge_clients: []const bool = &.{},
    /// Startup configuration file path. When set, SIGHUP reloads `audit_read`
    /// and `audit_expunge` booleans on a dedicated background thread. Borrowed and
    /// must outlive the daemon.
    config_path: ?[]const u8 = null,
    /// Client names indexed by config client index, copied into ops.
    client_names: []const []const u8 = &.{},
    /// Writer thread limits (`[database] writer_batch`,
    /// `writer_dirty_keys`, `delete_edges_max`).
    writer: writer_mod.Config = .{},
    /// Test seam: make `listen` fail after the handshake pool starts.
    fail_register_for_test: bool = false,
    /// Test seam: make a handshake thread fail its first step.
    fail_handshake_for_test: bool = false,
};

// Event udata values of the daemon's port.
const UD_LISTENER: usize = 1;
const UD_SIGNAL: usize = 2;
const UD_SIGHUP: usize = 3;

fn udata(value: usize) ?*anyopaque {
    return @ptrFromInt(value);
}

/// Watch SIGHUP on `ep` with the daemon's SIGHUP event user data. The
/// startup path calls it before config and TLS files are read;
/// installSignalHandlers re-watches the same signal on the same port.
pub fn watchHangup(ep: *born.EvPort) born.SignalError!void {
    try ep.watchSignal(.hangup, udata(UD_SIGHUP));
}

/// Close the write end of a broadcast pipe: every worker monitoring the
/// read end sees end-of-file.
fn closeBroadcast(fd: *posix.fd_t) void {
    if (fd.* < 0) return;
    posix.close(fd.*);
    fd.* = -1;
}

// ============================================================================
// Signals
// ============================================================================

fn setSignalHandler(sig: u8, handler: ?posix.Sigaction.handler_fn) void {
    const sa = posix.Sigaction{
        .handler = .{ .handler = handler },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(sig, &sa, null);
}

/// Empty SIGPIPE handler: writes to a closed peer return EPIPE while the
/// signal is delivered normally, so LMDB's copy thread sigwait returns.
fn emptyPipeHandler(_: i32) callconv(.c) void {}

/// Daemon counters, written by the daemon thread only.
pub const Stats = struct {
    accepted: u64 = 0,
    /// Closed at once: the daemon total was reached or no worker had a slot.
    rejected_full: u64 = 0,
    /// Closed at once: `getpeereid` failed or the peer's uid matches no
    /// `[client.<name>] uid`.
    rejected_peer: u64 = 0,
    /// The listener was paused for lack of descriptors or memory.
    pauses: u64 = 0,
    /// SIGHUP events handled by the daemon loop.
    sighups: u64 = 0,
};

// ============================================================================
// Daemon
// ============================================================================

/// Startup step in `listen` where a failure occurred.
pub const ListenStep = enum {
    unix_socket,
    writer,
    crypto_pool,
    backup_coordinator,
    tls_listener,
    tls_reload,
    audit_reload,
    unix_socket_register,
};

pub fn Daemon(comptime Backend: type) type {
    return struct {
        const Self = @This();
        pub const Worker = worker_mod.Worker(Backend);
        pub const WriterCore = writer_mod.Writer(Backend);

        allocator: std.mem.Allocator,
        db: *Backend,
        options: Options,

        ep: born.EvPort,
        writer_core: WriterCore,
        writer_started: bool = false,
        backup: *backup_service_mod.Service,
        pool: CryptoPool,
        pool_started: bool = false,
        workers: []Worker,
        workers_ready: usize = 0,
        threads: []std.Thread,
        threads_started: usize = 0,

        listener: ?born.socket.Listener = null,
        tls_pool: ?tls_listener.Pool = null,
        /// Last startup step entered by `listen`; read after a `listen` error.
        listen_step: ListenStep = .unix_socket,
        handlers_installed: bool = false,

        /// Per-config-client audit_read permission bits (0 or 1), atomic so
        /// reload publishes them without touching worker loops or locks.
        audit_read_bits: []std.atomic.Value(u8) = &.{},
        audit_expunge_bits: []std.atomic.Value(u8) = &.{},
        audit_reload_ep: ?born.EvPort = null,
        audit_reload_thread: ?std.Thread = null,
        audit_reload_stop: std.atomic.Value(bool) = .init(false),
        audit_reload_requested: std.atomic.Value(bool) = .init(false),
        audit_reload_successes: std.atomic.Value(u64) = .init(0),
        audit_reload_failures: std.atomic.Value(u64) = .init(0),
        /// Shutdown requests made through requestShutdown but not yet
        /// applied by the daemon loop. Release/acquire is enough: the wake
        /// event orders the increment before the daemon's swap, and no other
        /// data is published through it.
        shutdown_requests: std.atomic.Value(u32) = .init(0),
        /// Broadcast pipes: closing a write end wakes every worker.
        drain_r: posix.fd_t = -1,
        drain_w: posix.fd_t = -1,
        abort_r: posix.fd_t = -1,
        abort_w: posix.fd_t = -1,

        /// Set while the Unix listener is not monitored (descriptor or memory
        /// exhaustion). Seq_cst: see "Pause and resume".
        listener_paused: std.atomic.Value(bool) = .init(false),
        /// Number of listeners paused across the daemon (Unix and TLS).
        paused_listeners: std.atomic.Value(u32) = .init(0),
        /// Every connection close anywhere, for pause resume decisions.
        all_closes: std.atomic.Value(u64) = .init(0),
        /// Daemon-wide assigned connections (Unix and TLS).
        total_connections: std.atomic.Value(u32) = .init(0),
        /// Unfinished handshakes plus established TLS connections.
        tls_connections: std.atomic.Value(u32) = .init(0),
        /// Unix close count when the Unix listener paused.
        closes_at_pause: u64 = 0,
        /// Index of the worker that received the last connection (tests).
        last_worker: u16 = 0,
        /// Rotating cursor for TLS handovers across handshake threads.
        tls_last_worker: std.atomic.Value(u16),

        draining: bool = false,
        aborting: bool = false,
        finished: bool = false,
        listener_failed: bool = false,
        stats: Stats = .{},

        /// Initialize in place; the daemon must not move afterwards (the
        /// workers, the writer and the pool keep pointers into it).
        pub fn init(
            self: *Self,
            allocator: std.mem.Allocator,
            db: *Backend,
            options: Options,
        ) !void {
            var provided_ep = options.event_port;
            errdefer if (provided_ep) |*ep| ep.deinit();
            // With no uid mapping every Unix peer would be refused, so the
            // daemon does not start: the missing key is named by the caller.
            if (options.clients.len == 0) return error.NoUidClients;
            if (options.client_names.len == 0) return error.InvalidClientNames;
            if ((options.audit_read_clients.len != 0 and
                options.audit_read_clients.len != options.client_names.len) or
                (options.audit_expunge_clients.len != 0 and
                    options.audit_expunge_clients.len != options.client_names.len))
            {
                return error.InvalidAuditPermissions;
            }
            for (options.client_names) |name| {
                if (name.len == 0 or name.len > writer_mod.CLIENT_NAME_MAX or
                    !std.unicode.utf8ValidateSlice(name) or
                    std.mem.indexOfScalar(u8, name, 0) != null)
                {
                    return error.InvalidClientNames;
                }
            }
            for (options.clients) |client| {
                if (client.index >= options.client_names.len) return error.InvalidClientNames;
            }
            if (options.tls_runtime) |runtime| {
                for (runtime.source.clients) |client| {
                    if (client.index >= options.client_names.len) {
                        return error.InvalidClientNames;
                    }
                }
            }
            if (options.scram_iterations > crypto.SCRAM_ITERATIONS_MAX)
                return error.InvalidScramIterations;
            crypto.checkArgon2Params(&options.argon2) catch
                return error.InvalidArgon2Params;
            if (options.workers == 0 or options.workers > WORKERS_MAX) return error.InvalidWorkers;
            if (options.max_connections == 0) return error.InvalidMaxConnections;
            if (options.crypto_threads == 0 or options.crypto_threads > crypto_pool.MAX_THREADS) {
                return error.InvalidCryptoThreads;
            }
            if (options.listen != null and options.tls_runtime == null) {
                return error.InvalidTlsConfig;
            }
            // ceil(max_connections / workers) without a failure path:
            // both operands are non-zero here.
            const slots_per_worker = (options.max_connections - 1) / options.workers + 1;
            const workers = try allocator.alloc(Worker, options.workers);
            errdefer allocator.free(workers);
            const threads = try allocator.alloc(std.Thread, options.workers);
            errdefer allocator.free(threads);
            const audit_bits = try allocator.alloc(
                std.atomic.Value(u8),
                options.client_names.len,
            );
            errdefer allocator.free(audit_bits);
            for (audit_bits, 0..) |*bit, i| {
                const enabled = options.audit_read_clients.len != 0 and
                    options.audit_read_clients[i];
                bit.* = .init(@intFromBool(enabled));
            }
            const audit_expunge_bits = try allocator.alloc(
                std.atomic.Value(u8),
                options.client_names.len,
            );
            errdefer allocator.free(audit_expunge_bits);
            for (audit_expunge_bits, 0..) |*bit, i| {
                const enabled = options.audit_expunge_clients.len != 0 and
                    options.audit_expunge_clients[i];
                bit.* = .init(@intFromBool(enabled));
            }
            var audit_ep: ?born.EvPort = null;
            if (options.config_path != null) {
                audit_ep = try born.EvPort.init(allocator);
            }
            errdefer if (audit_ep) |*ep| ep.deinit();
            const backup = try backup_service_mod.Service.create(options.backup);
            errdefer {
                backup.stopCoordinator();
                backup.detachOwner();
            }
            if (comptime Backend == lmdb_backend.LmdbBackend) {
                backup.setLmdbDatabase(@ptrCast(db));
            }

            self.* = .{
                .allocator = allocator,
                .db = db,
                .options = options,
                .ep = undefined,
                .writer_core = undefined,
                .backup = backup,
                .pool = .{ .allocator = allocator },
                .workers = workers,
                .threads = threads,
                .audit_read_bits = audit_bits,
                .audit_expunge_bits = audit_expunge_bits,
                .audit_reload_ep = audit_ep,
                // The first connection goes to worker 0.
                .last_worker = options.workers - 1,
                .tls_last_worker = .init(options.workers - 1),
            };
            self.ep = provided_ep orelse try born.EvPort.init(allocator);
            provided_ep = null;
            errdefer self.ep.deinit();
            var writer_config = options.writer;
            if (comptime @hasDecl(Backend, "dataFileStat")) {
                if (writer_config.db_dir.len == 0) {
                    if (options.backup.database_path) |db_path| {
                        writer_config.db_dir = db_path;
                    }
                }
            }
            try self.writer_core.init(allocator, db, options.ring, writer_config);
            errdefer self.writer_core.deinit();
            self.writer_core.backup = &self.backup.manager;
            errdefer self.pool.deinit();
            errdefer self.closePipes();
            try self.openPipes();
            errdefer self.deinitWorkers();
            for (workers, 0..) |*w, i| {
                try w.init(allocator, db, .{
                    .writer = &self.writer_core,
                    .pool = &self.pool,
                    .daemon_ep = &self.ep,
                    .all_closes = &self.all_closes,
                    .paused_listeners = &self.paused_listeners,
                    .total_connections = &self.total_connections,
                    .tls_connections = &self.tls_connections,
                    .drain_fd = self.drain_r,
                    .abort_fd = self.abort_r,
                    .backup = self.backup,
                }, @intCast(i), .{
                    .max_connections = slots_per_worker,
                    .argon2 = options.argon2,
                    .scram_iterations = options.scram_iterations,
                    .ring = options.ring,
                    .backup_clients = options.backup_clients,
                    .client_names = options.client_names,
                    .audit_read_bits = self.audit_read_bits,
                    .audit_expunge_bits = self.audit_expunge_bits,
                    .audit_disk_stats = &self.writer_core.published_disk,
                    .expunge_stats = &self.writer_core.published_expunge,
                    .audit_retention_value = audit_retention.toProtocolRetention(
                        writer_config.retention_days,
                    ),
                });
                self.workers_ready = i + 1;
            }
        }

        fn openPipes(self: *Self) !void {
            const flags: posix.O = .{ .NONBLOCK = true, .CLOEXEC = true };
            const drain = try posix.pipe2(flags);
            self.drain_r = drain[0];
            self.drain_w = drain[1];
            const abort = try posix.pipe2(flags);
            self.abort_r = abort[0];
            self.abort_w = abort[1];
        }

        fn closePipes(self: *Self) void {
            for ([_]*posix.fd_t{
                &self.drain_r, &self.drain_w, &self.abort_r, &self.abort_w,
            }) |fd| {
                if (fd.* >= 0) posix.close(fd.*);
                fd.* = -1;
            }
        }

        fn deinitWorkers(self: *Self) void {
            for (self.workers[0..self.workers_ready]) |*w| w.deinit();
            self.workers_ready = 0;
        }

        /// Stop everything still running (workers are told to close their
        /// connections and joined), close every descriptor and free all
        /// memory.
        pub fn deinit(self: *Self) void {
            self.stopAuditReload();
            self.backup.close();
            if (self.threads_started > 0) {
                closeBroadcast(&self.drain_w);
                closeBroadcast(&self.abort_w);
            }
            if (self.tls_pool) |*p| p.stop();
            if (self.options.tls_runtime) |runtime| runtime.stop();
            if (self.threads_started > 0) self.joinWorkers();
            self.stopWriter();
            if (self.pool_started) self.pool.stop();
            self.backup.stopCoordinator();
            self.pool.deinit();
            self.writer_core.deinit();
            if (self.tls_pool) |*p| {
                p.deinit();
                self.tls_pool = null;
            }
            self.deinitWorkers();
            self.backup.detachOwner();
            self.closeListener();
            if (self.handlers_installed) {
                self.ep.unwatchSignal(.terminate);
                self.ep.unwatchSignal(.interrupt);
                self.ep.unwatchSignal(.hangup);
            }
            self.closePipes();
            self.ep.deinit();
            if (self.audit_reload_ep) |*ep| {
                ep.deinit();
                self.audit_reload_ep = null;
            }
            self.allocator.free(self.audit_read_bits);
            self.audit_read_bits = &.{};
            self.allocator.free(self.audit_expunge_bits);
            self.audit_expunge_bits = &.{};
            self.allocator.free(self.threads);
            self.allocator.free(self.workers);
        }

        /// Open the Unix listener through born (mode 0660 before listen),
        /// then start the writer and the crypto pool. born probes the path:
        /// a stale socket is replaced, a live listener is AddressInUse and a
        /// non-socket file is never unlinked.
        pub fn listen(self: *Self) !void {
            self.listen_step = .unix_socket;
            var listener = try born.socket.Listener.openUnix(
                self.allocator,
                self.options.socket_path,
                .{ .mode = 0o660, .unlink_stale = true },
            );
            errdefer listener.close();
            errdefer if (self.options.tls_runtime) |runtime| runtime.stop();
            errdefer if (self.tls_pool) |*p| {
                p.stop();
                p.deinit();
                self.tls_pool = null;
            };

            self.listen_step = .writer;
            try self.writer_core.start();
            self.writer_started = true;
            errdefer self.stopWriter();
            self.listen_step = .crypto_pool;
            try self.pool.start(self.options.crypto_threads);
            self.pool_started = true;
            self.listen_step = .backup_coordinator;
            try self.backup.startCoordinator();
            errdefer self.backup.stopCoordinator();

            if (self.options.listen) |listen_addr| {
                self.listen_step = .tls_listener;
                const runtime = self.options.tls_runtime.?;
                const pool = try tls_listener.Pool.init(self.allocator, .{
                    .listen = listen_addr,
                    .tls_configs = &runtime.configs,
                    .threads = self.options.handshake_threads,
                    .handshake_queue = self.options.handshake_queue,
                    .handshake_timeout_ms = self.options.handshake_timeout_ms,
                    .max_connections = self.options.max_connections,
                    .max_tls_connections = self.options.max_tls_connections,
                    .tls_connections = &self.tls_connections,
                    .total_connections = &self.total_connections,
                    .all_closes = &self.all_closes,
                    .paused_listeners = &self.paused_listeners,
                    .daemon_ep = &self.ep,
                    .drain_fd = self.drain_r,
                    .handover = .{ .push = handoverTls, .ctx = @ptrCast(self) },
                    .fail_step_for_test = self.options.fail_handshake_for_test,
                });
                self.tls_pool = pool;
                try self.tls_pool.?.start();
                self.listen_step = .tls_reload;
                try runtime.start(&self.ep);
                log.info("listening for TLS on {s} with {d} handshake threads, up to {d} TLS connections", .{
                    listen_addr,
                    self.options.handshake_threads,
                    self.options.max_tls_connections,
                });
            }

            if (builtin.is_test and self.options.fail_register_for_test) {
                self.listen_step = .unix_socket_register;
                return error.TestRegisterFailed;
            }
            self.listen_step = .audit_reload;
            if (self.audit_reload_ep != null and self.audit_reload_thread == null) {
                self.audit_reload_stop.store(false, .release);
                self.audit_reload_thread = try std.Thread.spawn(
                    .{},
                    auditReloadMain,
                    .{self},
                );
            }
            errdefer self.stopAuditReload();
            self.listen_step = .unix_socket_register;
            try listener.register(&self.ep, udata(UD_LISTENER));
            self.listener = listener;
            log.info("listening on {s} with {d} workers, up to {d} connections", .{
                self.options.socket_path,
                self.options.workers,
                self.options.max_connections,
            });
        }

        /// Watch SIGTERM, SIGINT and SIGHUP on this daemon's event port and
        /// install the empty SIGPIPE handler before threads or listeners
        /// start. SIGHUP only wakes the reload thread. One daemon per process
        /// installs handlers.
        pub fn installSignalHandlers(self: *Self) born.SignalError!void {
            try self.ep.watchSignal(.terminate, udata(UD_SIGNAL));
            errdefer self.ep.unwatchSignal(.terminate);
            try self.ep.watchSignal(.interrupt, udata(UD_SIGNAL));
            errdefer self.ep.unwatchSignal(.interrupt);
            try watchHangup(&self.ep);
            setSignalHandler(posix.SIG.PIPE, emptyPipeHandler);
            self.handlers_installed = true;
        }

        /// Request shutdown as a signal would. Callable from any thread.
        pub fn requestShutdown(self: *Self) void {
            _ = self.shutdown_requests.fetchAdd(1, .release);
            self.ep.wake();
        }

        /// Start the worker threads and run the daemon loop until shutdown
        /// completes. Fails with `error.WorkerFailed` when a worker stopped
        /// on an error, `error.HandshakeThreadFailed` when a handshake thread
        /// stopped on an error, `error.ReloadThreadFailed` when the TLS
        /// reload thread stopped on an error, and `error.ListenerFailed` when
        /// the listener's registration or readiness reported an error.
        pub fn serve(self: *Self) !void {
            try self.startWorkers();
            while (try self.step()) {}
            if (self.listener_failed) return error.ListenerFailed;
            if (self.tlsReloadFailed()) return error.ReloadThreadFailed;
            if (self.tlsPoolFailed()) return error.HandshakeThreadFailed;
            if (self.anyWorkerFailed()) return error.WorkerFailed;
        }

        fn startWorkers(self: *Self) !void {
            assert(self.threads_started == 0);
            for (self.workers, 0..) |*w, i| {
                self.threads[i] = try std.Thread.spawn(.{}, runWorker, .{w});
                self.threads_started = i + 1;
            }
        }

        fn runWorker(w: *Worker) void {
            // A failure is logged and recorded in `w.failed` by the worker.
            w.run();
        }

        fn joinWorkers(self: *Self) void {
            for (self.threads[0..self.threads_started]) |t| t.join();
            self.threads_started = 0;
        }

        /// Wait for and handle one batch of daemon events. Returns false
        /// once shutdown has completed.
        pub fn step(self: *Self) !bool {
            if (self.finished) return false;
            var events: [64]born.Event = undefined;
            const n = try self.ep.wait(&events, null);
            for (events[0..n]) |ev| {
                if (ev.wake) {
                    self.onWake();
                    continue;
                }
                const ud = @intFromPtr(ev.udata);
                if (ev.err) {
                    failure_log("event error on udata {d}: errno {d}", .{ ud, ev.err_no });
                    if (ud == UD_LISTENER) {
                        self.listener_failed = true;
                        if (!self.draining) self.beginShutdown();
                    }
                    continue;
                }
                switch (ud) {
                    UD_SIGNAL => self.applyShutdownRequests(@intCast(ev.fired)),
                    UD_SIGHUP => self.handleHangup(),
                    UD_LISTENER => {
                        const paused = self.listener_paused.load(.seq_cst);
                        if (self.listener != null and !paused) self.acceptAll(ev);
                    },
                    else => {},
                }
            }
            if (self.draining and self.allWorkersFinished()) {
                self.finish();
                return false;
            }
            return true;
        }

        fn onWake(self: *Self) void {
            const requests = self.shutdown_requests.swap(0, .acq_rel);
            self.applyShutdownRequests(requests);
            // Failed workers, handshake threads and the reload thread publish
            // before waking the daemon.
            const worker_failed = self.anyWorkerFailed();
            const tls_failed = self.tlsPoolFailed();
            const reload_failed = self.tlsReloadFailed();
            if (!self.draining and (worker_failed or tls_failed or reload_failed)) {
                if (worker_failed) failure_log("a worker failed; shutting down", .{});
                if (tls_failed) failure_log("a handshake thread failed; shutting down", .{});
                if (reload_failed) failure_log("the TLS reload thread failed; shutting down", .{});
                self.beginShutdown();
            }
            if (self.paused_listeners.load(.seq_cst) != 0) {
                if (self.tls_pool) |*p| p.wakePaused();
            }
            if (self.listener_paused.load(.seq_cst)) {
                if (self.closesTotal() != self.closes_at_pause) self.resumeListener();
            }
        }

        fn handleHangup(self: *Self) void {
            self.stats.sighups += 1;
            if (self.draining) return;
            self.requestAuditPermissionReload();
            if (self.options.tls_runtime) |runtime| {
                runtime.requestReload();
            } else if (self.audit_reload_ep != null) {
                log.info("SIGHUP: no TLS listener configured; TLS not reloaded", .{});
            } else {
                log.info("SIGHUP: no TLS listener configured; nothing to reload", .{});
            }
        }

        // -- Audit permission reload --

        /// Wake the background reload thread to re-read `audit_read` booleans.
        /// Safe from the daemon thread and tests; does no file I/O itself.
        pub fn requestAuditPermissionReload(self: *Self) void {
            if (self.audit_reload_ep) |*ep| {
                self.audit_reload_requested.store(true, .release);
                ep.wake();
            }
        }

        pub fn auditReloadSuccesses(self: *const Self) u64 {
            return self.audit_reload_successes.load(.acquire);
        }

        pub fn auditReloadFailures(self: *const Self) u64 {
            return self.audit_reload_failures.load(.acquire);
        }

        fn stopAuditReload(self: *Self) void {
            self.audit_reload_stop.store(true, .release);
            if (self.audit_reload_ep) |*ep| ep.wake();
            if (self.audit_reload_thread) |thread| {
                thread.join();
                self.audit_reload_thread = null;
            }
        }

        fn auditReloadMain(self: *Self) void {
            self.auditReloadRun();
        }

        fn auditReloadRun(self: *Self) void {
            const ep = &self.audit_reload_ep.?;
            var events: [4]born.Event = undefined;
            while (!self.audit_reload_stop.load(.acquire)) {
                if (self.audit_reload_requested.swap(false, .acq_rel)) {
                    self.reloadAuditPermissionsOnce();
                    continue;
                }
                const n = ep.wait(&events, null) catch |err| {
                    if (self.audit_reload_stop.load(.acquire)) return;
                    failure_log("audit permission reload wait failed: {s}", .{
                        @errorName(err),
                    });
                    _ = self.audit_reload_failures.fetchAdd(1, .release);
                    return;
                };
                for (events[0..n]) |ev| {
                    if (ev.err and !self.audit_reload_stop.load(.acquire)) {
                        failure_log("audit permission reload event error errno {d}", .{
                            ev.err_no,
                        });
                        _ = self.audit_reload_failures.fetchAdd(1, .release);
                        return;
                    }
                }
            }
        }

        fn reloadAuditPermissionsOnce(self: *Self) void {
            const path = self.options.config_path orelse return;
            var arena_state = std.heap.ArenaAllocator.init(self.allocator);
            defer arena_state.deinit();
            const arena = arena_state.allocator();
            const text = readReloadConfigText(arena, path) catch |err| {
                self.noteAuditReloadFailure(@errorName(err), 0);
                return;
            };
            var diag: config_mod.Diagnostic = .{};
            const parsed = config_mod.parse(arena, text, &diag) catch |err| {
                self.noteAuditReloadFailure(@errorName(err), diag.line);
                return;
            };
            config_mod.validate(arena, &parsed, &diag) catch |err| {
                self.noteAuditReloadFailure(@errorName(err), diag.line);
                return;
            };
            const wanted = arena.alloc(bool, self.audit_read_bits.len) catch |err| {
                self.noteAuditReloadFailure(@errorName(err), 0);
                return;
            };
            const wanted_expunge = arena.alloc(bool, self.audit_read_bits.len) catch |err| {
                self.noteAuditReloadFailure(@errorName(err), 0);
                return;
            };
            for (self.options.client_names, 0..) |name, i| {
                var found: ?config_mod.Config.Client = null;
                for (parsed.clients) |client| {
                    if (std.mem.eql(u8, client.name, name)) {
                        if (found != null) {
                            self.noteAuditReloadFailure("DuplicateClientName", 0);
                            return;
                        }
                        found = client;
                    }
                }
                const match = found orelse {
                    self.noteAuditReloadFailure("MissingClient", 0);
                    return;
                };
                wanted[i] = match.audit_read;
                wanted_expunge[i] = match.audit_expunge;
            }
            for (wanted, 0..) |enabled, i| {
                self.audit_read_bits[i].store(@intFromBool(enabled), .release);
                self.audit_expunge_bits[i].store(
                    @intFromBool(wanted_expunge[i]),
                    .release,
                );
            }
            _ = self.audit_reload_successes.fetchAdd(1, .release);
            log.info("audit_read permissions reloaded", .{});
        }

        fn readReloadConfigText(arena: std.mem.Allocator, path: []const u8) ![]u8 {
            // Nonblocking open plus a regular-file check prevents a FIFO or
            // special-file config path from blocking reload or shutdown.
            const fd = try posix.open(path, .{
                .ACCMODE = .RDONLY,
                .NONBLOCK = true,
                .CLOEXEC = true,
            }, 0);
            defer posix.close(fd);
            const st = try posix.fstat(fd);
            if ((@as(u32, @intCast(st.mode)) & posix.S.IFMT) != posix.S.IFREG) {
                return error.ConfigNotRegularFile;
            }
            const max_bytes = 1024 * 1024;
            if (st.size < 0 or st.size > max_bytes) return error.ConfigTooLarge;
            const hint: usize = if (st.size > 0) @intCast(st.size) else 4096;
            const cap = @min(hint, max_bytes);
            const buf = try arena.alloc(u8, cap);
            var off: usize = 0;
            while (off < cap) {
                const n = try posix.read(fd, buf[off..]);
                if (n == 0) break;
                off += n;
            }
            var extra: [1]u8 = undefined;
            if (try posix.read(fd, &extra) > 0) return error.ConfigTooLarge;
            return buf[0..off];
        }

        fn noteAuditReloadFailure(self: *Self, reason: []const u8, line: u32) void {
            _ = self.audit_reload_failures.fetchAdd(1, .release);
            if (line > 0) {
                failure_log("audit_read permission reload failed ({s}, line {d}); " ++
                    "keeping previous permissions", .{ reason, line });
            } else {
                failure_log("audit_read permission reload failed ({s}); " ++
                    "keeping previous permissions", .{reason});
            }
        }

        fn tlsPoolFailed(self: *const Self) bool {
            if (self.tls_pool) |*p| return p.failed();
            return false;
        }

        fn tlsReloadFailed(self: *const Self) bool {
            if (self.options.tls_runtime) |runtime| return runtime.failed();
            return false;
        }

        fn allWorkersFinished(self: *Self) bool {
            for (self.workers) |*w| {
                if (!w.finished.load(.acquire)) return false;
            }
            return true;
        }

        fn anyWorkerFailed(self: *Self) bool {
            for (self.workers) |*w| {
                if (w.failed.load(.acquire)) return true;
            }
            return false;
        }

        // -- Lifecycle --

        fn applyShutdownRequests(self: *Self, count: u32) void {
            if (count == 0) return;
            if (!self.draining) {
                self.beginShutdown();
            } else {
                self.abortAll();
            }
            if (count > 1) self.abortAll();
        }

        fn beginShutdown(self: *Self) void {
            log.info("shutting down", .{});
            self.draining = true;
            self.closeListener();
            self.backup.close();
            closeBroadcast(&self.drain_w);
            if (self.options.tls_runtime) |runtime| runtime.requestStop();
        }

        fn abortAll(self: *Self) void {
            if (self.aborting) return;
            log.info("closing all connections", .{});
            self.aborting = true;
            closeBroadcast(&self.abort_w);
        }

        fn finish(self: *Self) void {
            self.stopAuditReload();
            if (self.tls_pool) |*p| p.stop();
            if (self.options.tls_runtime) |runtime| runtime.stop();
            self.joinWorkers();
            self.stopWriter();
            if (self.pool_started) {
                self.pool.stop();
                self.pool_started = false;
            }
            self.backup.stopCoordinator();
            self.finished = true;
        }

        /// Let the writer apply what is still queued, join it, and free the
        /// completions no worker waits for any more. Every worker finished
        /// or never ran.
        fn stopWriter(self: *Self) void {
            if (!self.writer_started) return;
            self.writer_core.stop();
            self.writer_started = false;
            var ops: [64]*writer_mod.Op = undefined;
            for (self.workers[0..self.workers_ready]) |*w| {
                while (true) {
                    const n = self.writer_core.popCompletions(w.writer_loop, &ops);
                    if (n == 0) break;
                    for (ops[0..n]) |op| op.destroy(w.allocator());
                }
            }
        }

        fn closeListener(self: *Self) void {
            if (self.listener) |*listener| {
                self.ep.purgeFd(listener.handle());
                listener.close();
                self.listener = null;
            }
            self.clearUnixPaused();
        }

        fn clearUnixPaused(self: *Self) void {
            if (!self.listener_paused.swap(false, .seq_cst)) return;
            const prev = self.paused_listeners.fetchSub(1, .seq_cst);
            assert(prev > 0);
        }

        fn noteClose(self: *Self) void {
            _ = self.all_closes.fetchAdd(1, .seq_cst);
            if (self.paused_listeners.load(.seq_cst) != 0) self.ep.wake();
        }

        fn tryAcquireTotal(self: *Self) bool {
            var current = self.total_connections.load(.monotonic);
            while (true) {
                if (current >= self.options.max_connections) return false;
                if (self.total_connections.cmpxchgWeak(
                    current,
                    current + 1,
                    .monotonic,
                    .monotonic,
                )) |actual| {
                    current = actual;
                } else {
                    return true;
                }
            }
        }

        // -- Accepting --

        fn acceptAll(self: *Self, ev: ?born.Event) void {
            if (self.listener == null) return;
            if (self.listener) |*listener| {
                if (ev) |event| listener.hintReadable(event);
            }
            while (true) {
                const closes_before = self.closesTotal();
                var stream: born.socket.PlainNb = .{};
                const result = if (self.listener) |*listener|
                    listener.acceptNb(&stream, null) catch |err| switch (err) {
                        error.ResourceExhausted => {
                            if (self.pauseListener(closes_before, @errorName(err))) continue;
                            return;
                        },
                        error.SocketError => {
                            log.err("accept: {s}", .{@errorName(err)});
                            return;
                        },
                    }
                else
                    return;
                if (result == .want_accept) return;
                const fd = stream.handle();
                // POSIX PlainNb is only the descriptor. The worker owns it
                // from the handoff on, so detach it without closing stream.
                stream.sock = -1;
                // An unresolved or unknown peer is closed before a
                // single byte is parsed.
                const match = switch (self.resolvePeer(fd)) {
                    .client => |m| m,
                    .unknown_uid => {
                        self.stats.rejected_peer += 1;
                        log.warn("accept: peer uid matches no [client.*] uid; closing", .{});
                        posix.close(fd);
                        self.noteClose();
                        continue;
                    },
                    .peer_id_failed => |err| {
                        self.stats.rejected_peer += 1;
                        log.warn("accept: getpeereid failed ({s}); closing", .{@tagName(err)});
                        posix.close(fd);
                        self.noteClose();
                        continue;
                    },
                };
                self.assign(fd, match.index, match.uid, null);
            }
        }

        /// Match the peer of `fd` by its `getpeereid` uid to a configured
        /// client. The lookup is a linear scan of the startup client list,
        /// which is small.
        fn resolvePeer(self: *Self, fd: posix.fd_t) PeerLookup {
            var uid: posix.uid_t = 0;
            var gid: posix.gid_t = 0;
            const rc = getpeereid(fd, &uid, &gid);
            if (rc != 0) return .{ .peer_id_failed = std.posix.errno(rc) };
            for (self.options.clients) |client| {
                if (client.uid == uid) {
                    return .{ .client = .{ .index = client.index, .uid = @intCast(uid) } };
                }
            }
            return .unknown_uid;
        }

        const AssignHook = struct {
            ctx: *anyopaque,
            func: *const fn (ctx: *anyopaque, daemon: *Self, worker_index: usize) void,
        };

        /// Give `fd`, authenticated as client index `client` with peer uid
        /// `peer_uid`, to the accepting worker with the fewest connections,
        /// or close it when the daemon total is reached or no worker has a
        /// slot. The optional hook is a test seam.
        fn assign(
            self: *Self,
            fd: posix.fd_t,
            client: u32,
            peer_uid: u64,
            hook: ?AssignHook,
        ) void {
            if (!self.tryAcquireTotal()) {
                self.stats.rejected_full += 1;
                posix.close(fd);
                self.noteClose();
                return;
            }
            // A worker that stops or fills between the choice and the push
            // refuses the descriptor; try the next least loaded worker instead.
            for (0..self.workers.len) |_| {
                const load = self.leastLoaded() orelse break;
                const w = &self.workers[load.index];
                _ = w.connections.fetchAdd(1, .monotonic);
                if (hook) |h| h.func(h.ctx, self, load.index);
                if (w.push(fd, client, peer_uid)) {
                    self.stats.accepted += 1;
                    self.last_worker = @intCast(load.index);
                    return;
                }
                _ = w.connections.fetchSub(1, .monotonic);
            }
            _ = self.total_connections.fetchSub(1, .monotonic);
            self.stats.rejected_full += 1;
            posix.close(fd);
            self.noteClose();
        }

        const WorkerLoad = struct {
            index: usize,
            total: u64,
        };

        /// The accepting worker with the fewest connections below its slot
        /// count, with the daemon-wide connection total summed in the same
        /// pass. Ties go to the first worker after the last one chosen, so
        /// short sequential connections rotate.
        fn leastLoaded(self: *Self) ?WorkerLoad {
            const n = self.workers.len;
            var best: ?usize = null;
            var best_count: u32 = std.math.maxInt(u32);
            var total: u64 = 0;
            for (0..n) |k| {
                const i = (@as(usize, self.last_worker) + 1 + k) % n;
                const w = &self.workers[i];
                const count = w.connections.load(.monotonic);
                total += count;
                if (!w.isAccepting()) continue;
                if (count < w.options.max_connections and count < best_count) {
                    best = i;
                    best_count = count;
                }
            }
            return if (best) |index| .{ .index = index, .total = total } else null;
        }

        /// Stop monitoring the Unix listener after `err`. Returns true when a
        /// connection closed since `closes_before`, so the caller retries at
        /// once instead of pausing.
        fn pauseListener(self: *Self, closes_before: u64, err_name: []const u8) bool {
            if (self.listener_paused.swap(true, .seq_cst)) return false;
            _ = self.paused_listeners.fetchAdd(1, .seq_cst);
            const closes = self.closesTotal();
            if (closes != closes_before) {
                self.clearUnixPaused();
                return true;
            }
            log.warn("accept: {s}; listener paused until a connection closes", .{err_name});
            self.stats.pauses += 1;
            self.closes_at_pause = closes;
            if (self.listener) |*listener| self.ep.unmonitorRead(listener.handle());
            return false;
        }

        fn resumeListener(self: *Self) void {
            if (self.listener == null) return;
            log.info("listener resumed", .{});
            self.clearUnixPaused();
            if (self.listener) |*listener| {
                listener.register(&self.ep, udata(UD_LISTENER)) catch |err| {
                    log.err("listener resume: {s}", .{@errorName(err)});
                    return;
                };
            }
            self.acceptAll(null);
        }

        fn closesTotal(self: *Self) u64 {
            return self.all_closes.load(.seq_cst);
        }

        fn handoverTls(ctx: *anyopaque, conn: *tls.ServerConn) bool {
            const self: *Self = @ptrCast(@alignCast(ctx));
            return self.pushTlsConn(conn);
        }

        /// Choose the accepting worker with the fewest reserved connections
        /// from the rotating TLS cursor and reserve its slot for `conn`.
        fn pushTlsConn(self: *Self, conn: *tls.ServerConn) bool {
            const n = self.workers.len;
            var attempts: usize = 0;
            while (attempts < n) : (attempts += 1) {
                const start = (@as(usize, self.tls_last_worker.load(.monotonic)) + 1) % n;
                var best: ?usize = null;
                var best_count: u32 = std.math.maxInt(u32);
                for (0..n) |k| {
                    const i = (start + k) % n;
                    const w = &self.workers[i];
                    if (!w.isAccepting()) continue;
                    const count = w.reservedCount();
                    if (count >= w.options.max_connections) continue;
                    if (count < best_count) {
                        best = i;
                        best_count = count;
                    }
                }
                const index = best orelse return false;
                const w = &self.workers[index];
                if (w.tryReserveTls(conn)) {
                    self.tls_last_worker.store(@intCast(index), .monotonic);
                    return true;
                }
            }
            return false;
        }

        /// Aggregate counters of the handshake pool; zeros when Unix-only.
        pub fn tlsStats(self: *const Self) tls_listener.Stats {
            if (self.tls_pool) |*p| return p.aggregateStats();
            return .{};
        }
    };
}

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;
const protocol = @import("protocol");
const validate = @import("validate");
const connection = @import("connection");
const backend_mod = @import("backend");
const edge_store_mod = @import("edge_store");
const credential_store_mod = @import("credential_store");
const lmdb_backend = @import("lmdb_backend");
const client_mod = @import("client");
const MemoryBackend = backend_mod.MemoryBackend;
const LmdbBackend = lmdb_backend.LmdbBackend;
const Tag = protocol.Tag;
const ErrorCode = protocol.ErrorCode;
const TEST_DEFERRED_TAG = worker_mod.TEST_DEFERRED_TAG;

const TEST_ARGON2: crypto.Argon2Params = .{
    .memory_kib = 64,
    .iterations = 1,
    .parallelism = 1,
};
const TEST_SCRAM_ITERATIONS: u32 = 16;

var server_test_ring: credential_crypto.KeyRing = .{};
var server_test_ring_ready = false;
fn testCredentialRing() *const credential_crypto.KeyRing {
    if (!server_test_ring_ready) {
        var key: [credential_crypto.KEY_BYTES]u8 = undefined;
        for (&key, 0..) |*b, i| b.* = 0x40 +% @as(u8, @intCast(i));
        server_test_ring.add(0x0a0b0c0d, &key) catch unreachable;
        server_test_ring.active_key_id = 0x0a0b0c0d;
        server_test_ring_ready = true;
    }
    return &server_test_ring;
}

var server_test_work: credential_crypto.Work = .{};
fn testCredentialWork() *credential_crypto.Work {
    return &server_test_work;
}

fn initTestAuditState(db: anytype) !void {
    const Backend = @TypeOf(db.*);
    var batch = try db.writeBatch();
    const startup = audit_store.AuditStore(Backend).startupIn(
        &batch,
        1700000000,
        0,
    ) catch |err| {
        batch.abort();
        return err;
    };
    if (startup.created) {
        try batch.commit();
    } else {
        batch.abort();
    }
}

const HarnessOptions = struct {
    workers: u16 = 1,
    max_connections: u32 = 8,
    writer: writer_mod.Config = .{},
    argon2: crypto.Argon2Params = TEST_ARGON2,
    scram_iterations: u32 = TEST_SCRAM_ITERATIONS,
    /// Authorized Unix clients with their `[client.<name>]` indices.
    /// Empty authorizes the running uid at index 0, so the harness's own
    /// connections are accepted. A test that lists a uid other than the
    /// running one makes every connection an unknown peer; a test that
    /// gives the running uid a sparse index checks the stored client
    /// identity.
    clients: []const UidClient = &.{},
    /// TCP listener configuration for TLS integration tests. Null keeps the
    /// harness Unix-only.
    listen: ?[]const u8 = null,
    tls_config: ?*tls.TlsConfig = null,
    handshake_threads: u16 = 1,
    handshake_queue: u32 = 2048,
    handshake_timeout_ms: u32 = 5000,
    max_tls_connections: u32 = 8,
    fail_handshake_for_test: bool = false,
    /// Install signal watches and the SIGPIPE handler before listen starts
    /// threads, matching the daemon startup order.
    install_signals: bool = false,
    with_backup: bool = false,
    backup_max_write_rate: u64 = 512 * 1024 * 1024,
    backup_clients: []const bool = &.{},
    audit_read_clients: []const bool = &.{},
    audit_expunge_clients: []const bool = &.{},
    config_path: ?[]const u8 = null,
    client_names: []const []const u8 = &.{"test"},
    map_size: usize = 64 << 20,
    map_reserve_size: ?usize = 0,
};

/// A daemon on a Unix socket in a temporary directory. Tests either drive
/// it step by step from the test thread (`stepDaemon`, `stepWorker`, only
/// called when an event is due) or run `serve` on a thread. Must not move
/// after `init`.
fn HarnessOf(comptime Backend: type) type {
    return struct {
        const Self = @This();
        const D = Daemon(Backend);

        tmp: testing.TmpDir,
        path_buf: [128]u8,
        path: []const u8,
        db_path_buf: [128]u8,
        backup_path_buf: [128]u8 = undefined,
        backup_path: ?[]const u8 = null,
        db: Backend,
        /// The daemon borrows this; the harness must not move after init.
        uid_clients: []UidClient,
        runtime: tls_reload.Runtime = undefined,
        runtime_initialized: bool = false,
        db_closed: bool = false,
        daemon: D,

        fn init(self: *Self, options: HarnessOptions) !void {
            self.runtime_initialized = false;
            self.db_closed = false;
            self.tmp = testing.tmpDir(.{});
            errdefer self.tmp.cleanup();
            self.path = try backend_mod.testTmpPath(&self.tmp, &self.path_buf, "s.sock");
            const db_path = try backend_mod.testTmpPath(&self.tmp, &self.db_path_buf, "db");
            var backup_opts: backup_service_mod.ServiceOptions = .{};
            if (options.with_backup) {
                const backup_path = try backend_mod.testTmpPath(
                    &self.tmp,
                    &self.backup_path_buf,
                    "backups",
                );
                try self.tmp.dir.makeDir("backups");
                var bdir = try self.tmp.dir.openDir("backups", .{ .iterate = true });
                defer bdir.close();
                try bdir.chmod(0o700);
                self.backup_path = backup_path;
                backup_opts = .{
                    .directory = backup_path,
                    .max_write_rate = options.backup_max_write_rate,
                    .database_path = db_path,
                };
            }
            self.db = try Backend.open(db_path, .{
                .map_size = options.map_size,
                .map_reserve_size = options.map_reserve_size,
                .namespaces = &NAMESPACES,
                .max_readers = 2 * @as(u32, options.workers) + 8,
            });
            errdefer self.db.close();
            // With no clients given, authorize the running uid at index 0
            // so the harness's own connections are accepted.
            const running: UidClient = .{ .uid = @intCast(std.posix.geteuid()), .index = 0 };
            const clients = if (options.clients.len == 0)
                &[_]UidClient{running}
            else
                options.clients;
            self.uid_clients = try testing.allocator.dupe(UidClient, clients);
            errdefer testing.allocator.free(self.uid_clients);
            try initTestAuditState(&self.db);
            if (options.listen != null and options.tls_config != null) {
                self.runtime = try tls_reload.Runtime.initBorrowed(
                    testing.allocator,
                    options.tls_config.?,
                );
                self.runtime_initialized = true;
                errdefer {
                    self.runtime.deinit();
                    self.runtime_initialized = false;
                }
            }
            try self.daemon.init(testing.allocator, &self.db, .{
                .socket_path = self.path,
                .clients = self.uid_clients,
                .listen = options.listen,
                .tls_runtime = if (self.runtime_initialized) &self.runtime else null,
                .handshake_threads = options.handshake_threads,
                .handshake_queue = options.handshake_queue,
                .handshake_timeout_ms = options.handshake_timeout_ms,
                .max_tls_connections = options.max_tls_connections,
                .fail_handshake_for_test = options.fail_handshake_for_test,
                .workers = options.workers,
                .max_connections = options.max_connections,
                .crypto_threads = 1,
                .argon2 = options.argon2,
                .scram_iterations = options.scram_iterations,
                .ring = testCredentialRing(),
                .writer = options.writer,
                .backup = blk: {
                    backup_opts.database_path = db_path;
                    break :blk backup_opts;
                },
                .backup_clients = options.backup_clients,
                .audit_read_clients = options.audit_read_clients,
                .audit_expunge_clients = options.audit_expunge_clients,
                .config_path = options.config_path,
                .client_names = options.client_names,
            });
            errdefer self.daemon.deinit();
            if (options.install_signals) try self.daemon.installSignalHandlers();
            try self.daemon.listen();
        }

        fn closeDatabase(self: *Self) void {
            if (self.db_closed) return;
            self.daemon.deinit();
            if (self.runtime_initialized) {
                self.runtime.deinit();
                self.runtime_initialized = false;
            }
            testing.allocator.free(self.uid_clients);
            self.db.close();
            self.db_closed = true;
        }

        fn deinit(self: *Self) void {
            self.closeDatabase();
            self.tmp.cleanup();
        }

        fn worker(self: *Self, i: usize) *D.Worker {
            return &self.daemon.workers[i];
        }

        fn stepDaemon(self: *Self) !void {
            _ = try self.daemon.step();
        }

        fn stepWorker(self: *Self, i: usize) !void {
            _ = try self.worker(i).step();
        }

        /// Connect and let the daemon and the chosen worker take the
        /// connection. A connection the daemon refused has no worker.
        fn connect(self: *Self) !TestClient {
            var c = try TestClient.connect(self.path);
            errdefer c.close();
            const before = self.daemon.stats;
            while (self.daemon.stats.accepted == before.accepted and
                self.daemon.stats.rejected_full == before.rejected_full and
                self.daemon.stats.rejected_peer == before.rejected_peer)
            {
                try self.stepDaemon();
            }
            if (self.daemon.stats.accepted == before.accepted) return c;
            const w = self.daemon.last_worker;
            c.worker = w;
            const accepted = self.worker(w).stats.accepted;
            while (self.worker(w).stats.accepted == accepted) try self.stepWorker(w);
            return c;
        }

        /// Finish a shutdown already requested: step the daemon until it
        /// broadcast, every worker until it finished, and the daemon until
        /// it is done.
        fn runShutdown(self: *Self) !void {
            while (!self.daemon.draining) try self.stepDaemon();
            for (self.daemon.workers) |*w| {
                while (try w.step()) {}
            }
            while (try self.daemon.step()) {}
        }
    };
}

const Harness = HarnessOf(MemoryBackend);

const Response = struct {
    request_id: u32,
    tag: Tag,
    payload_buf: [protocol.AUDIT_PAGE_BYTES_MAX]u8 = undefined,
    payload_len: usize = 0,

    fn payload(self: *const Response) []const u8 {
        return self.payload_buf[0..self.payload_len];
    }

    /// Error code and message of an `err` response.
    fn errorInfo(self: *const Response) !struct { code: ErrorCode, msg: []const u8 } {
        try testing.expectEqual(Tag.err, self.tag);
        var dec = protocol.FieldDecoder.init(self.payload());
        const code = try std.meta.intToEnum(ErrorCode, try dec.readU8());
        return .{ .code = code, .msg = try dec.readStr() };
    }
};

/// Non-blocking test client with buffered input and output. `worker` is
/// the worker that took the connection.
const TestClient = struct {
    fd: posix.fd_t,
    worker: ?u16 = null,
    in: std.ArrayList(u8) = .empty,
    out: std.ArrayList(u8) = .empty,

    fn connect(path: []const u8) !TestClient {
        const addr = try std.net.Address.initUnix(path);
        const fd = try posix.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
        errdefer posix.close(fd);
        try posix.connect(fd, &addr.any, addr.getOsSockLen());
        const flags = try posix.fcntl(fd, posix.F.GETFL, 0);
        const nonblock: u32 = @bitCast(posix.O{ .NONBLOCK = true });
        _ = try posix.fcntl(fd, posix.F.SETFL, flags | nonblock);
        return .{ .fd = fd };
    }

    fn close(self: *TestClient) void {
        if (self.fd >= 0) posix.close(self.fd);
        self.fd = -1;
        self.in.deinit(testing.allocator);
        self.out.deinit(testing.allocator);
        self.in = .empty;
        self.out = .empty;
    }

    /// Queue one request frame.
    fn enqueue(self: *TestClient, request_id: u32, tag: Tag, payload: []const u8) !void {
        var header: [protocol.HEADER_LEN]u8 = undefined;
        protocol.encodeHeader(&header, request_id, tag, payload.len);
        try self.out.appendSlice(testing.allocator, &header);
        try self.out.appendSlice(testing.allocator, payload);
    }

    fn enqueueRaw(self: *TestClient, request_id: u32, tag_byte: u8, payload: []const u8) !void {
        try self.enqueue(request_id, @enumFromInt(tag_byte), payload);
    }

    /// Write queued bytes until done or the socket would block.
    fn pump(self: *TestClient) !usize {
        var total: usize = 0;
        while (self.out.items.len > 0) {
            const n = posix.send(
                self.fd,
                self.out.items,
                posix.MSG.NOSIGNAL,
            ) catch |err| switch (err) {
                error.WouldBlock => break,
                else => return err,
            };
            total += n;
            std.mem.copyForwards(
                u8,
                self.out.items[0 .. self.out.items.len - n],
                self.out.items[n..],
            );
            self.out.shrinkRetainingCapacity(self.out.items.len - n);
        }
        return total;
    }

    /// Send one request; small requests fit the empty socket buffer.
    fn send(self: *TestClient, request_id: u32, tag: Tag, payload: []const u8) !void {
        try self.enqueue(request_id, tag, payload);
        _ = try self.pump();
        try testing.expectEqual(@as(usize, 0), self.out.items.len);
    }

    /// Read what is available. Returns false at end-of-stream.
    fn readAvailable(self: *TestClient) !bool {
        var buf: [16384]u8 = undefined;
        while (true) {
            const n = posix.read(self.fd, &buf) catch |err| switch (err) {
                error.WouldBlock => return true,
                else => return err,
            };
            if (n == 0) return false;
            try self.in.appendSlice(testing.allocator, buf[0..n]);
        }
    }

    /// A complete response already read, if any.
    fn takeResponse(self: *TestClient) !?Response {
        const f = (try protocol.parseFrame(self.in.items)) orelse return null;
        var r = Response{ .request_id = f.request_id, .tag = f.tag };
        try testing.expect(f.payload.len <= r.payload_buf.len);
        @memcpy(r.payload_buf[0..f.payload.len], f.payload);
        r.payload_len = f.payload.len;
        const rest = self.in.items.len - f.consumed;
        std.mem.copyForwards(u8, self.in.items[0..rest], self.in.items[f.consumed..]);
        self.in.shrinkRetainingCapacity(rest);
        return r;
    }

    fn tryRecv(self: *TestClient) !?Response {
        if (try self.takeResponse()) |r| return r;
        _ = try self.readAvailable();
        return self.takeResponse();
    }

    /// Wait for the next response, stepping this client's worker while
    /// none is there.
    fn recv(self: *TestClient, h: anytype) !Response {
        while (true) {
            if (try self.takeResponse()) |r| return r;
            const open = try self.readAvailable();
            if (try self.takeResponse()) |r| return r;
            if (!open) return error.EndOfStream;
            if (!try h.worker(self.worker.?).step()) return error.NoResponse;
        }
    }

    /// The server has closed the connection: everything it sent is
    /// buffered and end-of-stream follows.
    fn expectEof(self: *TestClient) !void {
        try testing.expect(!try self.readAvailable());
    }

    /// Make reads and writes block (threaded tests, where the daemon runs
    /// on its own threads).
    fn setBlocking(self: *TestClient) !void {
        const flags = try posix.fcntl(self.fd, posix.F.GETFL, 0);
        const nonblock: usize = @as(u32, @bitCast(posix.O{ .NONBLOCK = true }));
        _ = try posix.fcntl(self.fd, posix.F.SETFL, flags & ~nonblock);
    }

    /// Block until the next response arrives (blocking socket).
    fn recvBlocking(self: *TestClient) !Response {
        while (true) {
            if (try self.takeResponse()) |r| return r;
            var buf: [16384]u8 = undefined;
            const n = try posix.read(self.fd, &buf);
            if (n == 0) return error.EndOfStream;
            try self.in.appendSlice(testing.allocator, buf[0..n]);
        }
    }
};

fn encodeIdentity(id: []const u8, display_name: []const u8, email: ?[]const u8) ![]u8 {
    return encodeIdentityT(id, display_name, email, 1, null);
}

fn encodeIdentityT(
    id: []const u8,
    display_name: []const u8,
    email: ?[]const u8,
    identity_type: u8,
    handle: ?[]const u8,
) ![]u8 {
    return encodeIdentityS(id, display_name, email, identity_type, 0, handle);
}

fn encodeIdentityS(
    id: []const u8,
    display_name: []const u8,
    email: ?[]const u8,
    identity_type: u8,
    status: u8,
    handle: ?[]const u8,
) ![]u8 {
    var enc = protocol.FieldEncoder.init(testing.allocator);
    defer enc.deinit();
    try enc.writeStr(id);
    try enc.writeStr(display_name);
    try enc.writeOptionalStr(email);
    try enc.writeU8(identity_type);
    try enc.writeU8(status);
    try enc.writeU64(1);
    try enc.writeU64(1);
    if (handle) |h| try enc.writeOptionalStr(h);
    return enc.toOwnedSlice();
}

fn encodeStrings(strings: []const []const u8) ![]u8 {
    var enc = protocol.FieldEncoder.init(testing.allocator);
    defer enc.deinit();
    for (strings) |s| try enc.writeStr(s);
    return enc.toOwnedSlice();
}

const IDLE_CONNECTIONS: usize = 2000;
const IDLE_DESCRIPTOR_RESERVE: u64 = 100;
const IDLE_STEP_BOUND: usize = 4 * IDLE_CONNECTIONS;

fn rlimitValue(value: posix.rlim_t) u64 {
    if (value == std.c.RLIM.INFINITY) return std.math.maxInt(u64);
    const wide: i128 = @intCast(value);
    if (wide < 0) return std.math.maxInt(u64);
    return @intCast(wide);
}

/// Raise the soft descriptor limit enough for the idle-connection test and
/// return how many of the wanted connections fit below it.
fn idleConnectionCount() !usize {
    const initial = try posix.getrlimit(.NOFILE);
    const hard = rlimitValue(initial.max);
    const needed = 2 * @as(u64, IDLE_CONNECTIONS) + IDLE_DESCRIPTOR_RESERVE;
    const raise_to = @min(hard, needed);
    var soft = rlimitValue(initial.cur);
    if (soft < raise_to) {
        try posix.setrlimit(.NOFILE, .{ .cur = @intCast(raise_to), .max = initial.max });
        soft = raise_to;
    }
    const fitting = (soft -| IDLE_DESCRIPTOR_RESERVE) / 2;
    const count: usize = @intCast(@min(@as(u64, IDLE_CONNECTIONS), fitting));
    if (count < IDLE_CONNECTIONS) {
        std.debug.print("idle-connection count lowered to {d} by RLIMIT_NOFILE\n", .{count});
    }
    return count;
}

fn collectIdleReplies(clients: []TestClient, replied: []bool) !usize {
    var count: usize = 0;
    for (clients, 0..) |*c, i| {
        if (replied[i]) {
            count += 1;
            continue;
        }
        const r = (try c.tryRecv()) orelse continue;
        try testing.expectEqual(@as(u32, @intCast(i + 1)), r.request_id);
        try testing.expectEqual(ErrorCode.not_found, (try r.errorInfo()).code);
        replied[i] = true;
        count += 1;
    }
    return count;
}

fn stepUntilIdleReplies(w: anytype, clients: []TestClient, replied: []bool) !void {
    var replies = try collectIdleReplies(clients, replied);
    var steps: usize = 0;
    while (replies < clients.len and steps < IDLE_STEP_BOUND) : (steps += 1) {
        w.ep.wake();
        _ = try w.step();
        replies = try collectIdleReplies(clients, replied);
    }
    try testing.expectEqual(clients.len, replies);
}

fn stepUntilNoConnections(w: anytype) !void {
    var steps: usize = 0;
    while (w.activeCount() != 0 and steps < IDLE_STEP_BOUND) : (steps += 1) {
        w.ep.wake();
        _ = try w.step();
    }
    try testing.expectEqual(@as(usize, 0), w.activeCount());
}

fn encodeTestDeferred(password: []const u8, iterations: u64) ![]u8 {
    var enc = protocol.FieldEncoder.init(testing.allocator);
    defer enc.deinit();
    try enc.writeStr(password);
    try enc.writeU64(iterations);
    return enc.toOwnedSlice();
}

fn encodePasswordRequest(id: []const u8, password: []const u8) ![]u8 {
    var enc = protocol.FieldEncoder.init(testing.allocator);
    defer enc.deinit();
    try enc.writeStr(id);
    try enc.writeStr(password);
    return enc.toOwnedSlice();
}

fn expectBool(r: *const Response, expected: bool) !void {
    try testing.expectEqual(Tag.bool_result, r.tag);
    try testing.expectEqual(@as(usize, 1), r.payload().len);
    try testing.expectEqual(@intFromBool(expected), r.payload()[0]);
}

fn expectCredentialAbsent(r: *const Response) !void {
    const info = try r.errorInfo();
    try testing.expectEqual(ErrorCode.not_found, info.code);
    try testing.expectEqualStrings("CredentialNotFound", info.msg);
}

fn credentialKey(
    buf: []u8,
    id: []const u8,
    credential_type: credential_store_mod.CredentialType,
) []const u8 {
    @memcpy(buf[0..id.len], id);
    buf[id.len] = 0;
    buf[id.len + 1] = @intFromEnum(credential_type);
    return buf[0 .. id.len + 2];
}

fn putDamagedCredential(
    comptime Backend: type,
    db: *Backend,
    id: []const u8,
    credential_type: credential_store_mod.CredentialType,
    plaintext: []const u8,
) !void {
    var key_buf: [validate.MAX_ID_LEN + 2]u8 = undefined;
    const key = credentialKey(&key_buf, id, credential_type);
    var record: credential_crypto.RecordBuf = .{};
    defer record.wipe();
    const sealed = try credential_crypto.seal(
        testCredentialRing(),
        testCredentialRing().active_key_id,
        plaintext,
        credential_store_mod.NS_CREDENTIALS,
        key,
        &record,
    );
    const corrupted = try testing.allocator.dupe(u8, sealed);
    defer testing.allocator.free(corrupted);
    corrupted[corrupted.len - 1] ^= 1;
    try db.put(credential_store_mod.NS_CREDENTIALS, key, corrupted);
}

fn rawCredentialRow(
    comptime Backend: type,
    db: *Backend,
    id: []const u8,
    credential_type: credential_store_mod.CredentialType,
) ![]u8 {
    var key_buf: [validate.MAX_ID_LEN + 2]u8 = undefined;
    const key = credentialKey(&key_buf, id, credential_type);
    return (try db.get(testing.allocator, credential_store_mod.NS_CREDENTIALS, key)).?;
}

const StderrCapture = struct {
    saved: posix.fd_t,
    read_fd: posix.fd_t,
    buf: [8192]u8 = undefined,
    len: usize = 0,

    fn start() !StderrCapture {
        const fds = try posix.pipe();
        errdefer {
            posix.close(fds[0]);
            posix.close(fds[1]);
        }
        const saved = try posix.dup(posix.STDERR_FILENO);
        errdefer posix.close(saved);
        try posix.dup2(fds[1], posix.STDERR_FILENO);
        posix.close(fds[1]);
        return .{ .saved = saved, .read_fd = fds[0] };
    }

    fn stop(self: *StderrCapture) []const u8 {
        posix.dup2(self.saved, posix.STDERR_FILENO) catch {};
        posix.close(self.saved);
        while (self.len < self.buf.len) {
            const n = posix.read(self.read_fd, self.buf[self.len..]) catch break;
            if (n == 0) break;
            self.len += n;
        }
        posix.close(self.read_fd);
        return self.buf[0..self.len];
    }
};

fn encodeEdgeRequest(
    from: []const u8,
    edge_type: []const u8,
    to: []const u8,
    data: ?[]const u8,
) ![]u8 {
    var enc = protocol.FieldEncoder.init(testing.allocator);
    defer enc.deinit();
    try enc.writeStr(from);
    try enc.writeStr(edge_type);
    try enc.writeStr(to);
    if (data) |d| try enc.writeStr(d);
    return enc.toOwnedSlice();
}

fn encodePathQuery(start: []const u8, target: ?[]const u8, edge_type: []const u8, depth: u8) ![]u8 {
    var enc = protocol.FieldEncoder.init(testing.allocator);
    defer enc.deinit();
    try enc.writeStr(start);
    if (target) |t| try enc.writeStr(t);
    try enc.writeStr(edge_type);
    try enc.writeU8(depth);
    return enc.toOwnedSlice();
}

fn createIdentity(
    c: *TestClient,
    h: anytype,
    rid: u32,
    id: []const u8,
    display_name: []const u8,
) !void {
    const p = try encodeIdentity(id, display_name, null);
    defer testing.allocator.free(p);
    try c.send(rid, .create_identity, p);
    const r = try c.recv(h);
    try testing.expectEqual(rid, r.request_id);
    try testing.expectEqual(Tag.ok, r.tag);
}

fn createIdentityStatus(c: *TestClient, h: anytype, rid: u32, id: []const u8, status: u8) !void {
    const p = try encodeIdentityS(id, "Test", null, 1, status, null);
    defer testing.allocator.free(p);
    try c.send(rid, .create_identity, p);
    const r = try c.recv(h);
    try testing.expectEqual(rid, r.request_id);
    try testing.expectEqual(Tag.ok, r.tag);
}

fn sendPasswordRequest(
    c: *TestClient,
    h: anytype,
    rid: u32,
    tag: Tag,
    id: []const u8,
    password: []const u8,
) !Response {
    const p = try encodePasswordRequest(id, password);
    defer testing.allocator.free(p);
    try c.send(rid, tag, p);
    const r = try c.recv(h);
    try testing.expectEqual(rid, r.request_id);
    return r;
}

fn encodeSetTotpRequest(id: []const u8, secret: ?[]const u8) ![]u8 {
    var enc = protocol.FieldEncoder.init(testing.allocator);
    defer enc.deinit();
    try enc.writeStr(id);
    try enc.writeOptionalStr(secret);
    return enc.toOwnedSlice();
}

fn encodeVerifyTotpRequest(id: []const u8, code: []const u8) ![]u8 {
    var enc = protocol.FieldEncoder.init(testing.allocator);
    defer enc.deinit();
    try enc.writeStr(id);
    try enc.writeStr(code);
    return enc.toOwnedSlice();
}

fn encodeRemoveCredentialRequest(id: []const u8, kind: u8) ![]u8 {
    var enc = protocol.FieldEncoder.init(testing.allocator);
    defer enc.deinit();
    try enc.writeStr(id);
    try enc.writeU8(kind);
    return enc.toOwnedSlice();
}

fn sendPayload(
    c: *TestClient,
    h: anytype,
    rid: u32,
    tag: Tag,
    payload: []const u8,
) !Response {
    try c.send(rid, tag, payload);
    const r = try c.recv(h);
    try testing.expectEqual(rid, r.request_id);
    return r;
}

fn sendSetTotp(
    c: *TestClient,
    h: anytype,
    rid: u32,
    id: []const u8,
    secret: ?[]const u8,
) !Response {
    const p = try encodeSetTotpRequest(id, secret);
    defer testing.allocator.free(p);
    return sendPayload(c, h, rid, .set_totp, p);
}

fn sendVerifyTotp(
    c: *TestClient,
    h: anytype,
    rid: u32,
    id: []const u8,
    code: []const u8,
) !Response {
    const p = try encodeVerifyTotpRequest(id, code);
    defer testing.allocator.free(p);
    return sendPayload(c, h, rid, .verify_totp, p);
}

fn sendRemoveCredential(
    c: *TestClient,
    h: anytype,
    rid: u32,
    id: []const u8,
    kind: u8,
) !Response {
    const p = try encodeRemoveCredentialRequest(id, kind);
    defer testing.allocator.free(p);
    return sendPayload(c, h, rid, .remove_credential, p);
}

fn expectTotpSecret(r: *const Response) ![crypto.TOTP_SECRET_LEN]u8 {
    try testing.expectEqual(Tag.ok, r.tag);
    var dec = protocol.FieldDecoder.init(r.payload());
    const bytes = try dec.readStr();
    try testing.expectEqual(crypto.TOTP_SECRET_LEN, bytes.len);
    var secret: [crypto.TOTP_SECRET_LEN]u8 = undefined;
    @memcpy(&secret, bytes);
    return secret;
}

fn currentTimestamp() u64 {
    return @intCast(@max(std.time.timestamp(), 0));
}

fn totpCodeBytes(code: u32) [protocol.TOTP_CODE_LEN]u8 {
    var out: [protocol.TOTP_CODE_LEN]u8 = undefined;
    var rest = code;
    var i = out.len;
    while (i > 0) {
        i -= 1;
        out[i] = '0' + @as(u8, @intCast(rest % 10));
        rest /= 10;
    }
    return out;
}

fn validTotpCode(secret: []const u8) [protocol.TOTP_CODE_LEN]u8 {
    return totpCodeBytes(crypto.totpGenerate(secret, currentTimestamp() + 1));
}

fn differentTotpCode(secret: []const u8) u32 {
    const now = currentTimestamp();
    const times = [_]u64{ now -| 30, now, now + 30, now + 60 };
    var candidate: u32 = 0;
    while (candidate < 1_000_000) : (candidate += 1) {
        var matches = false;
        for (times) |time| {
            if (crypto.totpGenerate(secret, time) == candidate) matches = true;
        }
        if (!matches) return candidate;
    }
    unreachable;
}

fn expectError(r: *const Response, code: ErrorCode, msg: []const u8) !void {
    const info = try r.errorInfo();
    try testing.expectEqual(code, info.code);
    try testing.expectEqualStrings(msg, info.msg);
}

fn idOf(r: *const Response) ![]const u8 {
    var dec = protocol.FieldDecoder.init(r.payload());
    return dec.readStr();
}

/// Receive `out.len` responses into `out[request_id - first]`.
fn recvAll(c: *TestClient, h: anytype, first: u32, out: []Response) !void {
    var seen: usize = 0;
    while (seen < out.len) : (seen += 1) {
        const r = try c.recv(h);
        try testing.expect(r.request_id >= first and r.request_id < first + out.len);
        out[r.request_id - first] = r;
    }
}

/// First id of an `id_list_result`: a u16 count then str fields.
fn firstListId(r: *const Response) ![]const u8 {
    const p = r.payload();
    try testing.expect(p.len >= 2);
    try testing.expect(std.mem.readInt(u16, p[0..2], .little) >= 1);
    var dec = protocol.FieldDecoder.init(p[2..]);
    return dec.readStr();
}

test "Daemon.init refuses invalid password parameters before allocating" {
    var db = try MemoryBackend.open("", .{ .namespaces = &NAMESPACES });
    defer db.close();
    const clients = [_]UidClient{.{ .uid = 0, .index = 0 }};
    var options: Options = .{
        .socket_path = "unused.sock",
        .clients = &clients,
        .client_names = &.{"test"},
        .workers = 1,
        .max_connections = 1,
        .crypto_threads = 1,
        .argon2 = TEST_ARGON2,
        .scram_iterations = TEST_SCRAM_ITERATIONS,
        .ring = testCredentialRing(),
    };
    var daemon: Daemon(MemoryBackend) = undefined;

    options.scram_iterations = crypto.SCRAM_ITERATIONS_MAX + 1;
    try testing.expectError(
        error.InvalidScramIterations,
        daemon.init(testing.allocator, &db, options),
    );

    options.scram_iterations = TEST_SCRAM_ITERATIONS;
    options.argon2.iterations = 0;
    try testing.expectError(
        error.InvalidArgon2Params,
        daemon.init(testing.allocator, &db, options),
    );

    options.argon2 = .{ .memory_kib = 8, .iterations = 1, .parallelism = 2 };
    try testing.expectError(
        error.InvalidArgon2Params,
        daemon.init(testing.allocator, &db, options),
    );
}

test "two concurrent clients interleave requests and each gets its own request ids" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();

    var a = try h.connect();
    defer a.close();
    var b = try h.connect();
    defer b.close();

    const pa = try encodeIdentity("svc:alice", "Alice", "alice@example.com");
    defer testing.allocator.free(pa);
    const pb = try encodeIdentity("svc:bob", "Bob", null);
    defer testing.allocator.free(pb);
    const ga = try encodeStrings(&.{"svc:alice"});
    defer testing.allocator.free(ga);
    const gb = try encodeStrings(&.{"svc:bob"});
    defer testing.allocator.free(gb);

    try a.send(1, .create_identity, pa);
    try b.send(100, .create_identity, pb);
    try a.send(2, .get_identity, ga);
    try b.send(101, .get_identity, gb);

    const a1 = try a.recv(&h);
    try testing.expectEqual(@as(u32, 1), a1.request_id);
    try testing.expectEqual(Tag.ok, a1.tag);
    const b1 = try b.recv(&h);
    try testing.expectEqual(@as(u32, 100), b1.request_id);
    try testing.expectEqual(Tag.ok, b1.tag);
    const a2 = try a.recv(&h);
    try testing.expectEqual(@as(u32, 2), a2.request_id);
    try testing.expectEqualStrings("svc:alice", try idOf(&a2));
    const b2 = try b.recv(&h);
    try testing.expectEqual(@as(u32, 101), b2.request_id);
    try testing.expectEqualStrings("svc:bob", try idOf(&b2));
}

test "pipelining: 10 requests sent back to back get 10 responses in order" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();

    var c = try h.connect();
    defer c.close();

    var ids: [10][8]u8 = undefined;
    for (0..10) |i| {
        const id = try std.fmt.bufPrint(&ids[i], "svc:{d}", .{i});
        const p = try encodeIdentity(id, "User", null);
        defer testing.allocator.free(p);
        try c.enqueue(@intCast(500 + i), .create_identity, p);
    }
    _ = try c.pump();
    try testing.expectEqual(@as(usize, 0), c.out.items.len);

    for (0..10) |i| {
        const r = try c.recv(&h);
        try testing.expectEqual(@as(u32, @intCast(500 + i)), r.request_id);
        try testing.expectEqual(Tag.ok, r.tag);
    }
}

test "backpressure: a client that never reads is paused; others are served; nothing is lost" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();
    const w = h.worker(0);

    // A large document makes each response about 1 KiB.
    var setup = try h.connect();
    defer setup.close();
    const name = [_]u8{'n'} ** 1000;
    try createIdentity(&setup, &h, 1, "svc:big", &name);
    setup.close();
    while (w.activeCount() != 0) try h.stepWorker(0);

    var flood = try h.connect();
    defer flood.close();
    const flood_slot = 0;
    try testing.expect(w.slots[flood_slot].open);

    const get = try encodeStrings(&.{"svc:big"});
    defer testing.allocator.free(get);

    // Flood without reading until the worker stops parsing this client.
    var sent: u32 = 0;
    while (!w.slots[flood_slot].paused) {
        while (flood.out.items.len < 4096) {
            try flood.enqueue(sent, .get_identity, get);
            sent += 1;
        }
        _ = try flood.pump();
        // Either new bytes arrived or the worker still has unread input,
        // so an event is due.
        try h.stepWorker(0);
    }
    try testing.expect(sent > 64);

    // A second client is served while the first stays paused.
    var other = try h.connect();
    defer other.close();
    try other.send(7777, .get_identity, get);
    const ro = try other.recv(&h);
    try testing.expectEqual(@as(u32, 7777), ro.request_id);
    try testing.expectEqual(Tag.identity_result, ro.tag);
    try testing.expect(w.slots[flood_slot].paused);

    // The flood client reads: every response arrives, in order.
    var received: u32 = 0;
    while (received < sent) {
        _ = try flood.pump();
        if (try flood.tryRecv()) |r| {
            try testing.expectEqual(received, r.request_id);
            try testing.expectEqual(Tag.identity_result, r.tag);
            received += 1;
            continue;
        }
        try h.stepWorker(0);
    }
    try testing.expectEqual(sent, received);
    try testing.expect(!w.slots[flood_slot].paused);
}

test "the dispatch budget lets a second connection answer before a pipeline finishes" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2 });
    defer h.deinit();
    const w = h.worker(0);
    const total = 3 * worker_mod.DISPATCH_BUDGET;

    var a = try h.connect();
    defer a.close();
    var b = try h.connect();
    defer b.close();
    const payload = try encodeStrings(&.{"nobody"});
    defer testing.allocator.free(payload);

    for (0..total) |i| try a.enqueue(@intCast(i), .get_identity, payload);
    _ = try a.pump();
    try testing.expectEqual(@as(usize, 0), a.out.items.len);

    try h.stepWorker(0);
    try testing.expectEqual(worker_mod.DISPATCH_BUDGET, w.stats.requests);
    var a_count: u32 = 0;
    while (try a.tryRecv()) |r| {
        try testing.expectEqual(a_count, r.request_id);
        a_count += 1;
    }
    try testing.expectEqual(worker_mod.DISPATCH_BUDGET, a_count);

    try b.send(total, .get_identity, payload);
    var b_seen = false;
    var b_before_a_last = false;
    var steps: usize = 0;
    while ((a_count < total or !b_seen) and steps < 12) {
        steps += 1;
        try h.stepWorker(0);
        while (try a.tryRecv()) |r| {
            try testing.expectEqual(a_count, r.request_id);
            a_count += 1;
        }
        if (!b_seen) {
            if (try b.tryRecv()) |r| {
                try testing.expectEqual(total, r.request_id);
                b_seen = true;
                b_before_a_last = a_count < total;
            }
        }
    }
    try testing.expectEqual(total, a_count);
    try testing.expect(b_seen);
    try testing.expect(b_before_a_last);
    while (w.resume_len != 0 and steps < 12) {
        steps += 1;
        try h.stepWorker(0);
    }
    try testing.expectEqual(@as(usize, 0), w.resume_len);
}

test "the dispatch budget is counted once per batch" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 1 });
    defer h.deinit();
    const w = h.worker(0);
    const total = 3 * worker_mod.DISPATCH_BUDGET;

    var c = try h.connect();
    defer c.close();
    const payload = try encodeStrings(&.{"nobody"});
    defer testing.allocator.free(payload);
    for (0..total) |i| try c.enqueue(@intCast(i), .get_identity, payload);
    _ = try c.pump();
    try testing.expectEqual(@as(usize, 0), c.out.items.len);

    try h.stepWorker(0);
    try testing.expectEqual(worker_mod.DISPATCH_BUDGET, w.stats.requests);
    const slot: u32 = 0;
    try testing.expect(w.slots[slot].open);
    try testing.expect(w.slots[slot].resume_queued);
    try testing.expectEqual(@as(usize, 1), w.resume_len);
    try testing.expectEqual(slot, w.resume_ring[w.resume_head]);

    w.redispatch(slot);
    try testing.expectEqual(worker_mod.DISPATCH_BUDGET, w.stats.requests);
    try testing.expect(w.slots[slot].resume_queued);
    try testing.expectEqual(slot, w.resume_ring[w.resume_head]);

    try h.stepWorker(0);
    try testing.expectEqual(2 * worker_mod.DISPATCH_BUDGET, w.stats.requests);
}

test "with max_connections = 2 a third connection is closed at once" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2 });
    defer h.deinit();

    var a = try h.connect();
    defer a.close();
    var b = try h.connect();
    defer b.close();
    var c = try h.connect();
    defer c.close();

    try testing.expect(c.worker == null);
    try c.expectEof();
    try testing.expectEqual(@as(usize, 2), h.worker(0).activeCount());
    try testing.expectEqual(@as(u64, 1), h.daemon.stats.rejected_full);

    const p = try encodeStrings(&.{"nobody"});
    defer testing.allocator.free(p);
    try a.send(1, .get_identity, p);
    try b.send(2, .get_identity, p);
    const ra = try a.recv(&h);
    try testing.expectEqual(@as(u32, 1), ra.request_id);
    try testing.expectEqual(ErrorCode.not_found, (try ra.errorInfo()).code);
    const rb = try b.recv(&h);
    try testing.expectEqual(@as(u32, 2), rb.request_id);
}

test "max_connections is the daemon total across workers" {
    var h: Harness = undefined;
    try h.init(.{ .workers = 2, .max_connections = 3 });
    defer h.deinit();

    var clients: [3]TestClient = undefined;
    var opened: usize = 0;
    defer for (clients[0..opened]) |*c| c.close();
    for (&clients) |*c| {
        c.* = try h.connect();
        opened += 1;
    }
    try testing.expectEqual(@as(u16, 0), clients[0].worker.?);
    try testing.expectEqual(@as(u16, 1), clients[1].worker.?);
    try testing.expectEqual(@as(u16, 0), clients[2].worker.?);
    try testing.expectEqual(@as(usize, 2), h.worker(0).activeCount());
    try testing.expectEqual(@as(usize, 1), h.worker(1).activeCount());

    var fourth = try h.connect();
    defer fourth.close();
    try testing.expect(fourth.worker == null);
    try fourth.expectEof();
    try testing.expectEqual(@as(u64, 1), h.daemon.stats.rejected_full);

    clients[0].close();
    while (h.worker(0).activeCount() != 1) try h.stepWorker(0);

    var extra = try h.connect();
    defer extra.close();
    try testing.expectEqual(@as(u16, 1), extra.worker.?);
    const p = try encodeStrings(&.{"nobody"});
    defer testing.allocator.free(p);
    try extra.send(1, .get_identity, p);
    const r = try extra.recv(&h);
    try testing.expectEqual(@as(u32, 1), r.request_id);
    try testing.expectEqual(ErrorCode.not_found, (try r.errorInfo()).code);
}

test "idle connections hold no buffers" {
    var h: Harness = undefined;
    try h.init(.{
        .workers = 1,
        .max_connections = @intCast(IDLE_CONNECTIONS),
    });
    defer h.deinit();
    const w = h.worker(0);
    const count = try idleConnectionCount();
    try testing.expect(count > 0);

    const counting_before = w.counting.count;
    const outstanding_before = w.pool.outstanding_buffers;
    const retained_before = w.pool.retained_bytes;
    const allocations_before = w.pool.allocations;
    const peak_before = w.pool.peak_outstanding_buffers;

    const clients = try testing.allocator.alloc(TestClient, count);
    defer testing.allocator.free(clients);
    var opened: usize = 0;
    defer for (clients[0..opened]) |*c| c.close();
    for (clients) |*c| {
        c.* = try h.connect();
        opened += 1;
        try testing.expectEqual(@as(u16, 0), c.worker.?);
    }
    try testing.expectEqual(count, w.activeCount());
    try testing.expectEqual(@as(usize, 0), w.pool.outstanding_buffers);
    try testing.expectEqual(outstanding_before, w.pool.outstanding_buffers);
    try testing.expectEqual(retained_before, w.pool.retained_bytes);
    try testing.expectEqual(allocations_before, w.pool.allocations);
    try testing.expectEqual(peak_before, w.pool.peak_outstanding_buffers);
    try testing.expectEqual(counting_before, w.counting.count);

    const p = try encodeStrings(&.{"nobody"});
    defer testing.allocator.free(p);
    for (clients, 0..) |*c, i| try c.send(@intCast(i + 1), .get_identity, p);

    var replied: [IDLE_CONNECTIONS]bool = @splat(false);
    try stepUntilIdleReplies(w, clients, replied[0..count]);
    try testing.expectEqual(@as(usize, 0), w.pool.outstanding_buffers);

    for (clients) |*c| c.close();
    opened = 0;
    try stepUntilNoConnections(w);
    try testing.expectEqual(@as(usize, 0), w.pool.outstanding_buffers);
}

test "a peer closing mid-frame frees its slot for reuse without leaks" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 1 });
    defer h.deinit();
    const w = h.worker(0);

    var a = try h.connect();
    const first_generation = w.slots[0].generation;
    try a.enqueue(1, .get_identity, "partial");
    a.out.shrinkRetainingCapacity(protocol.HEADER_LEN + 2);
    _ = try a.pump();
    a.close();

    while (w.activeCount() != 0) try h.stepWorker(0);
    try testing.expect(!w.slots[0].open);
    try testing.expectEqual(@as(u32, 0), w.connections.load(.monotonic));

    var b = try h.connect();
    defer b.close();
    try testing.expectEqual(first_generation + 1, w.slots[0].generation);

    const p = try encodeStrings(&.{"nobody"});
    defer testing.allocator.free(p);
    try b.send(9, .get_identity, p);
    const r = try b.recv(&h);
    try testing.expectEqual(@as(u32, 9), r.request_id);
}

test "a buffer allocation failure closes only that connection" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2 });
    defer h.deinit();
    const w = h.worker(0);

    var c = try h.connect();
    defer c.close();
    const p = try encodeStrings(&.{"nobody"});
    defer testing.allocator.free(p);

    const original_allocator = w.pool.allocator;
    {
        var failing = testing.FailingAllocator.init(original_allocator, .{ .fail_index = 0 });
        w.pool.allocator = failing.allocator();
        defer w.pool.allocator = original_allocator;

        try c.send(1, .get_identity, p);
        try h.stepWorker(0);
        try testing.expect(failing.has_induced_failure);
        try testing.expectEqual(@as(usize, 0), w.activeCount());
        try c.expectEof();
    }

    var d = try h.connect();
    defer d.close();
    try d.send(2, .get_identity, p);
    const r = try d.recv(&h);
    try testing.expectEqual(@as(u32, 2), r.request_id);
    try testing.expectEqual(ErrorCode.not_found, (try r.errorInfo()).code);
    try testing.expectEqual(@as(usize, 1), w.activeCount());
}

test "deferred reply through the crypto pool carries the request id" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2 });
    defer h.deinit();

    var c = try h.connect();
    defer c.close();
    const p = try encodeTestDeferred("pencil", 4096);
    defer testing.allocator.free(p);
    try c.enqueueRaw(4242, TEST_DEFERRED_TAG, p);
    _ = try c.pump();

    const r = try c.recv(&h);
    try testing.expectEqual(@as(u32, 4242), r.request_id);
    try testing.expectEqual(Tag.ok, r.tag);
    const expected = try crypto.generateCredentialWithSalt(
        "pencil",
        &@as([crypto.SALT_LEN]u8, @splat(0x5a)),
        4096,
    );
    try testing.expectEqualSlices(u8, &expected.toBytes(), r.payload());
    try testing.expectEqual(@as(usize, 0), h.worker(0).pending.count());
    try testing.expectEqual(@as(u32, 0), h.worker(0).slots[0].deferred);
}

test "a completion for a slot that was closed and reused is dropped" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 1 });
    defer h.deinit();
    const w = h.worker(0);

    var a = try h.connect();
    const old_generation = w.slots[0].generation;

    // Register a deferred reply for the first connection, as a handler does.
    w.trackDeferred(0, 7, 999);

    // A framing error closes it regardless of the outstanding reply.
    try a.out.appendSlice(testing.allocator, &[_]u8{ 1, 0, 0, 0, 0 });
    _ = try a.pump();
    while (w.activeCount() != 0) try h.stepWorker(0);
    a.close();

    var b = try h.connect();
    defer b.close();
    try testing.expectEqual(old_generation + 1, w.slots[0].generation);

    const completion = crypto_pool.Completion{ .id = 999, .result = .{ .verified = true } };
    try testing.expect(!w.deliverCompletion(&completion));
    try testing.expectEqual(@as(usize, 0), w.pending.count());
    try testing.expectEqual(@as(usize, 0), w.slots[0].pending());

    // The new connection receives its own response and nothing else.
    const p = try encodeStrings(&.{"nobody"});
    defer testing.allocator.free(p);
    try b.send(8, .get_identity, p);
    const r = try b.recv(&h);
    try testing.expectEqual(@as(u32, 8), r.request_id);
    try testing.expect((try b.tryRecv()) == null);
}

test "requestShutdown delivers an outstanding deferred reply, then stops" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2 });
    defer h.deinit();

    var c = try h.connect();
    defer c.close();
    const p = try encodeTestDeferred("pencil", 4096);
    defer testing.allocator.free(p);
    try c.enqueueRaw(31, TEST_DEFERRED_TAG, p);
    _ = try c.pump();

    // Completions are only delivered by the worker, so the reply is still
    // outstanding when shutdown is requested.
    while (h.worker(0).pending.count() == 0) try h.stepWorker(0);
    h.daemon.requestShutdown();
    try h.runShutdown();

    try testing.expect(h.daemon.listener == null);
    try testing.expectError(error.FileNotFound, std.fs.cwd().access(h.path, .{}));
    try testing.expectEqual(@as(usize, 0), h.worker(0).activeCount());

    const r = (try c.tryRecv()).?;
    try testing.expectEqual(@as(u32, 31), r.request_id);
    try testing.expectEqual(Tag.ok, r.tag);
    try testing.expect(!try c.readAvailable());
}

test "set_password and verify_password answer true and false" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentity(&c, &h, 1, "svc:pw", "PW");

    var r = try sendPasswordRequest(&c, &h, 2, .set_password, "svc:pw", "right");
    try testing.expectEqual(Tag.ok, r.tag);
    r = try sendPasswordRequest(&c, &h, 3, .verify_password, "svc:pw", "right");
    try expectBool(&r, true);
    r = try sendPasswordRequest(&c, &h, 4, .verify_password, "svc:pw", "wrong");
    try expectBool(&r, false);

    const completed_before = h.daemon.pool.completed_total.load(.monotonic);
    r = try sendPasswordRequest(&c, &h, 5, .verify_password, "svc:unknown", "wrong");
    try expectBool(&r, false);
    try testing.expect(h.daemon.pool.completed_total.load(.monotonic) > completed_before);
}

test "set_password refuses unknown and deleted identities" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    var r = try sendPasswordRequest(&c, &h, 1, .set_password, "svc:missing", "pw");
    try expectError(&r, ErrorCode.not_found, "IdentityNotFound");

    try createIdentityStatus(&c, &h, 2, "svc:gone", 3);
    r = try sendPasswordRequest(&c, &h, 4, .set_password, "svc:gone", "pw");
    try expectError(&r, ErrorCode.not_found, "IdentityDeleted");
}

test "suspended and locked identities verify false and hide SCRAM" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentityStatus(&c, &h, 1, "svc:susp", 1);
    try createIdentityStatus(&c, &h, 2, "svc:lock", 2);

    for ([_][]const u8{ "svc:susp", "svc:lock" }, 0..) |id, i| {
        var r = try sendPasswordRequest(&c, &h, @intCast(10 + i), .set_password, id, "pw");
        try testing.expectEqual(Tag.ok, r.tag);
        r = try sendPasswordRequest(&c, &h, @intCast(20 + i), .verify_password, id, "pw");
        try expectBool(&r, false);
        const q = try encodeStrings(&.{id});
        defer testing.allocator.free(q);
        try c.send(@intCast(30 + i), .get_scram_credential, q);
        try expectCredentialAbsent(&(try c.recv(&h)));
    }
}

test "get_scram_credential returns a verifying credential unless disabled" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentity(&c, &h, 1, "svc:scram", "Scram");
    var r = try sendPasswordRequest(&c, &h, 2, .set_password, "svc:scram", "pw");
    try testing.expectEqual(Tag.ok, r.tag);

    const q = try encodeStrings(&.{"svc:scram"});
    defer testing.allocator.free(q);
    try c.send(3, .get_scram_credential, q);
    r = try c.recv(&h);
    try testing.expectEqual(Tag.scram_credential_result, r.tag);
    var dec = protocol.FieldDecoder.init(r.payload());
    const bytes = try dec.readStr();
    try testing.expectEqual(crypto.CREDENTIAL_LEN, bytes.len);
    const w = h.worker(0);
    const encoded_len = 2 + crypto.CREDENTIAL_LEN;
    try testing.expect(std.mem.allEqual(u8, w.reply_scratch[0..encoded_len], 0));
    var copied: [crypto.CREDENTIAL_LEN]u8 = undefined;
    @memcpy(&copied, bytes);
    const cred = crypto.ScramCredential.fromBytes(&copied);
    try testing.expect(try crypto.verifyPassword("pw", &cred));

    var disabled: Harness = undefined;
    try disabled.init(.{ .scram_iterations = 0 });
    defer disabled.deinit();
    var d = try disabled.connect();
    defer d.close();
    try createIdentity(&d, &disabled, 1, "svc:noscram", "NoScram");
    r = try sendPasswordRequest(&d, &disabled, 2, .set_password, "svc:noscram", "pw");
    try testing.expectEqual(Tag.ok, r.tag);
    const q_disabled = try encodeStrings(&.{"svc:noscram"});
    defer testing.allocator.free(q_disabled);
    try d.send(3, .get_scram_credential, q_disabled);
    try expectCredentialAbsent(&(try d.recv(&disabled)));
}

test "a password-only PHC upgrades to SCRAM on a correct login" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentity(&c, &h, 1, "svc:upgrade", "Upgrade");
    var store = credential_store_mod.CredentialStore(MemoryBackend).init(&h.db);
    try store.setPasswordArgon2(
        testing.allocator,
        testCredentialRing(),
        testCredentialWork(),
        "svc:upgrade",
        "pw",
        TEST_ARGON2,
    );

    const q = try encodeStrings(&.{"svc:upgrade"});
    defer testing.allocator.free(q);
    try c.send(2, .get_scram_credential, q);
    try expectCredentialAbsent(&(try c.recv(&h)));
    var r = try sendPasswordRequest(&c, &h, 3, .verify_password, "svc:upgrade", "wrong");
    try expectBool(&r, false);
    try c.send(4, .get_scram_credential, q);
    try expectCredentialAbsent(&(try c.recv(&h)));

    r = try sendPasswordRequest(&c, &h, 5, .verify_password, "svc:upgrade", "pw");
    try expectBool(&r, true);
    try c.send(6, .get_scram_credential, q);
    r = try c.recv(&h);
    try testing.expectEqual(Tag.scram_credential_result, r.tag);
    var dec = protocol.FieldDecoder.init(r.payload());
    const bytes = try dec.readStr();
    try testing.expectEqual(crypto.CREDENTIAL_LEN, bytes.len);
    var copied: [crypto.CREDENTIAL_LEN]u8 = undefined;
    @memcpy(&copied, bytes);
    const cred = crypto.ScramCredential.fromBytes(&copied);
    try testing.expect(try crypto.verifyPassword("pw", &cred));
}

test "an identity with only a SCRAM credential verifies through SCRAM" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentity(&c, &h, 1, "svc:scramonly", "Scram");
    var store = credential_store_mod.CredentialStore(MemoryBackend).init(&h.db);
    try store.setPasswordWithIterations(
        testCredentialRing(),
        testCredentialWork(),
        "svc:scramonly",
        "pw",
        TEST_SCRAM_ITERATIONS,
    );

    var r = try sendPasswordRequest(&c, &h, 2, .verify_password, "svc:scramonly", "pw");
    try expectBool(&r, true);
    r = try sendPasswordRequest(&c, &h, 3, .verify_password, "svc:scramonly", "wrong");
    try expectBool(&r, false);
}

test "pipelined password requests keep write order" {
    var h: LmdbHarness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentity(&c, &h, 1, "svc:pa", "A");
    try createIdentity(&c, &h, 2, "svc:pb", "B");

    const pa = try encodePasswordRequest("svc:pa", "pw-a");
    defer testing.allocator.free(pa);
    try c.enqueue(3, .set_password, pa);
    try c.enqueue(4, .verify_password, pa);
    _ = try c.pump();
    var out: [2]Response = undefined;
    try recvAll(&c, &h, 3, &out);
    try testing.expectEqual(Tag.ok, out[0].tag);
    try expectBool(&out[1], true);

    const pb = try encodePasswordRequest("svc:pb", "pw-b");
    defer testing.allocator.free(pb);
    const id = try encodeStrings(&.{"svc:pb"});
    defer testing.allocator.free(id);
    try c.enqueue(5, .set_password, pb);
    try c.enqueue(6, .delete_identity, id);
    _ = try c.pump();
    try recvAll(&c, &h, 5, &out);
    try testing.expectEqual(Tag.ok, out[0].tag);
    try testing.expectEqual(Tag.ok, out[1].tag);

    var prefix_buf: [validate.MAX_ID_LEN + 2]u8 = undefined;
    const prefix = credentialKey(&prefix_buf, "svc:pb", .password)[0 .. "svc:pb".len + 1];
    var it = try h.db.iterator(credential_store_mod.NS_CREDENTIALS, prefix);
    defer it.deinit();
    try testing.expect((try it.next()) == null);
}

test "a connection runs at most sixteen password jobs at once" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentity(&c, &h, 1, "svc:burst", "Burst");
    const r = try sendPasswordRequest(&c, &h, 2, .set_password, "svc:burst", "pw");
    try testing.expectEqual(Tag.ok, r.tag);

    const p = try encodePasswordRequest("svc:burst", "pw");
    defer testing.allocator.free(p);
    for (0..20) |i| try c.enqueue(@intCast(10 + i), .verify_password, p);
    _ = try c.pump();
    try h.stepWorker(0);
    try testing.expect(h.daemon.pool.outstanding.load(.monotonic) <= 16);

    var out: [20]Response = undefined;
    try recvAll(&c, &h, 10, &out);
    for (&out) |*response| try expectBool(response, true);
}

test "a framing error drops an in-flight password completion" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 1 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentity(&c, &h, 1, "svc:drop", "Drop");
    const p = try encodePasswordRequest("svc:drop", "pw");
    defer testing.allocator.free(p);
    try c.enqueue(2, .set_password, p);
    try c.out.appendSlice(testing.allocator, &[_]u8{ 1, 0, 0, 0, 0 });
    _ = try c.pump();

    const w = h.worker(0);
    const dropped_before = w.stats.completions_dropped;
    const max_steps: u32 = 64;
    var steps: u32 = 0;
    while (w.stats.completions_dropped == dropped_before and steps < max_steps) : (steps += 1) {
        try h.stepWorker(0);
    }
    try testing.expect(w.stats.completions_dropped > dropped_before);
    try testing.expect(!w.slots[0].open);
    var store = credential_store_mod.CredentialStore(MemoryBackend).init(&h.db);
    try testing.expect(!(try store.hasScram(testing.allocator, "svc:drop")));
    try testing.expect((try store.getArgon2Phc(
        testing.allocator,
        testCredentialRing(),
        "svc:drop",
    )) == null);
}

test "password requests reject empty and overlong passwords" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    const long = [_]u8{'x'} ** (protocol.MAX_PASSWORD_LEN + 1);
    const Case = struct { tag: Tag, password: []const u8, msg: []const u8 };
    const cases = [_]Case{
        .{ .tag = .set_password, .password = "", .msg = "Empty" },
        .{ .tag = .verify_password, .password = "", .msg = "Empty" },
        .{ .tag = .set_password, .password = &long, .msg = "TooLong" },
        .{ .tag = .verify_password, .password = &long, .msg = "TooLong" },
    };
    for (cases, 0..) |case, i| {
        const r = try sendPasswordRequest(&c, &h, @intCast(i), case.tag, "svc:v", case.password);
        try expectError(&r, ErrorCode.invalid_request, case.msg);
    }
}

test "malformed stored password rows answer CredentialDamaged internal" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentity(&c, &h, 1, "svc:badphc", "Bad");
    try createIdentity(&c, &h, 2, "svc:badscram", "Bad");

    var key_buf: [validate.MAX_ID_LEN + 2]u8 = undefined;
    const bad_phc = [_]u8{'x'} ** (crypto.ARGON2_PHC_MAX_LEN + 1);
    try h.db.put(
        credential_store_mod.NS_CREDENTIALS,
        credentialKey(&key_buf, "svc:badphc", .argon2id),
        &bad_phc,
    );
    var r = try sendPasswordRequest(&c, &h, 3, .verify_password, "svc:badphc", "pw");
    try expectError(&r, ErrorCode.internal, "CredentialDamaged");

    const bad_scram = [_]u8{'x'} ** (crypto.CREDENTIAL_LEN - 1);
    try h.db.put(
        credential_store_mod.NS_CREDENTIALS,
        credentialKey(&key_buf, "svc:badscram", .password),
        &bad_scram,
    );
    r = try sendPasswordRequest(&c, &h, 4, .verify_password, "svc:badscram", "pw");
    try expectError(&r, ErrorCode.internal, "CredentialDamaged");
}

test "verify_password damaged rows are immediate and valid PHC survives damaged SCRAM" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentity(&c, &h, 1, "svc:badphc", "BadPhc");
    try createIdentity(&c, &h, 2, "svc:badscram", "BadScram");
    try createIdentityStatus(&c, &h, 3, "svc:susp", 1);
    try createIdentity(&c, &h, 4, "svc:good", "Good");
    try createIdentity(&c, &h, 5, "svc:nocred", "NoCred");

    var phc_buf: [crypto.ARGON2_PHC_MAX_LEN]u8 = undefined;
    const phc = try crypto.argon2Hash(testing.allocator, "pw", TEST_ARGON2, &phc_buf);
    try putDamagedCredential(MemoryBackend, &h.db, "svc:badphc", .argon2id, phc);

    var scram_marker: [crypto.CREDENTIAL_LEN]u8 = @splat('S');
    const marker = "SECRET-SCRAM-MARKER-12345";
    @memcpy(scram_marker[0..marker.len], marker);
    try putDamagedCredential(MemoryBackend, &h.db, "svc:badscram", .password, &scram_marker);

    try putDamagedCredential(MemoryBackend, &h.db, "svc:susp", .argon2id, phc);

    var store = credential_store_mod.CredentialStore(MemoryBackend).init(&h.db);
    try store.setPasswordArgon2(
        testing.allocator,
        testCredentialRing(),
        testCredentialWork(),
        "svc:good",
        "pw",
        TEST_ARGON2,
    );
    try putDamagedCredential(MemoryBackend, &h.db, "svc:good", .password, &scram_marker);
    const good_damaged_before = try rawCredentialRow(
        MemoryBackend,
        &h.db,
        "svc:good",
        .password,
    );
    defer testing.allocator.free(good_damaged_before);

    const before_jobs = h.daemon.pool.completed_total.load(.monotonic);
    var r = try sendPasswordRequest(&c, &h, 10, .verify_password, "svc:badphc", "pw");
    try expectError(&r, ErrorCode.internal, "CredentialDamaged");
    try testing.expectEqual(before_jobs, h.daemon.pool.completed_total.load(.monotonic));

    r = try sendPasswordRequest(&c, &h, 11, .verify_password, "svc:badscram", "pw");
    try expectError(&r, ErrorCode.internal, "CredentialDamaged");
    try testing.expectEqual(before_jobs, h.daemon.pool.completed_total.load(.monotonic));
    try testing.expect(std.mem.allEqual(u8, &h.worker(0).work.plain.data, 0));
    try testing.expectEqual(@as(usize, 0), h.worker(0).work.plain.len);

    const susp_before = h.daemon.pool.completed_total.load(.monotonic);
    r = try sendPasswordRequest(&c, &h, 12, .verify_password, "svc:susp", "pw");
    try expectBool(&r, false);
    try testing.expect(h.daemon.pool.completed_total.load(.monotonic) > susp_before);
    const q_susp = try encodeStrings(&.{"svc:susp"});
    defer testing.allocator.free(q_susp);
    try c.send(13, .get_scram_credential, q_susp);
    try expectCredentialAbsent(&(try c.recv(&h)));

    r = try sendPasswordRequest(&c, &h, 14, .verify_password, "svc:good", "pw");
    try expectBool(&r, true);
    const good_damaged_after = try rawCredentialRow(MemoryBackend, &h.db, "svc:good", .password);
    defer testing.allocator.free(good_damaged_after);
    try testing.expectEqualSlices(u8, good_damaged_before, good_damaged_after);

    const q_good = try encodeStrings(&.{"svc:good"});
    defer testing.allocator.free(q_good);
    try c.send(15, .get_scram_credential, q_good);
    try expectError(&(try c.recv(&h)), ErrorCode.internal, "CredentialDamaged");

    const free_before = h.daemon.pool.completed_total.load(.monotonic);
    r = try sendPasswordRequest(&c, &h, 16, .verify_password, "svc:nocred", "pw");
    try expectBool(&r, false);
    try testing.expect(h.daemon.pool.completed_total.load(.monotonic) > free_before);
    const q_free = try encodeStrings(&.{"svc:nocred"});
    defer testing.allocator.free(q_free);
    try c.send(17, .get_scram_credential, q_free);
    try expectCredentialAbsent(&(try c.recv(&h)));
}

test "verify_totp damaged and 20-byte rows answer CredentialDamaged without rewrite" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentity(&c, &h, 1, "svc:totpbad", "Bad");
    try createIdentityStatus(&c, &h, 2, "svc:totpsusp", 1);
    try createIdentity(&c, &h, 3, "svc:totplegacy", "Legacy");

    var plain: [credential_store_mod.TOTP_VALUE_LEN]u8 = @splat(0x11);
    @memcpy(plain[0..10], "TOTPMARKER");
    try putDamagedCredential(MemoryBackend, &h.db, "svc:totpbad", .totp, &plain);
    const before = try rawCredentialRow(MemoryBackend, &h.db, "svc:totpbad", .totp);
    defer testing.allocator.free(before);
    const code = totpCodeBytes(123456);
    var r = try sendVerifyTotp(&c, &h, 3, "svc:totpbad", &code);
    try expectError(&r, ErrorCode.internal, "CredentialDamaged");
    const after = try rawCredentialRow(MemoryBackend, &h.db, "svc:totpbad", .totp);
    defer testing.allocator.free(after);
    try testing.expectEqualSlices(u8, before, after);

    try putDamagedCredential(MemoryBackend, &h.db, "svc:totpsusp", .totp, &plain);
    r = try sendVerifyTotp(&c, &h, 4, "svc:totpsusp", &code);
    try expectBool(&r, false);

    var key_buf: [validate.MAX_ID_LEN + 2]u8 = undefined;
    const legacy_key = credentialKey(&key_buf, "svc:totplegacy", .totp);
    var legacy: [crypto.TOTP_SECRET_LEN]u8 = @splat(0x22);
    var record: credential_crypto.RecordBuf = .{};
    defer record.wipe();
    const sealed = try credential_crypto.seal(
        testCredentialRing(),
        testCredentialRing().active_key_id,
        &legacy,
        credential_store_mod.NS_CREDENTIALS,
        legacy_key,
        &record,
    );
    try h.db.put(credential_store_mod.NS_CREDENTIALS, legacy_key, sealed);
    r = try sendVerifyTotp(&c, &h, 5, "svc:totplegacy", &code);
    try expectError(&r, ErrorCode.internal, "CredentialDamaged");
}

test "credential damage logs carry fields and no credential secrets" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentity(&c, &h, 1, "svc:log", "Log");

    var key_buf: [validate.MAX_ID_LEN + 2]u8 = undefined;
    const key = credentialKey(&key_buf, "svc:log", .password);
    var plain: [crypto.CREDENTIAL_LEN]u8 = @splat('A');
    const marker = "SECRET-LOG-MARKER-98765";
    @memcpy(plain[0..marker.len], marker);
    var record: credential_crypto.RecordBuf = .{};
    defer record.wipe();
    const sealed = try credential_crypto.seal(
        testCredentialRing(),
        testCredentialRing().active_key_id,
        &plain,
        credential_store_mod.NS_CREDENTIALS,
        key,
        &record,
    );
    const corrupted = try testing.allocator.dupe(u8, sealed);
    defer testing.allocator.free(corrupted);
    corrupted[corrupted.len - 1] ^= 1;
    try h.db.put(credential_store_mod.NS_CREDENTIALS, key, corrupted);

    const ring_key = testCredentialRing().lookup(testCredentialRing().active_key_id).?;
    var capture = try StderrCapture.start();
    const r = try sendPasswordRequest(&c, &h, 2, .verify_password, "svc:log", "pw");
    try expectError(&r, ErrorCode.internal, "CredentialDamaged");
    const log_text = capture.stop();
    try testing.expect(std.mem.indexOf(u8, log_text, "namespace=credentials") != null);
    try testing.expect(std.mem.indexOf(u8, log_text, "identity=svc:log") != null);
    try testing.expect(std.mem.indexOf(u8, log_text, "type=password") != null);
    try testing.expect(std.mem.indexOf(u8, log_text, "key_id=") != null);
    try testing.expect(std.mem.indexOf(u8, log_text, "version=1") != null);
    try testing.expect(std.mem.indexOf(u8, log_text, "reason=AuthenticationFailed") != null);
    try testing.expect(std.mem.indexOf(u8, log_text, "worker=0 slot=0 generation=1") != null);
    try testing.expect(std.mem.indexOf(u8, log_text, marker) == null);
    try testing.expect(std.mem.indexOf(u8, log_text, ring_key) == null);
    try testing.expect(std.mem.indexOf(
        u8,
        log_text,
        record.data[5..credential_crypto.HEADER_LEN],
    ) == null);
    try testing.expect(std.mem.indexOf(u8, log_text, corrupted) == null);

    try createIdentity(&c, &h, 3, "svc:logtotp", "LogTotp");
    var totp_plain: [credential_store_mod.TOTP_VALUE_LEN]u8 = @splat('B');
    @memcpy(totp_plain[0..marker.len], marker);
    try putDamagedCredential(MemoryBackend, &h.db, "svc:logtotp", .totp, &totp_plain);
    const code = totpCodeBytes(123456);
    capture = try StderrCapture.start();
    const wr = try sendVerifyTotp(&c, &h, 4, "svc:logtotp", &code);
    try expectError(&wr, ErrorCode.internal, "CredentialDamaged");
    const write_log = capture.stop();
    try testing.expect(std.mem.indexOf(u8, write_log, "write verify_totp failed: CredentialDamaged") != null);
    try testing.expect(std.mem.indexOf(u8, write_log, "identity=svc:logtotp") != null);
    try testing.expect(std.mem.indexOf(u8, write_log, "type=totp") != null);
    try testing.expect(std.mem.indexOf(u8, write_log, "reason=AuthenticationFailed") != null);
    try testing.expect(std.mem.indexOf(u8, write_log, marker) == null);
    try testing.expectEqual(
        @as(usize, 1),
        std.mem.count(u8, write_log, "CredentialDamaged namespace=credentials"),
    );
}

test "repeated damaged reads keep log output bounded and the loop responsive" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentity(&c, &h, 1, "svc:flood", "Flood");
    var plain: [crypto.CREDENTIAL_LEN]u8 = @splat('F');
    @memcpy(plain[0..16], "FLOOD-MARKER-123");
    try putDamagedCredential(MemoryBackend, &h.db, "svc:flood", .password, &plain);

    const q = try encodeStrings(&.{"svc:flood"});
    defer testing.allocator.free(q);
    var capture = try StderrCapture.start();
    var i: u32 = 0;
    while (i < 100) : (i += 1) {
        try c.send(10 + i, .get_scram_credential, q);
        try expectError(&(try c.recv(&h)), ErrorCode.internal, "CredentialDamaged");
    }
    const log_text = capture.stop();
    const lines = std.mem.count(u8, log_text, "CredentialDamaged namespace=credentials");
    try testing.expect(lines >= 1);
    try testing.expect(lines <= 16);
    try testing.expect(std.mem.indexOf(u8, log_text, "FLOOD-MARKER-123") == null);
}

test "repeated damaged writes keep log output bounded and count suppressed lines" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentity(&c, &h, 1, "svc:wflood", "WriteFlood");
    var totp_plain: [credential_store_mod.TOTP_VALUE_LEN]u8 = @splat('W');
    @memcpy(totp_plain[0..16], "W-FLOOD-MARKER-1");
    try putDamagedCredential(MemoryBackend, &h.db, "svc:wflood", .totp, &totp_plain);
    const code = totpCodeBytes(123456);
    const total: u32 = 40;
    const limit = credential_store_mod.DAMAGE_LOG_LIMIT;

    var capture = try StderrCapture.start();
    var i: u32 = 0;
    while (i < total) : (i += 1) {
        const r = try sendVerifyTotp(&c, &h, 10 + i, "svc:wflood", &code);
        try expectError(&r, ErrorCode.internal, "CredentialDamaged");
    }
    const log_text = capture.stop();
    const lines = std.mem.count(
        u8,
        log_text,
        "write verify_totp failed: CredentialDamaged namespace=credentials",
    );
    try testing.expectEqual(@as(usize, limit), lines);
    try testing.expect(std.mem.indexOf(u8, log_text, "W-FLOOD-MARKER-1") == null);
    try testing.expectEqual(limit, h.daemon.writer_core.damage_log.logged);
    try testing.expectEqual(@as(u64, total - limit), h.daemon.writer_core.damage_log.suppressed);
}

test "damaged write answers count as internal replies" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentity(&c, &h, 1, "svc:icount", "InternalCount");
    var totp_plain: [credential_store_mod.TOTP_VALUE_LEN]u8 = @splat('I');
    try putDamagedCredential(MemoryBackend, &h.db, "svc:icount", .totp, &totp_plain);
    const code = totpCodeBytes(123456);
    const before = h.worker(0).stats.internal_replies;
    var i: u32 = 0;
    while (i < 5) : (i += 1) {
        const r = try sendVerifyTotp(&c, &h, 20 + i, "svc:icount", &code);
        try expectError(&r, ErrorCode.internal, "CredentialDamaged");
    }
    try testing.expectEqual(before + 5, h.worker(0).stats.internal_replies);
}

test "encrypted credential reads allocate nothing on the worker" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentity(&c, &h, 1, "svc:alloc", "Alloc");
    var r = try sendPasswordRequest(&c, &h, 2, .set_password, "svc:alloc", "pw");
    try testing.expectEqual(Tag.ok, r.tag);
    const w = h.worker(0);
    const q = try encodeStrings(&.{"svc:alloc"});
    defer testing.allocator.free(q);
    try c.send(3, .get_scram_credential, q);
    r = try c.recv(&h);
    try testing.expectEqual(Tag.scram_credential_result, r.tag);
    const before = w.stats.read_allocations;
    try c.send(4, .get_scram_credential, q);
    r = try c.recv(&h);
    try testing.expectEqual(Tag.scram_credential_result, r.tag);
    try testing.expectEqual(before, w.stats.read_allocations);
    try testing.expect(std.mem.allEqual(u8, &w.work.plain.data, 0));
}

fn connectionBuffersContain(
    pool: *const buffer_pool.BufferPool,
    held: []const u8,
    needle: []const u8,
) bool {
    if (std.mem.indexOf(u8, held, needle) != null) return true;
    for (0..buffer_pool.CLASS_COUNT) |i| {
        const class: u8 = @intCast(i);
        for (pool.retained(class)) |buf| {
            if (std.mem.indexOf(u8, buf, needle) != null) return true;
        }
    }
    return false;
}

test "queued password input leaves no copies in the read buffer" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    const create = try encodeIdentity("svc:a", "A", null);
    defer testing.allocator.free(create);
    const p1 = "P1-unique-password";
    const p2 = "P2-unique-password";
    const set = try encodePasswordRequest("svc:a", p1);
    defer testing.allocator.free(set);
    const verify = try encodePasswordRequest("svc:a", p2);
    defer testing.allocator.free(verify);

    try c.enqueue(1, .create_identity, create);
    try c.enqueue(2, .set_password, set);
    try c.enqueue(3, .verify_password, verify);
    _ = try c.pump();
    var out: [3]Response = undefined;
    try recvAll(&c, &h, 1, &out);
    try testing.expectEqual(Tag.ok, out[0].tag);
    try testing.expectEqual(Tag.ok, out[1].tag);
    try expectBool(&out[2], false);

    const w = h.worker(0);
    for ([_][]const u8{ w.slots[0].read_buf, w.slots[0].write_buf }) |held| {
        try testing.expect(!connectionBuffersContain(&w.pool, held, p1));
        try testing.expect(!connectionBuffersContain(&w.pool, held, p2));
    }
}

test "set_totp returns its secret and accepts a code only once" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 1 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentity(&c, &h, 1, "svc:totp", "Totp");

    var r = try sendSetTotp(&c, &h, 2, "svc:totp", null);
    const secret = try expectTotpSecret(&r);
    const w = h.worker(0);
    try testing.expect(!connectionBuffersContain(&w.pool, w.slots[0].write_buf, &secret));

    const code = validTotpCode(&secret);
    r = try sendVerifyTotp(&c, &h, 3, "svc:totp", &code);
    try expectBool(&r, true);
    r = try sendVerifyTotp(&c, &h, 4, "svc:totp", &code);
    try expectBool(&r, false);

    const wrong = totpCodeBytes(differentTotpCode(&secret));
    r = try sendVerifyTotp(&c, &h, 5, "svc:totp", &wrong);
    try expectBool(&r, false);
    r = try sendVerifyTotp(&c, &h, 6, "svc:totp", "12345");
    try expectError(&r, ErrorCode.invalid_request, "InvalidCode");
    r = try sendVerifyTotp(&c, &h, 7, "svc:totp", "12x456");
    try expectError(&r, ErrorCode.invalid_request, "InvalidCode");
}

test "verify_totp answers false while suspended; malformed secrets and ids fail" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentityStatus(&c, &h, 1, "svc:totp-suspended", 1);

    var r = try sendSetTotp(&c, &h, 2, "svc:totp-suspended", null);
    const secret = try expectTotpSecret(&r);
    const code = validTotpCode(&secret);
    r = try sendVerifyTotp(&c, &h, 3, "svc:totp-suspended", &code);
    try expectBool(&r, false);

    const short = [_]u8{1} ** (crypto.TOTP_SECRET_LEN - 1);
    r = try sendSetTotp(&c, &h, 4, "svc:totp-suspended", &short);
    try expectError(&r, ErrorCode.invalid_request, "InvalidTotpSecret");
    r = try sendSetTotp(&c, &h, 5, "svc:missing-totp", null);
    try expectError(&r, ErrorCode.not_found, "IdentityNotFound");
}

test "remove_credential removes each kind and is idempotent" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentity(&c, &h, 1, "svc:rmcred", "Remove");
    var store = credential_store_mod.CredentialStore(MemoryBackend).init(&h.db);

    var r = try sendPasswordRequest(&c, &h, 2, .set_password, "svc:rmcred", "pw");
    try testing.expectEqual(Tag.ok, r.tag);
    r = try sendSetTotp(&c, &h, 3, "svc:rmcred", null);
    const secret = try expectTotpSecret(&r);
    const now = currentTimestamp();
    const first = totpCodeBytes(crypto.totpGenerate(&secret, now));
    const next = totpCodeBytes(crypto.totpGenerate(&secret, now + 30));

    r = try sendRemoveCredential(&c, &h, 4, "svc:rmcred", 1);
    try testing.expectEqual(Tag.ok, r.tag);
    try testing.expect(!(try store.hasScram(testing.allocator, "svc:rmcred")));
    try testing.expect((try store.getArgon2Phc(
        testing.allocator,
        testCredentialRing(),
        "svc:rmcred",
    )) == null);
    try testing.expect(try store.hasTotp(testing.allocator, "svc:rmcred"));
    r = try sendPasswordRequest(&c, &h, 5, .verify_password, "svc:rmcred", "pw");
    try expectBool(&r, false);
    r = try sendVerifyTotp(&c, &h, 6, "svc:rmcred", &first);
    try expectBool(&r, true);

    r = try sendPasswordRequest(&c, &h, 7, .set_password, "svc:rmcred", "pw");
    try testing.expectEqual(Tag.ok, r.tag);
    r = try sendRemoveCredential(&c, &h, 8, "svc:rmcred", 2);
    try testing.expectEqual(Tag.ok, r.tag);
    try testing.expect(!(try store.hasTotp(testing.allocator, "svc:rmcred")));
    try testing.expect(try store.hasScram(testing.allocator, "svc:rmcred"));
    r = try sendPasswordRequest(&c, &h, 9, .verify_password, "svc:rmcred", "pw");
    try expectBool(&r, true);
    r = try sendVerifyTotp(&c, &h, 10, "svc:rmcred", &next);
    try expectBool(&r, false);

    r = try sendRemoveCredential(&c, &h, 11, "svc:rmcred", 0);
    try testing.expectEqual(Tag.ok, r.tag);
    try testing.expect(!(try store.hasScram(testing.allocator, "svc:rmcred")));
    try testing.expect((try store.getArgon2Phc(
        testing.allocator,
        testCredentialRing(),
        "svc:rmcred",
    )) == null);
    r = try sendPasswordRequest(&c, &h, 12, .verify_password, "svc:rmcred", "pw");
    try expectBool(&r, false);
    r = try sendRemoveCredential(&c, &h, 13, "svc:rmcred", 0);
    try testing.expectEqual(Tag.ok, r.tag);

    var prefix_buf: [validate.MAX_ID_LEN + 2]u8 = undefined;
    const prefix = credentialKey(&prefix_buf, "svc:rmcred", .password)[0 .. "svc:rmcred".len + 1];
    var it = try h.db.iterator(credential_store_mod.NS_CREDENTIALS, prefix);
    defer it.deinit();
    try testing.expect((try it.next()) == null);

    r = try sendRemoveCredential(&c, &h, 14, "svc:rmcred", 4);
    try expectError(&r, ErrorCode.invalid_request, "InvalidCredentialKind");
}

test "verify_totp answers false after delete_identity" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try createIdentity(&c, &h, 1, "svc:totp-gone", "Gone");
    var r = try sendSetTotp(&c, &h, 2, "svc:totp-gone", null);
    const secret = try expectTotpSecret(&r);

    const id = try encodeStrings(&.{"svc:totp-gone"});
    defer testing.allocator.free(id);
    try c.send(3, .delete_identity, id);
    r = try c.recv(&h);
    try testing.expectEqual(Tag.ok, r.tag);

    const code = validTotpCode(&secret);
    r = try sendVerifyTotp(&c, &h, 4, "svc:totp-gone", &code);
    try expectBool(&r, false);
}

test "validation: malformed identity fields are invalid_request" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2 });
    defer h.deinit();

    var c = try h.connect();
    defer c.close();

    const long_name = [_]u8{'x'} ** (validate.MAX_DISPLAY_NAME_LEN + 1);
    const Case = struct {
        id: []const u8,
        name: []const u8,
        email: ?[]const u8,
        msg: []const u8,
    };
    const cases = [_]Case{
        .{ .id = "svc:al\x00ice", .name = "Alice", .email = null, .msg = "ContainsNul" },
        .{ .id = "svc:alice", .name = &long_name, .email = null, .msg = "TooLong" },
        .{ .id = "svc:alice", .name = "Alice", .email = "not-an-email", .msg = "InvalidEmail" },
    };
    for (cases, 0..) |case, i| {
        const p = try encodeIdentity(case.id, case.name, case.email);
        defer testing.allocator.free(p);
        try c.send(@intCast(i), .create_identity, p);
        const r = try c.recv(&h);
        try testing.expectEqual(@as(u32, @intCast(i)), r.request_id);
        const info = try r.errorInfo();
        try testing.expectEqual(ErrorCode.invalid_request, info.code);
        try testing.expectEqualStrings(case.msg, info.msg);
    }

    // Edge endpoints and edge types are checked the same way.
    const e = try encodeStrings(&.{ "alice", "", "admins" });
    defer testing.allocator.free(e);
    try c.send(10, .has_edge, e);
    const r = try c.recv(&h);
    try testing.expectEqualStrings("Empty", (try r.errorInfo()).msg);

    // Nothing reached the store.
    var it = try h.db.iterator("identities", "");
    defer it.deinit();
    try testing.expect((try it.next()) == null);
}

test "malformed payloads and unknown tags are answered, not fatal" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2 });
    defer h.deinit();

    var c = try h.connect();
    defer c.close();

    try c.send(1, .get_identity, &[_]u8{ 5, 0, 'a' });
    try testing.expectEqualStrings("UnexpectedEof", (try (try c.recv(&h)).errorInfo()).msg);

    const extra = [_]u8{ 1, 0, 'a', 0xff };
    try c.send(2, .get_identity, &extra);
    try testing.expectEqualStrings("TrailingBytes", (try (try c.recv(&h)).errorInfo()).msg);

    try c.send(3, .list_identities, "");
    try testing.expectEqualStrings("UnknownTag", (try (try c.recv(&h)).errorInfo()).msg);
}

fn serveThread(daemon: anytype, result: *?anyerror) void {
    daemon.serve() catch |err| {
        result.* = err;
    };
}

test "a process-directed SIGTERM drains a test daemon" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2 });
    defer h.deinit();
    try h.daemon.installSignalHandlers();

    var serve_error: ?anyerror = null;
    const thread = try std.Thread.spawn(.{}, serveThread, .{ &h.daemon, &serve_error });
    try posix.kill(std.c.getpid(), posix.SIG.TERM);
    thread.join();
    try testing.expect(serve_error == null);
    try testing.expect(h.daemon.draining);
    try testing.expect(!h.daemon.aborting);
    try testing.expect(h.daemon.listener == null);
}

test "two process-directed SIGTERMs abort a test daemon" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2 });
    defer h.deinit();
    try h.daemon.installSignalHandlers();

    var serve_error: ?anyerror = null;
    const thread = try std.Thread.spawn(.{}, serveThread, .{ &h.daemon, &serve_error });
    try posix.kill(std.c.getpid(), posix.SIG.TERM);
    try posix.kill(std.c.getpid(), posix.SIG.TERM);
    thread.join();
    try testing.expect(serve_error == null);
    try testing.expect(h.daemon.aborting);
}

test "blocking Client against the server: identity and edge round trips with request ids" {
    var h: Harness = undefined;
    try h.init(.{ .workers = 2, .max_connections = 4 });
    defer h.deinit();

    var serve_error: ?anyerror = null;
    const thread = try std.Thread.spawn(.{}, serveThread, .{ &h.daemon, &serve_error });

    {
        var client = try client_mod.Client.connect(testing.allocator, h.path);
        defer client.close();

        const assigned = try client.createIdentity(
            "svc:alice",
            "Alice",
            "alice@example.com",
            1,
            0,
            1,
            1,
            null,
        );
        defer testing.allocator.free(assigned);
        const got = (try client.getIdentity("svc:alice")).?;
        defer got.deinit(testing.allocator);
        try testing.expectEqualStrings("svc:alice", got.id);
        try testing.expectEqualStrings("Alice", got.display_name);
        try testing.expectEqualStrings("alice@example.com", got.email.?);

        try client.addEdge("svc:alice", "member_of", "admins", "");
        try testing.expect(try client.hasEdge("svc:alice", "member_of", "admins"));
        try client.removeEdge("svc:alice", "member_of", "admins");
        try testing.expect(!try client.hasEdge("svc:alice", "member_of", "admins"));

        try client.deleteIdentity("svc:alice");
        try testing.expect((try client.getIdentity("svc:alice")) == null);

        // Eight requests, each answered with its own id.
        try testing.expectEqual(@as(u32, 9), client.next_request_id);
    }

    h.daemon.requestShutdown();
    thread.join();
    try testing.expect(serve_error == null);
}

test "Unix client context is copied into audit records" {
    const clients = [_]UidClient{.{
        .uid = @intCast(posix.geteuid()),
        .index = 2,
    }};
    const names = [_][]const u8{ "unused", "unused", "audit-admin" };
    var h: Harness = undefined;
    try h.init(.{
        .max_connections = 2,
        .clients = &clients,
        .client_names = &names,
    });
    defer h.deinit();
    var serve_error: ?anyerror = null;
    const thread = try std.Thread.spawn(.{}, serveThread, .{ &h.daemon, &serve_error });
    {
        var client = try client_mod.Client.connect(testing.allocator, h.path);
        defer client.close();
        const assigned = try client.createIdentity(
            "svc:ctx",
            "Context",
            null,
            1,
            0,
            1,
            1,
            null,
        );
        defer testing.allocator.free(assigned);
    }
    h.daemon.requestShutdown();
    thread.join();
    try testing.expect(serve_error == null);
    var it = try h.db.iterator(audit_store.NS_AUDIT, "");
    defer it.deinit();
    const entry = (try it.next()) orelse return error.MissingAuditRecord;
    const decoded = try audit_store.decodeRecord(entry.value);
    try testing.expectEqual(audit_store.OpCode.create_identity, decoded.op);
    try testing.expectEqualStrings("audit-admin", decoded.client);
    try testing.expectEqual(@as(u8, @intFromEnum(audit_store.Transport.unix)), decoded.transport);
    try testing.expectEqual(@as(?u64, @intCast(posix.geteuid())), decoded.peer_uint);
}

fn expectDaemonServes(daemon: anytype, path: []const u8) !void {
    var serve_error: ?anyerror = null;
    const thread = try std.Thread.spawn(.{}, serveThread, .{ daemon, &serve_error });
    var client = try client_mod.Client.connect(testing.allocator, path);
    defer client.close();
    try testing.expect((try client.getIdentity("svc:missing")) == null);
    daemon.requestShutdown();
    thread.join();
    try testing.expect(serve_error == null);
}

test "worker push refuses a full handoff ring without asserting" {
    var h: Harness = undefined;
    try h.init(.{ .workers = 2, .max_connections = 4 });
    defer h.deinit();
    const w = h.worker(0);
    for (0..2) |_| {
        const p = try posix.pipe();
        posix.close(p[1]);
        _ = w.connections.fetchAdd(1, .monotonic);
        try testing.expect(w.push(p[0], 0, 0));
    }
    const p = try posix.pipe();
    defer posix.close(p[1]);
    _ = w.connections.fetchAdd(1, .monotonic);
    try testing.expect(!w.push(p[0], 0, 0));
    _ = w.connections.fetchSub(1, .monotonic);
    posix.close(p[0]);
    try testing.expect(w.isAccepting());
    try testing.expectEqual(@as(u32, 2), w.reservedCount());
    try testing.expectEqual(@as(u32, 2), w.connections.load(.monotonic));
}

test "listen refuses a live listener and the first daemon still serves" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 1 });
    defer h.deinit();

    var db2 = try MemoryBackend.open("", .{ .namespaces = &NAMESPACES });
    defer db2.close();
    try initTestAuditState(&db2);
    const clients = [_]UidClient{.{ .uid = @intCast(std.posix.geteuid()), .index = 0 }};
    var second: Daemon(MemoryBackend) = undefined;
    try second.init(testing.allocator, &db2, .{
        .socket_path = h.path,
        .clients = &clients,
        .client_names = &.{"test"},
        .max_connections = 1,
        .crypto_threads = 1,
        .argon2 = TEST_ARGON2,
        .scram_iterations = TEST_SCRAM_ITERATIONS,
        .ring = testCredentialRing(),
    });
    defer second.deinit();
    try testing.expectError(error.AddressInUse, second.listen());

    var serve_error: ?anyerror = null;
    const thread = try std.Thread.spawn(.{}, serveThread, .{ &h.daemon, &serve_error });
    var client = try client_mod.Client.connect(testing.allocator, h.path);
    defer client.close();
    try testing.expect((try client.getIdentity("svc:missing")) == null);
    h.daemon.requestShutdown();
    thread.join();
    try testing.expect(serve_error == null);
}

test "listen replaces a stale socket file and serves" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [128]u8 = undefined;
    const path = try backend_mod.testTmpPath(&tmp, &buf, "s.sock");
    const addr = try std.net.Address.initUnix(path);
    const stale = try posix.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    try posix.bind(stale, &addr.any, addr.getOsSockLen());
    posix.close(stale);

    var db = try MemoryBackend.open("", .{ .namespaces = &NAMESPACES });
    defer db.close();
    try initTestAuditState(&db);
    const clients = [_]UidClient{.{ .uid = @intCast(std.posix.geteuid()), .index = 0 }};
    var daemon: Daemon(MemoryBackend) = undefined;
    try daemon.init(testing.allocator, &db, .{
        .socket_path = path,
        .clients = &clients,
        .client_names = &.{"test"},
        .max_connections = 1,
        .crypto_threads = 1,
        .argon2 = TEST_ARGON2,
        .scram_iterations = TEST_SCRAM_ITERATIONS,
        .ring = testCredentialRing(),
    });
    defer daemon.deinit();
    try daemon.listen();
    try expectDaemonServes(&daemon, path);
}

test "deinit leaves a replacement file at the socket path in place" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [128]u8 = undefined;
    const path = try backend_mod.testTmpPath(&tmp, &buf, "s.sock");

    var db = try MemoryBackend.open("", .{ .namespaces = &NAMESPACES });
    defer db.close();
    try initTestAuditState(&db);
    const clients = [_]UidClient{.{ .uid = @intCast(std.posix.geteuid()), .index = 0 }};
    var daemon: Daemon(MemoryBackend) = undefined;
    try daemon.init(testing.allocator, &db, .{
        .socket_path = path,
        .clients = &clients,
        .client_names = &.{"test"},
        .max_connections = 1,
        .crypto_threads = 1,
        .argon2 = TEST_ARGON2,
        .scram_iterations = TEST_SCRAM_ITERATIONS,
        .ring = testCredentialRing(),
    });
    var daemon_open = true;
    defer if (daemon_open) daemon.deinit();
    try daemon.listen();
    try std.fs.cwd().deleteFile(path);
    try tmp.dir.writeFile(.{ .sub_path = "s.sock", .data = "keep" });
    daemon.deinit();
    daemon_open = false;
    try tmp.dir.access("s.sock", .{});
}

test "listen refuses to replace a path that is not a socket" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [128]u8 = undefined;
    const path = try backend_mod.testTmpPath(&tmp, &buf, "file");
    try tmp.dir.writeFile(.{ .sub_path = "file", .data = "keep" });

    var db = try MemoryBackend.open("", .{ .namespaces = &NAMESPACES });
    defer db.close();
    try initTestAuditState(&db);
    const clients = [_]UidClient{.{ .uid = @intCast(std.posix.geteuid()), .index = 0 }};
    var daemon: Daemon(MemoryBackend) = undefined;
    try daemon.init(testing.allocator, &db, .{
        .socket_path = path,
        .clients = &clients,
        .client_names = &.{"test"},
        .max_connections = 1,
        .crypto_threads = 1,
        .argon2 = TEST_ARGON2,
        .scram_iterations = TEST_SCRAM_ITERATIONS,
        .ring = testCredentialRing(),
    });
    defer daemon.deinit();
    try testing.expectError(error.PathNotASocket, daemon.listen());
    try tmp.dir.access("file", .{});
}

test "failed Unix listener registration stops the handshake pool" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [128]u8 = undefined;
    const path = try backend_mod.testTmpPath(&tmp, &buf, "s.sock");
    var db = try MemoryBackend.open("", .{ .namespaces = &NAMESPACES });
    defer db.close();
    try initTestAuditState(&db);
    const clients = [_]UidClient{.{ .uid = @intCast(std.posix.geteuid()), .index = 0 }};
    const baseline_fds = countOpenFds();
    var runtime = try tls_reload.Runtime.initBorrowed(alloc, &config);
    defer runtime.deinit();
    var daemon: Daemon(MemoryBackend) = undefined;
    try daemon.init(testing.allocator, &db, .{
        .socket_path = path,
        .clients = &clients,
        .client_names = &.{"test"},
        .listen = "127.0.0.1:0",
        .tls_runtime = &runtime,
        .handshake_threads = 1,
        .handshake_queue = 16,
        .max_tls_connections = 4,
        .workers = 1,
        .max_connections = 4,
        .crypto_threads = 1,
        .argon2 = TEST_ARGON2,
        .scram_iterations = TEST_SCRAM_ITERATIONS,
        .ring = testCredentialRing(),
        .fail_register_for_test = true,
    });
    try testing.expectError(error.TestRegisterFailed, daemon.listen());
    try testing.expect(daemon.tls_pool == null);
    daemon.deinit();
    try testing.expectEqual(baseline_fds, countOpenFds());
}

test "TLS listener address in use from plain TCP holder fails TLS step and cleans up" {
    // Plain TCP listener on loopback port 0 without port sharing options.
    const held = try openRelayListener();
    defer posix.close(held.fd);

    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [128]u8 = undefined;
    const path = try backend_mod.testTmpPath(&tmp, &buf, "s.sock");
    var db = try MemoryBackend.open("", .{ .namespaces = &NAMESPACES });
    defer db.close();
    try initTestAuditState(&db);
    var tls_addr_buf: [64]u8 = undefined;
    const tls_addr = try std.fmt.bufPrint(&tls_addr_buf, "127.0.0.1:{d}", .{held.port});
    const clients = [_]UidClient{.{ .uid = @intCast(std.posix.geteuid()), .index = 0 }};
    const baseline_fds = countOpenFds();
    var runtime = try tls_reload.Runtime.initBorrowed(alloc, &config);
    defer runtime.deinit();

    var daemon: Daemon(MemoryBackend) = undefined;
    try daemon.init(testing.allocator, &db, .{
        .socket_path = path,
        .clients = &clients,
        .client_names = &.{"test"},
        .listen = tls_addr,
        .tls_runtime = &runtime,
        .handshake_threads = 1,
        .handshake_queue = 16,
        .max_tls_connections = 4,
        .workers = 1,
        .max_connections = 4,
        .crypto_threads = 1,
        .argon2 = TEST_ARGON2,
        .scram_iterations = TEST_SCRAM_ITERATIONS,
        .ring = testCredentialRing(),
    });
    var deinit_done = false;
    defer if (!deinit_done) daemon.deinit();

    try testing.expectError(error.AddressInUse, daemon.listen());
    try testing.expectEqual(ListenStep.tls_listener, daemon.listen_step);
    try testing.expect(daemon.tls_pool == null);
    try testing.expect(!daemon.writer_started);
    try testing.expectEqual(@as(usize, 0), daemon.threads_started);
    try testing.expect(daemon.audit_reload_thread == null);
    try testing.expectError(error.FileNotFound, std.fs.cwd().access(path, .{}));

    daemon.deinit();
    deinit_done = true;
    try testing.expectError(error.FileNotFound, std.fs.cwd().access(path, .{}));
    try testing.expectEqual(baseline_fds, countOpenFds());
}

test "the socket is created with mode 0660" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 1 });
    defer h.deinit();
    const st = try posix.fstatat(posix.AT.FDCWD, h.path, 0);
    try testing.expectEqual(@as(posix.mode_t, 0o660), st.mode & 0o777);
}

// Unix peers are identified by getpeereid; the stored client is the
// config.clients index carried by the uid entry, not its position in the
// uid-only list (a cert_uri-only client can occupy index 0).
test "a peer uid maps to its config client index" {
    const euid: u32 = @intCast(std.posix.geteuid());
    var h: Harness = undefined;
    try h.init(.{
        .clients = &.{.{ .uid = euid, .index = 1 }},
        .client_names = &.{ "unused", "mapped" },
    });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try testing.expectEqual(@as(u64, 1), h.daemon.stats.accepted);
    try testing.expectEqual(@as(u32, 1), h.worker(0).slots[0].client);
}

// A peer whose uid matches no configured client is closed before a byte
// is parsed, counted, and sees end of stream.
test "a peer uid that matches no client is closed before parsing" {
    var h: Harness = undefined;
    try h.init(.{ .clients = &.{.{ .uid = 99999, .index = 0 }} });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    try testing.expectEqual(@as(u64, 1), h.daemon.stats.rejected_peer);
    try testing.expectEqual(@as(u64, 0), h.daemon.stats.accepted);
    try c.expectEof();
}

// getpeereid failing on a descriptor that is not a Unix socket is
// reported as a peer id failure, not as an unknown uid.
test "resolvePeer reports a getpeereid failure separately" {
    var h: Harness = undefined;
    try h.init(.{});
    defer h.deinit();
    const fds = try posix.pipe();
    defer posix.close(fds[0]);
    defer posix.close(fds[1]);
    switch (h.daemon.resolvePeer(fds[0])) {
        .peer_id_failed => {},
        .client, .unknown_uid => return error.TestUnexpectedResult,
    }
}

test "Daemon.init refuses missing or invalid client names" {
    var db = try MemoryBackend.open("", .{ .namespaces = &NAMESPACES });
    defer db.close();
    const clients = [_]UidClient{.{ .uid = 0, .index = 0 }};
    const sparse_clients = [_]UidClient{.{ .uid = 0, .index = 1 }};
    var daemon: Daemon(MemoryBackend) = undefined;
    const base: Options = .{
        .socket_path = "unused.sock",
        .clients = &clients,
        .workers = 1,
        .max_connections = 1,
        .crypto_threads = 1,
        .argon2 = TEST_ARGON2,
        .scram_iterations = TEST_SCRAM_ITERATIONS,
        .ring = testCredentialRing(),
    };
    try testing.expectError(
        error.InvalidClientNames,
        daemon.init(testing.allocator, &db, base),
    );
    var options = base;
    options.client_names = &.{""};
    try testing.expectError(
        error.InvalidClientNames,
        daemon.init(testing.allocator, &db, options),
    );
    options.client_names = &.{"bad\x00name"};
    try testing.expectError(
        error.InvalidClientNames,
        daemon.init(testing.allocator, &db, options),
    );
    options.client_names = &.{"bad\xffname"};
    try testing.expectError(
        error.InvalidClientNames,
        daemon.init(testing.allocator, &db, options),
    );
    const too_long = "x" ** 65;
    options.client_names = &.{too_long};
    try testing.expectError(
        error.InvalidClientNames,
        daemon.init(testing.allocator, &db, options),
    );
    options.client_names = &.{"only-index-zero"};
    options.clients = &sparse_clients;
    try testing.expectError(
        error.InvalidClientNames,
        daemon.init(testing.allocator, &db, options),
    );
}

// With no uid mapping every peer would be refused, so the daemon does
// not start. The config layer names the missing key.
test "Daemon.init refuses an empty uid client list" {
    var db = try MemoryBackend.open("", .{ .namespaces = &NAMESPACES });
    defer db.close();
    var daemon: Daemon(MemoryBackend) = undefined;
    try testing.expectError(error.NoUidClients, daemon.init(testing.allocator, &db, .{
        .socket_path = "unused.sock",
        .clients = &.{},
        .workers = 1,
        .max_connections = 1,
        .crypto_threads = 1,
        .argon2 = TEST_ARGON2,
        .scram_iterations = TEST_SCRAM_ITERATIONS,
        .ring = testCredentialRing(),
    }));
}

// Create, delete and create again of one id, then a read, pipelined on one
// connection: the writes apply in order and the read sees the last one.
test "writes of one connection apply in order and a read waits for them" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    const create = try encodeIdentity("svc:carol", "Carol", null);
    defer testing.allocator.free(create);
    const id = try encodeStrings(&.{"svc:carol"});
    defer testing.allocator.free(id);
    try c.enqueue(1, .create_identity, create);
    try c.enqueue(2, .delete_identity, id);
    try c.enqueue(3, .create_identity, create);
    try c.enqueue(4, .get_identity, id);
    _ = try c.pump();

    var out: [4]Response = undefined;
    try recvAll(&c, &h, 1, &out);
    try testing.expectEqual(Tag.ok, out[0].tag);
    try testing.expectEqual(Tag.ok, out[1].tag);
    try testing.expectEqual(Tag.ok, out[2].tag);
    try testing.expectEqual(Tag.identity_result, out[3].tag);
    try testing.expectEqualStrings("svc:carol", try idOf(&out[3]));
    try testing.expectEqual(@as(u32, 0), h.worker(0).slots[0].writes);
    try testing.expect(!h.worker(0).slots[0].waiting);
}

// A read pipelined behind a write waits; a read on another connection is
// answered while the first connection still waits.
test "read-after-write waits per connection; other connections are served" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2 });
    defer h.deinit();
    var a = try h.connect();
    defer a.close();
    var b = try h.connect();
    defer b.close();
    const w = h.worker(0);

    const create = try encodeIdentity("svc:dave", "Dave", null);
    defer testing.allocator.free(create);
    const id = try encodeStrings(&.{"svc:dave"});
    defer testing.allocator.free(id);
    try a.enqueue(1, .create_identity, create);
    try a.enqueue(2, .get_identity, id);
    _ = try a.pump();
    // The batch that parses both frames submits the write and stops at the
    // read; the completion can only arrive in a later batch.
    while (w.slots[0].writes == 0) try h.stepWorker(0);
    try testing.expect(w.slots[0].waiting);

    const nobody = try encodeStrings(&.{"nobody"});
    defer testing.allocator.free(nobody);
    try b.send(7, .get_identity, nobody);
    const rb = try b.recv(&h);
    try testing.expectEqual(@as(u32, 7), rb.request_id);
    try testing.expectEqual(ErrorCode.not_found, (try rb.errorInfo()).code);

    var out: [2]Response = undefined;
    try recvAll(&a, &h, 1, &out);
    try testing.expectEqual(Tag.ok, out[0].tag);
    try testing.expectEqual(Tag.identity_result, out[1].tag);
}

// The writer counts an op until its worker pops the completion, and a
// worker pops only on a later wake, so three writes parsed in one batch
// against a capacity of two make the third one busy.
test "a full writer queue answers busy" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2, .writer = .{ .batch_max = 1, .queue_capacity = 2 } });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    var ids: [3][8]u8 = undefined;
    for (0..3) |i| {
        const p = try encodeIdentity(try std.fmt.bufPrint(&ids[i], "svc:q{d}", .{i}), "Q", null);
        defer testing.allocator.free(p);
        try c.enqueue(@intCast(10 + i), .create_identity, p);
    }
    _ = try c.pump();

    var out: [3]Response = undefined;
    try recvAll(&c, &h, 10, &out);
    try testing.expectEqual(Tag.ok, out[0].tag);
    try testing.expectEqual(Tag.ok, out[1].tag);
    const busy = try out[2].errorInfo();
    try testing.expectEqual(ErrorCode.busy, busy.code);
    try testing.expectEqualStrings("WriterQueueFull", busy.msg);
}

// delete_edges_max = 2: two edges go with the identity in one batch; three
// answer has_edges and change nothing.
test "delete removes up to delete_edges_max edges and refuses above with has_edges" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2, .writer = .{ .delete_edges_max = 2 } });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    try createIdentity(&c, &h, 1, "svc:erin", "Erin");
    try createIdentity(&c, &h, 2, "svc:frank", "Frank");
    const edges = [_][3][]const u8{
        .{ "svc:erin", "member_of", "g1" },  .{ "boss", "manages", "svc:erin" },
        .{ "svc:frank", "member_of", "g1" }, .{ "svc:frank", "member_of", "g2" },
        .{ "svc:frank", "member_of", "g3" },
    };
    for (edges, 0..) |e, i| {
        const p = try encodeEdgeRequest(e[0], e[1], e[2], "");
        defer testing.allocator.free(p);
        try c.send(@intCast(10 + i), .add_edge, p);
        try testing.expectEqual(Tag.ok, (try c.recv(&h)).tag);
    }

    const erin = try encodeStrings(&.{"svc:erin"});
    defer testing.allocator.free(erin);
    try c.send(20, .delete_identity, erin);
    try testing.expectEqual(Tag.ok, (try c.recv(&h)).tag);
    for ([_][]const u8{ "edges", "edges_rev" }) |ns| {
        var it = try h.db.iterator(ns, "svc:erin\x00");
        defer it.deinit();
        try testing.expect((try it.next()) == null);
    }
    var manages = try h.db.iterator("edges", "boss\x00");
    defer manages.deinit();
    try testing.expect((try manages.next()) == null);

    const frank = try encodeStrings(&.{"svc:frank"});
    defer testing.allocator.free(frank);
    try c.send(21, .delete_identity, frank);
    const refused = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.has_edges, refused.code);
    try c.send(22, .get_identity, frank);
    try testing.expectEqual(Tag.identity_result, (try c.recv(&h)).tag);
    const has = try encodeEdgeRequest("svc:frank", "member_of", "g3", null);
    defer testing.allocator.free(has);
    try c.send(23, .has_edge, has);
    try testing.expectEqualSlices(u8, &[_]u8{1}, (try c.recv(&h)).payload());
}

// A commit failure inside the writer reaches the client as internal with
// the backend's error name, and the worker logs and counts it.
test "a writer failure surfaces as internal and is logged" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    h.db.fail_commit.store(1, .monotonic);

    const p = try encodeIdentity("svc:gina", "Gina", null);
    defer testing.allocator.free(p);
    try c.send(5, .create_identity, p);
    const info = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.internal, info.code);
    try testing.expectEqualStrings("CommitFailed", info.msg);
    try testing.expectEqual(@as(u64, 1), h.worker(0).stats.internal_replies);

    try c.send(6, .create_identity, p);
    try testing.expectEqual(Tag.ok, (try c.recv(&h)).tag);
}

// MapFull makes the writer raise the barrier; the worker acknowledges at
// the end of its next batch, the map grows and the write succeeds.
test "map growth through the quiesce barrier completes the write" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    h.db.fail_map_full.store(1, .monotonic);

    try createIdentity(&c, &h, 1, "svc:hank", "Hank");
    try testing.expectEqual(@as(u32, 1), h.db.map_grows.load(.monotonic));
}

// Shutdown requested while writes are queued: every write is applied and
// answered before the daemon finishes.
test "shutdown drains queued writes" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    var ids: [5][8]u8 = undefined;
    for (0..5) |i| {
        const p = try encodeIdentity(try std.fmt.bufPrint(&ids[i], "svc:d{d}", .{i}), "D", null);
        defer testing.allocator.free(p);
        try c.enqueue(@intCast(i), .create_identity, p);
    }
    _ = try c.pump();
    while (h.worker(0).slots[0].writes == 0) try h.stepWorker(0);
    h.daemon.requestShutdown();
    try h.runShutdown();

    var out: [5]Response = undefined;
    for (&out) |*r| {
        const got = (try c.tryRecv()).?;
        r.* = got;
    }
    for (out) |r| try testing.expectEqual(Tag.ok, r.tag);
    for (ids[0..5], 0..) |*buf, i| {
        const id = try std.fmt.bufPrint(buf, "svc:d{d}", .{i});
        const doc = (try h.db.get(testing.allocator, "identities", id)).?;
        testing.allocator.free(doc);
    }
}

// A traversal that would visit more than MAX_VISITED nodes answers
// invalid_request "TraversalLimit" instead of a silent false.
test "a traversal over the node limit answers TraversalLimit" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    // MAX_VISITED neighbors plus the start node: one node too many.
    const fanout = edge_store_mod.MAX_VISITED;
    const chunk = 32;
    comptime assert(fanout % chunk == 0);
    for (0..fanout / chunk) |k| {
        for (0..chunk) |j| {
            var buf: [16]u8 = undefined;
            const name = try std.fmt.bufPrint(&buf, "n{d}", .{k * chunk + j});
            const p = try encodeEdgeRequest("hub", "link", name, "");
            defer testing.allocator.free(p);
            try c.enqueue(@intCast(j), .add_edge, p);
        }
        _ = try c.pump();
        try testing.expectEqual(@as(usize, 0), c.out.items.len);
        for (0..chunk) |_| try testing.expectEqual(Tag.ok, (try c.recv(&h)).tag);
    }

    const q = try encodePathQuery("hub", "absent", "link", 2);
    defer testing.allocator.free(q);
    try c.send(1000, .has_path, q);
    const info = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.invalid_request, info.code);
    try testing.expectEqualStrings("TraversalLimit", info.msg);
}

test "reachable rejects an edge type over the edge type limit" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    var edge_type: [65]u8 = undefined;
    @memset(&edge_type, 'e');
    const q = try encodePathQuery("svc:start", null, &edge_type, 1);
    defer testing.allocator.free(q);
    try c.send(1, .reachable, q);
    const info = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.invalid_request, info.code);
    try testing.expectEqualStrings("TooLong", info.msg);
}

// ============================================================================
// Thread-per-core tests
// ============================================================================

// Six connections over three workers land two on each (fewest connections
// first), and each worker answers its own connections' requests.
test "connections spread across workers" {
    var h: Harness = undefined;
    try h.init(.{ .workers = 3, .max_connections = 6 });
    defer h.deinit();

    var clients: [6]TestClient = undefined;
    var opened: usize = 0;
    defer for (clients[0..opened]) |*c| c.close();
    for (&clients) |*c| {
        c.* = try h.connect();
        opened += 1;
    }
    const expected = [_]u16{ 0, 1, 2, 0, 1, 2 };
    for (clients, expected) |c, w| try testing.expectEqual(w, c.worker.?);
    for (0..3) |i| {
        try testing.expectEqual(@as(usize, 2), h.worker(i).activeCount());
        try testing.expectEqual(@as(u32, 2), h.worker(i).connections.load(.monotonic));
    }

    const p = try encodeStrings(&.{"nobody"});
    defer testing.allocator.free(p);
    for (&clients, 0..) |*c, i| {
        try c.send(@intCast(i), .get_identity, p);
        const r = try c.recv(&h);
        try testing.expectEqual(@as(u32, @intCast(i)), r.request_id);
        try testing.expectEqual(ErrorCode.not_found, (try r.errorInfo()).code);
    }
    for (0..3) |i| try testing.expectEqual(@as(u64, 2), h.worker(i).stats.requests);

    // A closed connection makes its worker the least loaded again.
    clients[4].close();
    while (h.worker(1).activeCount() != 1) try h.stepWorker(1);
    var again = try h.connect();
    defer again.close();
    try testing.expectEqual(@as(u16, 1), again.worker.?);
}

// A crypto job submitted for slot 0 of worker 0 completes after that
// connection was closed and slot 0 was reused on worker 0, while slot 0 of
// worker 1 is also in use: the completion reaches worker 0 (its ring and
// pending map) and is dropped there; worker 1 never sees it. A job of
// worker 1 is answered on worker 1.
test "a crypto completion reaches its worker after slot reuse on another worker" {
    var h: Harness = undefined;
    try h.init(.{ .workers = 2, .max_connections = 2 });
    defer h.deinit();
    const w0 = h.worker(0);
    const w1 = h.worker(1);

    var a = try h.connect();
    defer a.close();
    var other = try h.connect();
    defer other.close();
    try testing.expectEqual(@as(u16, 0), a.worker.?);
    try testing.expectEqual(@as(u16, 1), other.worker.?);
    const old_generation = w0.slots[0].generation;

    // A slow job, then a framing error in the same write: worker 0 submits
    // the job and closes the connection in one batch.
    const slow = try encodeTestDeferred("pencil", 200000);
    defer testing.allocator.free(slow);
    try a.enqueueRaw(1, TEST_DEFERRED_TAG, slow);
    try a.out.appendSlice(testing.allocator, &[_]u8{ 1, 0, 0, 0, 0 });
    _ = try a.pump();
    while (w0.activeCount() != 0) try h.stepWorker(0);
    try testing.expectEqual(@as(usize, 1), w0.pending.count());

    var b = try h.connect();
    defer b.close();
    try testing.expectEqual(@as(u16, 0), b.worker.?);
    try testing.expectEqual(old_generation + 1, w0.slots[0].generation);
    try testing.expect(w1.slots[0].open);

    while (w0.pending.count() != 0) try h.stepWorker(0);
    try testing.expectEqual(@as(u64, 1), w0.stats.completions_dropped);
    try testing.expectEqual(@as(u32, 0), w0.slots[0].deferred);
    try testing.expectEqual(@as(usize, 0), w1.pending.count());
    var no_completion: crypto_pool.Completion = undefined;
    try testing.expect(!h.daemon.pool.popCompletion(w1.pool_loop, &no_completion));
    try testing.expect((try b.tryRecv()) == null);
    try testing.expect((try other.tryRecv()) == null);

    const fast = try encodeTestDeferred("pen", 1);
    defer testing.allocator.free(fast);
    try other.enqueueRaw(2, TEST_DEFERRED_TAG, fast);
    _ = try other.pump();
    const r = try other.recv(&h);
    try testing.expectEqual(@as(u32, 2), r.request_id);
    try testing.expectEqual(Tag.ok, r.tag);
    try testing.expectEqual(@as(u64, 0), w1.stats.completions_dropped);
}

// One client per worker pipelines four writes, a slow crypto job and two
// more writes. The job waits for the first four writes (read-your-writes
// applies to it), so it is dispatched, together with the last two writes,
// in the batch that queues the fourth write's reply: once a client holds
// four replies its job and two writes are in flight. Shutdown is requested
// then. Every client gets all seven replies, every write is in the
// database, and serve returns.
test "shutdown with three workers drains in-flight writes and crypto jobs" {
    var h: Harness = undefined;
    try h.init(.{ .workers = 3, .max_connections = 4 });
    defer h.deinit();

    var serve_error: ?anyerror = null;
    const thread = try std.Thread.spawn(.{}, serveThread, .{ &h.daemon, &serve_error });
    var joined = false;
    defer if (!joined) {
        h.daemon.requestShutdown();
        h.daemon.requestShutdown();
        thread.join();
    };

    const writes = 6;
    var clients: [3]TestClient = undefined;
    var opened: usize = 0;
    defer for (clients[0..opened]) |*c| c.close();
    var names: [3][writes][8]u8 = undefined;
    var ids: [3][writes][]const u8 = undefined;
    const job = try encodeTestDeferred("pencil", 100000);
    defer testing.allocator.free(job);
    for (&clients, 0..) |*c, i| {
        c.* = try TestClient.connect(h.path);
        opened += 1;
        try c.setBlocking();
        for (0..writes) |j| {
            const id = try std.fmt.bufPrint(&names[i][j], "svc:s{d}-{d}", .{ i, j });
            ids[i][j] = id;
            const p = try encodeIdentity(id, "S", null);
            defer testing.allocator.free(p);
            // Request id 4 is the crypto job, between write 3 and write 4.
            if (j == 4) try c.enqueueRaw(4, TEST_DEFERRED_TAG, job);
            try c.enqueue(@intCast(if (j < 4) j else j + 1), .create_identity, p);
        }
        _ = try c.pump();
        try testing.expectEqual(@as(usize, 0), c.out.items.len);
    }
    var seen: [3]u8 = @splat(0);
    for (&clients, &seen) |*c, *s| {
        while (@popCount(s.* & 0b1111) < 4) {
            const r = try c.recvBlocking();
            try testing.expectEqual(Tag.ok, r.tag);
            s.* |= @as(u8, 1) << @intCast(r.request_id);
        }
    }
    h.daemon.requestShutdown();
    thread.join();
    joined = true;
    try testing.expect(serve_error == null);

    for (&clients, &seen, 0..) |*c, *s, i| {
        while (true) {
            const r = c.recvBlocking() catch |err| switch (err) {
                error.EndOfStream => break,
                else => return err,
            };
            try testing.expectEqual(Tag.ok, r.tag);
            s.* |= @as(u8, 1) << @intCast(r.request_id);
        }
        try testing.expectEqual(@as(u8, 0b111_1111), s.*);
        for (0..writes) |j| {
            const doc = (try h.db.get(testing.allocator, "identities", ids[i][j])).?;
            testing.allocator.free(doc);
        }
        try testing.expectEqual(@as(usize, 0), h.worker(i).activeCount());
        try testing.expect(h.worker(i).finished.load(.acquire));
    }
}

// Connections on two workers each wait for a reply that never comes. The
// first shutdown request drains (they stay open); the second closes them
// on both workers and the daemon finishes.
test "a second shutdown request closes connections on every worker" {
    var h: Harness = undefined;
    try h.init(.{ .workers = 2, .max_connections = 2 });
    defer h.deinit();

    var a = try h.connect();
    defer a.close();
    var b = try h.connect();
    defer b.close();
    try testing.expectEqual(@as(u16, 1), b.worker.?);
    h.worker(0).trackDeferred(0, 1, 12345);
    h.worker(1).trackDeferred(0, 1, 12346);

    h.daemon.requestShutdown();
    try h.stepDaemon();
    try testing.expect(h.daemon.draining);
    for (0..2) |i| {
        try testing.expect(try h.worker(i).step());
        try testing.expectEqual(@as(usize, 1), h.worker(i).activeCount());
    }

    h.daemon.requestShutdown();
    try testing.expect(try h.daemon.step());
    try testing.expect(h.daemon.aborting);
    for (0..2) |i| {
        try testing.expect(!try h.worker(i).step());
        try testing.expectEqual(@as(usize, 0), h.worker(i).activeCount());
    }
    while (try h.daemon.step()) {}
    try a.expectEof();
    try b.expectEof();
}

// The soft descriptor limit is lowered so the next accept fails with
// EMFILE: the daemon pauses the listener instead of spinning. Closing a
// served connection on the worker resumes it and the waiting connection is
// accepted and served.
test "the listener pauses on descriptor exhaustion and resumes after a close" {
    var h: Harness = undefined;
    try h.init(.{ .workers = 2, .max_connections = 4 });
    defer h.deinit();

    var first = try h.connect();
    defer first.close();
    var waiting = try TestClient.connect(h.path);
    defer waiting.close();

    // Fill every free descriptor below a lowered soft limit.
    const old = try posix.getrlimit(.NOFILE);
    var restored = false;
    defer if (!restored) {
        posix.setrlimit(.NOFILE, old) catch |err| {
            std.debug.panic("restore RLIMIT_NOFILE: {s}", .{@errorName(err)});
        };
    };
    const base = try posix.openZ("/dev/null", .{}, 0);
    defer posix.close(base);
    try posix.setrlimit(.NOFILE, .{ .cur = @intCast(base + 4), .max = old.max });
    var fillers: [8]posix.fd_t = undefined;
    var filled: usize = 0;
    defer for (fillers[0..filled]) |fd| posix.close(fd);
    while (filled < fillers.len) {
        fillers[filled] = posix.dup(base) catch |err| switch (err) {
            error.ProcessFdQuotaExceeded => break,
            else => return err,
        };
        filled += 1;
    }
    try testing.expect(filled < fillers.len);

    try h.stepDaemon();
    try testing.expect(h.daemon.listener_paused.load(.seq_cst));
    try testing.expectEqual(@as(u64, 1), h.daemon.stats.pauses);
    try testing.expectEqual(@as(u64, 1), h.daemon.stats.accepted);

    // Free the descriptors and close the first connection on its worker.
    for (fillers[0..filled]) |fd| posix.close(fd);
    filled = 0;
    try posix.setrlimit(.NOFILE, old);
    restored = true;
    first.close();
    while (h.worker(0).activeCount() != 0) try h.stepWorker(0);

    // The worker woke the daemon, which resumes and accepts.
    while (h.daemon.stats.accepted < 2) try h.stepDaemon();
    try testing.expect(!h.daemon.listener_paused.load(.seq_cst));
    waiting.worker = h.daemon.last_worker;
    const wi = waiting.worker.?;
    while (h.worker(wi).activeCount() == 0) try h.stepWorker(wi);
    const p = try encodeStrings(&.{"nobody"});
    defer testing.allocator.free(p);
    try waiting.send(3, .get_identity, p);
    try testing.expectEqual(@as(u32, 3), (try waiting.recv(&h)).request_id);
}

// The writer's capacity is shared: two writes held by worker 0 (their
// completions not popped yet) make a write on worker 1 busy.
test "busy is shared across workers" {
    var h: Harness = undefined;
    try h.init(.{
        .workers = 2,
        .max_connections = 2,
        .writer = .{ .batch_max = 1, .queue_capacity = 2 },
    });
    defer h.deinit();
    var a = try h.connect();
    defer a.close();
    var b = try h.connect();
    defer b.close();
    try testing.expectEqual(@as(u16, 1), b.worker.?);

    var ids: [3][8]u8 = undefined;
    for (0..2) |i| {
        const p = try encodeIdentity(try std.fmt.bufPrint(&ids[i], "svc:b{d}", .{i}), "B", null);
        defer testing.allocator.free(p);
        try a.enqueue(@intCast(i), .create_identity, p);
    }
    _ = try a.pump();
    while (h.worker(0).slots[0].writes < 2) try h.stepWorker(0);

    const p = try encodeIdentity(try std.fmt.bufPrint(&ids[2], "svc:b2", .{}), "B", null);
    defer testing.allocator.free(p);
    try b.send(9, .create_identity, p);
    const busy = try (try b.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.busy, busy.code);

    var out: [2]Response = undefined;
    try recvAll(&a, &h, 0, &out);
    for (out) |r| try testing.expectEqual(Tag.ok, r.tag);
    try b.send(10, .create_identity, p);
    try testing.expectEqual(Tag.ok, (try b.recv(&h)).tag);
}

const LmdbHarness = HarnessOf(LmdbBackend);

// On LMDB, after one warm-up round, every read request kind is
// answered without a single allocation on the worker, and traversals
// reuse the read transaction's cached cursors.
test "read requests allocate nothing on the LMDB read path" {
    var h: LmdbHarness = undefined;
    try h.init(.{ .max_connections = 2 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    const w = h.worker(0);

    const alice = try encodeIdentity("svc:alice", "Alice", "alice@example.com");
    defer testing.allocator.free(alice);
    try c.send(1, .create_identity, alice);
    try testing.expectEqual(Tag.ok, (try c.recv(&h)).tag);
    var group = protocol.FieldEncoder.init(testing.allocator);
    defer group.deinit();
    try group.writeStr("");
    try group.writeStr("Admins");
    try group.writeOptionalStr(null);
    try group.writeU8(0);
    try group.writeU64(1);
    try group.writeU64(1);
    try c.send(2, .create_group, group.buf.items);
    const gr = try c.recv(&h);
    try testing.expectEqual(Tag.ok, gr.tag);
    const gid_str = try testing.allocator.dupe(u8, try idOf(&gr));
    defer testing.allocator.free(gid_str);
    const edge = try encodeEdgeRequest("svc:alice", "member_of", gid_str, "d");
    defer testing.allocator.free(edge);
    try c.send(3, .add_edge, edge);
    try testing.expectEqual(Tag.ok, (try c.recv(&h)).tag);
    const alice_password = try encodePasswordRequest("svc:alice", "pw");
    defer testing.allocator.free(alice_password);
    try c.send(5, .set_password, alice_password);
    try testing.expectEqual(Tag.ok, (try c.recv(&h)).tag);

    const huser = try encodeIdentityT("", "Hana", null, 0, "Hana");
    defer testing.allocator.free(huser);
    try c.send(4, .create_identity, huser);
    const hr = try c.recv(&h);
    try testing.expectEqual(Tag.ok, hr.tag);
    const hid_str = try testing.allocator.dupe(u8, try idOf(&hr));
    defer testing.allocator.free(hid_str);
    const hid = try encodeStrings(&.{hid_str});
    defer testing.allocator.free(hid);
    const hname = try encodeStrings(&.{"HANA"});
    defer testing.allocator.free(hname);
    const id = try encodeStrings(&.{"svc:alice"});
    defer testing.allocator.free(id);
    const email = try encodeStrings(&.{"alice@example.com"});
    defer testing.allocator.free(email);
    const gid = try encodeStrings(&.{gid_str});
    defer testing.allocator.free(gid);
    const gname = try encodeStrings(&.{"Admins"});
    defer testing.allocator.free(gname);
    const has = try encodeEdgeRequest("svc:alice", "member_of", gid_str, null);
    defer testing.allocator.free(has);
    const path = try encodePathQuery("svc:alice", gid_str, "member_of", 4);
    defer testing.allocator.free(path);
    const reach = try encodePathQuery("svc:alice", null, "member_of", 4);
    defer testing.allocator.free(reach);
    const reads = [_]struct { tag: Tag, payload: []const u8, reply: Tag }{
        .{ .tag = .get_identity, .payload = id, .reply = .identity_result },
        .{ .tag = .lookup_by_email, .payload = email, .reply = .id_list_result },
        .{ .tag = .get_group, .payload = gid, .reply = .group_result },
        .{ .tag = .lookup_by_name, .payload = gname, .reply = .id_list_result },
        .{ .tag = .has_edge, .payload = has, .reply = .bool_result },
        .{ .tag = .get_edge, .payload = has, .reply = .edge_data_result },
        .{ .tag = .has_path, .payload = path, .reply = .bool_result },
        .{ .tag = .reachable, .payload = reach, .reply = .id_list_result },
        .{ .tag = .get_identity, .payload = hid, .reply = .identity_result },
        .{ .tag = .lookup_by_handle, .payload = hname, .reply = .id_list_result },
        .{ .tag = .get_scram_credential, .payload = id, .reply = .scram_credential_result },
    };
    for (0..2) |round| {
        const reads_before = w.stats.reads;
        const allocations_before = w.stats.read_allocations;
        for (reads, 0..) |q, i| {
            try c.send(@intCast(100 + i), q.tag, q.payload);
            const r = try c.recv(&h);
            try testing.expectEqual(q.reply, r.tag);
            if (q.payload.ptr == hid.ptr) {
                try testing.expect(std.mem.endsWith(u8, r.payload(), "\x01\x04\x00hana"));
            }
            if (q.payload.ptr == hname.ptr) {
                try testing.expectEqualStrings(hid_str, try firstListId(&r));
            }
        }
        try testing.expectEqual(reads_before + reads.len, w.stats.reads);
        if (round == 1) try testing.expectEqual(allocations_before, w.stats.read_allocations);
    }
    // One cursor per scanned namespace, opened once.
    try testing.expectEqual(@as(u64, 1), w.read_txn.?.cursor_opens);
}

// A read that meets a map resize in progress backs off with Resizing,
// which PROTOCOL answers as the retryable busy, never internal; the
// next request after the resize reads normally.
test "a read refused during a map resize answers busy" {
    var h: LmdbHarness = undefined;
    try h.init(.{});
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    const alice = try encodeIdentity("svc:alice", "Alice", null);
    defer testing.allocator.free(alice);
    try c.send(1, .create_identity, alice);
    try testing.expectEqual(Tag.ok, (try c.recv(&h)).tag);
    const id = try encodeStrings(&.{"svc:alice"});
    defer testing.allocator.free(id);

    // enterReader consults the flag; no growMap is needed to refuse.
    h.db.resizing.store(true, .seq_cst);
    try c.send(2, .get_identity, id);
    const refused = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.busy, refused.code);
    try testing.expectEqualStrings("Resizing", refused.msg);

    h.db.resizing.store(false, .release);
    try c.send(3, .get_identity, id);
    try testing.expectEqual(Tag.identity_result, (try c.recv(&h)).tag);
}

/// A blocking client running `has_path` over a fixed chain in a loop.
const PathReader = struct {
    path: []const u8,
    iterations: u32,
    wrong: u32 = 0,
    failed: ?anyerror = null,

    fn run(self: *PathReader) void {
        self.loop() catch |err| {
            self.failed = err;
        };
    }

    fn loop(self: *PathReader) !void {
        var client = try client_mod.Client.connect(testing.allocator, self.path);
        defer client.close();
        for (0..self.iterations) |_| {
            if (!try client.hasPath("c0", "c9", "link", 16)) self.wrong += 1;
        }
    }
};

// Four workers serve has_path over a nine-edge
// chain (one batch read transaction each) while a fifth connection churns
// edges of another type on the same key prefixes through the writer. Every
// traversal on every worker sees the whole chain.
test "traversals on every worker are correct while the writer commits" {
    var h: LmdbHarness = undefined;
    try h.init(.{ .workers = 4, .max_connections = 5 });
    defer h.deinit();

    var serve_error: ?anyerror = null;
    const thread = try std.Thread.spawn(.{}, serveThread, .{ &h.daemon, &serve_error });
    var joined = false;
    defer if (!joined) {
        h.daemon.requestShutdown();
        h.daemon.requestShutdown();
        thread.join();
    };

    var writer = try client_mod.Client.connect(testing.allocator, h.path);
    defer writer.close();
    var names: [10][4]u8 = undefined;
    for (0..9) |i| {
        const from = try std.fmt.bufPrint(&names[i], "c{d}", .{i});
        const to = try std.fmt.bufPrint(&names[i + 1], "c{d}", .{i + 1});
        try writer.addEdge(from, "link", to, "");
    }

    var readers: [4]PathReader = @splat(.{ .path = h.path, .iterations = 1500 });
    var threads: [4]std.Thread = undefined;
    var spawned: usize = 0;
    defer for (threads[0..spawned]) |t| t.join();
    for (&threads, &readers) |*t, *r| {
        t.* = try std.Thread.spawn(.{}, PathReader.run, .{r});
        spawned += 1;
    }
    for (0..30) |round| {
        for (0..32) |i| {
            var from_buf: [8]u8 = undefined;
            var to_buf: [16]u8 = undefined;
            const from = try std.fmt.bufPrint(&from_buf, "c{d}", .{i % 10});
            const to = try std.fmt.bufPrint(&to_buf, "z{d}-{d}", .{ round - round % 2, i });
            if (round % 2 == 0) {
                try writer.addEdge(from, "linkz", to, "x" ** 64);
            } else {
                try writer.removeEdge(from, "linkz", to);
            }
        }
    }
    for (threads[0..spawned]) |t| t.join();
    spawned = 0;
    h.daemon.requestShutdown();
    thread.join();
    joined = true;
    try testing.expect(serve_error == null);
    for (readers) |r| {
        try testing.expect(r.failed == null);
        try testing.expectEqual(@as(u32, 0), r.wrong);
    }
    for (0..4) |i| try testing.expect(h.worker(i).stats.reads > 0);
}

/// Deferred replies an empty connection takes before backpressure pauses
/// it: the write buffer must keep one maximal frame free.
const deferred_pause_point = (connection.WRITE_BUF_LEN - protocol.MAX_WIRE_LEN) /
    connection.DEFERRED_REPLY_MAX + 1;

/// Step worker `i` once; the batch must end with no read transaction
/// active.
fn stepCleanly(h: anytype, i: usize) !void {
    try h.stepWorker(i);
    if (h.worker(i).read_txn) |txn| try testing.expect(!txn.active);
}

// A connection pipelines more deferred jobs than its write buffer can
// reserve, then a read. Backpressure pauses it; the batch-end flush resumes
// it when completions free space, and the read is dispatched there. Every
// worker step must end with the read transaction reset.
test "no read transaction stays active after a batch" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    const jobs = 100;
    comptime assert(jobs > deferred_pause_point);
    const job = try encodeTestDeferred("pen", 1);
    defer testing.allocator.free(job);
    for (0..jobs) |i| try c.enqueueRaw(@intCast(i), TEST_DEFERRED_TAG, job);
    const id = try encodeStrings(&.{"nobody"});
    defer testing.allocator.free(id);
    try c.enqueue(jobs, .get_identity, id);

    var replies: usize = 0;
    var paused_seen = false;
    while (replies < jobs + 1) {
        _ = try c.pump();
        if (try c.tryRecv()) |r| {
            if (r.request_id == jobs) try testing.expectEqual(Tag.err, r.tag);
            replies += 1;
            continue;
        }
        try stepCleanly(&h, 0);
        if (h.worker(0).slots[0].paused) paused_seen = true;
    }
    try testing.expect(paused_seen);
    try testing.expectEqual(@as(u64, 1), h.worker(0).stats.reads);
}

// The read dispatched by the batch-end flush must not leave its snapshot
// behind. Worker 0 resumes a paused connection whose only remaining
// request is a read, in a batch where one wake delivered every completion,
// so no later wake resets the transaction. A write acknowledged on worker
// 1 afterwards must be visible to the next read on worker 0.
test "a write acknowledged on another worker is visible to a later read" {
    var h: LmdbHarness = undefined;
    try h.init(.{ .workers = 2, .max_connections = 2 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    var d = try h.connect();
    defer d.close();
    try testing.expectEqual(@as(u16, 0), c.worker.?);
    try testing.expectEqual(@as(u16, 1), d.worker.?);
    const w = h.worker(0);

    const job = try encodeTestDeferred("pen", 1);
    defer testing.allocator.free(job);
    for (0..deferred_pause_point) |i| try c.enqueueRaw(@intCast(i), TEST_DEFERRED_TAG, job);
    const late = try encodeStrings(&.{"svc:late"});
    defer testing.allocator.free(late);
    try c.enqueue(deferred_pause_point, .get_identity, late);
    _ = try c.pump();
    try testing.expectEqual(@as(usize, 0), c.out.items.len);
    while (!w.slots[0].paused) try h.stepWorker(0);
    try testing.expectEqual(@as(u32, deferred_pause_point), w.slots[0].deferred);

    // Completion wakes drive the worker until every deferred reply is
    // delivered and the paused read has been dispatched.
    const reads = w.stats.reads;
    const step_limit = 2 * deferred_pause_point + 16;
    var steps: usize = 0;
    while ((w.slots[0].deferred != 0 or w.stats.reads == reads) and steps < step_limit) {
        try h.stepWorker(0);
        steps += 1;
    }
    try testing.expect(steps < step_limit);
    try testing.expectEqual(@as(u32, 0), w.slots[0].deferred);
    for (0..deferred_pause_point + 1) |_| {
        const r = try c.recv(&h);
        if (r.request_id == deferred_pause_point) {
            try testing.expectEqual(ErrorCode.not_found, (try r.errorInfo()).code);
        }
    }

    try createIdentity(&d, &h, 1, "svc:late", "Late");
    try c.send(deferred_pause_point + 1, .get_identity, late);
    const r = try c.recv(&h);
    try testing.expectEqual(@as(u32, deferred_pause_point + 1), r.request_id);
    try testing.expectEqual(Tag.identity_result, r.tag);
}

// Worker 0 fails as `run` does on an event port error, before the daemon
// handles any event. Its connection is closed, it refuses handoffs and the
// daemon assigns a new connection to worker 1 although worker 0 now has
// the fewest connections. The daemon's next wake begins the shutdown, and
// the shutdown completes with the failure reported.
test "a failed worker shuts the daemon down and gets no new connections" {
    var h: Harness = undefined;
    try h.init(.{ .workers = 2, .max_connections = 4 });
    defer h.deinit();
    var a = try h.connect();
    defer a.close();
    var b = try h.connect();
    defer b.close();
    try testing.expectEqual(@as(u16, 0), a.worker.?);
    try testing.expectEqual(@as(u16, 1), b.worker.?);

    h.worker(0).fail(error.WaitFailed);
    try testing.expect(h.worker(0).failed.load(.acquire));
    try testing.expect(h.worker(0).finished.load(.acquire));
    try testing.expect(!h.worker(0).isAccepting());
    try testing.expectEqual(@as(u32, 0), h.worker(0).connections.load(.monotonic));
    try a.expectEof();

    // Accept by hand so the daemon's pending wake is not handled yet.
    var late = try TestClient.connect(h.path);
    defer late.close();
    const flags = posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC;
    const fd = try posix.accept(h.daemon.listener.?.handle(), null, null, flags);
    var peer_uid: u64 = 0;
    const client = switch (h.daemon.resolvePeer(fd)) {
        .client => |m| blk: {
            peer_uid = m.uid;
            break :blk m.index;
        },
        .unknown_uid, .peer_id_failed => return error.TestUnexpectedResult,
    };
    h.daemon.assign(fd, client, peer_uid, null);
    try testing.expectEqual(@as(u16, 1), h.daemon.last_worker);
    try testing.expectEqual(@as(u32, 2), h.worker(1).connections.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), h.worker(0).connections.load(.monotonic));
    try testing.expect(!h.worker(0).push(fd, client, peer_uid));

    while (!h.daemon.draining) try h.stepDaemon();
    try testing.expect(h.daemon.anyWorkerFailed());
    try h.runShutdown();
    try b.expectEof();
    try late.expectEof();
}

fn encodeSetHandle(id: []const u8, handle: ?[]const u8, updated_at: u64) ![]u8 {
    var enc = protocol.FieldEncoder.init(testing.allocator);
    defer enc.deinit();
    try enc.writeStr(id);
    try enc.writeOptionalStr(handle);
    try enc.writeU64(updated_at);
    return enc.toOwnedSlice();
}

/// The ok payload of a create: the assigned id as `str`, checked against
/// the generated-id shape `prefix:` + 26 lowercase base32 characters.
fn expectAssigned(r: *const Response, prefix: []const u8) ![]const u8 {
    try testing.expectEqual(Tag.ok, r.tag);
    const id = try idOf(r);
    try testing.expect(id.len == prefix.len + 26);
    try testing.expect(std.mem.startsWith(u8, id, prefix));
    for (id[prefix.len..]) |ch| {
        try testing.expect((ch >= 'a' and ch <= 'z') or (ch >= '2' and ch <= '7'));
    }
    return id;
}

test "a user create gets a generated id and its handle resolves" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    const p = try encodeIdentityT("", "Alice", null, 0, "Alice");
    defer testing.allocator.free(p);
    try c.send(1, .create_identity, p);
    const r1 = try c.recv(&h);
    const id = try expectAssigned(&r1, "user:");

    const gp = try encodeStrings(&.{id});
    defer testing.allocator.free(gp);
    try c.send(2, .get_identity, gp);
    const r2 = try c.recv(&h);
    try testing.expectEqual(Tag.identity_result, r2.tag);
    try testing.expectEqualStrings(id, try idOf(&r2));

    const lp = try encodeStrings(&.{"ALICE"});
    defer testing.allocator.free(lp);
    try c.send(3, .lookup_by_handle, lp);
    const r3 = try c.recv(&h);
    try testing.expectEqual(Tag.id_list_result, r3.tag);
    try testing.expectEqualStrings(id, try firstListId(&r3));
}

test "person types refuse caller-chosen ids" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    const named = try encodeIdentityT("user:mallory", "Mallory", null, 0, null);
    defer testing.allocator.free(named);
    try c.send(1, .create_identity, named);
    const info = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.invalid_request, info.code);
    try testing.expectEqualStrings("IdNotAssignable", info.msg);

    const bare = try encodeIdentityT("user:", "Carol", null, 0, null);
    defer testing.allocator.free(bare);
    try c.send(2, .create_identity, bare);
    const r2 = try c.recv(&h);
    _ = try expectAssigned(&r2, "user:");

    const bot = try encodeIdentityT("bot:", "Bot", null, 2, "watcher");
    defer testing.allocator.free(bot);
    try c.send(3, .create_identity, bot);
    const r3 = try c.recv(&h);
    _ = try expectAssigned(&r3, "bot:");
}

test "service accounts keep caller-chosen ids and reject handles" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    const p = try encodeIdentityT("svc:mail", "Mailer", null, 1, null);
    defer testing.allocator.free(p);
    try c.send(1, .create_identity, p);
    const r1 = try c.recv(&h);
    try testing.expectEqualStrings("svc:mail", try idOf(&r1));

    const handled = try encodeIdentityT("svc:mx", "Mx", null, 1, "mx");
    defer testing.allocator.free(handled);
    try c.send(2, .create_identity, handled);
    const info = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.invalid_request, info.code);
}

// A caller-chosen id carries its type's own prefix: a service account can
// never take an id in a generated namespace (user:, bot:, group:) or one
// outside the registry.
test "a caller-chosen id must carry the type's own prefix" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    const cases = [_][]const u8{ "user:mallory", "bot:x", "group:x", "org:x", "alice", "svc:" };
    for (cases, 0..) |bad, i| {
        const p = try encodeIdentityT(bad, "Mallory", null, 1, null);
        defer testing.allocator.free(p);
        try c.send(@intCast(i), .create_identity, p);
        const info = try (try c.recv(&h)).errorInfo();
        try testing.expectEqual(ErrorCode.invalid_request, info.code);
        try testing.expectEqualStrings("IdNotAssignable", info.msg);
    }

    const p = try encodeIdentityT("svc:mail", "Mailer", null, 1, null);
    defer testing.allocator.free(p);
    try c.send(10, .create_identity, p);
    const r = try c.recv(&h);
    try testing.expectEqualStrings("svc:mail", try idOf(&r));
}

// The id of a hard-deleted user is in a generated namespace, so a caller
// cannot take it for a service account even though the store would see it
// as free, so the create is refused.
test "a hard-deleted generated id stays unassignable to caller-chosen types" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    const p = try encodeIdentityT("", "Alice", null, 0, "alice");
    defer testing.allocator.free(p);
    try c.send(1, .create_identity, p);
    const r1 = try c.recv(&h);
    const old = try testing.allocator.dupe(u8, try expectAssigned(&r1, "user:"));
    defer testing.allocator.free(old);
    const dp = try encodeStrings(&.{old});
    defer testing.allocator.free(dp);
    try c.send(2, .delete_identity, dp);
    try testing.expectEqual(Tag.ok, (try c.recv(&h)).tag);

    const again = try encodeIdentityT(old, "Mallory", null, 1, null);
    defer testing.allocator.free(again);
    try c.send(3, .create_identity, again);
    const info = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.invalid_request, info.code);
    try testing.expectEqualStrings("IdNotAssignable", info.msg);

    try c.send(4, .get_identity, dp);
    try testing.expectEqual(ErrorCode.not_found, (try (try c.recv(&h)).errorInfo()).code);
}

// A hard delete followed by a create never yields the old id, and the
// freed handle resolves to the new identity.
test "hard delete then create with the same handle never yields the old id" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    const p = try encodeIdentityT("", "Eve", null, 0, "eve");
    defer testing.allocator.free(p);
    try c.send(1, .create_identity, p);
    const r1 = try c.recv(&h);
    const old = try testing.allocator.dupe(u8, try expectAssigned(&r1, "user:"));
    defer testing.allocator.free(old);
    const dp = try encodeStrings(&.{old});
    defer testing.allocator.free(dp);
    try c.send(2, .delete_identity, dp);
    try testing.expectEqual(Tag.ok, (try c.recv(&h)).tag);
    try c.send(3, .create_identity, p);
    const r3 = try c.recv(&h);
    const new = try expectAssigned(&r3, "user:");
    try testing.expect(!std.mem.eql(u8, old, new));
    const lp = try encodeStrings(&.{"eve"});
    defer testing.allocator.free(lp);
    try c.send(4, .lookup_by_handle, lp);
    const r4 = try c.recv(&h);
    try testing.expectEqualStrings(new, try firstListId(&r4));
    try c.send(5, .get_identity, dp);
    try testing.expectEqual(ErrorCode.not_found, (try (try c.recv(&h)).errorInfo()).code);
}

// set_handle on a service account answers HandleNotAllowed, mapped to
// invalid_request on the wire and classified, not internal.
test "set_handle on a service account answers HandleNotAllowed" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    const p = try encodeIdentityT("svc:mail", "Mailer", null, 1, null);
    defer testing.allocator.free(p);
    try c.send(1, .create_identity, p);
    _ = try c.recv(&h);
    const sp = try encodeSetHandle("svc:mail", "mail", 2);
    defer testing.allocator.free(sp);
    try c.send(2, .set_handle, sp);
    const info = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.invalid_request, info.code);
    try testing.expectEqualStrings("HandleNotAllowed", info.msg);
}

// A record created already deleted holds no handle (HandleNotAllowed at
// create), and set_handle on a tombstone answers not_found.
test "tombstones hold no handle and set_handle on one answers not_found" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    const bad = try encodeIdentityS("", "Tomb", null, 0, 3, "tomb");
    defer testing.allocator.free(bad);
    try c.send(1, .create_identity, bad);
    const info = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.invalid_request, info.code);
    try testing.expectEqualStrings("HandleNotAllowed", info.msg);

    const p = try encodeIdentityS("", "Tomb", null, 0, 3, null);
    defer testing.allocator.free(p);
    try c.send(2, .create_identity, p);
    const r2 = try c.recv(&h);
    const id = try testing.allocator.dupe(u8, try expectAssigned(&r2, "user:"));
    defer testing.allocator.free(id);

    const sp = try encodeSetHandle(id, "tomb", 3);
    defer testing.allocator.free(sp);
    try c.send(3, .set_handle, sp);
    const gone = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.not_found, gone.code);
    try testing.expectEqualStrings("IdentityDeleted", gone.msg);
}

// A record created already deleted holds no email (EmailNotAllowed at
// create, answered invalid_request), so lookup_by_email can never resolve
// to a tombstone; suspended and locked records keep their emails and do
// resolve.
test "tombstones hold no email and lookup_by_email never resolves one" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    const bad = try encodeIdentityS("", "Tomb", "tomb@example.com", 0, 3, null);
    defer testing.allocator.free(bad);
    try c.send(1, .create_identity, bad);
    const info = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.invalid_request, info.code);
    try testing.expectEqualStrings("EmailNotAllowed", info.msg);

    // The refused create left no index entry behind.
    const lp = try encodeStrings(&.{"tomb@example.com"});
    defer testing.allocator.free(lp);
    try c.send(2, .lookup_by_email, lp);
    try testing.expectEqual(ErrorCode.not_found, (try (try c.recv(&h)).errorInfo()).code);

    // A tombstone without an email still creates fine.
    const p = try encodeIdentityS("", "Tomb", null, 0, 3, null);
    defer testing.allocator.free(p);
    try c.send(3, .create_identity, p);
    _ = try c.recv(&h);

    // Suspended and locked users keep their emails and still resolve.
    const statuses = [_]u8{ 1, 2 };
    for (statuses, 0..) |status, i| {
        const email = try std.fmt.allocPrint(testing.allocator, "s{d}@example.com", .{i});
        defer testing.allocator.free(email);
        const up = try encodeIdentityS("", "User", email, 0, status, null);
        defer testing.allocator.free(up);
        const rid = 10 + 2 * i;
        try c.send(@intCast(rid), .create_identity, up);
        const cr = try c.recv(&h);
        const uid = try testing.allocator.dupe(u8, try expectAssigned(&cr, "user:"));
        defer testing.allocator.free(uid);

        const elp = try encodeStrings(&.{email});
        defer testing.allocator.free(elp);
        try c.send(@intCast(rid + 1), .lookup_by_email, elp);
        const lr = try c.recv(&h);
        try testing.expectEqualStrings(uid, try firstListId(&lr));
    }
}

// A tombstone written before the no-email rule still carries its email
// and its index entry; lookup_by_email must never resolve the id.
test "lookup_by_email never resolves a tombstone" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();

    // Write the tombstone directly: no request path accepts one.
    const Store = identity_store_mod.IdentityStore(MemoryBackend);
    var batch = try h.db.writeBatch();
    const tomb = identity_store_mod.Identity{
        .id = "user:t",
        .display_name = "Tomb",
        .email = "tomb@example.com",
        .identity_type = .user,
        .status = .deleted,
        .created_at = 1,
        .updated_at = 1,
        .attributes = &.{},
    };
    try Store.writeUnchecked(&batch, testing.allocator, tomb);
    try batch.commit();

    // Precondition: the legacy index row this test relies on exists.
    var store = Store.init(&h.db);
    const idx = (try store.lookupByEmail(testing.allocator, "tomb@example.com")).?;
    defer testing.allocator.free(idx);
    try testing.expectEqualStrings("user:t", idx);

    var c = try h.connect();
    defer c.close();
    const lp = try encodeStrings(&.{"tomb@example.com"});
    defer testing.allocator.free(lp);
    try c.send(1, .lookup_by_email, lp);
    const info = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.not_found, info.code);
}

// An email index row whose record is missing is index corruption: the
// lookup answers not_found, never the dangling id.
test "lookup_by_email never resolves a dangling index row" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();

    var batch = try h.db.writeBatch();
    try batch.put("identity_idx", "email\x00dangle@example.com", "user:none");
    try batch.commit();

    var c = try h.connect();
    defer c.close();
    const lp = try encodeStrings(&.{"dangle@example.com"});
    defer testing.allocator.free(lp);
    try c.send(1, .lookup_by_email, lp);
    const info = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.not_found, info.code);
}

// The same legacy tombstone no longer blocks create: its email index
// row resolves to no live record, so the address is free and the row
// is replaced by the new identity's.
test "create_identity reuses a legacy tombstone's email" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();

    const Store = identity_store_mod.IdentityStore(MemoryBackend);
    var batch = try h.db.writeBatch();
    const tomb = identity_store_mod.Identity{
        .id = "user:t",
        .display_name = "Tomb",
        .email = "tomb@example.com",
        .identity_type = .user,
        .status = .deleted,
        .created_at = 1,
        .updated_at = 1,
        .attributes = &.{},
    };
    try Store.writeUnchecked(&batch, testing.allocator, tomb);
    try batch.commit();

    var c = try h.connect();
    defer c.close();
    const p = try encodeIdentityT("", "Live", "tomb@example.com", 0, null);
    defer testing.allocator.free(p);
    try c.send(1, .create_identity, p);
    const r = try c.recv(&h);
    const id = try testing.allocator.dupe(u8, try expectAssigned(&r, "user:"));
    defer testing.allocator.free(id);

    const lp = try encodeStrings(&.{"tomb@example.com"});
    defer testing.allocator.free(lp);
    try c.send(2, .lookup_by_email, lp);
    const lr = try c.recv(&h);
    try testing.expectEqualStrings(id, try firstListId(&lr));
}

test "set_handle renames and frees the old handle" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    const p = try encodeIdentityT("", "Alice", null, 0, "alice");
    defer testing.allocator.free(p);
    try c.send(1, .create_identity, p);
    const r1 = try c.recv(&h);
    const id = try testing.allocator.dupe(u8, try expectAssigned(&r1, "user:"));
    defer testing.allocator.free(id);

    const sp = try encodeSetHandle(id, "bob", 2);
    defer testing.allocator.free(sp);
    try c.send(2, .set_handle, sp);
    try testing.expectEqual(Tag.ok, (try c.recv(&h)).tag);

    const lp = try encodeStrings(&.{"alice"});
    defer testing.allocator.free(lp);
    try c.send(3, .lookup_by_handle, lp);
    const info = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.not_found, info.code);

    const lp2 = try encodeStrings(&.{"bob"});
    defer testing.allocator.free(lp2);
    try c.send(4, .lookup_by_handle, lp2);
    const r4 = try c.recv(&h);
    try testing.expectEqualStrings(id, try firstListId(&r4));

    const gp = try encodeStrings(&.{id});
    defer testing.allocator.free(gp);
    try c.send(5, .get_identity, gp);
    const r5 = try c.recv(&h);
    try testing.expectEqual(Tag.identity_result, r5.tag);
    var dec = protocol.FieldDecoder.init(r5.payload());
    _ = try dec.readStr();
    _ = try dec.readStr();
    _ = try dec.readOptionalStr();
    _ = try dec.readU8();
    _ = try dec.readU8();
    _ = try dec.readU64();
    _ = try dec.readU64();
    try testing.expectEqualStrings("bob", (try dec.readOptionalStr()).?);
}

test "set_handle refuses a taken handle and create refuses a duplicate" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    const p1 = try encodeIdentityT("", "Alice", null, 0, "alice");
    defer testing.allocator.free(p1);
    try c.send(1, .create_identity, p1);
    _ = try c.recv(&h);
    const p2 = try encodeIdentityT("", "Carol", null, 0, "Carol");
    defer testing.allocator.free(p2);
    try c.send(2, .create_identity, p2);
    const r2 = try c.recv(&h);
    const carol_id = try testing.allocator.dupe(u8, try expectAssigned(&r2, "user:"));
    defer testing.allocator.free(carol_id);

    const clash = try encodeSetHandle(carol_id, "ALICE", 2);
    defer testing.allocator.free(clash);
    try c.send(3, .set_handle, clash);
    var info = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.already_exists, info.code);

    const dup = try encodeIdentityT("", "Dave", null, 0, "aLiCe");
    defer testing.allocator.free(dup);
    try c.send(4, .create_identity, dup);
    info = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.already_exists, info.code);
}

fn encodeCreateGroup(id: []const u8, name: []const u8) ![]u8 {
    var enc = protocol.FieldEncoder.init(testing.allocator);
    defer enc.deinit();
    try enc.writeStr(id);
    try enc.writeStr(name);
    try enc.writeOptionalStr(null);
    try enc.writeU8(0);
    try enc.writeU64(1);
    try enc.writeU64(1);
    return enc.toOwnedSlice();
}

test "a group create gets a generated id and refuses a chosen one" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    const p = try encodeCreateGroup("", "admins");
    defer testing.allocator.free(p);
    try c.send(1, .create_group, p);
    const r1 = try c.recv(&h);
    const gid = try testing.allocator.dupe(u8, try expectAssigned(&r1, "group:"));
    defer testing.allocator.free(gid);

    const chosen = try encodeCreateGroup("group:admins", "ops");
    defer testing.allocator.free(chosen);
    try c.send(2, .create_group, chosen);
    const info = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.invalid_request, info.code);
    try testing.expectEqualStrings("IdNotAssignable", info.msg);

    const gp = try encodeStrings(&.{gid});
    defer testing.allocator.free(gp);
    try c.send(3, .get_group, gp);
    const r3 = try c.recv(&h);
    try testing.expectEqual(Tag.group_result, r3.tag);
}

test "LMDB keys hold the largest ids and edge type" {
    var h: LmdbHarness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    var id1_buf: [200]u8 = undefined;
    var id2_buf: [200]u8 = undefined;
    @memcpy(id1_buf[0..4], "svc:");
    @memcpy(id2_buf[0..4], "svc:");
    @memset(id1_buf[4..], 'a');
    @memset(id2_buf[4..], 'b');
    var edge_type_buf: [64]u8 = undefined;
    @memset(&edge_type_buf, 'm');
    const id1: []const u8 = &id1_buf;
    const id2: []const u8 = &id2_buf;
    const edge_type: []const u8 = &edge_type_buf;

    const p1 = try encodeIdentity(id1, "Service One", null);
    defer testing.allocator.free(p1);
    try c.send(1, .create_identity, p1);
    const r1 = try c.recv(&h);
    try testing.expectEqual(Tag.ok, r1.tag);
    try testing.expectEqualStrings(id1, try idOf(&r1));

    const p2 = try encodeIdentity(id2, "Service Two", null);
    defer testing.allocator.free(p2);
    try c.send(2, .create_identity, p2);
    const r2 = try c.recv(&h);
    try testing.expectEqual(Tag.ok, r2.tag);
    try testing.expectEqualStrings(id2, try idOf(&r2));

    const add = try encodeEdgeRequest(id1, edge_type, id2, "d");
    defer testing.allocator.free(add);
    try c.send(3, .add_edge, add);
    try testing.expectEqual(Tag.ok, (try c.recv(&h)).tag);

    const query = try encodeEdgeRequest(id1, edge_type, id2, null);
    defer testing.allocator.free(query);
    try c.send(4, .get_edge, query);
    const r4 = try c.recv(&h);
    try testing.expectEqual(Tag.edge_data_result, r4.tag);
    var dec = protocol.FieldDecoder.init(r4.payload());
    try testing.expectEqualStrings("d", try dec.readStr());

    try c.send(5, .remove_edge, query);
    try testing.expectEqual(Tag.ok, (try c.recv(&h)).tag);

    var long_id_buf: [201]u8 = undefined;
    @memcpy(long_id_buf[0..4], "svc:");
    @memset(long_id_buf[4..], 'c');
    const long_identity = try encodeIdentity(&long_id_buf, "Too Long", null);
    defer testing.allocator.free(long_identity);
    try c.send(6, .create_identity, long_identity);
    const info = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.invalid_request, info.code);
    try testing.expectEqualStrings("TooLong", info.msg);
}

// A handle index row naming a deleted record is stale: lookup_by_handle
// answers not_found rather than resolving the tombstone.
test "lookup_by_handle never resolves a stale row" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();

    const Store = identity_store_mod.IdentityStore(MemoryBackend);
    var batch = try h.db.writeBatch();
    const tomb = identity_store_mod.Identity{
        .id = "user:t",
        .display_name = "Tomb",
        .email = null,
        .handle = "stale",
        .identity_type = .user,
        .status = .deleted,
        .created_at = 1,
        .updated_at = 1,
        .attributes = &.{},
    };
    try Store.writeUnchecked(&batch, testing.allocator, tomb);
    try batch.commit();

    var store = Store.init(&h.db);
    const idx = (try store.lookupByHandle(testing.allocator, "stale")).?;
    defer testing.allocator.free(idx);
    try testing.expectEqualStrings("user:t", idx);

    var c = try h.connect();
    defer c.close();
    const lp = try encodeStrings(&.{"stale"});
    defer testing.allocator.free(lp);
    try c.send(1, .lookup_by_handle, lp);
    const info = try (try c.recv(&h)).errorInfo();
    try testing.expectEqual(ErrorCode.not_found, info.code);
}

// ============================================================================
// TLS listener integration tests
// ============================================================================

const TLS13_VERSION: c_int = 0x0304;

const test_tls_clients = [_]tls.ClientIdentity{
    .{ .name = "test", .cert_uri = "identityd:client/test", .index = 0 },
};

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

/// Throwaway PKI generated by the checked-in script into a temporary dir.
const TestPki = struct {
    tmp: testing.TmpDir,
    dir: []const u8,
    alloc: std.mem.Allocator,

    fn init(alloc: std.mem.Allocator) !TestPki {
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
            .Exited => |code| {
                if (code != 0) return error.PkiGenFailed;
            },
            else => return error.PkiGenFailed,
        }
        return .{ .tmp = tmp, .dir = dir, .alloc = alloc };
    }

    fn path(self: *const TestPki, alloc: std.mem.Allocator, name: []const u8) ![]u8 {
        return std.fs.path.join(alloc, &.{ self.dir, name });
    }

    fn deinit(self: *TestPki) void {
        self.alloc.free(self.dir);
        self.tmp.cleanup();
    }
};

fn testTlsConfig(
    alloc: std.mem.Allocator,
    pki: *const TestPki,
    ktls: tls.KtlsPolicy,
    ca_file: []const u8,
) !tls.TlsConfig {
    return testTlsConfigDrain(alloc, pki, ktls, ca_file, 0);
}

fn testTlsConfigDrain(
    alloc: std.mem.Allocator,
    pki: *const TestPki,
    ktls: tls.KtlsPolicy,
    ca_file: []const u8,
    drain_threshold: usize,
) !tls.TlsConfig {
    return testTlsConfigPolicy(alloc, pki, ktls, ca_file, drain_threshold, null);
}

fn testTlsConfigPolicy(
    alloc: std.mem.Allocator,
    pki: *const TestPki,
    ktls: tls.KtlsPolicy,
    ca_file: []const u8,
    drain_threshold: usize,
    ktls_platform: ?bool,
) !tls.TlsConfig {
    const cert = try pki.path(alloc, "server.pem");
    defer alloc.free(cert);
    const key = try pki.path(alloc, "server.key");
    defer alloc.free(key);
    const ca = try pki.path(alloc, ca_file);
    defer alloc.free(ca);
    return tls.TlsConfig.init(alloc, .{
        .cert_file = cert,
        .cert_key = key,
        .ca_bundle = ca,
        .ktls = ktls,
        .clients = &test_tls_clients,
        .drain_threshold = drain_threshold,
        .ktls_platform = ktls_platform,
    });
}

const TlsHarness = struct {
    h: Harness = undefined,
    serve_thread: ?std.Thread = null,
    serve_error: ?anyerror = null,
    deinitialized: bool = false,

    fn start(
        self: *TlsHarness,
        config: *tls.TlsConfig,
        options: struct {
            handshake_threads: u16 = 1,
            handshake_queue: u32 = 2048,
            handshake_timeout_ms: u32 = 5000,
            max_tls_connections: u32 = 8,
            max_connections: u32 = 8,
            workers: u16 = 1,
            fail_handshake_for_test: bool = false,
            with_backup: bool = false,
            backup_clients: []const bool = &.{},
            audit_read_clients: []const bool = &.{},
            audit_expunge_clients: []const bool = &.{},
            config_path: ?[]const u8 = null,
            client_names: []const []const u8 = &.{"test"},
        },
    ) !void {
        self.serve_thread = null;
        self.serve_error = null;
        self.deinitialized = false;
        try self.h.init(.{
            .listen = "127.0.0.1:0",
            .tls_config = config,
            .handshake_threads = options.handshake_threads,
            .handshake_queue = options.handshake_queue,
            .handshake_timeout_ms = options.handshake_timeout_ms,
            .max_tls_connections = options.max_tls_connections,
            .fail_handshake_for_test = options.fail_handshake_for_test,
            .workers = options.workers,
            .max_connections = options.max_connections,
            .with_backup = options.with_backup,
            .backup_clients = options.backup_clients,
            .audit_read_clients = options.audit_read_clients,
            .audit_expunge_clients = options.audit_expunge_clients,
            .config_path = options.config_path,
            .client_names = options.client_names,
        });
        self.serve_thread = try std.Thread.spawn(
            .{},
            serveThread,
            .{ &self.h.daemon, &self.serve_error },
        );
    }

    fn port(self: *TlsHarness) u16 {
        return self.h.daemon.tls_pool.?.port();
    }

    fn stop(self: *TlsHarness) void {
        if (self.serve_thread) |t| {
            self.h.daemon.requestShutdown();
            t.join();
            self.serve_thread = null;
        }
    }

    fn abort(self: *TlsHarness) void {
        if (self.serve_thread) |t| {
            self.h.daemon.requestShutdown();
            self.h.daemon.requestShutdown();
            t.join();
            self.serve_thread = null;
        }
    }

    fn deinit(self: *TlsHarness) void {
        if (self.deinitialized) return;
        self.stop();
        self.h.deinit();
        self.deinitialized = true;
    }
};

fn tlsSocketPair() ![2]posix.fd_t {
    var fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &fds) != 0) {
        return error.SocketpairFailed;
    }
    return .{ fds[0], fds[1] };
}

fn tcpConnectBlocking(port: u16, rcvbuf: ?c_int) !posix.fd_t {
    const addr = try std.net.Address.parseIp4("127.0.0.1", port);
    const fd = try posix.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    errdefer posix.close(fd);
    if (rcvbuf) |size| {
        const bytes = std.mem.asBytes(&size);
        try posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVBUF, bytes);
    }
    try posix.connect(fd, &addr.any, addr.getOsSockLen());
    return fd;
}

const TlsTestConn = struct {
    fd: posix.fd_t,
    client: *tls.TestClient,

    fn close(self: *TlsTestConn) void {
        self.client.destroy();
        posix.close(self.fd);
    }

    fn handshake(self: *TlsTestConn) !void {
        var guard: usize = 0;
        while (guard < 16) : (guard += 1) {
            switch (try self.client.step()) {
                .done => return,
                .want_read, .want_write => continue,
            }
        }
        return error.HandshakeStalled;
    }

    fn writeAll(self: *TlsTestConn, data: []const u8) !void {
        var off: usize = 0;
        var guard: usize = 0;
        while (off < data.len) {
            guard += 1;
            if (guard > 4096) return error.WriteStalled;
            const n = self.client.write(data[off..]) catch |err| switch (err) {
                error.WouldBlock => continue,
                else => return err,
            };
            off += n;
        }
    }

    fn readExact(self: *TlsTestConn, buf: []u8) !void {
        var got: usize = 0;
        var guard: usize = 0;
        while (got < buf.len) {
            guard += 1;
            if (guard > 4096) return error.ReadStalled;
            switch (try self.client.read(buf[got..])) {
                .data => |n| got += n,
                .want_read, .want_write => continue,
                .closed => return error.UnexpectedClose,
            }
        }
    }

    /// Wait for the peer's clean close_notify (or an SSL close alert).
    fn expectClosed(self: *TlsTestConn) !void {
        var buf: [16]u8 = undefined;
        var guard: usize = 0;
        while (guard < 64) : (guard += 1) {
            const step = self.client.read(&buf) catch |err| switch (err) {
                error.ClientReadFailed => return,
                else => return err,
            };
            switch (step) {
                .closed => return,
                .want_read, .want_write => continue,
                .data => return error.UnexpectedData,
            }
        }
        return error.ConnectionStillOpen;
    }
};

fn countOpenFds() usize {
    var count: usize = 0;
    var fd: posix.fd_t = 0;
    while (fd < 4096) : (fd += 1) {
        if (std.c.fcntl(fd, posix.F.GETFD, @as(c_int, 0)) >= 0) count += 1;
    }
    return count;
}

const RelayListener = struct {
    fd: posix.fd_t,
    port: u16,
};

fn openRelayListener() !RelayListener {
    const fd = try posix.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    errdefer posix.close(fd);
    var addr = try std.net.Address.parseIp4("127.0.0.1", 0);
    try posix.bind(fd, &addr.any, addr.getOsSockLen());
    try posix.listen(fd, 16);
    var bound: std.net.Address = undefined;
    var len: posix.socklen_t = @sizeOf(std.net.Address);
    try posix.getsockname(fd, &bound.any, &len);
    return .{ .fd = fd, .port = bound.getPort() };
}

fn relayWriteAll(fd: posix.fd_t, data: []const u8) !void {
    var off: usize = 0;
    while (off < data.len) {
        const n = try posix.send(fd, data[off..], posix.MSG.NOSIGNAL);
        if (n == 0) return error.RelayWriteZero;
        off += n;
    }
}

const RelayUpload = struct {
    from: posix.fd_t,
    to: posix.fd_t,
    failure: ?anyerror = null,
    failure_stage: []const u8 = "",
    failure_errno: std.posix.E = .SUCCESS,
};

fn relayUploadLoop(upload: *RelayUpload) void {
    var buf: [16 * 1024]u8 = undefined;
    while (true) {
        const n = posix.read(upload.from, &buf) catch |err| switch (err) {
            error.ConnectionResetByPeer => return,
            else => {
                upload.failure = err;
                upload.failure_stage = "upload-read";
                upload.failure_errno = @enumFromInt(std.c._errno().*);
                return;
            },
        };
        if (n == 0) break;
        relayWriteAll(upload.to, buf[0..n]) catch |err| switch (err) {
            error.BrokenPipe, error.ConnectionResetByPeer => return,
            else => {
                upload.failure = err;
                upload.failure_stage = "upload-send";
                upload.failure_errno = @enumFromInt(std.c._errno().*);
                return;
            },
        };
    }
    var shutdown_errno: posix.E = .SUCCESS;
    relayShutdown(upload.to, &shutdown_errno) catch {
        upload.failure = error.ShutdownFailed;
        upload.failure_stage = "shutdown-server";
        upload.failure_errno = shutdown_errno;
    };
}

/// Half-close the relay's send side. A peer that already reset or closed the
/// connection is normal teardown; any other errno is reported.
fn relayShutdown(fd: posix.fd_t, failure_errno: *posix.E) error{ShutdownFailed}!void {
    const rc = std.c.shutdown(fd, std.c.SHUT.WR);
    const err = posix.errno(rc);
    switch (err) {
        .SUCCESS, .NOTCONN, .CONNRESET => {},
        else => {
            failure_errno.* = err;
            return error.ShutdownFailed;
        },
    }
}

/// Forwards one TCP stream to the TLS server and counts the server's
/// application-data TLS records on the way back to the client.
const TlsRecordRelay = struct {
    listener_fd: posix.fd_t = -1,
    port: u16 = 0,
    server_port: u16,
    thread: ?std.Thread = null,
    counting: std.atomic.Value(bool) = .init(false),
    records: u64 = 0,
    failure: ?anyerror = null,
    failure_stage: []const u8 = "",
    failure_errno: std.posix.E = .SUCCESS,

    fn open(server_port: u16) !TlsRecordRelay {
        const listener = try openRelayListener();
        return .{
            .listener_fd = listener.fd,
            .port = listener.port,
            .server_port = server_port,
        };
    }

    fn start(self: *TlsRecordRelay) !void {
        self.thread = try std.Thread.spawn(.{}, relayMain, .{self});
    }

    fn stop(self: *TlsRecordRelay) void {
        if (self.thread) |thread| {
            thread.join();
            self.thread = null;
        }
        if (self.listener_fd >= 0) {
            posix.close(self.listener_fd);
            self.listener_fd = -1;
        }
    }

    fn deinit(self: *TlsRecordRelay) void {
        self.stop();
    }
};

fn relayMain(relay: *TlsRecordRelay) void {
    relayRun(relay) catch |err| {
        relay.failure = err;
        relay.failure_stage = "run";
        relay.failure_errno = @enumFromInt(std.c._errno().*);
    };
}

fn relayRun(relay: *TlsRecordRelay) !void {
    const client_fd = try posix.accept(relay.listener_fd, null, null, posix.SOCK.CLOEXEC);
    defer posix.close(client_fd);
    const server_fd = try tcpConnectBlocking(relay.server_port, null);
    defer posix.close(server_fd);
    var upload = RelayUpload{ .from = client_fd, .to = server_fd };
    const up_thread = try std.Thread.spawn(.{}, relayUploadLoop, .{&upload});
    relayDown(relay, server_fd, client_fd) catch |err| {
        relay.failure = err;
        relay.failure_stage = "down";
        relay.failure_errno = @enumFromInt(std.c._errno().*);
    };
    var shutdown_errno: posix.E = .SUCCESS;
    relayShutdown(client_fd, &shutdown_errno) catch {
        if (relay.failure == null) {
            relay.failure = error.ShutdownFailed;
            relay.failure_stage = "shutdown-client";
            relay.failure_errno = shutdown_errno;
        }
    };
    up_thread.join();
    if (upload.failure) |err| {
        if (relay.failure == null) {
            relay.failure = err;
            relay.failure_stage = upload.failure_stage;
            relay.failure_errno = upload.failure_errno;
        }
    }
}

fn relayDown(relay: *TlsRecordRelay, from: posix.fd_t, to: posix.fd_t) !void {
    var buf: [16 * 1024]u8 = undefined;
    var header: [5]u8 = undefined;
    var header_len: usize = 0;
    var remaining: usize = 0;
    while (true) {
        const n = posix.read(from, &buf) catch |err| switch (err) {
            error.ConnectionResetByPeer => return,
            else => return err,
        };
        if (n == 0) return;
        var off: usize = 0;
        while (off < n) {
            if (remaining > 0) {
                const take = @min(remaining, n - off);
                remaining -= take;
                off += take;
            } else if (header_len < header.len) {
                header[header_len] = buf[off];
                header_len += 1;
                off += 1;
                if (header_len == header.len) {
                    // 23 is the TLS application_data content type.
                    if (relay.counting.load(.seq_cst) and header[0] == 23) {
                        relay.records += 1;
                    }
                    remaining = (@as(usize, header[3]) << 8) | header[4];
                    header_len = 0;
                }
            }
        }
        relayWriteAll(to, buf[0..n]) catch |err| switch (err) {
            error.BrokenPipe, error.ConnectionResetByPeer => return,
            else => return err,
        };
    }
}

fn waitForCloseCounters(daemon: anytype) !void {
    const deadline = std.time.milliTimestamp() + 5000;
    while (daemon.tls_connections.load(.monotonic) != 0 or
        daemon.total_connections.load(.monotonic) != 0)
    {
        if (std.time.milliTimestamp() >= deadline) return error.CloseTimedOut;
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
}

fn waitForTlsConnections(daemon: anytype, want: u32) !void {
    const deadline = std.time.milliTimestamp() + 5000;
    while (daemon.tls_connections.load(.monotonic) < want) {
        if (std.time.milliTimestamp() >= deadline) return error.ConnectionTimedOut;
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
}

fn expectLeakState(
    th: *TlsHarness,
    baseline_fds: usize,
    baseline_ssl: usize,
) !void {
    th.deinit();
    try testing.expectEqual(baseline_ssl, tls.liveServerConnections());
    try testing.expectEqual(baseline_fds, countOpenFds());
}

fn expectNoLiveConnections(th: *TlsHarness) !void {
    try testing.expectEqual(@as(u32, 0), th.h.daemon.tls_connections.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), th.h.daemon.total_connections.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), th.h.daemon.paused_listeners.load(.seq_cst));
    for (th.h.daemon.workers) |*w| {
        try testing.expectEqual(@as(u32, 0), w.reservedCount());
        try testing.expectEqual(@as(u32, 0), w.connections.load(.monotonic));
    }
}

fn waitForPausedListeners(daemon: anytype, want: u32) !void {
    const deadline = std.time.milliTimestamp() + 5000;
    while (daemon.paused_listeners.load(.seq_cst) != want) {
        if (std.time.milliTimestamp() >= deadline) return error.PauseTimedOut;
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
}

fn waitForTlsPoolFailure(daemon: anytype) !void {
    const deadline = std.time.milliTimestamp() + 5000;
    while (!daemon.tls_pool.?.failed()) {
        if (std.time.milliTimestamp() >= deadline) return error.TlsPoolNotFailed;
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
}

fn attachTlsWorker(h: *Harness) !void {
    const deadline = std.time.milliTimestamp() + 5000;
    while (h.worker(0).activeCount() == 0) {
        if (std.time.milliTimestamp() >= deadline) return error.AttachTimedOut;
        try h.stepWorker(0);
    }
}

fn tlsWorkerRequest(
    h: *Harness,
    conn: *TlsTestConn,
    alloc: std.mem.Allocator,
    request_id: u32,
    id: []const u8,
) !void {
    try attachTlsWorker(h);
    const before = h.worker(0).stats.requests;
    try sendGetIdentity(conn, alloc, request_id, id);
    const deadline = std.time.milliTimestamp() + 5000;
    while (h.worker(0).stats.requests == before) {
        if (std.time.milliTimestamp() >= deadline) return error.RequestTimedOut;
        try h.stepWorker(0);
    }
    var reply = try readTlsReply(conn, alloc);
    defer reply.deinit(alloc);
    try expectReplyTag(&reply, request_id, .err);
    try testing.expectEqual(@as(u8, @intFromEnum(ErrorCode.not_found)), reply.payload[0]);
}

const LowFdLimit = struct {
    old: posix.rlimit = undefined,
    base: posix.fd_t = -1,
    fillers: [16]posix.fd_t = undefined,
    filled: usize = 0,
    restored: bool = false,

    fn lower(self: *LowFdLimit) !void {
        self.old = try posix.getrlimit(.NOFILE);
        self.base = try posix.openZ("/dev/null", .{}, 0);
        errdefer posix.close(self.base);
        try posix.setrlimit(.NOFILE, .{
            .cur = @intCast(self.base + 4),
            .max = self.old.max,
        });
        errdefer posix.setrlimit(.NOFILE, self.old) catch |err| {
            std.debug.panic("restore RLIMIT_NOFILE: {s}", .{@errorName(err)});
        };
        errdefer for (self.fillers[0..self.filled]) |fd| posix.close(fd);
        while (self.filled < self.fillers.len) {
            self.fillers[self.filled] = posix.dup(self.base) catch |err| switch (err) {
                error.ProcessFdQuotaExceeded => break,
                else => return err,
            };
            self.filled += 1;
        }
        if (self.filled == self.fillers.len) return error.NotExhausted;
    }

    fn restore(self: *LowFdLimit) !void {
        for (self.fillers[0..self.filled]) |fd| posix.close(fd);
        self.filled = 0;
        try posix.setrlimit(.NOFILE, self.old);
        self.restored = true;
        posix.close(self.base);
        self.base = -1;
    }

    fn deinit(self: *LowFdLimit) void {
        if (self.restored) return;
        self.restore() catch |err| {
            std.debug.panic("restore RLIMIT_NOFILE: {s}", .{@errorName(err)});
        };
    }
};

fn openPkiTlsClient(
    alloc: std.mem.Allocator,
    pki: *const TestPki,
    port: u16,
    rcvbuf: ?c_int,
) !TlsTestConn {
    const cert = try pki.path(alloc, "client.pem");
    const key = try pki.path(alloc, "client.key");
    return openTlsClient(alloc, port, cert, key, rcvbuf);
}

fn openTlsClient(
    alloc: std.mem.Allocator,
    port: u16,
    cert: ?[]const u8,
    key: ?[]const u8,
    rcvbuf: ?c_int,
) !TlsTestConn {
    const fd = try tcpConnectBlocking(port, rcvbuf);
    errdefer posix.close(fd);
    const client = try tls.TestClient.init(alloc, fd, cert, key, TLS13_VERSION, TLS13_VERSION);
    return .{ .fd = fd, .client = client };
}

const TlsReply = struct {
    request_id: u32,
    tag: Tag,
    payload: []u8,

    fn deinit(self: *TlsReply, alloc: std.mem.Allocator) void {
        alloc.free(self.payload);
    }
};

fn readTlsReply(conn: *TlsTestConn, alloc: std.mem.Allocator) !TlsReply {
    var prefix: [4]u8 = undefined;
    try conn.readExact(&prefix);
    const len = std.mem.readInt(u32, &prefix, .little);
    if (len < protocol.MIN_FRAME_LEN or len > protocol.MAX_FRAME_LEN) {
        return error.InvalidFrameLength;
    }
    const raw = try alloc.alloc(u8, 4 + len);
    defer alloc.free(raw);
    @memcpy(raw[0..4], &prefix);
    try conn.readExact(raw[4..]);
    const frame = (try protocol.parseFrame(raw)).?;
    return .{
        .request_id = frame.request_id,
        .tag = frame.tag,
        .payload = try alloc.dupe(u8, frame.payload),
    };
}

fn sendTlsFrame(
    conn: *TlsTestConn,
    alloc: std.mem.Allocator,
    request_id: u32,
    tag: Tag,
    payload: []const u8,
) !void {
    const raw = try alloc.alloc(u8, protocol.HEADER_LEN + payload.len);
    defer alloc.free(raw);
    protocol.encodeHeader(raw[0..protocol.HEADER_LEN], request_id, tag, payload.len);
    @memcpy(raw[protocol.HEADER_LEN..], payload);
    try conn.writeAll(raw);
}

fn sendGetIdentity(conn: *TlsTestConn, alloc: std.mem.Allocator, request_id: u32, id: []const u8) !void {
    var enc = protocol.FieldEncoder.init(alloc);
    defer enc.deinit();
    try enc.writeStr(id);
    const payload = try enc.toOwnedSlice();
    defer alloc.free(payload);
    try sendTlsFrame(conn, alloc, request_id, .get_identity, payload);
}

fn sendCreateIdentity(
    conn: *TlsTestConn,
    alloc: std.mem.Allocator,
    request_id: u32,
    id: []const u8,
    display_name: []const u8,
) !void {
    // encodeIdentity allocates with the testing allocator, not `alloc`.
    const p = try encodeIdentity(id, display_name, null);
    defer testing.allocator.free(p);
    try sendTlsFrame(conn, alloc, request_id, .create_identity, p);
}

fn expectReplyTag(reply: *const TlsReply, request_id: u32, tag: Tag) !void {
    try testing.expectEqual(request_id, reply.request_id);
    try testing.expectEqual(tag, reply.tag);
}

/// A TLS 1.3 client can finish its side of the handshake before the server
/// processes the client certificate and sends its alert. Treat either the
/// handshake or the first read failing or closing as a refusal.
fn expectTlsRefused(conn: *TlsTestConn) !void {
    if (conn.handshake()) |_| {} else |err| switch (err) {
        error.ClientHandshakeFailed => return,
        else => return err,
    }
    var buf: [16]u8 = undefined;
    var guard: usize = 0;
    while (guard < 8) : (guard += 1) {
        const step = conn.client.read(&buf) catch |err| switch (err) {
            error.ClientReadFailed => return,
            else => return err,
        };
        switch (step) {
            .closed => return,
            .want_read, .want_write => continue,
            .data => return error.UnexpectedData,
        }
    }
    return error.ConnectionNotRefused;
}

test "TLS listener completes an authorized kTLS round trip over loopback" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .require, "ca-issuing.pem");
    defer config.deinit();
    var th: TlsHarness = undefined;
    try th.start(&config, .{});
    defer th.deinit();

    const client_cert = try pki.path(alloc, "client.pem");
    const client_key = try pki.path(alloc, "client.key");
    var conn = try openTlsClient(alloc, th.port(), client_cert, client_key, null);
    defer conn.close();
    try conn.handshake();

    try sendGetIdentity(&conn, alloc, 1, "user:missing");
    var reply = try readTlsReply(&conn, alloc);
    defer reply.deinit(alloc);
    try expectReplyTag(&reply, 1, .err);
    try testing.expectEqual(@as(u8, @intFromEnum(ErrorCode.not_found)), reply.payload[0]);

    th.stop();
    try testing.expect(th.serve_error == null);
    const ts = th.h.daemon.tlsStats();
    try testing.expectEqual(@as(u64, 1), ts.handshakes);
    try testing.expectEqual(@as(u64, 1), ts.handovers);
    try testing.expectEqual(@as(u64, 0), ts.refusals);
    try testing.expectEqual(@as(u64, 1), ts.ktls);
    try testing.expectEqual(@as(u64, 0), ts.sw);
    try testing.expectEqual(@as(u32, 0), th.h.daemon.tls_connections.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), th.h.daemon.total_connections.load(.monotonic));
}

test "TLS connection context is copied into audit records" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    const names = [_][]const u8{"tls-admin"};
    var th: TlsHarness = undefined;
    try th.start(&config, .{ .client_names = &names });
    defer th.deinit();
    const client_cert = try pki.path(alloc, "client.pem");
    const client_key = try pki.path(alloc, "client.key");
    var conn = try openTlsClient(alloc, th.port(), client_cert, client_key, null);
    defer conn.close();
    try conn.handshake();
    try sendCreateIdentity(&conn, alloc, 1, "svc:tlsctx", "TLS Context");
    var reply = try readTlsReply(&conn, alloc);
    defer reply.deinit(alloc);
    try expectReplyTag(&reply, 1, .ok);
    th.stop();
    try testing.expect(th.serve_error == null);
    var it = try th.h.db.iterator(audit_store.NS_AUDIT, "");
    defer it.deinit();
    const entry = (try it.next()) orelse return error.MissingAuditRecord;
    const decoded = try audit_store.decodeRecord(entry.value);
    try testing.expectEqual(audit_store.OpCode.create_identity, decoded.op);
    try testing.expectEqualStrings("tls-admin", decoded.client);
    try testing.expectEqual(@as(u8, @intFromEnum(audit_store.Transport.tls)), decoded.transport);
    try testing.expectEqual(@as(?u64, null), decoded.peer_uint);
    try testing.expect(decoded.peer_bytes.len == audit_store.TLS_PEER_BYTES_IPV4 or
        decoded.peer_bytes.len == audit_store.TLS_PEER_BYTES_IPV6);
    try testing.expect(decoded.peer_bytes[0] == 4 or decoded.peer_bytes[0] == 6);
}

test "TLS listener refuses connections without a certificate over TCP" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    var th: TlsHarness = undefined;
    try th.start(&config, .{});
    defer th.deinit();

    var conn = try openTlsClient(alloc, th.port(), null, null, null);
    defer conn.close();
    try expectTlsRefused(&conn);

    th.stop();
    try testing.expect(th.serve_error == null);
    const ts = th.h.daemon.tlsStats();
    try testing.expectEqual(@as(u64, 0), ts.handshakes);
    try testing.expect(ts.refusals >= 1);
    try testing.expectEqual(@as(u32, 0), th.h.daemon.tls_connections.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), th.h.daemon.total_connections.load(.monotonic));
}

test "TLS listener refuses a client signed by an untrusted CA over TCP" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-root.pem");
    defer config.deinit();
    var th: TlsHarness = undefined;
    try th.start(&config, .{});
    defer th.deinit();

    const client_cert = try pki.path(alloc, "client.pem");
    const client_key = try pki.path(alloc, "client.key");
    var conn = try openTlsClient(alloc, th.port(), client_cert, client_key, null);
    defer conn.close();
    try expectTlsRefused(&conn);

    th.stop();
    try testing.expect(th.serve_error == null);
    const ts = th.h.daemon.tlsStats();
    try testing.expectEqual(@as(u64, 0), ts.handshakes);
    try testing.expect(ts.verify_failures >= 1);
}

test "TLS listener closes a stalled handshake at the deadline over TCP" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    var th: TlsHarness = undefined;
    try th.start(&config, .{ .handshake_timeout_ms = 100 });
    defer th.deinit();

    // The server deadline starts at accept, which cannot happen before the
    // connect starts. Measure from before connect so scheduling delay after
    // connect cannot make the elapsed time look shorter than the deadline.
    const started = try posix.clock_gettime(posix.CLOCK.MONOTONIC);
    const started_ns = @as(u64, @intCast(started.sec)) * std.time.ns_per_s +
        @as(u64, @intCast(started.nsec));
    const fd = try tcpConnectBlocking(th.port(), null);
    defer posix.close(fd);
    var buf: [16]u8 = undefined;
    const n = try posix.read(fd, &buf);
    try testing.expectEqual(@as(usize, 0), n);
    const now = try posix.clock_gettime(posix.CLOCK.MONOTONIC);
    const elapsed = @as(u64, @intCast(now.sec)) * std.time.ns_per_s +
        @as(u64, @intCast(now.nsec)) - started_ns;
    if (elapsed < 100 * std.time.ns_per_ms or elapsed >= 3_000 * std.time.ns_per_ms) {
        std.debug.print(
            "stalled handshake closed after {d} ms, expected 100..3000 ms\n",
            .{elapsed / std.time.ns_per_ms},
        );
    }
    try testing.expect(elapsed >= 100 * std.time.ns_per_ms);
    try testing.expect(elapsed < 3_000 * std.time.ns_per_ms);

    th.stop();
    try testing.expect(th.serve_error == null);
    const ts = th.h.daemon.tlsStats();
    try testing.expectEqual(@as(u64, 1), ts.timeouts);
    try testing.expectEqual(@as(u64, 0), ts.handshakes);
    try testing.expectEqual(@as(u32, 0), th.h.daemon.tls_connections.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), th.h.daemon.total_connections.load(.monotonic));
}

test "TLS listener enforces max_tls_connections over TCP" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    var th: TlsHarness = undefined;
    try th.start(&config, .{ .max_tls_connections = 1, .max_connections = 4 });
    defer th.deinit();

    const fd1 = try tcpConnectBlocking(th.port(), null);
    defer posix.close(fd1);
    const fd2 = try tcpConnectBlocking(th.port(), null);
    defer posix.close(fd2);
    var buf: [16]u8 = undefined;
    const n = try posix.read(fd2, &buf);
    try testing.expectEqual(@as(usize, 0), n);

    th.stop();
    try testing.expect(th.serve_error == null);
    const ts = th.h.daemon.tlsStats();
    try testing.expectEqual(@as(u64, 1), ts.rejected_max_tls);
    try testing.expectEqual(@as(u32, 0), th.h.daemon.tls_connections.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), th.h.daemon.total_connections.load(.monotonic));
}

test "TLS worker failure frees reserved handoff completions" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();
    const baseline_fds = countOpenFds();
    const baseline_ssl = tls.liveServerConnections();

    const fds = try tlsSocketPair();
    const conn = try config.newConn(fds[0]);
    _ = h.daemon.tls_connections.fetchAdd(1, .monotonic);
    _ = h.daemon.total_connections.fetchAdd(1, .monotonic);
    try testing.expect(h.worker(0).tryReserveTls(conn));
    try testing.expectEqual(@as(u32, 1), h.worker(0).reservedCount());
    try testing.expectEqual(@as(u32, 1), h.worker(0).connections.load(.monotonic));
    h.worker(0).fail(error.WaitFailed);
    try testing.expectEqual(@as(u32, 0), h.worker(0).reservedCount());
    try testing.expectEqual(@as(u32, 0), h.worker(0).connections.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), h.daemon.tls_connections.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), h.daemon.total_connections.load(.monotonic));
    // The worker closed the queued descriptor and freed the SSL object.
    try testing.expectEqual(@as(c_int, -1), std.c.fcntl(fds[0], posix.F.GETFL, @as(c_int, 0)));
    try testing.expectEqual(std.posix.E.BADF, std.posix.errno(-1));
    posix.close(fds[1]);
    try testing.expectEqual(baseline_ssl, tls.liveServerConnections());
    try testing.expectEqual(baseline_fds, countOpenFds());
}

test "TLS listener sends a large reply under backpressure with kTLS on" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .require, "ca-issuing.pem");
    defer config.deinit();
    var th: TlsHarness = undefined;
    try th.start(&config, .{ .max_connections = 8, .max_tls_connections = 8 });
    defer th.deinit();
    const client_cert = try pki.path(alloc, "client.pem");
    const client_key = try pki.path(alloc, "client.key");
    var conn = try openTlsClient(alloc, th.port(), client_cert, client_key, 4096);
    defer conn.close();
    try conn.handshake();

    const big_name = try alloc.alloc(u8, validate.MAX_DISPLAY_NAME_LEN);
    @memset(big_name, 'A');
    try sendCreateIdentity(&conn, alloc, 1, "svc:big", big_name);
    var created = try readTlsReply(&conn, alloc);
    defer created.deinit(alloc);
    try expectReplyTag(&created, 1, .ok);

    const requests = 512;
    var rid: u32 = 2;
    var i: usize = 0;
    while (i < requests) : (i += 1) {
        try sendGetIdentity(&conn, alloc, rid, "svc:big");
        rid += 1;
    }
    i = 0;
    while (i < requests) : (i += 1) {
        var reply = try readTlsReply(&conn, alloc);
        defer reply.deinit(alloc);
        try expectReplyTag(&reply, @intCast(2 + i), .identity_result);
        var dec = protocol.FieldDecoder.init(reply.payload);
        try testing.expectEqualStrings("svc:big", try dec.readStr());
        try testing.expectEqualStrings(big_name, try dec.readStr());
        _ = try dec.readOptionalStr();
        _ = try dec.readU8();
        _ = try dec.readU8();
        _ = try dec.readU64();
        _ = try dec.readU64();
        _ = try dec.readOptionalStr();
        try testing.expectEqual(@as(usize, 0), dec.remaining().len);
    }

    th.stop();
    try testing.expect(th.serve_error == null);
    const ts = th.h.daemon.tlsStats();
    try testing.expectEqual(@as(u64, 1), ts.ktls);
    try testing.expectEqual(@as(u32, 0), th.h.daemon.tls_connections.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), th.h.daemon.total_connections.load(.monotonic));
}

test "peer KeyUpdate ends a kTLS connection over loopback" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .require, "ca-issuing.pem");
    defer config.deinit();
    var th: TlsHarness = undefined;
    try th.start(&config, .{});
    defer th.deinit();
    const client_cert = try pki.path(alloc, "client.pem");
    const client_key = try pki.path(alloc, "client.key");
    var conn = try openTlsClient(alloc, th.port(), client_cert, client_key, null);
    defer conn.close();
    try conn.handshake();
    try conn.client.keyUpdate();
    var buf: [16]u8 = undefined;
    var saw_close = false;
    var guard: usize = 0;
    while (guard < 64) : (guard += 1) {
        const step = conn.client.read(&buf) catch |err| switch (err) {
            error.ClientReadFailed => {
                saw_close = true;
                break;
            },
            else => return err,
        };
        switch (step) {
            .closed => {
                saw_close = true;
                break;
            },
            .data => return error.UnexpectedData,
            .want_read, .want_write => continue,
        }
    }
    try testing.expect(saw_close);
    th.stop();
    try testing.expect(th.serve_error == null);
    var key_updates: u64 = 0;
    for (th.h.daemon.workers) |*w| key_updates += w.stats.tls_key_update_failures;
    try testing.expect(key_updates >= 1);
    try testing.expectEqual(@as(u32, 0), th.h.daemon.tls_connections.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), th.h.daemon.total_connections.load(.monotonic));
}

test "TLS listener prefer serves userland TLS and counts sw handshakes" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfigPolicy(
        alloc,
        &pki,
        .prefer,
        "ca-issuing.pem",
        0,
        false,
    );
    defer config.deinit();
    var th: TlsHarness = undefined;
    try th.start(&config, .{});
    defer th.deinit();
    var conn = try openPkiTlsClient(alloc, &pki, th.port(), null);
    defer conn.close();
    try conn.handshake();
    try sendGetIdentity(&conn, alloc, 1, "user:missing");
    var reply = try readTlsReply(&conn, alloc);
    defer reply.deinit(alloc);
    try expectReplyTag(&reply, 1, .err);
    th.stop();
    try testing.expect(th.serve_error == null);
    const ts = th.h.daemon.tlsStats();
    try testing.expectEqual(@as(u64, 1), ts.sw);
    try testing.expectEqual(@as(u64, 0), ts.ktls);
    try testing.expectEqual(@as(u64, 1), ts.handshakes);
}

test "kTLS sent-record counter matches records on the wire" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfigDrain(alloc, &pki, .require, "ca-issuing.pem", 0);
    defer config.deinit();
    var th: TlsHarness = undefined;
    try th.start(&config, .{});
    var relay: TlsRecordRelay = undefined;
    var relay_open = false;
    defer {
        th.deinit();
        if (relay_open) relay.deinit();
    }
    relay = try TlsRecordRelay.open(th.port());
    relay_open = true;
    var conn = try openPkiTlsClient(alloc, &pki, relay.port, null);
    var conn_open = true;
    defer if (conn_open) conn.close();
    try relay.start();
    try conn.handshake();
    relay.counting.store(true, .seq_cst);
    const requests: u32 = 20;
    var rid: u32 = 1;
    while (rid <= requests) : (rid += 1) {
        try sendGetIdentity(&conn, alloc, rid, "user:missing");
        var reply = try readTlsReply(&conn, alloc);
        defer reply.deinit(alloc);
        try expectReplyTag(&reply, rid, .err);
    }
    relay.counting.store(false, .seq_cst);
    conn.close();
    conn_open = false;
    try waitForCloseCounters(&th.h.daemon);
    relay.stop();
    th.stop();
    if (th.serve_error) |err| {
        std.debug.print("counter test serve_error: {s}\n", .{@errorName(err)});
    }
    if (relay.failure) |err| {
        std.debug.print(
            "counter test relay.failure: {s} at {s} errno={s} ({d})\n",
            .{
                @errorName(err),
                relay.failure_stage,
                @tagName(relay.failure_errno),
                @intFromEnum(relay.failure_errno),
            },
        );
    }
    try testing.expect(th.serve_error == null);
    try testing.expect(relay.failure == null);
    var records: u64 = 0;
    for (th.h.daemon.workers) |*w| records += w.stats.tls_sent_records;
    try testing.expectEqual(@as(u64, requests), records);
    try testing.expectEqual(records, relay.records);
    try testing.expectEqual(@as(u64, 1), th.h.daemon.tlsStats().ktls);
}

test "a failed handshake thread shuts the daemon down with an error" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    var th: TlsHarness = undefined;
    try th.start(&config, .{ .fail_handshake_for_test = true });
    defer th.deinit();
    try waitForTlsPoolFailure(&th.h.daemon);
    th.stop();
    if (th.serve_error) |err| {
        try testing.expectEqual(error.HandshakeThreadFailed, err);
    } else {
        return error.ServeDidNotFail;
    }
}

test "lowered sent-record threshold drains, closes and accepts a reconnect" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfigDrain(alloc, &pki, .require, "ca-issuing.pem", 1);
    defer config.deinit();
    var th: TlsHarness = undefined;
    try th.start(&config, .{});
    defer th.deinit();
    var conn = try openPkiTlsClient(alloc, &pki, th.port(), null);
    try conn.handshake();
    try sendGetIdentity(&conn, alloc, 1, "user:missing");
    var reply = try readTlsReply(&conn, alloc);
    defer reply.deinit(alloc);
    try expectReplyTag(&reply, 1, .err);
    try conn.expectClosed();
    conn.close();
    var conn2 = try openPkiTlsClient(alloc, &pki, th.port(), null);
    defer conn2.close();
    try conn2.handshake();
    try sendGetIdentity(&conn2, alloc, 2, "user:missing");
    var reply2 = try readTlsReply(&conn2, alloc);
    defer reply2.deinit(alloc);
    try expectReplyTag(&reply2, 2, .err);
    th.stop();
    try testing.expect(th.serve_error == null);
    try testing.expectEqual(@as(u64, 2), th.h.daemon.tlsStats().handshakes);
    var drained: u64 = 0;
    for (th.h.daemon.workers) |*w| drained += w.stats.tls_drained;
    try testing.expect(drained >= 1);
}

test "refusals release descriptors, SSL objects and counters" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-root.pem");
    defer config.deinit();
    const baseline_fds = countOpenFds();
    const baseline_ssl = tls.liveServerConnections();
    var th: TlsHarness = undefined;
    try th.start(&config, .{});
    defer th.deinit();
    var no_cert = try openTlsClient(alloc, th.port(), null, null, null);
    try expectTlsRefused(&no_cert);
    no_cert.close();
    var untrusted = try openPkiTlsClient(alloc, &pki, th.port(), null);
    try expectTlsRefused(&untrusted);
    untrusted.close();
    th.stop();
    try testing.expect(th.serve_error == null);
    try expectNoLiveConnections(&th);
    const ts = th.h.daemon.tlsStats();
    try testing.expectEqual(@as(u64, 2), ts.refusals);
    try testing.expect(ts.verify_failures >= 1);
    try expectLeakState(&th, baseline_fds, baseline_ssl);
}

test "handshake timeout releases descriptors, SSL objects and counters" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    const baseline_fds = countOpenFds();
    const baseline_ssl = tls.liveServerConnections();
    var th: TlsHarness = undefined;
    try th.start(&config, .{ .handshake_timeout_ms = 100 });
    defer th.deinit();
    const fd = try tcpConnectBlocking(th.port(), null);
    var buf: [16]u8 = undefined;
    const n = try posix.read(fd, &buf);
    posix.close(fd);
    try testing.expectEqual(@as(usize, 0), n);
    th.stop();
    try testing.expect(th.serve_error == null);
    try expectNoLiveConnections(&th);
    try testing.expectEqual(@as(u64, 1), th.h.daemon.tlsStats().timeouts);
    try expectLeakState(&th, baseline_fds, baseline_ssl);
}

test "drain closes pending handshakes and sends close_notify" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    const baseline_fds = countOpenFds();
    const baseline_ssl = tls.liveServerConnections();
    var th: TlsHarness = undefined;
    try th.start(&config, .{});
    defer th.deinit();
    var conn = try openPkiTlsClient(alloc, &pki, th.port(), null);
    try conn.handshake();
    try sendGetIdentity(&conn, alloc, 1, "user:missing");
    var reply = try readTlsReply(&conn, alloc);
    defer reply.deinit(alloc);
    try expectReplyTag(&reply, 1, .err);
    const stalled = try tcpConnectBlocking(th.port(), null);
    // The stalled connection must leave the accept queue before the listener
    // closes; closing a queued connection resets it instead of reaching drain.
    try waitForTlsConnections(&th.h.daemon, 2);
    th.stop();
    try testing.expect(th.serve_error == null);
    try conn.expectClosed();
    conn.close();
    var buf: [16]u8 = undefined;
    const n = try posix.read(stalled, &buf);
    posix.close(stalled);
    try testing.expectEqual(@as(usize, 0), n);
    try expectNoLiveConnections(&th);
    const ts = th.h.daemon.tlsStats();
    try testing.expectEqual(@as(u64, 1), ts.handshakes);
    try testing.expectEqual(@as(u64, 1), ts.handovers);
    try expectLeakState(&th, baseline_fds, baseline_ssl);
}

test "worker close resumes a paused TLS listener over TCP" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    var h: Harness = undefined;
    try h.init(.{
        .listen = "127.0.0.1:0",
        .tls_config = &config,
        .max_connections = 4,
        .max_tls_connections = 4,
    });
    defer h.deinit();
    const port = h.daemon.tls_pool.?.port();
    var first = try openPkiTlsClient(alloc, &pki, port, null);
    try first.handshake();
    try tlsWorkerRequest(&h, &first, alloc, 1, "user:a");

    const addr = try std.net.Address.parseIp4("127.0.0.1", port);
    const waiting_fd = try posix.socket(
        posix.AF.INET,
        posix.SOCK.STREAM | posix.SOCK.CLOEXEC,
        0,
    );
    var limit = LowFdLimit{};
    try limit.lower();
    defer limit.deinit();
    try posix.connect(waiting_fd, &addr.any, addr.getOsSockLen());
    try waitForPausedListeners(&h.daemon, 1);
    try limit.restore();

    first.close();
    while (h.worker(0).activeCount() != 0) try h.stepWorker(0);
    try h.stepDaemon();
    try waitForPausedListeners(&h.daemon, 0);

    const cert = try pki.path(alloc, "client.pem");
    const key = try pki.path(alloc, "client.key");
    const client = try tls.TestClient.init(
        alloc,
        waiting_fd,
        cert,
        key,
        TLS13_VERSION,
        TLS13_VERSION,
    );
    var second = TlsTestConn{ .fd = waiting_fd, .client = client };
    try second.handshake();
    try tlsWorkerRequest(&h, &second, alloc, 2, "user:b");
    second.close();
    while (h.worker(0).activeCount() != 0) try h.stepWorker(0);
    h.daemon.tls_pool.?.stop();
    const ts = h.daemon.tlsStats();
    try testing.expectEqual(@as(u64, 1), ts.pauses);
    try testing.expectEqual(@as(u64, 2), ts.handshakes);
}

const AssignRetryHook = struct {
    conn: *tls.ServerConn,
    chosen: ?usize = null,
    reserved: bool = false,
};

fn reserveTlsInAssign(ctx: *anyopaque, daemon: *Daemon(MemoryBackend), index: usize) void {
    const hook: *AssignRetryHook = @ptrCast(@alignCast(ctx));
    if (hook.chosen != null) return;
    hook.chosen = index;
    hook.reserved = daemon.workers[index].tryReserveTls(hook.conn);
}

test "assign retries another worker when a push finds its slots full" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    var h: Harness = undefined;
    try h.init(.{ .workers = 2, .max_connections = 4 });
    defer h.deinit();
    const d = &h.daemon;

    for (d.workers) |*w| {
        const p = try posix.pipe();
        posix.close(p[1]);
        _ = w.connections.fetchAdd(1, .monotonic);
        try testing.expect(w.push(p[0], 0, 0));
        _ = d.total_connections.fetchAdd(1, .monotonic);
    }
    const fds = try tlsSocketPair();
    defer posix.close(fds[1]);
    const conn = try config.newConn(fds[0]);
    _ = d.tls_connections.fetchAdd(1, .monotonic);
    _ = d.total_connections.fetchAdd(1, .monotonic);

    const p = try posix.pipe();
    defer posix.close(p[1]);
    var hook = AssignRetryHook{ .conn = conn };
    d.assign(p[0], 0, 0, .{ .ctx = &hook, .func = reserveTlsInAssign });

    try testing.expectEqual(@as(?usize, 0), hook.chosen);
    try testing.expect(hook.reserved);
    try testing.expectEqual(@as(u16, 1), d.last_worker);
    try testing.expectEqual(@as(u64, 1), d.stats.accepted);
    try testing.expectEqual(@as(u64, 0), d.stats.rejected_full);
    try testing.expectEqual(@as(u32, 2), d.workers[0].reservedCount());
    try testing.expectEqual(@as(u32, 2), d.workers[1].reservedCount());
    try testing.expectEqual(@as(u32, 4), d.total_connections.load(.monotonic));
}

fn setTlsFdNonBlocking(fd: posix.fd_t, nonblocking: bool) !void {
    var flags = try posix.fcntl(fd, posix.F.GETFL, 0);
    const bit: usize = 1 << @bitOffsetOf(posix.O, "NONBLOCK");
    if (nonblocking) flags |= bit else flags &= ~bit;
    _ = try posix.fcntl(fd, posix.F.SETFL, flags);
}

const TestTlsPair = struct {
    fds: [2]posix.fd_t,
    server: ?*tls.ServerConn,
    client: ?*tls.TestClient,

    fn init(alloc: std.mem.Allocator, config: *tls.TlsConfig, pki: *const TestPki) !TestTlsPair {
        const fds = try tlsSocketPair();
        errdefer {
            posix.close(fds[0]);
            posix.close(fds[1]);
        }
        try setTlsFdNonBlocking(fds[0], true);
        try setTlsFdNonBlocking(fds[1], true);
        const server = try config.newConn(fds[0]);
        errdefer server.destroy();
        const cert = try pki.path(alloc, "client.pem");
        const key = try pki.path(alloc, "client.key");
        const client = try tls.TestClient.init(
            alloc,
            fds[1],
            cert,
            key,
            TLS13_VERSION,
            TLS13_VERSION,
        );
        errdefer client.destroy();
        var server_done = false;
        var client_done = false;
        var guard: usize = 0;
        while (!server_done or !client_done) {
            guard += 1;
            if (guard > 200) return error.HandshakeStalled;
            if (!client_done) switch (try client.step()) {
                .done => client_done = true,
                else => {},
            };
            if (!server_done) switch (try server.handshake()) {
                .done => server_done = true,
                else => {},
            };
        }
        try server.authorize();
        return .{ .fds = fds, .server = server, .client = client };
    }

    fn deinit(self: *TestTlsPair) void {
        if (self.client) |c| {
            c.destroy();
            posix.close(self.fds[1]);
        }
        if (self.server) |s| {
            s.destroy();
            posix.close(self.fds[0]);
        }
    }
};

test "TLS worker attach reads a request sent before the worker runs" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();
    var pair = try TestTlsPair.init(alloc, &config, &pki);
    defer pair.deinit();
    try setTlsFdNonBlocking(pair.fds[1], false);
    var conn = TlsTestConn{ .fd = pair.fds[1], .client = pair.client.? };
    try sendGetIdentity(&conn, alloc, 1, "user:late");

    _ = h.daemon.tls_connections.fetchAdd(1, .monotonic);
    _ = h.daemon.total_connections.fetchAdd(1, .monotonic);
    try testing.expect(h.worker(0).tryReserveTls(pair.server.?));
    pair.server = null;
    // One worker step consumes the handover wake, attaches the connection
    // and must drive the first SSL_read before returning.
    try h.stepWorker(0);
    try testing.expectEqual(@as(u64, 1), h.worker(0).stats.requests);
    var reply = try readTlsReply(&conn, alloc);
    defer reply.deinit(alloc);
    try expectReplyTag(&reply, 1, .err);
    conn.close();
    pair.client = null;
    while (h.worker(0).activeCount() != 0) try h.stepWorker(0);
}

test "SSL_read WANT_WRITE is retried after a writable event" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .require, "ca-issuing.pem");
    config.read_want_write_once = true;
    defer config.deinit();
    var th: TlsHarness = undefined;
    try th.start(&config, .{});
    defer th.deinit();
    var conn = try openPkiTlsClient(alloc, &pki, th.port(), null);
    defer conn.close();
    try conn.handshake();
    try sendGetIdentity(&conn, alloc, 1, "user:want");
    var reply = try readTlsReply(&conn, alloc);
    defer reply.deinit(alloc);
    try expectReplyTag(&reply, 1, .err);
    th.stop();
    try testing.expect(th.serve_error == null);
    try testing.expectEqual(@as(u64, 1), th.h.daemon.tlsStats().handshakes);
    try testing.expectEqual(@as(u64, 1), th.h.daemon.workers[0].stats.requests);
}

test "peer close_notify half-closes after the reply is delivered" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .require, "ca-issuing.pem");
    defer config.deinit();
    var th: TlsHarness = undefined;
    try th.start(&config, .{});
    defer th.deinit();
    var conn = try openPkiTlsClient(alloc, &pki, th.port(), null);
    try conn.handshake();
    try sendGetIdentity(&conn, alloc, 1, "user:half");
    try conn.client.shutdown();
    var reply = try readTlsReply(&conn, alloc);
    defer reply.deinit(alloc);
    try expectReplyTag(&reply, 1, .err);
    try conn.expectClosed();
    conn.close();
    th.stop();
    try testing.expect(th.serve_error == null);
    try expectNoLiveConnections(&th);
    try testing.expectEqual(@as(u64, 0), th.h.daemon.workers[0].stats.tls_eof_errors);
}

fn connectTlsProtocolClient(alloc: std.mem.Allocator, pki: *const TestPki, port: u16) !client_mod.Client {
    const cert = try pki.path(alloc, "client.pem");
    defer alloc.free(cert);
    const key = try pki.path(alloc, "client.key");
    defer alloc.free(key);
    const ca = try pki.path(alloc, "ca-issuing.pem");
    defer alloc.free(ca);
    return client_mod.Client.connectTls(alloc, .{
        .host = "127.0.0.1",
        .port = port,
        .cert_file = cert,
        .key_file = key,
        .ca_file = ca,
        .server_uri = "identityd:server/main",
    });
}

test "client close sends close_notify and leaves server TLS error counters at zero" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    var th: TlsHarness = undefined;
    try th.start(&config, .{});
    defer th.deinit();

    var c = try connectTlsProtocolClient(alloc, &pki, th.port());
    defer c.close();
    const has = try c.hasEdge("user:a", "member_of", "user:b");
    try testing.expect(!has);
    try waitForTlsConnections(&th.h.daemon, 1);

    const t0 = std.time.milliTimestamp();
    c.close();
    c.close();
    try testing.expect(std.time.milliTimestamp() - t0 < 2000);

    try waitForCloseCounters(&th.h.daemon);
    th.stop();
    try testing.expect(th.serve_error == null);
    try expectNoLiveConnections(&th);
    for (th.h.daemon.workers) |*w| {
        try testing.expectEqual(@as(u64, 1), w.stats.tls_accepted);
        try testing.expectEqual(@as(u64, 0), w.stats.tls_eof_errors);
        try testing.expectEqual(@as(u64, 0), w.stats.tls_shutdown_failures);
    }
}

test "client socket drop without close_notify still counts a server TLS eof error" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    var th: TlsHarness = undefined;
    try th.start(&config, .{});
    defer th.deinit();

    var c = try connectTlsProtocolClient(alloc, &pki, th.port());
    defer c.close();
    const has = try c.hasEdge("user:a", "member_of", "user:b");
    try testing.expect(!has);
    try waitForTlsConnections(&th.h.daemon, 1);

    // Drop the TCP descriptor without TLS close_notify; close() only releases SSL state.
    posix.close(c.fd);
    c.fd = -1;
    c.close();

    try waitForCloseCounters(&th.h.daemon);
    th.stop();
    try testing.expect(th.serve_error == null);
    var eof_errors: u64 = 0;
    for (th.h.daemon.workers) |*w| eof_errors += w.stats.tls_eof_errors;
    try testing.expectEqual(@as(u64, 1), eof_errors);
}

test "TLS listener refuses TLS 1.2 and a serverAuth client certificate" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    var th: TlsHarness = undefined;
    try th.start(&config, .{});
    defer th.deinit();
    const cert_path = try pki.path(alloc, "client.pem");
    const key_path = try pki.path(alloc, "client.key");
    const fd = try tcpConnectBlocking(th.port(), null);
    const legacy = try tls.TestClient.init(alloc, fd, cert_path, key_path, 0x0303, 0x0303);
    var old = TlsTestConn{ .fd = fd, .client = legacy };
    try expectTlsRefused(&old);
    old.close();
    const server_cert = try pki.path(alloc, "server.pem");
    const server_key = try pki.path(alloc, "server.key");
    var wrong_eku = try openTlsClient(alloc, th.port(), server_cert, server_key, null);
    try expectTlsRefused(&wrong_eku);
    wrong_eku.close();
    th.stop();
    try testing.expect(th.serve_error == null);
    const ts = th.h.daemon.tlsStats();
    try testing.expect(ts.refusals >= 2);
    try testing.expectEqual(@as(u64, 0), ts.handshakes);
    try testing.expectEqual(@as(u32, 0), th.h.daemon.tls_connections.load(.monotonic));
}

test "abort releases descriptors, SSL objects and counters" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    const baseline_fds = countOpenFds();
    const baseline_ssl = tls.liveServerConnections();
    var th: TlsHarness = undefined;
    try th.start(&config, .{});
    defer th.deinit();
    var conn = try openPkiTlsClient(alloc, &pki, th.port(), null);
    try conn.handshake();
    try sendGetIdentity(&conn, alloc, 1, "user:missing");
    var reply = try readTlsReply(&conn, alloc);
    defer reply.deinit(alloc);
    try expectReplyTag(&reply, 1, .err);
    th.abort();
    try testing.expect(th.serve_error == null);
    try conn.expectClosed();
    conn.close();
    try expectNoLiveConnections(&th);
    try expectLeakState(&th, baseline_fds, baseline_ssl);
}

fn serverTestMonotonicNs() error{Timeout}!u64 {
    const ts = posix.clock_gettime(.MONOTONIC) catch return error.Timeout;
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

fn serverTestDeadlineAfterMs(timeout_ms: u64) error{Timeout}!u64 {
    const now = try serverTestMonotonicNs();
    const extra = std.math.mul(u64, timeout_ms, std.time.ns_per_ms) catch
        return error.Timeout;
    return std.math.add(u64, now, extra) catch std.math.maxInt(u64);
}

fn waitServerActiveCopies(db: *LmdbBackend, want: u32, timeout_ms: u64) error{Timeout}!void {
    const deadline = try serverTestDeadlineAfterMs(timeout_ms);
    while (db.active_copies.load(.seq_cst) != want) {
        if (try serverTestMonotonicNs() >= deadline) return error.Timeout;
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
}

const ServerBlockedSink = struct {
    mu: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    receive_entered: bool = false,
    block_receive: bool = false,
    release_receive: bool = false,
    hash_entered: bool = false,
    release_hash: bool = false,
    publish_calls: u32 = 0,
    cleanup_calls: u32 = 0,

    const vtable = backup_mod.Sink.VTable{
        .prepare = prepareFn,
        .receive = receiveFn,
        .hash = hashFn,
        .publish = publishFn,
        .cleanup = cleanupFn,
    };

    fn interface(self: *ServerBlockedSink) backup_mod.Sink {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn release(self: *ServerBlockedSink) void {
        self.mu.lock();
        self.release_hash = true;
        self.cond.broadcast();
        self.mu.unlock();
    }

    fn releaseReceive(self: *ServerBlockedSink) void {
        self.mu.lock();
        self.release_receive = true;
        self.cond.broadcast();
        self.mu.unlock();
    }

    fn waitReceive(self: *ServerBlockedSink, timeout_ms: u64) error{Timeout}!void {
        const deadline = try serverTestDeadlineAfterMs(timeout_ms);
        self.mu.lock();
        defer self.mu.unlock();
        while (!self.receive_entered) {
            const now = try serverTestMonotonicNs();
            if (now >= deadline) return error.Timeout;
            self.cond.timedWait(&self.mu, deadline - now) catch |err| switch (err) {
                error.Timeout => {},
            };
        }
    }

    fn waitHash(self: *ServerBlockedSink, timeout_ms: u64) error{Timeout}!void {
        const deadline = try serverTestDeadlineAfterMs(timeout_ms);
        self.mu.lock();
        defer self.mu.unlock();
        while (!self.hash_entered) {
            const now = try serverTestMonotonicNs();
            if (now >= deadline) return error.Timeout;
            self.cond.timedWait(&self.mu, deadline - now) catch |err| switch (err) {
                error.Timeout => {},
            };
        }
    }

    fn prepareFn(ctx: *anyopaque, job: *backup_mod.Job) anyerror!void {
        _ = ctx;
        _ = job;
    }

    fn receiveFn(ctx: *anyopaque, job: *backup_mod.Job, fd: posix.fd_t) anyerror!void {
        _ = job;
        const self: *ServerBlockedSink = @ptrCast(@alignCast(ctx));
        self.mu.lock();
        self.receive_entered = true;
        self.cond.broadcast();
        while (self.block_receive and !self.release_receive) self.cond.wait(&self.mu);
        self.mu.unlock();
        var buf: [64 * 1024]u8 = undefined;
        while (true) {
            const n = posix.read(fd, &buf) catch |err| return err;
            if (n == 0) return;
        }
    }

    fn hashFn(ctx: *anyopaque, job: *backup_mod.Job) anyerror!void {
        _ = job;
        const self: *ServerBlockedSink = @ptrCast(@alignCast(ctx));
        self.mu.lock();
        self.hash_entered = true;
        self.cond.broadcast();
        while (!self.release_hash) self.cond.wait(&self.mu);
        self.mu.unlock();
    }

    fn publishFn(ctx: *anyopaque, job: *backup_mod.Job) anyerror!void {
        _ = job;
        const self: *ServerBlockedSink = @ptrCast(@alignCast(ctx));
        self.mu.lock();
        self.publish_calls += 1;
        self.mu.unlock();
    }

    fn cleanupFn(ctx: *anyopaque, job: *backup_mod.Job) void {
        _ = job;
        const self: *ServerBlockedSink = @ptrCast(@alignCast(ctx));
        self.mu.lock();
        self.cleanup_calls += 1;
        self.mu.unlock();
    }
};

fn serveThreadWatched(
    daemon: anytype,
    result: *?anyerror,
    done: *std.atomic.Value(bool),
) void {
    serveThread(daemon, result);
    done.store(true, .release);
}

test "installSignalHandlers installs an empty SIGPIPE handler before listener threads" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2, .install_signals = true });
    defer h.deinit();
    try testing.expect(h.daemon.handlers_installed);
    try testing.expect(h.daemon.writer_started);
    var old: posix.Sigaction = undefined;
    posix.sigaction(posix.SIG.PIPE, null, &old);
    try testing.expect(old.handler.handler != null);
    try testing.expect(old.handler.handler != posix.SIG.IGN);
    try testing.expect(old.handler.handler != posix.SIG.DFL);
}

test "empty SIGPIPE handler lets a Unix reply fail to a closed peer" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 2, .install_signals = true });
    defer h.deinit();

    var gone = try h.connect();
    const payload = try encodeIdentity("svc:gone", "Gone", null);
    defer testing.allocator.free(payload);
    try gone.send(1, .create_identity, payload);
    gone.close();

    var steps: usize = 0;
    while (h.worker(0).activeCount() != 0 and steps < 100) : (steps += 1) {
        _ = try h.stepWorker(0);
    }
    try testing.expectEqual(@as(usize, 0), h.worker(0).activeCount());
    try testing.expect(!h.worker(0).failed.load(.acquire));

    var alive = try h.connect();
    defer alive.close();
    const get = try encodeStrings(&.{"svc:missing"});
    defer testing.allocator.free(get);
    try alive.send(2, .get_identity, get);
    const reply = try alive.recv(&h);
    try testing.expectEqual(Tag.err, reply.tag);
    const info = try reply.errorInfo();
    try testing.expectEqual(ErrorCode.not_found, info.code);
}

test "shutdown cancels an active backup and returns while the sink is blocked" {
    var h: LmdbHarness = undefined;
    try h.init(.{ .max_connections = 2, .install_signals = true });
    var h_deinitialized = false;
    defer if (!h_deinitialized) h.deinit();
    try h.db.put("identities", "backup-row", "value");

    var sink = ServerBlockedSink{};
    var job: backup_mod.Job = undefined;
    try job.init(&h.daemon.backup.manager, &h.db, sink.interface());
    try job.start();
    try job.coordinatorStartCopy();
    try sink.waitHash(5000);
    try job.waitState(.hashing, 5000);

    var serve_error: ?anyerror = null;
    var done = std.atomic.Value(bool).init(false);
    const thread = try std.Thread.spawn(.{}, serveThreadWatched, .{
        &h.daemon,
        &serve_error,
        &done,
    });
    h.daemon.requestShutdown();

    const deadline = try serverTestDeadlineAfterMs(5000);
    while (!done.load(.acquire)) {
        if (try serverTestMonotonicNs() >= deadline) {
            sink.release();
            thread.join();
            return error.ShutdownWaitedForSink;
        }
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
    thread.join();
    try testing.expect(serve_error == null);
    try testing.expect(h.daemon.finished);
    const cancelled = job.snapshot();
    try testing.expectEqual(backup_mod.State.cancelled, cancelled.state);
    try testing.expect(cancelled.copy_finished);
    try testing.expect(!cancelled.sink_exited);
    try testing.expectEqual(@as(u32, 0), sink.publish_calls);
    try testing.expectEqual(@as(u32, 0), sink.cleanup_calls);
    try testing.expectEqual(@as(u32, 0), h.db.active_copies.load(.seq_cst));

    // The database closes while the sink is still blocked.
    h.deinit();
    h_deinitialized = true;
    try testing.expect(!job.snapshot().sink_exited);

    sink.release();
    try job.waitSinkExit(5000);
    try testing.expectEqual(@as(u32, 0), sink.publish_calls);
    try testing.expectEqual(@as(u32, 1), sink.cleanup_calls);
    job.deinit();
}

test "shutdown cancels an active copy before the database closes while the sink is blocked" {
    var h: LmdbHarness = undefined;
    try h.init(.{ .max_connections = 2, .install_signals = true });
    var h_deinitialized = false;
    defer if (!h_deinitialized) h.deinit();

    const value = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(value);
    @memset(value, 'v');
    for (0..32) |i| {
        var key_buf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "copy-{d}", .{i});
        try h.db.put("identities", key, value);
    }

    var sink = ServerBlockedSink{ .block_receive = true };
    var job: backup_mod.Job = undefined;
    try job.init(&h.daemon.backup.manager, &h.db, sink.interface());
    var cleaned = false;
    defer if (!cleaned) {
        sink.releaseReceive();
        job.waitSinkExit(1000) catch {};
        job.deinit();
    };
    try job.start();
    try job.coordinatorStartCopy();
    try job.waitState(.copying, 5000);
    try sink.waitReceive(5000);
    try waitServerActiveCopies(&h.db, 1, 5000);
    try testing.expectEqual(backup_mod.GateState.copying, h.daemon.backup.manager.gateState());

    var serve_error: ?anyerror = null;
    var done = std.atomic.Value(bool).init(false);
    const thread = try std.Thread.spawn(.{}, serveThreadWatched, .{
        &h.daemon,
        &serve_error,
        &done,
    });
    h.daemon.requestShutdown();

    const deadline = try serverTestDeadlineAfterMs(5000);
    while (!done.load(.acquire)) {
        if (try serverTestMonotonicNs() >= deadline) {
            sink.releaseReceive();
            thread.join();
            return error.ShutdownWaitedForSink;
        }
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
    thread.join();
    try testing.expect(serve_error == null);
    try testing.expect(h.daemon.finished);
    const cancelled = job.snapshot();
    try testing.expectEqual(backup_mod.State.cancelled, cancelled.state);
    try testing.expect(cancelled.copy_finished);
    try testing.expect(!cancelled.sink_exited);
    try testing.expectEqual(@as(u32, 0), sink.publish_calls);
    try testing.expectEqual(@as(u32, 0), sink.cleanup_calls);
    try testing.expectEqual(@as(u32, 0), h.db.active_copies.load(.seq_cst));
    try testing.expect(h.daemon.backup.manager.isClosed());

    // No job or copy can begin after shutdown closed the manager.
    var late_sink = ServerBlockedSink{};
    var late: backup_mod.Job = undefined;
    try late.init(&h.daemon.backup.manager, &h.db, late_sink.interface());
    try testing.expectError(error.ManagerClosed, late.start());
    try testing.expect(!late.snapshot().copy_started);
    try testing.expectEqual(@as(u32, 0), late_sink.publish_calls);
    late.deinit();
    try testing.expectEqual(@as(u32, 0), h.db.active_copies.load(.seq_cst));

    // The database closes with no copy active and the sink still blocked.
    h.deinit();
    h_deinitialized = true;
    try testing.expect(!job.snapshot().sink_exited);
    try testing.expectEqual(@as(u32, 0), h.db.active_copies.load(.seq_cst));

    sink.releaseReceive();
    try job.waitSinkExit(5000);
    try testing.expectEqual(@as(u32, 0), sink.publish_calls);
    try testing.expectEqual(@as(u32, 1), sink.cleanup_calls);
    job.deinit();
    cleaned = true;
}

const RunningBackupServer = struct {
    h: LmdbHarness = undefined,
    serve_error: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,

    fn start(self: *RunningBackupServer, options: HarnessOptions) !void {
        try self.h.init(options);
        self.serve_error = null;
        self.done.store(false, .release);
        self.thread = try std.Thread.spawn(.{}, serveThreadWatched, .{
            &self.h.daemon,
            &self.serve_error,
            &self.done,
        });
    }

    fn stop(self: *RunningBackupServer) !void {
        if (self.thread) |t| {
            if (!self.done.load(.acquire)) self.h.daemon.requestShutdown();
            t.join();
            self.thread = null;
        }
        if (self.serve_error) |err| return err;
    }

    fn deinit(self: *RunningBackupServer) void {
        self.stop() catch {};
        self.h.deinit();
    }
};

const BackupClientCall = struct {
    socket_path: []const u8,
    path: ?[]u8 = null,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *BackupClientCall) void {
        defer self.done.store(true, .release);
        var client = client_mod.Client.connect(std.heap.smp_allocator, self.socket_path) catch |err| {
            self.err = err;
            return;
        };
        defer client.close();
        self.path = client.backup() catch |err| {
            self.err = err;
            return;
        };
    }
};

fn waitServiceIdle(service: *backup_service_mod.Service, timeout_ms: u64) !void {
    const deadline = try serverTestDeadlineAfterMs(timeout_ms);
    while (service.hasActiveJob()) {
        if (try serverTestMonotonicNs() >= deadline) return error.Timeout;
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
}

fn waitBackupState(
    service: *backup_service_mod.Service,
    wanted: backup_mod.State,
    timeout_ms: u64,
) !void {
    const deadline = try serverTestDeadlineAfterMs(timeout_ms);
    while (true) {
        if (service.activeSnapshot()) |snapshot| {
            if (snapshot.state == wanted) return;
        } else return error.NoActiveJob;
        if (try serverTestMonotonicNs() >= deadline) return error.Timeout;
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
}

fn openRawUnix(path: []const u8) !posix.fd_t {
    const addr = try std.net.Address.initUnix(path);
    const fd = try posix.socket(
        posix.AF.UNIX,
        posix.SOCK.STREAM | posix.SOCK.CLOEXEC,
        0,
    );
    errdefer posix.close(fd);
    try posix.connect(fd, &addr.any, addr.getOsSockLen());
    return fd;
}

fn sendRawBackup(path: []const u8, request_id: u32) !posix.fd_t {
    const fd = try openRawUnix(path);
    errdefer posix.close(fd);
    try protocol.writeFrameFd(fd, request_id, .backup, "");
    return fd;
}

fn backupNames(dir_path: []const u8, prefix: []const u8) !usize {
    var dir = try std.fs.cwd().openDir(dir_path, .{ .iterate = true });
    defer dir.close();
    var it = dir.iterate();
    var count: usize = 0;
    while (try it.next()) |entry| {
        if (std.mem.startsWith(u8, entry.name, prefix)) count += 1;
    }
    return count;
}

fn backupFileMode(path: []const u8) !u32 {
    const flags: posix.O = .{ .ACCMODE = .RDONLY, .CLOEXEC = true };
    const fd = try posix.open(path, flags, 0);
    defer posix.close(fd);
    const st = try posix.fstat(fd);
    return @as(u32, @intCast(st.mode)) & 0o7777;
}

fn verifyBackupManifest(backup_path: []const u8) !void {
    var manifest_buf: [512]u8 = undefined;
    const manifest_path = try std.fmt.bufPrint(&manifest_buf, "{s}/manifest", .{backup_path});
    const manifest = try std.fs.cwd().readFileAlloc(testing.allocator, manifest_path, 256);
    defer testing.allocator.free(manifest);
    var data_buf: [512]u8 = undefined;
    const data_path = try std.fmt.bufPrint(&data_buf, "{s}/data.mdb", .{backup_path});
    const data = try std.fs.cwd().readFileAlloc(testing.allocator, data_path, 64 << 20);
    defer testing.allocator.free(data);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    const hex = std.fmt.bytesToHex(digest, .lower);
    var expected_buf: [256]u8 = undefined;
    const expected = try std.fmt.bufPrint(
        &expected_buf,
        "identityd-backup-v1\nformat 1\ndata-size {d}\ndata-sha256 {s}\n",
        .{ data.len, hex },
    );
    try testing.expectEqualStrings(expected, manifest);
    try testing.expectEqual(@as(u32, 0o600), try backupFileMode(data_path));
    try testing.expectEqual(@as(u32, 0o600), try backupFileMode(manifest_path));
}

fn backupStartOptions(extra: HarnessOptions) HarnessOptions {
    var options = extra;
    options.with_backup = true;
    options.backup_clients = &.{true};
    return options;
}

fn writeBackupTestKeyFile(h: *LmdbHarness, path_buf: []u8) ![]const u8 {
    const key_id: u32 = 0x0a0b0c0d;
    const key = testCredentialRing().lookup(key_id) orelse return error.MissingTestKey;
    const path = try backend_mod.testTmpPath(&h.tmp, path_buf, "key");
    var b64_buf: [std.base64.url_safe_no_pad.Encoder.calcSize(credential_crypto.KEY_BYTES)]u8 = undefined;
    const b64 = std.base64.url_safe_no_pad.Encoder.encode(&b64_buf, key);
    var text_buf: [256]u8 = undefined;
    const text = try std.fmt.bufPrint(
        &text_buf,
        "identityd-key-v1\nactive {x:0>8}\nkey {x:0>8} raw {s}\n",
        .{ key_id, key_id, b64 },
    );
    const fd = try posix.open(path, .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .TRUNC = true,
        .CLOEXEC = true,
    }, 0o600);
    defer posix.close(fd);
    try posix.fchmod(fd, 0o600);
    var off: usize = 0;
    while (off < text.len) {
        const n = try posix.write(fd, text[off..]);
        if (n == 0) return error.WriteZero;
        off += n;
    }
    return path;
}

test "backup of a database after every protocol write operation verifies" {
    var h: LmdbHarness = undefined;
    try h.init(backupStartOptions(.{ .max_connections = 4, .workers = 1 }));
    defer h.deinit();

    var key_path_buf: [512]u8 = undefined;
    const key_path = try writeBackupTestKeyFile(&h, &key_path_buf);
    {
        var check_key: [credential_key.CHECK_KEY_LEN]u8 = undefined;
        var check_value: [credential_key.CHECK_VALUE_LEN]u8 = undefined;
        defer crypto.secureZero(&check_value);
        try credential_key.checkKey(0x0a0b0c0d, &check_key);
        try credential_key.encodeCheck(0x0a0b0c0d, testCredentialRing().lookup(0x0a0b0c0d).?, &check_value);
        try h.db.put(credential_store_mod.NS_CREDENTIALS, &check_key, &check_value);
    }

    var serve_error: ?anyerror = null;
    const thread = try std.Thread.spawn(.{}, serveThread, .{ &h.daemon, &serve_error });
    var joined = false;
    defer if (!joined) {
        h.daemon.requestShutdown();
        thread.join();
    };
    var backup_path: ?[]u8 = null;
    defer if (backup_path) |path| testing.allocator.free(path);

    {
        var client = try client_mod.Client.connect(testing.allocator, h.path);
        defer client.close();

        const alice = try client.createIdentity("", "Alice", "alice@example.com", 0, 0, 1, 1, "alice");
        defer testing.allocator.free(alice);
        const bob = try client.createIdentity("", "Bob", "bob@example.com", 0, 0, 2, 2, "bob");
        defer testing.allocator.free(bob);
        const doomed = try client.createIdentity("", "Doomed", "doomed@example.com", 0, 0, 3, 3, "doomed");
        defer testing.allocator.free(doomed);
        const worker = try client.createIdentity("svc:worker", "Worker", "worker@example.com", 1, 0, 4, 4, null);
        defer testing.allocator.free(worker);
        const tomb = try client.createIdentity("svc:tomb", "Tomb", null, 1, 3, 5, 5, null);
        defer testing.allocator.free(tomb);
        const staff = try client.createGroup("", "staff", "Staff", 0, 6, 6);
        defer testing.allocator.free(staff);
        const temp = try client.createGroup("", "temp", null, 1, 7, 7);
        defer testing.allocator.free(temp);

        try client.setHandle(alice, "alice-new", 8);
        try client.setHandle(bob, null, 9);

        try client.addEdge(alice, "member_of", staff, "lead");
        try client.addEdge(alice, "member_of", staff, "{\"role\":\"lead\"}");
        try client.addEdge(doomed, "member_of", staff, "temp");
        try client.addEdge(alice, "points_to", "svc:missing", "dangling");
        try client.addEdge(alice, "part_of", temp, "");
        try client.removeEdge(alice, "part_of", temp);
        try client.addEdge(alice, "part_of", temp, "deleted-with-group");

        try client.setPassword(alice, "pw-alice");
        const secret = try client.setTotp(alice, null);
        const code = validTotpCode(&secret);
        try testing.expect(try client.verifyTotp(alice, &code));
        try client.setPassword(doomed, "pw-doomed");
        _ = try client.setTotp(doomed, null);
        try client.setPassword(worker, "pw-worker");
        try client.removeCredential(worker, .password);

        try client.deleteGroup(temp);
        try client.deleteIdentity(doomed);

        backup_path = try client.backup();
    }

    h.daemon.requestShutdown();
    thread.join();
    joined = true;
    try testing.expect(serve_error == null);
    h.closeDatabase();

    const path = backup_path orelse return error.MissingBackupPath;
    var failure: backup_validate.Failure = .{};
    const uid: u32 = @intCast(posix.geteuid());
    const dir = backup_validate.openDirectory(path, uid, &failure) orelse {
        std.debug.print("backup open failed {s}: {s}\n", .{ failure.name(), failure.detail() });
        return error.BackupOpenFailed;
    };
    defer posix.close(dir.fd);
    switch (backup_validate.validateBackupDirectory(dir, .{
        .map_size = 64 << 20,
        .key_file = key_path,
        .expected_uid = uid,
    })) {
        .ok => |result| {
            try testing.expectEqual(backup_validate.Status.verified, result.status);
            try testing.expectEqual(@as(u64, 4), result.namespace_counts[0]);
            try testing.expectEqual(@as(u64, 12), result.namespace_counts[1]);
            try testing.expectEqual(@as(u64, 1), result.namespace_counts[2]);
            try testing.expectEqual(@as(u64, 2), result.namespace_counts[3]);
            try testing.expectEqual(@as(u64, 5), result.namespace_counts[4]);
            try testing.expectEqual(@as(u64, 2), result.namespace_counts[5]);
            try testing.expectEqual(@as(u64, 2), result.namespace_counts[6]);
            try testing.expectEqual(@as(u64, 3), result.credential_count);
        },
        .failed => |check_failure| {
            std.debug.print("backup check failed {s}: {s}\n", .{
                check_failure.name(),
                check_failure.detail(),
            });
            return error.BackupCheckFailed;
        },
    }
}

test "backup request publishes a verified snapshot while writes run" {
    var srv: RunningBackupServer = undefined;
    try srv.start(backupStartOptions(.{ .max_connections = 4, .workers = 1 }));
    defer srv.deinit();
    try srv.h.db.put("identities", "user:initial", "initial");

    var control: backup_file_mod.TestControl = .{};
    control.block(.receive_write);
    srv.h.daemon.backup.test_sink = &control;

    var client = try client_mod.Client.connect(testing.allocator, srv.h.path);
    defer client.close();
    const id = try client.createIdentity("", "Snapshot User", null, 0, 0, 1, 1, "before");
    defer testing.allocator.free(id);

    var call = BackupClientCall{ .socket_path = srv.h.path };
    const backup_thread = try std.Thread.spawn(.{}, BackupClientCall.run, .{&call});
    try control.waitEntered(.receive_write, 5000);
    try client.setHandle(id, "after", 2);
    control.release();
    backup_thread.join();
    if (call.err) |err| return err;
    const backup_path = call.path orelse return error.MissingBackupPath;
    defer std.heap.smp_allocator.free(backup_path);
    try waitServiceIdle(srv.h.daemon.backup, 5000);
    try verifyBackupManifest(backup_path);

    var backup_db = try LmdbBackend.open(backup_path, .{
        .map_size = 64 << 20,
        .read_only = true,
        .namespaces = &NAMESPACES,
        .max_readers = 4,
    });
    defer backup_db.close();
    const backup_doc = (try backup_db.get(testing.allocator, "identities", id)).?;
    defer testing.allocator.free(backup_doc);
    const live_doc = (try srv.h.db.get(testing.allocator, "identities", id)).?;
    defer testing.allocator.free(live_doc);
    try testing.expect(std.mem.indexOf(u8, backup_doc, "before") != null);
    try testing.expect(std.mem.indexOf(u8, backup_doc, "after") == null);
    try testing.expect(std.mem.indexOf(u8, live_doc, "after") != null);

    try srv.stop();
}

test "backup request returns busy while another request holds the job" {
    var srv: RunningBackupServer = undefined;
    try srv.start(backupStartOptions(.{ .max_connections = 4, .workers = 1 }));
    defer srv.deinit();
    var control: backup_file_mod.TestControl = .{};
    control.block(.prepare_data_open);
    srv.h.daemon.backup.test_sink = &control;

    var first = BackupClientCall{ .socket_path = srv.h.path };
    const thread = try std.Thread.spawn(.{}, BackupClientCall.run, .{&first});
    try control.waitEntered(.prepare_data_open, 5000);

    var second_client = try client_mod.Client.connect(testing.allocator, srv.h.path);
    defer second_client.close();
    try testing.expectError(error.Busy, second_client.backup());
    const last = second_client.lastError().?;
    try testing.expectEqual(ErrorCode.busy, last.code);
    try testing.expectEqualStrings("BackupBusy", last.message);

    control.release();
    thread.join();
    if (first.err) |err| return err;
    const path = first.path orelse return error.MissingBackupPath;
    std.heap.smp_allocator.free(path);
    try waitServiceIdle(srv.h.daemon.backup, 5000);
    try srv.stop();
}

test "backup permission is refused for a Unix client without backup" {
    var srv: RunningBackupServer = undefined;
    var options = backupStartOptions(.{ .max_connections = 4, .workers = 1 });
    options.backup_clients = &.{false};
    try srv.start(options);
    defer srv.deinit();
    var client = try client_mod.Client.connect(testing.allocator, srv.h.path);
    defer client.close();
    try testing.expectError(error.ServerError, client.backup());
    const last = client.lastError().?;
    try testing.expectEqual(ErrorCode.invalid_request, last.code);
    try testing.expectEqualStrings("BackupForbidden", last.message);
    try testing.expectEqual(
        @as(usize, 0),
        try backupNames(srv.h.daemon.backup.directoryPath().?, "backup-"),
    );
    try srv.stop();
}

fn waitClientCall(call: *BackupClientCall, timeout_ms: u64) !void {
    const deadline = try serverTestDeadlineAfterMs(timeout_ms);
    while (!call.done.load(.acquire)) {
        if (try serverTestMonotonicNs() >= deadline) return error.Timeout;
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
}

fn verifyAllBackups(dir_path: []const u8) !usize {
    var dir = try std.fs.cwd().openDir(dir_path, .{ .iterate = true });
    defer dir.close();
    var it = dir.iterate();
    var count: usize = 0;
    while (try it.next()) |entry| {
        if (!std.mem.startsWith(u8, entry.name, "backup-")) continue;
        var path_buf: [512]u8 = undefined;
        const path = try std.fmt.bufPrint(&path_buf, "{s}/{s}", .{ dir_path, entry.name });
        try verifyBackupManifest(path);
        count += 1;
    }
    return count;
}

test "client disconnect during each backup state still completes publication" {
    var srv: RunningBackupServer = undefined;
    try srv.start(backupStartOptions(.{ .max_connections = 4, .workers = 1 }));
    defer srv.deinit();
    const value = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(value);
    @memset(value, 'b');
    for (0..32) |i| {
        var key_buf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "copy-{d}", .{i});
        try srv.h.db.put("identities", key, value);
    }
    var control: backup_file_mod.TestControl = .{};
    srv.h.daemon.backup.test_sink = &control;
    const backup_dir = srv.h.daemon.backup.directoryPath().?;
    const cases = [_]struct {
        stage: backup_file_mod.Stage,
        state: ?backup_mod.State,
        rid: u32,
    }{
        .{ .stage = .prepare_data_open, .state = .starting, .rid = 11 },
        .{ .stage = .receive_write, .state = .copying, .rid = 12 },
        .{ .stage = .receive_after_eof, .state = .copied, .rid = 13 },
        .{ .stage = .data_fsync, .state = .hashing, .rid = 14 },
        .{ .stage = .dir_fsync, .state = .publishing, .rid = 15 },
    };
    var expected_finals: usize = 0;
    for (cases) |case| {
        control.reset();
        control.block(case.stage);
        const fd = try sendRawBackup(srv.h.path, case.rid);
        try control.waitEntered(case.stage, 10000);
        if (case.state) |want| try waitBackupState(srv.h.daemon.backup, want, 5000);
        posix.close(fd);
        control.release();
        try waitServiceIdle(srv.h.daemon.backup, 10000);
        expected_finals += 1;
        try testing.expectEqual(expected_finals, try backupNames(backup_dir, "backup-"));
        try testing.expectEqual(@as(usize, 0), try backupNames(backup_dir, ".tmp-"));
    }
    try testing.expectEqual(expected_finals, try verifyAllBackups(backup_dir));
    try srv.stop();
}

fn testSigtermBackupStage(
    stage: backup_file_mod.Stage,
    expected_state: backup_mod.State,
    expect_final: bool,
) !void {
    var h: LmdbHarness = undefined;
    try h.init(backupStartOptions(.{ .max_connections = 4, .workers = 1 }));
    var serve_error: ?anyerror = null;
    var done = std.atomic.Value(bool).init(false);
    const thread = try std.Thread.spawn(.{}, serveThreadWatched, .{
        &h.daemon,
        &serve_error,
        &done,
    });
    var cleaned = false;
    var thread_joined = false;
    var backup_joined = false;
    var control: backup_file_mod.TestControl = .{};
    var backup_thread: ?std.Thread = null;
    defer if (!cleaned) {
        if (!done.load(.acquire)) h.daemon.requestShutdown();
        if (!thread_joined) thread.join();
        control.release();
        if (!backup_joined) {
            if (backup_thread) |bt| bt.join();
        }
        h.deinit();
    };
    const value = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(value);
    @memset(value, 's');
    for (0..32) |i| {
        var key_buf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "term-{d}", .{i});
        try h.db.put("identities", key, value);
    }
    var backup_dir_buf: [posix.PATH_MAX]u8 = undefined;
    const original_backup_dir = h.daemon.backup.directoryPath().?;
    @memcpy(backup_dir_buf[0..original_backup_dir.len], original_backup_dir);
    const backup_dir: []const u8 = backup_dir_buf[0..original_backup_dir.len];
    control.block(stage);
    h.daemon.backup.test_sink = &control;
    var call = BackupClientCall{ .socket_path = h.path };
    backup_thread = try std.Thread.spawn(.{}, BackupClientCall.run, .{&call});

    try control.waitEntered(stage, 10000);
    try waitBackupState(h.daemon.backup, expected_state, 5000);
    h.daemon.requestShutdown();
    const deadline = try serverTestDeadlineAfterMs(5000);
    while (!done.load(.acquire)) {
        if (try serverTestMonotonicNs() >= deadline) {
            control.release();
            if (backup_thread) |bt| bt.join();
            backup_joined = true;
            thread.join();
            thread_joined = true;
            return error.ShutdownWaitedForSink;
        }
        std.Thread.yield() catch |err| switch (err) {
            error.SystemCannotYield => {},
        };
    }
    thread.join();
    thread_joined = true;
    try testing.expect(serve_error == null);
    try testing.expect(h.daemon.finished);
    try waitClientCall(&call, 5000);
    backup_thread.?.join();
    backup_joined = true;
    if (expect_final) {
        try testing.expect(call.err != null);
    } else {
        try testing.expectEqual(@as(?anyerror, error.Canceled), call.err);
    }
    const snapshot = h.daemon.backup.activeSnapshot().?;
    try testing.expectEqual(
        if (expect_final) backup_mod.State.publishing else backup_mod.State.cancelled,
        snapshot.state,
    );
    try testing.expect(!snapshot.sink_exited);
    try testing.expect(snapshot.copy_finished);

    // The database closes while the sink is still blocked. Release the sink
    // only after the whole shutdown path, then verify cleanup used only
    // process-lifetime service memory.
    h.closeDatabase();
    try testing.expect(!snapshot.sink_exited);
    control.release();
    try waitServiceIdle(h.daemon.backup, 10000);
    if (expect_final) {
        try testing.expectEqual(@as(usize, 1), try backupNames(backup_dir, "backup-"));
        try testing.expectEqual(@as(usize, 0), try backupNames(backup_dir, ".tmp-"));
        try testing.expectEqual(@as(usize, 1), try verifyAllBackups(backup_dir));
    } else {
        try testing.expectEqual(@as(usize, 0), try backupNames(backup_dir, "backup-"));
        try testing.expectEqual(@as(usize, 0), try backupNames(backup_dir, ".tmp-"));
    }
    h.deinit();
    cleaned = true;
}

test "SIGTERM during copying, hashing and publishing cancels and cleans up without waiting for the sink" {
    try testSigtermBackupStage(.receive_write, .copying, false);
    try testSigtermBackupStage(.data_fsync, .hashing, false);
    try testSigtermBackupStage(.dir_fsync, .publishing, true);
}

test "reserved map crossing during an active backup does not cancel or grow" {
    var srv: RunningBackupServer = undefined;
    try srv.start(backupStartOptions(.{
        .max_connections = 4,
        .workers = 1,
        .map_size = 1 << 20,
        .map_reserve_size = 4 << 20,
    }));
    defer srv.deinit();
    try testing.expectEqual(@as(usize, 4 << 20), srv.h.db.map_size);
    const fill = [_]u8{'f'} ** 2048;
    var fill_round: usize = 0;
    while ((srv.h.db.dataFileSize() orelse 0) < 800 * 1024) : (fill_round += 1) {
        if (fill_round > 128) return error.FillDidNotReachNearConfiguredMap;
        var batch = try srv.h.db.writeBatch();
        for (0..16) |j| {
            var kb: [32]u8 = undefined;
            const key = try std.fmt.bufPrint(&kb, "fill-{d}-{d}", .{ fill_round, j });
            try batch.put("identities", key, &fill);
        }
        try batch.commit();
    }
    try testing.expect((srv.h.db.dataFileSize() orelse 0) < 1 << 20);

    var control: backup_file_mod.TestControl = .{};
    control.block(.receive_write);
    srv.h.daemon.backup.test_sink = &control;
    var call = BackupClientCall{ .socket_path = srv.h.path };
    const backup_thread = try std.Thread.spawn(.{}, BackupClientCall.run, .{&call});
    try control.waitEntered(.receive_write, 10000);
    try waitBackupState(srv.h.daemon.backup, .copying, 5000);

    const big = [_]u8{'b'} ** (512 * 1024);
    try srv.h.db.put("identities", "cross-boundary", &big);
    try testing.expect((srv.h.db.dataFileSize() orelse 0) > 1 << 20);
    try testing.expectEqual(@as(usize, 4 << 20), srv.h.db.map_size);
    control.release();
    backup_thread.join();
    if (call.err) |err| return err;
    const backup_path = call.path orelse return error.MissingBackupPath;
    defer std.heap.smp_allocator.free(backup_path);
    try waitServiceIdle(srv.h.daemon.backup, 5000);
    try verifyBackupManifest(backup_path);
    try srv.stop();
}

test "map growth during a real backup cancels the copy and lets the write commit" {
    var srv: RunningBackupServer = undefined;
    try srv.start(backupStartOptions(.{
        .max_connections = 4,
        .workers = 1,
        .map_size = 1 << 20,
    }));
    defer srv.deinit();
    const fill = [_]u8{'f'} ** 1000;
    var fill_index: u32 = 0;
    while (true) {
        var batch = try srv.h.db.writeBatch();
        var key_buf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "fill-{d}", .{fill_index});
        batch.put("identities", key, &fill) catch |err| switch (err) {
            error.MapFull => {
                batch.abort();
                break;
            },
            else => return err,
        };
        batch.commit() catch |err| switch (err) {
            error.MapFull => break,
            else => return err,
        };
        fill_index += 1;
        if (fill_index > 4000) return error.FillDidNotReachMapFull;
    }
    try testing.expect(fill_index > 0);

    var control: backup_file_mod.TestControl = .{};
    control.block(.receive_write);
    srv.h.daemon.backup.test_sink = &control;
    var call = BackupClientCall{ .socket_path = srv.h.path };
    const backup_thread = try std.Thread.spawn(.{}, BackupClientCall.run, .{&call});
    try control.waitEntered(.receive_write, 10000);
    try waitBackupState(srv.h.daemon.backup, .copying, 5000);

    var writer = try client_mod.Client.connect(testing.allocator, srv.h.path);
    defer writer.close();
    const big_name = [_]u8{'g'} ** 1000;
    const id = try writer.createIdentity("", &big_name, null, 0, 0, 1, 1, null);
    defer testing.allocator.free(id);
    try testing.expect(srv.h.db.map_size > 1 << 20);
    try waitClientCall(&call, 5000);
    backup_thread.join();
    try testing.expectEqual(@as(?anyerror, error.Canceled), call.err);
    try testing.expect(call.path == null);
    control.release();
    try waitServiceIdle(srv.h.daemon.backup, 5000);
    const backup_dir = srv.h.daemon.backup.directoryPath().?;
    try testing.expectEqual(@as(usize, 0), try backupNames(backup_dir, "backup-"));
    try testing.expectEqual(@as(usize, 0), try backupNames(backup_dir, ".tmp-"));
    try srv.stop();
}

test "repeated map growth races short backups" {
    var srv: RunningBackupServer = undefined;
    try srv.start(backupStartOptions(.{
        .max_connections = 4,
        .workers = 1,
        .map_size = 1 << 20,
    }));
    defer srv.deinit();
    const backup_dir = srv.h.daemon.backup.directoryPath().?;
    var control: backup_file_mod.TestControl = .{};
    srv.h.daemon.backup.test_sink = &control;
    var writer = try client_mod.Client.connect(testing.allocator, srv.h.path);
    defer writer.close();
    const fill = [_]u8{'f'} ** (64 * 1024);
    const big_name = [_]u8{'g'} ** 1000;
    var fill_index: u32 = 0;

    for (0..5) |round| {
        while (true) {
            var batch = try srv.h.db.writeBatch();
            var key_buf: [48]u8 = undefined;
            const key = try std.fmt.bufPrint(&key_buf, "race-fill-{d}-{d}", .{
                round,
                fill_index,
            });
            batch.put("identities", key, &fill) catch |err| switch (err) {
                error.MapFull => {
                    batch.abort();
                    break;
                },
                else => return err,
            };
            batch.commit() catch |err| switch (err) {
                error.MapFull => break,
                else => return err,
            };
            fill_index += 1;
            if (fill_index > 20000) return error.FillDidNotReachMapFull;
        }
        const before_size = srv.h.db.map_size;
        control.reset();
        control.block(.receive_write);
        var call = BackupClientCall{ .socket_path = srv.h.path };
        const backup_thread = try std.Thread.spawn(.{}, BackupClientCall.run, .{&call});
        var backup_joined = false;
        defer if (!backup_joined) {
            control.release();
            backup_thread.join();
        };
        try control.waitEntered(.receive_write, 10000);
        try waitBackupState(srv.h.daemon.backup, .copying, 5000);

        var write_attempts: u32 = 0;
        while (srv.h.db.map_size == before_size) : (write_attempts += 1) {
            if (write_attempts > 64) return error.WriteDidNotGrowMap;
            const id = try writer.createIdentity("", &big_name, null, 0, 0, 1, 1, null);
            testing.allocator.free(id);
        }
        try testing.expect(srv.h.db.map_size > before_size);
        try waitClientCall(&call, 5000);
        backup_thread.join();
        backup_joined = true;
        try testing.expectEqual(@as(?anyerror, error.Canceled), call.err);
        try testing.expect(call.path == null);
        control.release();
        try waitServiceIdle(srv.h.daemon.backup, 5000);
        try testing.expectEqual(@as(usize, 0), try backupNames(backup_dir, "backup-"));
        try testing.expectEqual(@as(usize, 0), try backupNames(backup_dir, ".tmp-"));
    }
    try srv.stop();
}

test "TLS backup request is refused" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    var th: TlsHarness = undefined;
    try th.start(&config, .{ .with_backup = true, .backup_clients = &.{true} });
    defer th.deinit();

    var conn = try openPkiTlsClient(alloc, &pki, th.port(), null);
    defer conn.close();
    try conn.handshake();
    try sendTlsFrame(&conn, alloc, 1, .backup, "");
    var reply = try readTlsReply(&conn, alloc);
    defer reply.deinit(alloc);
    try expectReplyTag(&reply, 1, .err);
    try testing.expect(reply.payload.len >= 3);
    try testing.expectEqual(@as(u8, @intFromEnum(ErrorCode.invalid_request)), reply.payload[0]);
    const msg_len = std.mem.readInt(u16, reply.payload[1..3], .little);
    try testing.expectEqualStrings("BackupUnixOnly", reply.payload[3 .. 3 + msg_len]);
    try testing.expectEqual(
        @as(usize, 0),
        try backupNames(th.h.daemon.backup.directoryPath().?, "backup-"),
    );
    th.stop();
    try testing.expect(th.serve_error == null);
}

// ============================================================================
// Audit read path integration tests
// ============================================================================

fn sendAuditQueryForTest(
    c: *TestClient,
    h: anytype,
    rid: u32,
    req: protocol.AuditQuery,
) !Response {
    var buf: [1024]u8 = undefined;
    const payload = try protocol.encodeAuditQueryFixed(&buf, &req);
    try c.send(rid, .audit_query, payload);
    return try c.recv(h);
}

fn expectAuditForbiddenReply(r: *const Response) !void {
    try testing.expectEqual(Tag.err, r.tag);
    const info = try r.errorInfo();
    try testing.expectEqual(ErrorCode.invalid_request, info.code);
    try testing.expectEqualStrings("AuditForbidden", info.msg);
}

fn expectInvalidAuditFrame(
    c: *TestClient,
    h: anytype,
    rid: u32,
    payload: []const u8,
) !void {
    try c.send(rid, .audit_query, payload);
    const r = try c.recv(h);
    try testing.expectEqual(Tag.err, r.tag);
    const info = try r.errorInfo();
    try testing.expectEqual(ErrorCode.invalid_request, info.code);
    try testing.expect(info.msg.len > 0 and info.msg.len <= 128);
    for (info.msg) |b| try testing.expect(b >= 0x20 and b <= 0x7e);
}

fn writeTmpText(tmp: *testing.TmpDir, name: []const u8, text: []const u8) !void {
    var file = try tmp.dir.createFile(name, .{ .truncate = true });
    defer file.close();
    try file.writeAll(text);
}

fn writeUnixPermConfig(
    tmp: *testing.TmpDir,
    uid: u32,
    first: bool,
    second: bool,
) !void {
    const text = try std.fmt.allocPrint(
        testing.allocator,
        "[client.first]\nuid = {d}\naudit_read = {s}\n" ++
            "[client.second]\ncert_uri = identityd:client/second\naudit_read = {s}\n",
        .{ uid, if (first) "true" else "false", if (second) "true" else "false" },
    );
    defer testing.allocator.free(text);
    try writeTmpText(tmp, "audit.conf", text);
}

fn writeTlsPermConfig(tmp: *testing.TmpDir, uid: u32, allowed: bool) !void {
    const text = try std.fmt.allocPrint(
        testing.allocator,
        "[client.test]\ncert_uri = identityd:client/test\naudit_read = {s}\n" ++
            "[client.local]\nuid = {d}\n",
        .{ if (allowed) "true" else "false", uid },
    );
    defer testing.allocator.free(text);
    try writeTmpText(tmp, "audit-tls.conf", text);
}

fn waitReloadSuccess(d: anytype, want: u64) !void {
    const deadline = std.time.milliTimestamp() + 5000;
    while (d.auditReloadSuccesses() < want) {
        if (std.time.milliTimestamp() >= deadline) return error.AuditReloadTimeout;
        std.Thread.sleep(std.time.ns_per_ms);
    }
}

fn waitReloadFailure(d: anytype, want: u64) !void {
    const deadline = std.time.milliTimestamp() + 5000;
    while (d.auditReloadFailures() < want) {
        if (std.time.milliTimestamp() >= deadline) return error.AuditReloadTimeout;
        std.Thread.sleep(std.time.ns_per_ms);
    }
}

test "Unix audit_read defaults false, refuses before opening a read transaction" {
    var h: Harness = undefined;
    try h.init(.{ .max_connections = 4 });
    defer h.deinit();

    var c = try h.connect();
    defer c.close();
    const w = h.worker(c.worker.?);
    try testing.expect(w.read_txn == null);

    try expectAuditForbiddenReply(&(try sendAuditQueryForTest(&c, &h, 1, .{ .kind = .status })));
    try expectAuditForbiddenReply(&(try sendAuditQueryForTest(&c, &h, 2, .{ .kind = .all, .limit = 10 })));
    try expectAuditForbiddenReply(&(try sendAuditQueryForTest(&c, &h, 3, .{
        .kind = .by_id,
        .value = "svc:x",
        .limit = 10,
    })));
    try c.send(4, .audit_query, "");
    try expectAuditForbiddenReply(&(try c.recv(&h)));
    try testing.expect(w.read_txn == null);

    // Connection remains usable for normal requests.
    const p = try encodeStrings(&.{"svc:none"});
    defer testing.allocator.free(p);
    try c.send(5, .get_identity, p);
    const not_found = try c.recv(&h);
    try testing.expectEqual(Tag.err, not_found.tag);
    try testing.expectEqual(ErrorCode.not_found, (try not_found.errorInfo()).code);
}

test "pipelined audit queries use one batch slot each so a second connection answers first" {
    var h: LmdbHarness = undefined;
    try h.init(.{
        .max_connections = 4,
        .audit_read_clients = &.{true},
    });
    defer h.deinit();

    var a = try h.connect();
    defer a.close();
    var b = try h.connect();
    defer b.close();
    try testing.expectEqual(@as(u16, 0), a.worker.?);
    try testing.expectEqual(@as(u16, 0), b.worker.?);

    // Four audit records exist so export pages return tiny, non-empty replies.
    for (0..4) |i| {
        var idbuf: [32]u8 = undefined;
        const id = try std.fmt.bufPrint(&idbuf, "svc:p-{d}", .{i});
        const p = try encodeIdentity(id, "P", null);
        defer testing.allocator.free(p);
        try a.send(@intCast(i + 1), .create_identity, p);
        try testing.expectEqual(Tag.ok, (try a.recv(&h)).tag);
    }

    const total: u32 = 32;
    var qbuf: [1024]u8 = undefined;
    const qpayload = try protocol.encodeAuditQueryFixed(&qbuf, &.{
        .kind = .all,
        .limit = 1,
    });
    for (0..total) |i| {
        try a.enqueue(@intCast(i + 100), .audit_query, qpayload);
    }
    _ = try a.pump();
    try testing.expectEqual(@as(usize, 0), a.out.items.len);

    // Batch 1: exactly one audit query from a runs; the rest wait on resume ring.
    try h.stepWorker(0);
    var a_count: u32 = 0;
    while (try a.tryRecv()) |r| {
        try testing.expectEqual(Tag.audit_page_result, r.tag);
        try testing.expectEqual(a_count + 100, r.request_id);
        a_count += 1;
    }
    try testing.expectEqual(@as(u32, 1), a_count);

    // Event-ordered interleaving: step the worker until b's get is answered,
    // checking that a's pipeline is nowhere near finished.
    const get_payload = try encodeStrings(&.{"svc:missing"});
    defer testing.allocator.free(get_payload);
    try b.send(5000, .get_identity, get_payload);
    var b_seen = false;
    var b_before_pipeline_done = false;
    var a_at_b_reply: u32 = 0;
    var steps: usize = 0;
    while (!b_seen and steps < 16) : (steps += 1) {
        try h.stepWorker(0);
        while (try a.tryRecv()) |r| {
            try testing.expectEqual(Tag.audit_page_result, r.tag);
            try testing.expectEqual(a_count + 100, r.request_id);
            a_count += 1;
        }
        if (try b.tryRecv()) |r| {
            try testing.expectEqual(@as(u32, 5000), r.request_id);
            b_seen = true;
            a_at_b_reply = a_count;
            b_before_pipeline_done = a_count < total;
        }
    }
    try testing.expect(b_seen);
    try testing.expect(b_before_pipeline_done);
    try testing.expect(a_at_b_reply < total);

    // Every queued audit query is still answered in FIFO order afterwards.
    steps = 0;
    while (a_count < total and steps < 128) : (steps += 1) {
        try h.stepWorker(0);
        while (try a.tryRecv()) |r| {
            try testing.expectEqual(Tag.audit_page_result, r.tag);
            try testing.expectEqual(a_count + 100, r.request_id);
            a_count += 1;
        }
    }
    try testing.expectEqual(total, a_count);
}

test "audit scan cursors past next_seq are refused and at next_seq end normally" {
    var h: LmdbHarness = undefined;
    try h.init(.{
        .max_connections = 2,
        .audit_read_clients = &.{true},
    });
    defer h.deinit();

    var c = try h.connect();
    defer c.close();
    for (0..4) |i| {
        var idbuf: [32]u8 = undefined;
        const id = try std.fmt.bufPrint(&idbuf, "svc:s-{d}", .{i});
        const p = try encodeIdentity(id, "S", null);
        defer testing.allocator.free(p);
        try c.send(@intCast(i + 1), .create_identity, p);
        try testing.expectEqual(Tag.ok, (try c.recv(&h)).tag);
    }
    const status_reply = try sendAuditQueryForTest(&c, &h, 50, .{ .kind = .status });
    var status_res: protocol.AuditPageResult = undefined;
    try protocol.decodeAuditPageResult(status_reply.payload(), .status, &status_res);
    const next_seq = status_res.status.next_seq;
    const block_span = audit_store.BLOOM_BLOCK_RECORDS;
    try testing.expect(next_seq > 1);

    const at_end = try sendAuditQueryForTest(&c, &h, 51, .{
        .kind = .all,
        .limit = 16,
        .cursor = .{
            .phase = .scan,
            .after_seq = next_seq,
            .after_block = (next_seq - 1) / block_span,
        },
    });
    try testing.expectEqual(Tag.audit_page_result, at_end.tag);
    var res: protocol.AuditPageResult = undefined;
    try protocol.decodeAuditPageResult(at_end.payload(), .all, &res);
    try testing.expect(!res.more);
    try testing.expectEqual(@as(u16, 0), res.item_count);
    try testing.expectEqual(protocol.AuditCursorPhase.end, res.next_cursor.phase);

    const past_seq = next_seq + 4096;
    const past_end = try sendAuditQueryForTest(&c, &h, 52, .{
        .kind = .all,
        .limit = 16,
        .cursor = .{
            .phase = .scan,
            .after_seq = past_seq,
            .after_block = (past_seq - 1) / block_span,
        },
    });
    try testing.expectEqual(Tag.err, past_end.tag);
    const info = try past_end.errorInfo();
    try testing.expectEqual(ErrorCode.invalid_request, info.code);
    try testing.expectEqualStrings("AuditCursorSequence", info.msg);
}

test "Unix audit query kinds page records and end read snapshot with request" {
    var h: LmdbHarness = undefined;
    try h.init(.{
        .max_connections = 4,
        .audit_read_clients = &.{true},
        .client_names = &.{"audit-cli"},
    });
    defer h.deinit();

    var c = try h.connect();
    defer c.close();
    const w = h.worker(c.worker.?);

    var idbuf: [32]u8 = undefined;
    for (0..6) |i| {
        const id = try std.fmt.bufPrint(&idbuf, "svc:item-{d}", .{i});
        const p = try encodeIdentity(id, "Item", null);
        defer testing.allocator.free(p);
        try c.send(@intCast(i + 1), .create_identity, p);
        try testing.expectEqual(Tag.ok, (try c.recv(&h)).tag);
    }

    var status_reply = try sendAuditQueryForTest(&c, &h, 100, .{ .kind = .status });
    try testing.expectEqual(Tag.audit_page_result, status_reply.tag);
    try testing.expect(status_reply.payload_len <= protocol.AUDIT_PAGE_BYTES_MAX);
    var status_res: protocol.AuditPageResult = undefined;
    try protocol.decodeAuditPageResult(
        status_reply.payload(),
        .status,
        &status_res,
    );
    try testing.expect(status_res.status.has_records);
    try testing.expect(status_res.status.record_count >= 6);
    try testing.expect(status_res.status.audit_bytes > 0);
    const expected_alloc = blk: {
        var rtxn = try h.db.readTxn();
        defer rtxn.abort();
        break :blk try rtxn.namespacePageStats(audit_store.NS_AUDIT);
    };
    try testing.expect(expected_alloc.pageCount() > 0);
    try testing.expect(expected_alloc.leaf_pages > 0);
    try testing.expectEqual(expected_alloc.allocatedBytes(), status_res.status.audit_bytes);
    try testing.expect(status_res.status.file_size_bytes != null);
    try testing.expect(status_res.status.file_size_bytes.? > 0);
    try testing.expect(status_res.status.fs_available_bytes != null);
    try testing.expect(status_res.status.warning_threshold_bytes != null);
    try testing.expect(status_res.status.warning_state != .not_available);
    try testing.expect(std.meta.eql(
        protocol.AuditRetention{ .days = 365 },
        status_res.status.retention,
    ));
    try testing.expect(w.read_txn == null or !w.read_txn.?.active);

    // Export pages with limit 3, following cursors until done.
    var cursor = protocol.AuditCursor{};
    var more = true;
    var exported: u64 = 0;
    var prev: ?struct { seq: u64, part: u16 } = null;
    var pages: usize = 0;
    while (more) {
        const r = try sendAuditQueryForTest(&c, &h, 200 + @as(u32, @intCast(pages)), .{
            .kind = .all,
            .limit = 3,
            .cursor = cursor,
        });
        try testing.expectEqual(Tag.audit_page_result, r.tag);
        var res: protocol.AuditPageResult = undefined;
        try protocol.decodeAuditPageResult(r.payload(), .all, &res);
        try testing.expect(res.item_count <= 3);
        try testing.expect(r.payload_len <= protocol.AUDIT_PAGE_BYTES_MAX);
        for (res.items[0..res.item_count]) |item| {
            if (prev) |p| {
                try testing.expect(item.sequence > p.seq or
                    (item.sequence == p.seq and item.part > p.part));
            }
            prev = .{ .seq = item.sequence, .part = item.part };
            _ = try audit_store.decodeRecord(item.value);
            exported += 1;
        }
        cursor = res.next_cursor;
        more = res.more;
        pages += 1;
        try testing.expect(pages < 50);
    }
    try testing.expectEqual(status_res.status.record_count, exported);

    // Lookup by id over wire.
    const by_id = try sendAuditQueryForTest(&c, &h, 300, .{
        .kind = .by_id,
        .value = "svc:item-2",
        .limit = 16,
    });
    try testing.expectEqual(Tag.audit_page_result, by_id.tag);
    var id_res: protocol.AuditPageResult = undefined;
    try protocol.decodeAuditPageResult(by_id.payload(), .by_id, &id_res);
    try testing.expectEqual(@as(u16, 1), id_res.item_count);
    const id_rec = try audit_store.decodeRecord(id_res.items[0].value);
    try testing.expectEqualStrings("svc:item-2", id_rec.id.?);

    // Direct wire query by client decodes at most 16 records per request.
    cursor = .{};
    more = true;
    var client_matches: u64 = 0;
    pages = 0;
    while (more) {
        const r = try sendAuditQueryForTest(&c, &h, 400 + @as(u32, @intCast(pages)), .{
            .kind = .by_client,
            .value = "audit-cli",
            .limit = 4,
            .cursor = cursor,
        });
        var res: protocol.AuditPageResult = undefined;
        try protocol.decodeAuditPageResult(r.payload(), .by_client, &res);
        try testing.expect(res.scanned <= protocol.AUDIT_SCAN_DECODED_MAX);
        for (res.items[0..res.item_count]) |item| {
            const d = try audit_store.decodeRecord(item.value);
            try testing.expectEqualStrings("audit-cli", d.client);
            client_matches += 1;
        }
        cursor = res.next_cursor;
        more = res.more;
        pages += 1;
        try testing.expect(pages < 50);
    }
    try testing.expect(client_matches >= 6);

    // Time range on the open block and closed-block state path shape.
    const wall = status_res.status.oldest_wall_sec;
    const tr = try sendAuditQueryForTest(&c, &h, 500, .{
        .kind = .time_range,
        .start_sec = wall,
        .end_sec = wall,
        .limit = 16,
    });
    try testing.expectEqual(Tag.audit_page_result, tr.tag);
    var tr_res: protocol.AuditPageResult = undefined;
    try protocol.decodeAuditPageResult(tr.payload(), .time_range, &tr_res);
    try testing.expect(tr_res.item_count >= 1);
    try testing.expect(w.read_txn == null or !w.read_txn.?.active);
}

test "audit query over wire rejects invalid kind, values, ranges, limits, cursors" {
    var h: LmdbHarness = undefined;
    try h.init(.{ .max_connections = 4, .audit_read_clients = &.{true} });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    var rid: u32 = 1;
    const invalid_queries = [_]protocol.AuditQuery{
        .{ .kind = .by_id, .value = "", .limit = 10 },
        .{ .kind = .by_client, .value = "bad name", .limit = 10 },
        .{ .kind = .by_client, .value = "", .limit = 10 },
        .{ .kind = .all, .value = "not-empty", .limit = 10 },
        .{ .kind = .status, .value = "x", .limit = 10 },
        .{ .kind = .all, .start_sec = 50, .end_sec = 10, .limit = 10 },
        .{ .kind = .time_range, .start_sec = 50, .end_sec = 10, .limit = 10 },
        .{ .kind = .by_id, .value = "svc:x", .limit = 0 },
        .{ .kind = .by_id, .value = "svc:x", .limit = 17 },
        .{ .kind = .by_id, .value = "svc:x", .limit = 65535 },
        .{ .kind = .by_id, .value = "svc:x", .start_sec = 1, .limit = 10 },
        .{ .kind = .by_id, .value = "svc:x", .cursor = .{ .phase = .scan, .after_seq = 1, .after_block = 0 }, .limit = 10 },
        .{ .kind = .by_id, .value = "svc:x", .cursor = .{ .phase = .block_records, .after_seq = 0, .after_block = 0 }, .limit = 10 },
        .{ .kind = .by_id, .value = "svc:x", .cursor = .{ .phase = .block_records, .after_seq = 5000, .after_block = 0 }, .limit = 10 },
        .{ .kind = .by_id, .value = "svc:x", .cursor = .{ .phase = .block_meta, .after_block = 99 }, .limit = 10 },
        .{ .kind = .all, .cursor = .{ .phase = .end, .after_seq = 2 }, .limit = 10 },
    };
    for (invalid_queries) |q| {
        var buf: [1024]u8 = undefined;
        const p = try protocol.encodeAuditQueryFixed(&buf, &q);
        try expectInvalidAuditFrame(&c, &h, rid, p);
        rid += 1;
    }

    // A limit of 17 is above the 16-record cap and refused on the wire by name.
    for ([_]protocol.AuditQueryKind{ .all, .by_id, .by_client, .time_range }) |kind| {
        var buf: [1024]u8 = undefined;
        const q = protocol.AuditQuery{
            .kind = kind,
            .value = if (kind == .by_id) "svc:x" else if (kind == .by_client) "c1" else "",
            .limit = 17,
        };
        const p = try protocol.encodeAuditQueryFixed(&buf, &q);
        try c.send(rid, .audit_query, p);
        const r = try c.recv(&h);
        try testing.expectEqual(Tag.err, r.tag);
        const info = try r.errorInfo();
        try testing.expectEqual(ErrorCode.invalid_request, info.code);
        try testing.expectEqualStrings("AuditLimitInvalid", info.msg);
        rid += 1;
    }

    // Unknown kind byte and unknown cursor phase byte.
    const base_req = protocol.AuditQuery{
        .kind = .by_id,
        .value = "svc:x",
        .limit = 16,
    };
    var canonical: [256]u8 = undefined;
    const base = try protocol.encodeAuditQueryFixed(&canonical, &base_req);
    var base_buf: [256]u8 = undefined;
    for ([_]u8{ 0, 6, 255 }) |bad_kind| {
        @memcpy(base_buf[0..base.len], base);
        base_buf[0] = bad_kind;
        try expectInvalidAuditFrame(&c, &h, rid, base_buf[0..base.len]);
        rid += 1;
    }
    {
        @memcpy(base_buf[0..base.len], base);
        const phase_off = 37 + "svc:x".len;
        base_buf[phase_off] = 200;
        try expectInvalidAuditFrame(&c, &h, rid, base_buf[0..base.len]);
        rid += 1;
    }

    // Every proper prefix truncation fails cleanly; trailing byte fails.
    for (0..base.len) |cut| {
        try expectInvalidAuditFrame(&c, &h, rid, base[0..cut]);
        rid += 1;
    }
    {
        var trail: [256]u8 = undefined;
        @memcpy(trail[0..base.len], base);
        trail[base.len] = 0;
        try expectInvalidAuditFrame(&c, &h, rid, trail[0 .. base.len + 1]);
        rid += 1;
    }

    // Still alive and authorized after every refusal.
    const ok = try sendAuditQueryForTest(&c, &h, rid, .{ .kind = .status });
    try testing.expectEqual(Tag.audit_page_result, ok.tag);
}

test "stored audit damage over wire reports sequence or block and server keeps serving" {
    var h: LmdbHarness = undefined;
    try h.init(.{ .max_connections = 4, .audit_read_clients = &.{true} });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    const w = h.worker(c.worker.?);

    // Declare block 0 closed by setting stored next_seq above block 0, with a
    // present record but no filter or state: missing filter on a block that
    // still has records is damage (unlike a fully removed block).
    {
        var rt = try h.db.readTxn();
        var st = (try audit_store.AuditStore(LmdbBackend).loadStateIn(&rt)).?;
        rt.abort();
        st.next_seq = 4097;
        var sbuf: [audit_store.MAX_STATE_BYTES]u8 = undefined;
        const raw = try audit_store.encodeState(&sbuf, &st);
        var rbuf: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
        const rec_raw = try audit_store.encodeRecord(&rbuf, &.{
            .op = .set_password,
            .wall_sec = 10,
            .wall_nsec = 0,
            .guard_sec = 10,
            .guard_nsec = 0,
            .log_id = st.log_id,
            .client = "c1",
            .transport = @intFromEnum(audit_store.Transport.unix),
            .peer_uid = 1001,
            .id = "svc:x",
        });
        var kbuf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
        const rkey = audit_store.recordKey(&kbuf, 1, 0);
        var batch = try h.db.writeBatch();
        try batch.put(audit_store.NS_AUDIT_META, audit_store.KEY_STATE, raw);
        try batch.put(audit_store.NS_AUDIT, rkey, rec_raw);
        try batch.commit();
    }

    const miss_filter = try sendAuditQueryForTest(&c, &h, 1, .{
        .kind = .by_id,
        .value = "svc:x",
        .limit = 16,
    });
    try testing.expectEqual(Tag.err, miss_filter.tag);
    {
        const info = try miss_filter.errorInfo();
        try testing.expectEqual(ErrorCode.internal, info.code);
        try testing.expect(std.mem.indexOf(u8, info.msg, "AuditFilterMissing") != null);
        try testing.expect(std.mem.indexOf(u8, info.msg, "block=0") != null);
    }
    try testing.expect(w.read_txn == null or !w.read_txn.?.active);

    // Repair filter, then observe missing block state by name, then repair state.
    var zero_filter: [audit_store.BLOOM_BYTES]u8 = undefined;
    audit_store.bloomClear(&zero_filter);
    {
        var kb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        try h.db.put(
            audit_store.NS_AUDIT_META,
            audit_store.blockKey(&kb, audit_store.FILTER_PREFIX, 0),
            &zero_filter,
        );
    }
    const ok_by_id = try sendAuditQueryForTest(&c, &h, 2, .{
        .kind = .by_id,
        .value = "svc:x",
        .limit = 16,
    });
    try testing.expectEqual(Tag.audit_page_result, ok_by_id.tag);

    const miss_state = try sendAuditQueryForTest(&c, &h, 3, .{
        .kind = .time_range,
        .start_sec = 0,
        .end_sec = 500,
        .limit = 16,
    });
    try testing.expectEqual(Tag.err, miss_state.tag);
    {
        const info = try miss_state.errorInfo();
        try testing.expectEqual(ErrorCode.internal, info.code);
        try testing.expect(std.mem.indexOf(u8, info.msg, "AuditBlockStateMissing") != null);
        try testing.expect(std.mem.indexOf(u8, info.msg, "block=0") != null);
    }
    {
        const bs = audit_store.BlockState{
            .min_wall_sec = 100,
            .min_wall_nsec = 0,
            .max_wall_sec = 100,
            .max_wall_nsec = 0,
        };
        var bbuf: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
        const raw = try audit_store.encodeBlockState(&bbuf, &bs);
        var kb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        try h.db.put(
            audit_store.NS_AUDIT_META,
            audit_store.blockKey(&kb, audit_store.BLOCK_STATE_PREFIX, 0),
            raw,
        );
    }
    const ok_time = try sendAuditQueryForTest(&c, &h, 4, .{
        .kind = .time_range,
        .start_sec = 0,
        .end_sec = 500,
        .limit = 16,
    });
    try testing.expectEqual(Tag.audit_page_result, ok_time.tag);

    // Undecodable stored record is not skipped and names its sequence/part.
    {
        var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
        try h.db.put(
            audit_store.NS_AUDIT,
            audit_store.recordKey(&kb, 1, 0),
            &[_]u8{ 0xff, 0x00 },
        );
    }
    const bad_rec = try sendAuditQueryForTest(&c, &h, 5, .{
        .kind = .all,
        .limit = 16,
    });
    try testing.expectEqual(Tag.err, bad_rec.tag);
    {
        const info = try bad_rec.errorInfo();
        try testing.expectEqual(ErrorCode.internal, info.code);
        try testing.expect(std.mem.indexOf(u8, info.msg, "AuditRecordDecode") != null);
        try testing.expect(std.mem.indexOf(u8, info.msg, "seq=1") != null);
        try testing.expect(std.mem.indexOf(u8, info.msg, "part=0") != null);
    }
    try testing.expect(w.read_txn == null or !w.read_txn.?.active);
    const after_bad = try sendAuditQueryForTest(&c, &h, 6, .{
        .kind = .all,
        .limit = 16,
        .cursor = .{ .phase = .scan, .after_block = 0, .after_seq = 2, .after_part = 0 },
    });
    try testing.expectEqual(Tag.audit_page_result, after_bad.tag);
}

test "audit read requests allocate nothing on LMDB worker path" {
    var h: LmdbHarness = undefined;
    try h.init(.{ .max_connections = 4, .audit_read_clients = &.{true} });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();
    const w = h.worker(c.worker.?);

    // Warm read transaction handle and cached cursors.
    const warm = try sendAuditQueryForTest(&c, &h, 1, .{ .kind = .status });
    try testing.expectEqual(Tag.audit_page_result, warm.tag);
    const before = w.stats.read_allocations;
    for (0..12) |i| {
        const req = switch (i % 3) {
            0 => protocol.AuditQuery{ .kind = .status },
            1 => protocol.AuditQuery{ .kind = .all, .limit = 16 },
            else => protocol.AuditQuery{ .kind = .by_id, .value = "svc:absent", .limit = 16 },
        };
        const r = try sendAuditQueryForTest(&c, &h, @intCast(i + 10), req);
        try testing.expectEqual(Tag.audit_page_result, r.tag);
        try testing.expect(w.read_txn == null or !w.read_txn.?.active);
    }
    try testing.expectEqual(before, w.stats.read_allocations);
}

test "SIGHUP permission reload changes Unix audit_read and failed reload keeps old bits" {
    var reload_tmp = testing.tmpDir(.{});
    defer reload_tmp.cleanup();
    const uid: u32 = @intCast(std.posix.geteuid());
    try writeUnixPermConfig(&reload_tmp, uid, false, true);
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const config_path = try reload_tmp.dir.realpath("audit.conf", &path_buf);

    var h: Harness = undefined;
    try h.init(.{
        .max_connections = 4,
        .client_names = &.{ "first", "second" },
        .audit_read_clients = &.{ false, false },
        .config_path = config_path,
    });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    try expectAuditForbiddenReply(&(try sendAuditQueryForTest(&c, &h, 1, .{ .kind = .status })));

    // SIGHUP path grants first and revokes second (not mapped to this socket).
    try writeUnixPermConfig(&reload_tmp, uid, true, false);
    h.daemon.handleHangup();
    try waitReloadSuccess(&h.daemon, 1);
    try testing.expect(h.daemon.audit_read_bits[0].load(.acquire) == 1);
    try testing.expect(h.daemon.audit_read_bits[1].load(.acquire) == 0);
    const granted = try sendAuditQueryForTest(&c, &h, 2, .{ .kind = .status });
    try testing.expectEqual(Tag.audit_page_result, granted.tag);

    // Non-boolean permission in reloaded file is rejected and keeps prior grant.
    const bad_text = try std.fmt.allocPrint(
        testing.allocator,
        "[client.first]\nuid = {d}\naudit_read = yes\n[client.second]\n" ++
            "cert_uri = identityd:client/second\naudit_read = false\n",
        .{uid},
    );
    defer testing.allocator.free(bad_text);
    try writeTmpText(&reload_tmp, "audit.conf", bad_text);
    h.daemon.handleHangup();
    try waitReloadFailure(&h.daemon, 1);
    const still_granted = try sendAuditQueryForTest(&c, &h, 3, .{ .kind = .status });
    try testing.expectEqual(Tag.audit_page_result, still_granted.tag);

    // A valid reload revoking the permission applies to the open connection.
    try writeUnixPermConfig(&reload_tmp, uid, false, false);
    h.daemon.handleHangup();
    try waitReloadSuccess(&h.daemon, 2);
    try expectAuditForbiddenReply(&(try sendAuditQueryForTest(&c, &h, 4, .{ .kind = .status })));
}

test "TLS clients need audit_read and permission reload applies on open TLS connection" {
    var reload_tmp = testing.tmpDir(.{});
    defer reload_tmp.cleanup();
    const uid: u32 = @intCast(std.posix.geteuid());
    try writeTlsPermConfig(&reload_tmp, uid, false);
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const config_path = try reload_tmp.dir.realpath("audit-tls.conf", &path_buf);

    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try TestPki.init(alloc);
    defer pki.deinit();
    var config = try testTlsConfig(alloc, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    var th: TlsHarness = undefined;
    try th.start(&config, .{
        .audit_read_clients = &.{false},
        .config_path = config_path,
    });
    defer th.deinit();

    var conn = try openPkiTlsClient(alloc, &pki, th.port(), null);
    defer conn.close();
    try conn.handshake();

    var qbuf: [256]u8 = undefined;
    const status_req = protocol.AuditQuery{ .kind = .status };
    const qstatus = try protocol.encodeAuditQueryFixed(&qbuf, &status_req);
    try sendTlsFrame(&conn, alloc, 1, .audit_query, qstatus);
    {
        var reply = try readTlsReply(&conn, alloc);
        defer reply.deinit(alloc);
        try expectReplyTag(&reply, 1, .err);
        try testing.expectEqual(@as(u8, @intFromEnum(ErrorCode.invalid_request)), reply.payload[0]);
        try testing.expect(std.mem.indexOf(u8, reply.payload, "AuditForbidden") != null);
    }

    try writeTlsPermConfig(&reload_tmp, uid, true);
    th.h.daemon.requestAuditPermissionReload();
    try waitReloadSuccess(&th.h.daemon, 1);
    try sendTlsFrame(&conn, alloc, 2, .audit_query, qstatus);
    {
        var reply = try readTlsReply(&conn, alloc);
        defer reply.deinit(alloc);
        try expectReplyTag(&reply, 2, .audit_page_result);
        var res: protocol.AuditPageResult = undefined;
        try protocol.decodeAuditPageResult(reply.payload, .status, &res);
        try testing.expect(std.meta.eql(
            protocol.AuditRetention{ .days = 365 },
            res.status.retention,
        ));
    }

    try writeTlsPermConfig(&reload_tmp, uid, false);
    th.h.daemon.requestAuditPermissionReload();
    try waitReloadSuccess(&th.h.daemon, 2);
    try sendTlsFrame(&conn, alloc, 3, .audit_query, qstatus);
    {
        var reply = try readTlsReply(&conn, alloc);
        defer reply.deinit(alloc);
        try expectReplyTag(&reply, 3, .err);
        try testing.expect(std.mem.indexOf(u8, reply.payload, "AuditForbidden") != null);
    }
    th.stop();
    try testing.expect(th.serve_error == null);
}

test "seeded mutations of audit_query frames are answered without crashes" {
    var h: LmdbHarness = undefined;
    try h.init(.{ .max_connections = 4, .audit_read_clients = &.{true} });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    // Put a few real records into the log before mutating queries.
    for (0..3) |i| {
        var idbuf: [32]u8 = undefined;
        const id = try std.fmt.bufPrint(&idbuf, "svc:mut-{d}", .{i});
        const p = try encodeIdentity(id, "M", null);
        defer testing.allocator.free(p);
        try c.send(@intCast(i + 1), .create_identity, p);
        try testing.expectEqual(Tag.ok, (try c.recv(&h)).tag);
    }

    var bases: [4][512]u8 = undefined;
    var base_lens: [4]usize = undefined;
    const base_reqs = [_]protocol.AuditQuery{
        .{ .kind = .by_id, .value = "svc:mut-1", .limit = 16 },
        .{ .kind = .all, .limit = 16 },
        .{ .kind = .by_client, .value = "test", .limit = 16 },
        .{ .kind = .time_range, .start_sec = 1, .end_sec = 4_000_000_000, .limit = 16 },
    };
    for (base_reqs, 0..) |req, i| {
        const encoded = try protocol.encodeAuditQueryFixed(&bases[i], &req);
        base_lens[i] = encoded.len;
    }

    var prng = std.Random.DefaultPrng.init(0x5eed_46a9_71c3);
    const rand = prng.random();
    const iterations = 2000;
    for (0..iterations) |i| {
        const bi = i % bases.len;
        const base_len = base_lens[bi];
        var buf: [1024]u8 = undefined;
        @memcpy(buf[0..base_len], bases[bi][0..base_len]);
        var payload: []u8 = buf[0..base_len];
        var expect_invalid = false;
        switch (i % 5) {
            0 => {
                const pos = rand.uintLessThan(usize, base_len);
                const mask: u8 = @as(u8, @intCast(rand.uintLessThan(u16, 255))) + 1;
                payload[pos] ^= mask;
            },
            1 => {
                const cut = rand.uintLessThan(usize, base_len);
                payload = buf[0..cut];
                expect_invalid = true;
            },
            2 => {
                buf[base_len] = @intCast(rand.uintLessThan(u16, 256));
                payload = buf[0 .. base_len + 1];
                expect_invalid = true;
            },
            3 => {
                const pos = rand.uintLessThan(usize, base_len);
                payload[pos] = @intCast(rand.uintLessThan(u16, 256));
            },
            4 => {
                // Bias toward cursor and limit tail bytes.
                const pos = 19 + rand.uintLessThan(usize, base_len - 19);
                payload[pos] ^= 0xff;
            },
            else => unreachable,
        }

        const req_id: u32 = @intCast(i + 100);
        try c.send(req_id, .audit_query, payload);
        const r = try c.recv(&h);
        try testing.expectEqual(req_id, r.request_id);
        if (expect_invalid) try testing.expectEqual(Tag.err, r.tag);
        switch (r.tag) {
            .audit_page_result => {
                try testing.expect(payload.len > 0 and !expect_invalid);
                const kind = std.meta.intToEnum(protocol.AuditQueryKind, payload[0]) catch
                    return error.MutationPageForBadKind;
                try testing.expect(r.payload_len <= protocol.AUDIT_PAGE_BYTES_MAX);
                var res: protocol.AuditPageResult = undefined;
                try protocol.decodeAuditPageResult(r.payload(), kind, &res);
                try testing.expect(res.item_count <= protocol.AUDIT_PAGE_RECORDS_MAX);
                try testing.expect(res.filters_probed <= protocol.AUDIT_FILTER_PROBES_MAX);
            },
            .err => {
                const info = try r.errorInfo();
                try testing.expect(info.msg.len > 0);
                for (info.msg) |b| try testing.expect(b >= 0x20 and b <= 0x7e);
            },
            else => return error.UnexpectedMutationReplyTag,
        }
    }

    const final_status = try sendAuditQueryForTest(&c, &h, 99999, .{ .kind = .status });
    try testing.expectEqual(Tag.audit_page_result, final_status.tag);
}

test "Unix audit_expunge permission gate, receipt answer and status last summary" {
    // Default false: refuses before decoding payload, names no target id.
    {
        var h: LmdbHarness = undefined;
        try h.init(.{ .max_connections = 4, .audit_read_clients = &.{true} });
        defer h.deinit();
        var c = try h.connect();
        defer c.close();
        var pbuf: [256]u8 = undefined;
        const payload = try protocol.encodeAuditExpungeFixed(&pbuf, "u:secret-person-1");
        try c.send(1, .audit_expunge, payload);
        {
            const r = try c.recv(&h);
            try testing.expectEqual(Tag.err, r.tag);
            const info = try r.errorInfo();
            try testing.expectEqual(ErrorCode.invalid_request, info.code);
            try testing.expectEqualStrings("AuditExpungeForbidden", info.msg);
            try testing.expect(std.mem.indexOf(u8, info.msg, "u:secret-person-1") == null);
        }
        try c.send(2, .audit_expunge, "");
        {
            const r = try c.recv(&h);
            try testing.expectEqual(Tag.err, r.tag);
            const info = try r.errorInfo();
            try testing.expectEqualStrings("AuditExpungeForbidden", info.msg);
        }
    }

    // Permission true on Unix: accepted at once with receipt id; summary lands.
    {
        var h: LmdbHarness = undefined;
        try h.init(.{
            .max_connections = 4,
            .audit_read_clients = &.{true},
            .audit_expunge_clients = &.{true},
        });
        defer h.deinit();
        var c = try h.connect();
        defer c.close();
        const target = "u:absent-person-expunge";
        var pbuf: [256]u8 = undefined;
        const payload = try protocol.encodeAuditExpungeFixed(&pbuf, target);
        try c.send(10, .audit_expunge, payload);
        var receipt_hex: [32]u8 = undefined;
        {
            const r = try c.recv(&h);
            try testing.expectEqual(Tag.ok, r.tag);
            var dec = protocol.FieldDecoder.init(r.payload());
            const s = try dec.readStr();
            try testing.expectEqual(@as(usize, 32), s.len);
            try testing.expectEqual(@as(usize, 0), dec.remaining().len);
            @memcpy(&receipt_hex, s);
        }

        var finished_status: ?protocol.AuditStatus = null;
        const deadline = std.time.milliTimestamp() + 10_000;
        while (std.time.milliTimestamp() < deadline) {
            const r = try sendAuditQueryForTest(&c, &h, 11, .{ .kind = .status });
            try testing.expectEqual(Tag.audit_page_result, r.tag);
            var page: protocol.AuditPageResult = undefined;
            try protocol.decodeAuditPageResult(r.payload(), .status, &page);
            if (!page.status.expunge_running) {
                finished_status = page.status;
                break;
            }
            try testing.expect(std.mem.indexOf(u8, r.payload(), target) == null);
            std.Thread.sleep(2 * std.time.ns_per_ms);
        }
        const fs = finished_status orelse return error.ExpungeDidNotFinish;
        try testing.expectEqual(@as(u64, 0), fs.expunge_failures);
        try std.testing.expect(fs.expunge_last_receipt_id != null);

        var expected_receipt: [16]u8 = undefined;
        _ = try std.fmt.hexToBytes(&expected_receipt, &receipt_hex);
        try std.testing.expectEqual(expected_receipt, fs.expunge_last_receipt_id.?);

        // Target absent from audit; a second job gets a distinct receipt id.
        try c.send(12, .audit_expunge, payload);
        {
            const r = try c.recv(&h);
            try testing.expectEqual(Tag.ok, r.tag);
            var dec = protocol.FieldDecoder.init(r.payload());
            const s = try dec.readStr();
            try testing.expect(!std.mem.eql(u8, s, &receipt_hex));
        }
    }
}

test "active expunge target answers not_found on set_password and AuditExpungeBusy on other writes" {
    var h: LmdbHarness = undefined;
    try h.init(.{
        .max_connections = 4,
        .audit_read_clients = &.{true},
        .audit_expunge_clients = &.{true},
    });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    // Three recorded writes so sequences 1..3 exist, then corrupt middle
    // sequence 2 so status (which decodes oldest and newest) still answers
    // while the expunge job blocks at seq 2 for 60 s without test sleeps.
    for ([_][]const u8{ "svc:exp-busy-seed-1", "svc:exp-busy-seed-2", "svc:exp-busy-seed-3" }, 0..) |id, i| {
        const seed_name = try encodeIdentity(id, "Seed", null);
        defer testing.allocator.free(seed_name);
        try c.send(@intCast(i + 1), .create_identity, seed_name);
        try testing.expectEqual(Tag.ok, (try c.recv(&h)).tag);
    }

    var key_buf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
    {
        var batch = try h.db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        try batch.put(
            audit_store.NS_AUDIT,
            audit_store.recordKey(&key_buf, 2, 0),
            "\xff\xffcorrupt-record",
        );
        done = true;
        try batch.commit();
    }

    const target = "u:exp-busy-doc-target";
    var pbuf: [256]u8 = undefined;
    const exp_payload = try protocol.encodeAuditExpungeFixed(&pbuf, target);
    try c.send(50, .audit_expunge, exp_payload);
    try testing.expectEqual(Tag.ok, (try c.recv(&h)).tag);

    var rid: u32 = 100;
    var blocked = false;
    while (rid < 5000) : (rid += 1) {
        const r = try sendAuditQueryForTest(&c, &h, rid, .{ .kind = .status });
        try testing.expectEqual(Tag.audit_page_result, r.tag);
        var page: protocol.AuditPageResult = undefined;
        try protocol.decodeAuditPageResult(r.payload(), .status, &page);
        if (page.status.expunge_running and page.status.expunge_blocked) {
            blocked = true;
            break;
        }
    }
    try testing.expect(blocked);

    // set_password is answered by worker identity pre-check before writer.
    {
        const r = try sendPasswordRequest(&c, &h, rid, .set_password, target, "pw");
        rid += 1;
        try testing.expectEqual(Tag.err, r.tag);
        const info = try r.errorInfo();
        try testing.expectEqual(ErrorCode.not_found, info.code);
        try testing.expectEqualStrings("IdentityNotFound", info.msg);
    }

    // Other writes naming the target reach writer apply and get busy detail.
    const set_handle = try encodeSetHandle(target, "eh", 1);
    defer testing.allocator.free(set_handle);
    const set_totp = try encodeSetTotpRequest(target, null);
    defer testing.allocator.free(set_totp);
    const verify_totp = try encodeVerifyTotpRequest(target, "123456");
    defer testing.allocator.free(verify_totp);
    const rm_cred = try encodeRemoveCredentialRequest(target, 0);
    defer testing.allocator.free(rm_cred);
    const del_id = try encodeStrings(&.{target});
    defer testing.allocator.free(del_id);
    const rm_edge = try encodeEdgeRequest(target, "member_of", "u:other", null);
    defer testing.allocator.free(rm_edge);

    const cases = [_]struct { tag: Tag, payload: []const u8 }{
        .{ .tag = .set_handle, .payload = set_handle },
        .{ .tag = .set_totp, .payload = set_totp },
        .{ .tag = .verify_totp, .payload = verify_totp },
        .{ .tag = .remove_credential, .payload = rm_cred },
        .{ .tag = .delete_identity, .payload = del_id },
        .{ .tag = .remove_edge, .payload = rm_edge },
        .{ .tag = .audit_expunge, .payload = exp_payload },
    };
    for (cases) |case| {
        try c.send(rid, case.tag, case.payload);
        const r = try c.recv(&h);
        try testing.expectEqual(rid, r.request_id);
        rid += 1;
        try testing.expectEqual(Tag.err, r.tag);
        const info = try r.errorInfo();
        try testing.expectEqual(ErrorCode.busy, info.code);
        try testing.expectEqualStrings("AuditExpungeBusy", info.msg);
    }

    // verify_password on target answers false, not busy.
    {
        const r = try sendPasswordRequest(&c, &h, rid, .verify_password, target, "pw");
        try testing.expectEqual(Tag.bool_result, r.tag);
        try testing.expectEqualSlices(u8, &.{0}, r.payload());
    }
}

test "SIGHUP reload toggles Unix audit_expunge and invalid expunge reload keeps old bits" {
    var reload_tmp = testing.tmpDir(.{});
    defer reload_tmp.cleanup();
    const uid: u32 = @intCast(std.posix.geteuid());
    const text1 = try std.fmt.allocPrint(
        testing.allocator,
        "[client.first]\nuid = {d}\naudit_expunge = true\n[client.admin]\nuid = {d}\n",
        .{ uid, uid +| 100_000 },
    );
    defer testing.allocator.free(text1);
    try writeTmpText(&reload_tmp, "exp.conf", text1);
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const config_path = try reload_tmp.dir.realpath("exp.conf", &path_buf);

    var h: LmdbHarness = undefined;
    try h.init(.{
        .max_connections = 4,
        .client_names = &.{"first"},
        .audit_expunge_clients = &.{true},
        .config_path = config_path,
    });
    defer h.deinit();
    var c = try h.connect();
    defer c.close();

    var pbuf: [256]u8 = undefined;
    const target = "u:no-such-expunge-id";
    const payload = try protocol.encodeAuditExpungeFixed(&pbuf, target);
    try c.send(1, .audit_expunge, payload);
    try testing.expectEqual(Tag.ok, (try c.recv(&h)).tag);

    // Disable via SIGHUP.
    const text2 = try std.fmt.allocPrint(
        testing.allocator,
        "[client.first]\nuid = {d}\naudit_expunge = false\n[client.admin]\nuid = {d}\n",
        .{ uid, uid +| 100_000 },
    );
    defer testing.allocator.free(text2);
    try writeTmpText(&reload_tmp, "exp.conf", text2);
    h.daemon.requestAuditPermissionReload();
    try waitReloadSuccess(&h.daemon, 1);
    try c.send(2, .audit_expunge, payload);
    {
        const r = try c.recv(&h);
        try testing.expectEqual(Tag.err, r.tag);
        const info = try r.errorInfo();
        try testing.expectEqualStrings("AuditExpungeForbidden", info.msg);
    }

    // Invalid expunge without uid fails full validate and keeps old false bit.
    const text3 = try std.fmt.allocPrint(
        testing.allocator,
        "[client.first]\nuid = {d}\naudit_expunge = true\n[client.bad]\ncert_uri = identityd:client/bad\naudit_expunge = true\n",
        .{uid},
    );
    defer testing.allocator.free(text3);
    try writeTmpText(&reload_tmp, "exp.conf", text3);
    h.daemon.requestAuditPermissionReload();
    try waitReloadFailure(&h.daemon, 1);
    try testing.expect(h.daemon.audit_expunge_bits[0].load(.acquire) == 0);
    try c.send(3, .audit_expunge, payload);
    {
        const r = try c.recv(&h);
        try testing.expectEqual(Tag.err, r.tag);
        const info = try r.errorInfo();
        try testing.expectEqualStrings("AuditExpungeForbidden", info.msg);
    }
}

test "TLS audit_expunge answers AuditExpungeForbidden even with permission true" {
    var reload_tmp = testing.tmpDir(.{});
    defer reload_tmp.cleanup();
    const euid: u32 = @intCast(std.posix.geteuid());
    const tls_uid: u32 = if (euid == 50001) 50002 else 50001;
    const text = try std.fmt.allocPrint(
        testing.allocator,
        "[client.test]\ncert_uri = identityd:client/test\nuid = {d}\naudit_expunge = true\naudit_read = true\n[client.local]\nuid = {d}\n",
        .{ tls_uid, euid },
    );
    defer testing.allocator.free(text);
    try writeTmpText(&reload_tmp, "audit-tls-exp.conf", text);
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const config_path = try reload_tmp.dir.realpath("audit-tls-exp.conf", &path_buf);

    var pki = try TestPki.init(testing.allocator);
    defer pki.deinit();
    var config = try testTlsConfig(testing.allocator, &pki, .prefer, "ca-issuing.pem");
    defer config.deinit();
    var th: TlsHarness = undefined;
    try th.start(&config, .{
        .audit_read_clients = &.{true},
        .audit_expunge_clients = &.{true},
        .config_path = config_path,
    });
    defer th.deinit();

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const calloc = arena_state.allocator();
    var conn = try openPkiTlsClient(calloc, &pki, th.port(), null);
    defer conn.close();
    try conn.handshake();

    var qbuf: [256]u8 = undefined;
    const payload = try protocol.encodeAuditExpungeFixed(&qbuf, "u:tls-target-secret");
    try sendTlsFrame(&conn, calloc, 1, .audit_expunge, payload);
    {
        var reply = try readTlsReply(&conn, calloc);
        defer reply.deinit(calloc);
        try expectReplyTag(&reply, 1, .err);
        try testing.expectEqual(@as(u8, @intFromEnum(ErrorCode.invalid_request)), reply.payload[0]);
        try testing.expect(std.mem.indexOf(u8, reply.payload, "AuditExpungeForbidden") != null);
        try testing.expect(std.mem.indexOf(u8, reply.payload, "u:tls-target-secret") == null);
    }
    th.stop();
    try testing.expect(th.serve_error == null);
}

/// Deadline-bounded synchronous batch pump for drain tests: never enters
/// `ep.wait`, so a stuck drain fails with `error.WorkerDidNotFinishDrain`.
fn expectWorkerFinishedWithin(w: anytype, max_batches: usize) !void {
    const deadline = std.time.nanoTimestamp() + 5 * std.time.ns_per_s;
    var batches: usize = 0;
    while (!w.done) {
        if (batches >= max_batches or std.time.nanoTimestamp() > deadline) {
            return error.WorkerDidNotFinishDrain;
        }
        _ = w.testEndBatch();
        batches += 1;
    }
}

/// Registers deferred crypto-style replies until their reply reservations
/// stop backpressure dispatch, and pauses the connection on backpressure.
fn pauseWithDeferredReplies(w: anytype, slot: u32, base_job: u64, waiting_flag: bool) usize {
    const conn = &w.slots[slot];
    var n: usize = 0;
    while (conn.canDispatch() and n < 512) : (n += 1) {
        w.trackDeferred(
            slot,
            @intCast(50_000 + n),
            base_job + n,
        );
    }
    std.debug.assert(!conn.canDispatch());
    std.debug.assert(conn.deferred == n and n > 0);
    conn.paused = true;
    conn.waiting = waiting_flag;
    return n;
}

fn deliverDeferredBatch(w: anytype, base_job: u64, n: usize) !void {
    for (0..n) |i| {
        const comp = crypto_pool.Completion{
            .id = base_job + i,
            .result = .{ .verified = true },
        };
        try testing.expect(w.deliverCompletion(&comp));
    }
}

test "drain with paused backpressure closes idle connection after last completions in one batch" {
    // Goal: a paused Unix connection left idle by its last batch of replies closes in that batch during drain.
    // Method: reserve deferred replies to fill write space, pause, drain, deliver all completions at once, end batch.
    for ([_]bool{ true, false }) |waiting_flag| {
        var h: Harness = undefined;
        try h.init(.{ .max_connections = 4 });
        defer h.deinit();
        var c = try h.connect();
        defer c.close();
        const w = h.worker(c.worker.?);
        var slot: u32 = 0;
        for (w.slots, 0..) |s, i| {
            if (s.open) {
                slot = @intCast(i);
                break;
            }
        }
        const conn = &w.slots[slot];
        try testing.expect(w.activeCount() == 1 and conn.open);

        const base_job: u64 = 0x7000_0000_0000_0000;
        const n = pauseWithDeferredReplies(w, slot, base_job, waiting_flag);
        try testing.expect(!conn.idle() and conn.paused);

        w.drainNowForTest();
        try testing.expect(w.draining);
        try testing.expect(conn.open and !conn.closing);

        // All remaining completions arrive together before the batch's end flush.
        try deliverDeferredBatch(w, base_job, n);
        try testing.expect(conn.deferred == 0);

        // Exactly that batch must flush the replies, close the slot and finish.
        _ = w.testEndBatch();
        if (!w.done) return error.WorkerDidNotFinishDrain;
        try testing.expectEqual(@as(usize, 0), w.activeCount());
        try testing.expect(!conn.open);
        try testing.expectEqual(@as(usize, 0), w.flush_len);

        // Replies were flushed before close: client reads n replies then EOF.
        _ = try c.pump();
        var got: usize = 0;
        var read_guard: usize = 0;
        while (got < n and read_guard < 2_000) : (read_guard += 1) {
            if (try c.tryRecv()) |r| {
                try testing.expectEqual(@as(u32, @intCast(50_000 + got)), r.request_id);
                got += 1;
            } else {
                _ = try c.pump();
                try testing.expect(try c.readAvailable());
            }
        }
        try testing.expectEqual(n, got);
    }
}

test "drain with connection in resume ring and last replies closes cleanly" {
    // Goal: resume-ring entries during drain never strand a paused connection once replies finish.
    // Method: queue real dispatch-budget resume entry, keep deferred replies and pause, drain, deliver all replies.
    {
        var h: Harness = undefined;
        try h.init(.{ .max_connections = 4 });
        defer h.deinit();
        const w = h.worker(0);
        var c = try h.connect();
        defer c.close();
        var slot: u32 = 0;
        for (w.slots, 0..) |s, i| {
            if (s.open) {
                slot = @intCast(i);
                break;
            }
        }
        const conn = &w.slots[slot];

        // Fill input past dispatch budget so processInput queues the slot for resume.
        const total = worker_mod.DISPATCH_BUDGET + 8;
        const payload = try encodeStrings(&.{"nobody"});
        defer testing.allocator.free(payload);
        for (0..total) |i| try c.enqueue(@intCast(i), .get_identity, payload);
        _ = try c.pump();
        w.redispatch(slot);
        try testing.expect(conn.resume_queued and w.resume_len > 0);

        // Outstanding deferred replies plus backpressure pause at drain start.
        const base_job: u64 = 0x7100_0000_0000_0000;
        const n = pauseWithDeferredReplies(w, slot, base_job, true);
        try testing.expect(conn.paused and conn.resume_queued and w.resume_len > 0);

        w.drainNowForTest();
        try testing.expect(w.draining and conn.open and !conn.closing);
        try deliverDeferredBatch(w, base_job, n);

        _ = w.testEndBatch();
        if (!w.done) return error.WorkerDidNotFinishDrain;
        try testing.expectEqual(@as(usize, 0), w.activeCount());
        try testing.expect(!conn.open);
    }

    // Also resume entry consumed before last completions arrive: must still finish.
    {
        var h: Harness = undefined;
        try h.init(.{ .max_connections = 4 });
        defer h.deinit();
        const w = h.worker(0);
        var c = try h.connect();
        defer c.close();
        var slot: u32 = 0;
        for (w.slots, 0..) |s, i| {
            if (s.open) {
                slot = @intCast(i);
                break;
            }
        }
        const base_job: u64 = 0x7150_0000_0000_0000;
        const n = pauseWithDeferredReplies(w, slot, base_job, true);
        w.drainNowForTest();
        try deliverDeferredBatch(w, base_job, n);
        try expectWorkerFinishedWithin(w, 100);
        try testing.expect(w.done);
        try testing.expectEqual(@as(usize, 0), w.activeCount());
    }
}

test "drain finishes when peer closes during drain after replies or before them" {
    // Goal: peer close during drain never leaves worker holding an idle open slot forever.
    // Method: (a) last replies flush leaving an open slot then peer closes, (b) peer closes before last replies.
    {
        var h: Harness = undefined;
        try h.init(.{ .max_connections = 4 });
        defer h.deinit();
        var c = try h.connect();
        defer c.close();
        const w = h.worker(c.worker.?);
        var slot: u32 = 0;
        for (w.slots, 0..) |s, i| {
            if (s.open) {
                slot = @intCast(i);
                break;
            }
        }
        const base_job: u64 = 0x7200_0000_0000_0000;
        const n = pauseWithDeferredReplies(w, slot, base_job, true);
        w.drainNowForTest();
        try deliverDeferredBatch(w, base_job, n);
        _ = w.testEndBatch();

        // Peer closes during drain; if slot were still open, drain must close it.
        if (!w.done) c.close();
        try expectWorkerFinishedWithin(w, 100);
        try testing.expect(w.done);
        try testing.expectEqual(@as(usize, 0), w.activeCount());
    }

    {
        var h: Harness = undefined;
        try h.init(.{ .max_connections = 4 });
        defer h.deinit();
        var c = try h.connect();
        defer c.close();
        const w = h.worker(c.worker.?);
        var slot: u32 = 0;
        for (w.slots, 0..) |s, i| {
            if (s.open) {
                slot = @intCast(i);
                break;
            }
        }
        const base_job: u64 = 0x7300_0000_0000_0000;
        const n = pauseWithDeferredReplies(w, slot, base_job, true);
        w.drainNowForTest();
        try testing.expect(w.slots[slot].open);
        // Peer closes while deferred replies are still owed, then they all arrive.
        c.close();
        try deliverDeferredBatch(w, base_job, n);
        try expectWorkerFinishedWithin(w, 100);
        try testing.expect(w.done);
        try testing.expectEqual(@as(usize, 0), w.activeCount());
    }
}
