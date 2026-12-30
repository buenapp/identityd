//! Reload and CRL integration tests.
//!
//! These tests run in their own test binary so process-directed SIGHUP cannot
//! disturb tests in other binaries. Each daemon test uses a temporary PKI,
//! a Unix socket, a temporary database and the in-memory backend.

const std = @import("std");
const born = @import("born");
const posix = std.posix;
const backend_mod = @import("backend");
const protocol = @import("protocol");
const server_mod = @import("server");
const tls = @import("tls");
const tls_reload = @import("tls_reload");
const credential_crypto = @import("credential_crypto");
const audit_store = @import("audit_store");
const build_options = @import("build_options");

const testing = std.testing;
const MemoryBackend = backend_mod.MemoryBackend;
const Daemon = server_mod.Daemon(MemoryBackend);
const TLS13: c_int = 0x0304;
const TEST_ARGON2 = @import("crypto").Argon2Params{
    .memory_kib = 64,
    .iterations = 1,
    .parallelism = 1,
};
const TEST_SCRAM_ITERATIONS: u32 = 16;

var reload_test_ring: credential_crypto.KeyRing = .{};
var reload_test_ring_ready = false;
fn testCredentialRing() *const credential_crypto.KeyRing {
    if (!reload_test_ring_ready) {
        var key: [credential_crypto.KEY_BYTES]u8 = undefined;
        for (&key, 0..) |*b, i| b.* = 0x40 +% @as(u8, @intCast(i));
        reload_test_ring.add(0x0a0b0c0d, &key) catch unreachable;
        reload_test_ring.active_key_id = 0x0a0b0c0d;
        reload_test_ring_ready = true;
    }
    return &reload_test_ring;
}

const test_clients = [_]tls.ClientIdentity{
    .{ .name = "test", .cert_uri = "identityd:client/test", .index = 0 },
};

fn initTestAuditState(db: *MemoryBackend) !void {
    var batch = try db.writeBatch();
    const startup = audit_store.AuditStore(MemoryBackend).startupIn(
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

const wait_timeout_ms: u64 = 10_000;

fn deadlineMs() i64 {
    return std.time.milliTimestamp() + @as(i64, @intCast(wait_timeout_ms));
}

fn yieldNow() void {
    std.Thread.yield() catch |err| switch (err) {
        error.SystemCannotYield => {},
    };
}

/// Thread-safe test allocator that poisons every freed block with 0xaa and
/// reports how many blocks remain allocated.
const PoisonAllocator = struct {
    const Block = struct {
        len: usize,
        alignment: std.mem.Alignment,
        freed: bool = false,
    };

    backing: std.mem.Allocator,
    mutex: std.Thread.Mutex = .{},
    blocks: std.AutoHashMapUnmanaged(usize, Block) = .empty,
    live_blocks: usize = 0,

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
        self.live_blocks += 1;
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
        self.live_blocks -= 1;
        @memset(memory, 0xaa);
    }

    fn live(self: *PoisonAllocator) usize {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.live_blocks;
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
        self.live_blocks = 0;
    }
};

fn runCmd(alloc: std.mem.Allocator, argv: []const []const u8, cwd: []const u8) !void {
    const child = try std.process.Child.run(.{
        .allocator = alloc,
        .argv = argv,
        .cwd = cwd,
    });
    defer alloc.free(child.stdout);
    defer alloc.free(child.stderr);
    switch (child.term) {
        .Exited => |code| {
            if (code != 0) return error.CmdFailed;
        },
        else => return error.CmdFailed,
    }
}

const Pki = struct {
    tmp: testing.TmpDir,
    dir: []const u8,
    alloc: std.mem.Allocator,

    fn init(alloc: std.mem.Allocator) !Pki {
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

    fn path(self: *const Pki, alloc: std.mem.Allocator, name: []const u8) ![]u8 {
        return std.fs.path.join(alloc, &.{ self.dir, name });
    }

    fn read(self: *const Pki, alloc: std.mem.Allocator, name: []const u8) ![]u8 {
        const p = try self.path(alloc, name);
        defer alloc.free(p);
        return std.fs.cwd().readFileAlloc(alloc, p, 1 << 20);
    }

    fn write(self: *const Pki, name: []const u8, data: []const u8) !void {
        try self.tmp.dir.writeFile(.{ .sub_path = name, .data = data });
    }

    fn copyFile(
        self: *const Pki,
        alloc: std.mem.Allocator,
        from: []const u8,
        to: []const u8,
    ) !void {
        const bytes = try self.read(alloc, from);
        defer alloc.free(bytes);
        try self.write(to, bytes);
    }

    fn deinit(self: *Pki) void {
        self.alloc.free(self.dir);
        self.tmp.cleanup();
    }
};

fn writeServerChain(pki: *const Pki, alloc: std.mem.Allocator, leaf_name: []const u8) !void {
    const leaf = try pki.read(alloc, leaf_name);
    defer alloc.free(leaf);
    const issuing = try pki.read(alloc, "ca-issuing.pem");
    defer alloc.free(issuing);
    var chain: std.ArrayList(u8) = .empty;
    defer chain.deinit(alloc);
    try chain.appendSlice(alloc, leaf);
    try chain.appendSlice(alloc, issuing);
    try pki.write("server-chain.pem", chain.items);
}

fn installServerCert(
    pki: *const Pki,
    alloc: std.mem.Allocator,
    leaf_name: []const u8,
    key_name: []const u8,
) !void {
    try writeServerChain(pki, alloc, leaf_name);
    try pki.copyFile(alloc, key_name, "server.key");
}

const variants_cnf =
    \\[newServer]
    \\basicConstraints = critical, CA:FALSE
    \\keyUsage = critical, digitalSignature
    \\extendedKeyUsage = serverAuth
    \\subjectAltName = DNS:new.example
    \\authorityKeyIdentifier = keyid
    \\
;

fn generateNewServerCert(pki: *const Pki, alloc: std.mem.Allocator) !void {
    try pki.write("variants.cnf", variants_cnf);
    try runCmd(alloc, &.{
        "openssl",  "genpkey",                 "-algorithm", "EC",
        "-pkeyopt", "ec_paramgen_curve:P-256", "-out",       "new-server.key",
    }, pki.dir);
    try runCmd(alloc, &.{
        "openssl", "req",             "-new", "-key",           "new-server.key",
        "-subj",   "/CN=new.example", "-out", "new-server.csr",
    }, pki.dir);
    try runCmd(alloc, &.{
        "openssl",     "x509",           "-req",    "-in",            "new-server.csr",
        "-CA",         "ca-issuing.pem", "-CAkey",  "ca-issuing.key", "-CAcreateserial",
        "-days",       "30",             "-sha256", "-extfile",       "variants.cnf",
        "-extensions", "newServer",      "-out",    "new-server.pem",
    }, pki.dir);
}

const CrlSpec = struct {
    name: []const u8,
    revoke: ?[]const u8 = null,
    last_update: []const u8 = "20200101000000Z",
    next_update: []const u8 = "20991231235959Z",
};

fn makeCrl(alloc: std.mem.Allocator, pki: *Pki, spec: CrlSpec) !void {
    const cnf_fn = try std.fmt.allocPrint(alloc, "{s}.cnf", .{spec.name});
    defer alloc.free(cnf_fn);
    const index_fn = try std.fmt.allocPrint(alloc, "{s}.index", .{spec.name});
    defer alloc.free(index_fn);
    const number_fn = try std.fmt.allocPrint(alloc, "{s}.number", .{spec.name});
    defer alloc.free(number_fn);
    const serial_fn = try std.fmt.allocPrint(alloc, "{s}.serial", .{spec.name});
    defer alloc.free(serial_fn);
    const out_fn = try std.fmt.allocPrint(alloc, "{s}.crl", .{spec.name});
    defer alloc.free(out_fn);

    try pki.write(index_fn, "");
    try pki.write(number_fn, "01\n");
    try pki.write(serial_fn, "01\n");
    const cnf = try std.fmt.allocPrint(alloc,
        \\[ ca ]
        \\default_ca = CA_default
        \\
        \\[ CA_default ]
        \\dir = {s}
        \\database = $dir/{s}
        \\new_certs_dir = $dir
        \\certificate = $dir/ca-issuing.pem
        \\private_key = $dir/ca-issuing.key
        \\serial = $dir/{s}
        \\crlnumber = $dir/{s}
        \\default_md = sha256
        \\default_crl_days = 30
        \\policy = policy_any
        \\
        \\[ policy_any ]
        \\commonName = supplied
        \\organizationName = optional
        \\
    , .{ pki.dir, index_fn, serial_fn, number_fn });
    defer alloc.free(cnf);
    try pki.write(cnf_fn, cnf);
    const cnf_path = try pki.path(alloc, cnf_fn);
    defer alloc.free(cnf_path);

    if (spec.revoke) |cert| {
        try runCmd(alloc, &.{
            "openssl", "ca", "-config", cnf_path, "-revoke", cert, "-batch",
        }, pki.dir);
    }
    try runCmd(alloc, &.{
        "openssl",        "ca",              "-config",        cnf_path,
        "-gencrl",        "-crl_lastupdate", spec.last_update, "-crl_nextupdate",
        spec.next_update, "-out",            out_fn,           "-batch",
    }, pki.dir);
}

fn installCrl(pki: *Pki, alloc: std.mem.Allocator, name: []const u8) !void {
    try pki.copyFile(alloc, name, "client.crl");
}

const TlsConn = struct {
    fd: posix.fd_t,
    client: *tls.TestClient,

    fn open(alloc: std.mem.Allocator, port: u16, pki: *const Pki) !TlsConn {
        const cert = try pki.path(alloc, "client.pem");
        defer alloc.free(cert);
        const key = try pki.path(alloc, "client.key");
        defer alloc.free(key);
        const fd = try tcpConnect(port);
        errdefer posix.close(fd);
        const client = try tls.TestClient.init(alloc, fd, cert, key, TLS13, TLS13);
        return .{ .fd = fd, .client = client };
    }

    fn close(self: *TlsConn) void {
        self.client.destroy();
        posix.close(self.fd);
    }

    fn handshake(self: *TlsConn) !void {
        var guard: usize = 0;
        while (guard < 64) : (guard += 1) {
            switch (try self.client.step()) {
                .done => return,
                .want_read, .want_write => yieldNow(),
            }
        }
        return error.HandshakeStalled;
    }

    fn writeAll(self: *TlsConn, data: []const u8) !void {
        var off: usize = 0;
        var guard: usize = 0;
        while (off < data.len) {
            guard += 1;
            if (guard > 4096) return error.WriteStalled;
            const n = self.client.write(data[off..]) catch |err| switch (err) {
                error.WouldBlock => {
                    yieldNow();
                    continue;
                },
                else => return err,
            };
            off += n;
        }
    }

    fn readExact(self: *TlsConn, buf: []u8) !void {
        var got: usize = 0;
        var guard: usize = 0;
        while (got < buf.len) {
            guard += 1;
            if (guard > 4096) return error.ReadStalled;
            switch (try self.client.read(buf[got..])) {
                .data => |n| got += n,
                .want_read, .want_write => yieldNow(),
                .closed => return error.UnexpectedClose,
            }
        }
    }

    fn expectClosed(self: *TlsConn) !void {
        var buf: [16]u8 = undefined;
        var guard: usize = 0;
        while (guard < 64) : (guard += 1) {
            const step = self.client.read(&buf) catch |err| switch (err) {
                error.ClientReadFailed => return,
                else => return err,
            };
            switch (step) {
                .closed => return,
                .want_read, .want_write => yieldNow(),
                .data => return error.UnexpectedData,
            }
        }
        return error.ConnectionStillOpen;
    }
};

const Reply = struct {
    request_id: u32,
    tag: protocol.Tag,
    payload: []u8,
};

fn readReply(conn: *TlsConn, alloc: std.mem.Allocator) !Reply {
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

fn sendGetIdentity(
    conn: *TlsConn,
    alloc: std.mem.Allocator,
    request_id: u32,
    id: []const u8,
) !void {
    var enc = protocol.FieldEncoder.init(alloc);
    defer enc.deinit();
    try enc.writeStr(id);
    const payload = try enc.toOwnedSlice();
    defer alloc.free(payload);
    const raw = try alloc.alloc(u8, protocol.HEADER_LEN + payload.len);
    defer alloc.free(raw);
    protocol.encodeHeader(raw[0..protocol.HEADER_LEN], request_id, .get_identity, payload.len);
    @memcpy(raw[protocol.HEADER_LEN..], payload);
    try conn.writeAll(raw);
}

fn expectNotFound(conn: *TlsConn, alloc: std.mem.Allocator, request_id: u32) !void {
    try sendGetIdentity(conn, alloc, request_id, "user:missing");
    const reply = try readReply(conn, alloc);
    defer alloc.free(reply.payload);
    try testing.expectEqual(request_id, reply.request_id);
    try testing.expectEqual(protocol.Tag.err, reply.tag);
    try testing.expectEqual(@as(u8, @intFromEnum(protocol.ErrorCode.not_found)), reply.payload[0]);
}

fn setNonblocking(fd: posix.fd_t) !void {
    var flags = try posix.fcntl(fd, posix.F.GETFL, 0);
    flags |= @as(usize, 1) << @bitOffsetOf(posix.O, "NONBLOCK");
    _ = try posix.fcntl(fd, posix.F.SETFL, flags);
}

fn expectTlsRefused(alloc: std.mem.Allocator, port: u16, pki: *const Pki) !void {
    var conn = try TlsConn.open(alloc, port, pki);
    defer conn.close();
    try setNonblocking(conn.fd);
    const end = std.time.milliTimestamp() + 3_000;
    var handshake_done = false;
    while (std.time.milliTimestamp() < end) {
        const step = conn.client.step() catch |err| switch (err) {
            error.ClientHandshakeFailed => return,
            else => return err,
        };
        switch (step) {
            .done => {
                handshake_done = true;
                break;
            },
            .want_read, .want_write => yieldNow(),
        }
    }
    if (!handshake_done) return error.HandshakeStalled;
    var buf: [16]u8 = undefined;
    while (std.time.milliTimestamp() < end) {
        const step = conn.client.read(&buf) catch |err| switch (err) {
            error.ClientReadFailed => return,
            else => return err,
        };
        switch (step) {
            .closed => return,
            .want_read, .want_write => yieldNow(),
            .data => return error.UnexpectedData,
        }
    }
    return error.ConnectionNotRefused;
}

/// Open a fresh connection and verify the server certificate against
/// ca-root.pem for `host`. Returns true when the TLS handshake succeeds.
fn serverVerifiesForHost(
    alloc: std.mem.Allocator,
    port: u16,
    pki: *const Pki,
    host: []const u8,
) bool {
    const cert = pki.path(alloc, "client.pem") catch return false;
    defer alloc.free(cert);
    const key = pki.path(alloc, "client.key") catch return false;
    defer alloc.free(key);
    const ca = pki.path(alloc, "ca-root.pem") catch return false;
    defer alloc.free(ca);
    const fd = tcpConnect(port) catch return false;
    defer posix.close(fd);
    var client_config = tls.ClientConfig.init(alloc, .{
        .cert_file = cert,
        .cert_key = key,
        .ca_bundle = ca,
        .host = host,
    }) catch return false;
    defer client_config.deinit();
    const conn = client_config.newConn(fd) catch return false;
    defer conn.destroy();
    var guard: usize = 0;
    while (guard < 64) : (guard += 1) {
        const step = conn.handshake() catch return false;
        switch (step) {
            .done => return true,
            .want_read, .want_write => yieldNow(),
        }
    }
    return false;
}

fn tcpConnect(port: u16) !posix.fd_t {
    const addr = try std.net.Address.parseIp4("127.0.0.1", port);
    const fd = try posix.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    errdefer posix.close(fd);
    try posix.connect(fd, &addr.any, addr.getOsSockLen());
    return fd;
}

fn countOpenFds() usize {
    var count: usize = 0;
    var fd: posix.fd_t = 0;
    while (fd < 4096) : (fd += 1) {
        if (std.c.fcntl(fd, posix.F.GETFD, @as(c_int, 0)) >= 0) count += 1;
    }
    return count;
}

fn waitNoConnections(daemon: *const Daemon) !void {
    const Ctx = struct {
        daemon: *const Daemon,
        fn check(ctx: *const anyopaque) bool {
            const c: *const @This() = @ptrCast(@alignCast(ctx));
            return c.daemon.tls_connections.load(.monotonic) == 0 and
                c.daemon.total_connections.load(.monotonic) == 0 and
                tls.liveServerConnections() == 0;
        }
    };
    var ctx = Ctx{ .daemon = daemon };
    try waitCondition(Ctx.check, &ctx);
}

fn waitReload(runtime: *tls_reload.Runtime, want_successes: u64, want_failures: u64) !void {
    const end = deadlineMs();
    while (runtime.reloadSuccesses() < want_successes or
        runtime.reloadFailures() != want_failures)
    {
        if (std.time.milliTimestamp() >= end) return error.ReloadTimedOut;
        yieldNow();
    }
}

fn waitCondition(cond: *const fn (ctx: *const anyopaque) bool, ctx: *const anyopaque) !void {
    const end = deadlineMs();
    while (!cond(ctx)) {
        if (std.time.milliTimestamp() >= end) return error.ConditionTimedOut;
        yieldNow();
    }
}

const TestDaemon = struct {
    tmp: testing.TmpDir,
    path_buf: [128]u8,
    socket_path: []const u8,
    db_path_buf: [128]u8,
    db: MemoryBackend,
    uid_clients: []server_mod.UidClient,
    runtime: tls_reload.Runtime = undefined,
    runtime_initialized: bool = false,
    daemon: Daemon = undefined,
    serve_thread: ?std.Thread = null,
    serve_error: ?anyerror = null,
    serve_done: std.atomic.Value(bool) = .init(false),
    deinitialized: bool = false,

    fn start(
        self: *TestDaemon,
        config_alloc: std.mem.Allocator,
        pki: *const Pki,
        options: struct {
            listen: bool = true,
            crl: bool = false,
            workers: u16 = 1,
            handshake_threads: u16 = 1,
            max_connections: u32 = 32,
            install_signals: bool = true,
            serve: bool = true,
            wait_ready: bool = true,
            fail_register_for_test: bool = false,
            fail_reload_wait: bool = false,
        },
    ) !void {
        self.deinitialized = false;
        self.serve_thread = null;
        self.serve_error = null;
        self.serve_done = .init(false);
        self.runtime_initialized = false;
        self.tmp = testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        self.socket_path = try backend_mod.testTmpPath(&self.tmp, &self.path_buf, "s.sock");
        const db_path = try backend_mod.testTmpPath(&self.tmp, &self.db_path_buf, "db");
        self.db = try MemoryBackend.open(db_path, .{
            .map_size = 64 << 20,
            .namespaces = &server_mod.NAMESPACES,
            .max_readers = 2 * @as(u32, options.workers) + 8,
        });
        errdefer self.db.close();
        const running = server_mod.UidClient{ .uid = @intCast(posix.geteuid()), .index = 0 };
        self.uid_clients = try testing.allocator.dupe(server_mod.UidClient, &.{running});
        errdefer testing.allocator.free(self.uid_clients);
        try initTestAuditState(&self.db);

        if (options.listen) {
            const cert = try pki.path(config_alloc, "server-chain.pem");
            defer config_alloc.free(cert);
            const key = try pki.path(config_alloc, "server.key");
            defer config_alloc.free(key);
            const ca = try pki.path(config_alloc, "ca-issuing.pem");
            defer config_alloc.free(ca);
            const crl_path: ?[]u8 = if (options.crl)
                try pki.path(config_alloc, "client.crl")
            else
                null;
            defer if (crl_path) |p| config_alloc.free(p);
            const config = try tls.TlsConfig.init(config_alloc, .{
                .cert_file = cert,
                .cert_key = key,
                .ca_bundle = ca,
                .crl_file = crl_path,
                .ktls = .prefer,
                .clients = &test_clients,
            });
            self.runtime = try tls_reload.Runtime.initOwned(config_alloc, config);
            self.runtime_initialized = true;
            self.runtime.fail_wait_for_test = options.fail_reload_wait;
        }
        errdefer if (self.runtime_initialized) {
            self.runtime.deinit();
            self.runtime_initialized = false;
        };
        try self.daemon.init(testing.allocator, &self.db, .{
            .socket_path = self.socket_path,
            .clients = self.uid_clients,
            .client_names = &.{"test"},
            .listen = if (options.listen) "127.0.0.1:0" else null,
            .tls_runtime = if (options.listen) &self.runtime else null,
            .handshake_threads = options.handshake_threads,
            .handshake_queue = 64,
            .handshake_timeout_ms = 5000,
            .max_tls_connections = options.max_connections,
            .workers = options.workers,
            .max_connections = options.max_connections,
            .crypto_threads = 1,
            .argon2 = TEST_ARGON2,
            .scram_iterations = TEST_SCRAM_ITERATIONS,
            .ring = testCredentialRing(),
            .fail_register_for_test = options.fail_register_for_test,
        });
        errdefer self.daemon.deinit();
        if (options.install_signals) try self.daemon.installSignalHandlers();
        try self.daemon.listen();
        if (options.serve) {
            self.serve_thread = try std.Thread.spawn(.{}, serveMain, .{self});
            errdefer self.stop();
            if (options.wait_ready) try self.waitReady();
        }
    }

    fn serveMain(self: *TestDaemon) void {
        self.daemon.serve() catch |err| {
            self.serve_error = err;
        };
        self.serve_done.store(true, .release);
    }

    fn waitReady(self: *TestDaemon) !void {
        const Ctx = struct {
            daemon: *Daemon,
            fn check(ctx: *const anyopaque) bool {
                const c: *const @This() = @ptrCast(@alignCast(ctx));
                return c.daemon.workers[0].isAccepting();
            }
        };
        var ctx = Ctx{ .daemon = &self.daemon };
        try waitCondition(Ctx.check, &ctx);
    }

    fn port(self: *TestDaemon) u16 {
        return self.daemon.tls_pool.?.port();
    }

    fn stop(self: *TestDaemon) void {
        if (self.serve_thread) |thread| {
            if (!self.daemon.draining and !self.serve_done.load(.acquire)) {
                self.daemon.requestShutdown();
            }
            thread.join();
            self.serve_thread = null;
        }
    }

    fn deinit(self: *TestDaemon) void {
        if (self.deinitialized) return;
        self.stop();
        self.daemon.deinit();
        if (self.runtime_initialized) {
            self.runtime.deinit();
            self.runtime_initialized = false;
        }
        testing.allocator.free(self.uid_clients);
        self.db.close();
        self.tmp.cleanup();
        self.deinitialized = true;
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "reload serves a new server certificate while an established connection stays" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try Pki.init(testing.allocator);
    defer pki.deinit();
    try writeServerChain(&pki, alloc, "server.pem");
    try generateNewServerCert(&pki, alloc);

    var th: TestDaemon = undefined;
    try th.start(alloc, &pki, .{});
    defer th.deinit();
    const port = th.port();
    const baseline_contexts = tls.liveConfigContexts();
    try testing.expectEqual(@as(usize, 1), baseline_contexts);

    var established = try TlsConn.open(alloc, port, &pki);
    var established_open = true;
    defer if (established_open) established.close();
    try established.handshake();
    try expectNotFound(&established, alloc, 1);

    try installServerCert(&pki, alloc, "new-server.pem", "new-server.key");
    th.runtime.requestReload();
    try waitReload(&th.runtime, 1, 0);
    try testing.expectEqual(@as(usize, 1), tls.liveConfigContexts());

    try testing.expect(serverVerifiesForHost(alloc, port, &pki, "new.example"));
    try expectNotFound(&established, alloc, 2);

    established.close();
    established_open = false;
    try waitNoConnections(&th.daemon);
    th.deinit();
    try testing.expectEqual(@as(usize, 0), tls.liveConfigContexts());
    try testing.expectEqual(@as(usize, 0), tls.liveServerConnections());
    try testing.expectEqual(@as(usize, 0), test_alloc.live());
}

test "reload to a revoking CRL refuses new handshakes and keeps established" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try Pki.init(testing.allocator);
    defer pki.deinit();
    try writeServerChain(&pki, alloc, "server.pem");
    try makeCrl(alloc, &pki, .{ .name = "fresh-crl" });
    try makeCrl(alloc, &pki, .{ .name = "revoked-crl", .revoke = "client.pem" });
    try installCrl(&pki, alloc, "fresh-crl.crl");

    var th: TestDaemon = undefined;
    try th.start(alloc, &pki, .{ .crl = true });
    defer th.deinit();
    const port = th.port();

    var established = try TlsConn.open(alloc, port, &pki);
    var established_open = true;
    defer if (established_open) established.close();
    try established.handshake();
    try expectNotFound(&established, alloc, 1);

    try installCrl(&pki, alloc, "revoked-crl.crl");
    th.runtime.requestReload();
    try waitReload(&th.runtime, 1, 0);
    try expectTlsRefused(alloc, port, &pki);
    try expectNotFound(&established, alloc, 2);

    established.close();
    established_open = false;
    try waitNoConnections(&th.daemon);
    th.deinit();
    try testing.expectEqual(@as(usize, 0), tls.liveConfigContexts());
    try testing.expectEqual(@as(usize, 0), test_alloc.live());
}

test "failed reloads keep old state and repeated loads do not leak" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try Pki.init(testing.allocator);
    defer pki.deinit();
    try writeServerChain(&pki, alloc, "server.pem");
    try makeCrl(alloc, &pki, .{ .name = "fresh-crl" });
    try makeCrl(alloc, &pki, .{
        .name = "expired-crl",
        .last_update = "20190101000000Z",
        .next_update = "20200101000000Z",
    });
    try installCrl(&pki, alloc, "fresh-crl.crl");

    var th: TestDaemon = undefined;
    try th.start(alloc, &pki, .{ .crl = true, .max_connections = 64 });
    defer th.deinit();
    const port = th.port();
    const baseline_fds = countOpenFds();
    const originals = try saveOriginals(&pki, testing.allocator);
    defer freeOriginals(testing.allocator, originals);
    const baseline_blocks = test_alloc.live();

    // Missing key file.
    try pki.tmp.dir.rename("server.key", "server.key.missing");
    th.runtime.requestReload();
    try waitReload(&th.runtime, 0, 1);
    try pki.tmp.dir.rename("server.key.missing", "server.key");
    try expectClientAccepted(alloc, port, &pki);
    try checkSteadyState(&th, &test_alloc, baseline_fds, baseline_blocks);

    // Corrupt certificate PEM.
    try pki.write("server-chain.pem", "not a certificate\n");
    th.runtime.requestReload();
    try waitReload(&th.runtime, 0, 2);
    try pki.write("server-chain.pem", originals.server_chain);
    try expectClientAccepted(alloc, port, &pki);
    try checkSteadyState(&th, &test_alloc, baseline_fds, baseline_blocks);

    // Key that does not match the certificate.
    try pki.write("server.key", originals.client_key);
    th.runtime.requestReload();
    try waitReload(&th.runtime, 0, 3);
    try pki.write("server.key", originals.server_key);
    try expectClientAccepted(alloc, port, &pki);
    try checkSteadyState(&th, &test_alloc, baseline_fds, baseline_blocks);

    // Expired CRL.
    try installCrl(&pki, alloc, "expired-crl.crl");
    th.runtime.requestReload();
    try waitReload(&th.runtime, 0, 4);
    try pki.write("client.crl", originals.client_crl);
    try expectClientAccepted(alloc, port, &pki);
    try checkSteadyState(&th, &test_alloc, baseline_fds, baseline_blocks);

    // Many successful and failed reloads alternate without leaking memory,
    // descriptors or SSL contexts.
    var successes: u64 = 0;
    var failures: u64 = 4;
    for (0..24) |round| {
        if (round % 2 == 0) {
            successes += 1;
            th.runtime.requestReload();
            try waitReload(&th.runtime, successes, failures);
        } else {
            try pki.write("server-chain.pem", "corrupt\n");
            failures += 1;
            th.runtime.requestReload();
            try waitReload(&th.runtime, successes, failures);
            try pki.write("server-chain.pem", originals.server_chain);
        }
        try expectClientAccepted(alloc, port, &pki);
        try checkSteadyState(&th, &test_alloc, baseline_fds, baseline_blocks);
    }
    th.deinit();
    try testing.expectEqual(@as(usize, 0), tls.liveConfigContexts());
    try testing.expectEqual(@as(usize, 0), test_alloc.live());
}

fn checkSteadyState(
    th: *TestDaemon,
    test_alloc: *PoisonAllocator,
    baseline_fds: usize,
    baseline_blocks: usize,
) !void {
    try waitNoConnections(&th.daemon);
    try testing.expectEqual(@as(usize, 1), tls.liveConfigContexts());
    try testing.expectEqual(baseline_fds, countOpenFds());
    try testing.expectEqual(baseline_blocks, test_alloc.live());
}

fn saveOriginals(pki: *const Pki, alloc: std.mem.Allocator) !struct {
    server_chain: []u8,
    server_key: []u8,
    client_key: []u8,
    client_crl: []u8,
} {
    return .{
        .server_chain = try pki.read(alloc, "server-chain.pem"),
        .server_key = try pki.read(alloc, "server.key"),
        .client_key = try pki.read(alloc, "client.key"),
        .client_crl = try pki.read(alloc, "client.crl"),
    };
}

fn freeOriginals(alloc: std.mem.Allocator, originals: anytype) void {
    alloc.free(originals.server_chain);
    alloc.free(originals.server_key);
    alloc.free(originals.client_key);
    alloc.free(originals.client_crl);
}

fn expectClientAccepted(alloc: std.mem.Allocator, port: u16, pki: *const Pki) !void {
    var conn = try TlsConn.open(alloc, port, pki);
    defer conn.close();
    try conn.handshake();
    try expectNotFound(&conn, alloc, 1);
}

test "reloads run while handshakes and requests proceed on several threads" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try Pki.init(testing.allocator);
    defer pki.deinit();
    try writeServerChain(&pki, alloc, "server.pem");

    var th: TestDaemon = undefined;
    try th.start(alloc, &pki, .{
        .workers = 2,
        .handshake_threads = 2,
        .max_connections = 128,
    });
    defer th.deinit();
    const port = th.port();
    const Worker = struct {
        fn run(
            _: *@This(),
            thread_alloc: std.mem.Allocator,
            pki_ptr: *const Pki,
            port_number: u16,
            stop_flag: *std.atomic.Value(bool),
            successes: *std.atomic.Value(u64),
            failures: *std.atomic.Value(u64),
        ) void {
            var iter: u64 = 0;
            while (!stop_flag.load(.acquire) or iter < 5) : (iter += 1) {
                var conn = TlsConn.open(thread_alloc, port_number, pki_ptr) catch {
                    _ = failures.fetchAdd(1, .monotonic);
                    continue;
                };
                defer conn.close();
                conn.handshake() catch {
                    _ = failures.fetchAdd(1, .monotonic);
                    continue;
                };
                expectNotFound(&conn, thread_alloc, @intCast(iter + 1)) catch {
                    _ = failures.fetchAdd(1, .monotonic);
                    continue;
                };
                _ = successes.fetchAdd(1, .monotonic);
            }
        }
    };
    var stop_flag = std.atomic.Value(bool).init(false);
    var successes = std.atomic.Value(u64).init(0);
    var failures = std.atomic.Value(u64).init(0);
    var workers: [3]Worker = .{ .{}, .{}, .{} };
    var threads: [3]std.Thread = undefined;
    for (&workers, &threads) |*w, *t| {
        t.* = try std.Thread.spawn(.{}, Worker.run, .{
            w,
            std.heap.c_allocator,
            &pki,
            port,
            &stop_flag,
            &successes,
            &failures,
        });
    }
    const start_reloads = th.runtime.reloadSuccesses();
    const end = deadlineMs();
    while (successes.load(.monotonic) < 6 and std.time.milliTimestamp() < end) yieldNow();
    for (0..5) |i| {
        th.runtime.requestReload();
        try waitReload(&th.runtime, start_reloads + i + 1, 0);
    }
    stop_flag.store(true, .release);
    for (threads) |t| t.join();
    try testing.expectEqual(@as(u64, 0), failures.load(.monotonic));
    try testing.expect(successes.load(.monotonic) >= 6);
    try testing.expectEqual(start_reloads + 5, th.runtime.reloadSuccesses());
    try testing.expectEqual(@as(usize, 1), tls.liveConfigContexts());
    th.deinit();
    try testing.expectEqual(@as(usize, 0), tls.liveConfigContexts());
    try testing.expectEqual(@as(usize, 0), test_alloc.live());
}

test "SIGHUP bursts during a held reload cause another complete reload" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try Pki.init(testing.allocator);
    defer pki.deinit();
    try writeServerChain(&pki, alloc, "server.pem");

    var th: TestDaemon = undefined;
    try th.start(alloc, &pki, .{ .install_signals = true });
    defer th.deinit();
    try testing.expect(th.daemon.handlers_installed);

    th.runtime.hold_reload_for_test.store(true, .release);
    posix.kill(std.c.getpid(), posix.SIG.HUP) catch return error.KillFailed;
    const entered = deadlineMs();
    while (!th.runtime.reload_entered_for_test.load(.acquire) or
        th.runtime.reloadRequests() < 1)
    {
        if (std.time.milliTimestamp() >= entered) return error.ReloadNotEntered;
        yieldNow();
    }
    for (0..4) |_| {
        posix.kill(std.c.getpid(), posix.SIG.HUP) catch return error.KillFailed;
    }
    const burst = deadlineMs();
    while (th.runtime.reloadRequests() < 2) {
        if (std.time.milliTimestamp() >= burst) return error.BurstNotObserved;
        yieldNow();
    }
    try testing.expectEqual(@as(u64, 0), th.runtime.reloadSuccesses());
    th.runtime.hold_reload_for_test.store(false, .release);
    try waitReload(&th.runtime, 2, 0);
    try testing.expect(th.runtime.reloadRequests() >= 2);
    try testing.expectEqual(@as(usize, 1), tls.liveConfigContexts());
    th.deinit();
    try testing.expectEqual(@as(usize, 0), test_alloc.live());
}

test "SIGHUP on a Unix-only daemon logs nothing to reload and keeps serving" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    var pki = try Pki.init(testing.allocator);
    defer pki.deinit();

    var th: TestDaemon = undefined;
    try th.start(test_alloc.allocator(), &pki, .{ .listen = false, .install_signals = true });
    defer th.deinit();
    try testing.expect(th.daemon.handlers_installed);
    posix.kill(std.c.getpid(), posix.SIG.HUP) catch return error.KillFailed;
    const Ctx = struct {
        daemon: *Daemon,
        fn check(ctx: *const anyopaque) bool {
            const c: *const @This() = @ptrCast(@alignCast(ctx));
            return c.daemon.stats.sighups >= 1;
        }
    };
    var ctx = Ctx{ .daemon = &th.daemon };
    try waitCondition(Ctx.check, &ctx);
    try testing.expect(!th.daemon.draining);
    th.deinit();
}

test "SIGHUP during drain does not reload or delay shutdown" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try Pki.init(testing.allocator);
    defer pki.deinit();
    try writeServerChain(&pki, alloc, "server.pem");

    var th: TestDaemon = undefined;
    try th.start(alloc, &pki, .{ .install_signals = true, .serve = false });
    defer th.deinit();

    th.daemon.requestShutdown();
    _ = try th.daemon.step();
    try testing.expect(th.daemon.draining);
    try testing.expect(th.runtime.stopping.load(.acquire));
    const requests_before = th.runtime.reloadRequests();
    const successes_before = th.runtime.reloadSuccesses();
    posix.kill(std.c.getpid(), posix.SIG.HUP) catch return error.KillFailed;
    _ = try th.daemon.step();
    try testing.expectEqual(@as(u64, 1), th.daemon.stats.sighups);
    try testing.expectEqual(requests_before, th.runtime.reloadRequests());
    try testing.expectEqual(successes_before, th.runtime.reloadSuccesses());
    for (th.daemon.workers) |*w| {
        while (try w.step()) {}
    }
    while (try th.daemon.step()) {}
    try testing.expect(th.daemon.finished);
    try testing.expect(!th.runtime.started);
    try testing.expect(th.runtime.thread == null);

    th.deinit();
    try testing.expectEqual(@as(usize, 0), test_alloc.live());
}

test "failed startup after the reload thread starts leaves no thread or descriptor" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try Pki.init(testing.allocator);
    defer pki.deinit();
    try writeServerChain(&pki, alloc, "server.pem");

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [128]u8 = undefined;
    const socket_path = try backend_mod.testTmpPath(&tmp, &path_buf, "s.sock");
    var db = try MemoryBackend.open("", .{ .namespaces = &server_mod.NAMESPACES });
    defer db.close();
    try initTestAuditState(&db);
    const running = server_mod.UidClient{ .uid = @intCast(posix.geteuid()), .index = 0 };
    const baseline_fds = countOpenFds();
    const baseline_contexts = tls.liveConfigContexts();
    const cert = try pki.path(testing.allocator, "server-chain.pem");
    defer testing.allocator.free(cert);
    const key = try pki.path(testing.allocator, "server.key");
    defer testing.allocator.free(key);
    const ca = try pki.path(testing.allocator, "ca-issuing.pem");
    defer testing.allocator.free(ca);
    const initial = try tls.TlsConfig.init(alloc, .{
        .cert_file = cert,
        .cert_key = key,
        .ca_bundle = ca,
        .ktls = .prefer,
        .clients = &test_clients,
    });
    var runtime = try tls_reload.Runtime.initOwned(alloc, initial);
    var runtime_deinited = false;
    defer if (!runtime_deinited) runtime.deinit();
    var daemon: Daemon = undefined;
    try daemon.init(testing.allocator, &db, .{
        .socket_path = socket_path,
        .clients = &.{running},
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
    var daemon_deinited = false;
    defer if (!daemon_deinited) daemon.deinit();
    try testing.expectError(error.TestRegisterFailed, daemon.listen());
    try testing.expect(!runtime.started);
    try testing.expect(runtime.thread == null);
    try testing.expect(!runtime.ep_live);
    try testing.expect(daemon.tls_pool == null);
    daemon.deinit();
    daemon_deinited = true;
    try testing.expectEqual(baseline_fds, countOpenFds());
    try testing.expectEqual(baseline_contexts + 1, tls.liveConfigContexts());
    runtime.deinit();
    runtime_deinited = true;
    try testing.expectEqual(baseline_contexts, tls.liveConfigContexts());
    try testing.expectEqual(@as(usize, 0), test_alloc.live());
}

test "a failed reload thread stops the daemon with an error" {
    var test_alloc = PoisonAllocator.init(testing.allocator);
    defer test_alloc.deinit();
    const alloc = test_alloc.allocator();
    var pki = try Pki.init(testing.allocator);
    defer pki.deinit();
    try writeServerChain(&pki, alloc, "server.pem");

    var th: TestDaemon = undefined;
    try th.start(alloc, &pki, .{
        .serve = true,
        .wait_ready = false,
        .fail_reload_wait = true,
    });
    defer th.deinit();
    const Ctx = struct {
        daemon: *TestDaemon,
        fn check(ctx: *const anyopaque) bool {
            const c: *const @This() = @ptrCast(@alignCast(ctx));
            return c.daemon.serve_done.load(.acquire);
        }
    };
    var ctx = Ctx{ .daemon = &th };
    try waitCondition(Ctx.check, &ctx);
    try testing.expect(th.runtime.failed());
    if (th.serve_error) |err| {
        try testing.expectEqual(error.ReloadThreadFailed, err);
    } else {
        return error.ServeDidNotFail;
    }
    th.deinit();
    try testing.expectEqual(@as(usize, 0), tls.liveConfigContexts());
    try testing.expectEqual(@as(usize, 0), test_alloc.live());
}
