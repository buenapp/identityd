const std = @import("std");
const client = @import("client");
const protocol = @import("protocol");
const tls = @import("tls");
const openssl = @import("openssl");
const born = @import("born");
const build_options = @import("build_options");

const testing = std.testing;

const default_clients = [_]tls.ClientIdentity{
    .{ .name = "test", .cert_uri = "identityd:client/test", .index = 0 },
};

const Pki = struct {
    tmp: std.testing.TmpDir,
    dir: []const u8,
    alloc: std.mem.Allocator,

    fn init(alloc: std.mem.Allocator) !Pki {
        var tmp = std.testing.tmpDir(.{});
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

    fn deinit(self: *Pki) void {
        self.alloc.free(self.dir);
        self.tmp.cleanup();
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

fn encryptKey(alloc: std.mem.Allocator, pki: *Pki, input: []const u8, output: []const u8) ![]u8 {
    const input_path = try pki.path(alloc, input);
    defer alloc.free(input_path);
    const output_path = try pki.path(alloc, output);
    errdefer alloc.free(output_path);
    try runCmd(alloc, &.{
        "openssl",  "pkey",      "-in",  input_path,  "-aes-256-cbc",
        "-passout", "pass:test", "-out", output_path,
    }, pki.dir);
    return output_path;
}

const variants_cnf =
    \\[wrongUri]
    \\basicConstraints = critical, CA:FALSE
    \\keyUsage = critical, digitalSignature
    \\extendedKeyUsage = serverAuth
    \\subjectAltName = URI:identityd:server/other
    \\
    \\[expired]
    \\basicConstraints = critical, CA:FALSE
    \\keyUsage = critical, digitalSignature
    \\extendedKeyUsage = serverAuth
    \\subjectAltName = URI:identityd:server/main
    \\
    \\[noUri]
    \\basicConstraints = critical, CA:FALSE
    \\keyUsage = critical, digitalSignature
    \\extendedKeyUsage = serverAuth
    \\subjectAltName = DNS:localhost
    \\
    \\[twoUri]
    \\basicConstraints = critical, CA:FALSE
    \\keyUsage = critical, digitalSignature
    \\extendedKeyUsage = serverAuth
    \\subjectAltName = URI:identityd:server/main,URI:identityd:server/other
    \\
    \\[wrongEku]
    \\basicConstraints = critical, CA:FALSE
    \\keyUsage = critical, digitalSignature
    \\extendedKeyUsage = clientAuth
    \\subjectAltName = URI:identityd:server/main
    \\
    \\[noEku]
    \\basicConstraints = critical, CA:FALSE
    \\keyUsage = critical, digitalSignature
    \\subjectAltName = URI:identityd:server/main
    \\
;

fn makeServerLeaf(
    alloc: std.mem.Allocator,
    pki: *Pki,
    name: []const u8,
    section: []const u8,
    days: []const u8,
) !void {
    try pki.tmp.dir.writeFile(.{ .sub_path = "server-variants.cnf", .data = variants_cnf });
    const key_fn = try std.fmt.allocPrint(alloc, "{s}.key", .{name});
    defer alloc.free(key_fn);
    const key = try pki.path(alloc, key_fn);
    defer alloc.free(key);
    const csr_fn = try std.fmt.allocPrint(alloc, "{s}.csr", .{name});
    defer alloc.free(csr_fn);
    const csr = try pki.path(alloc, csr_fn);
    defer alloc.free(csr);
    const pem_fn = try std.fmt.allocPrint(alloc, "{s}.pem", .{name});
    defer alloc.free(pem_fn);
    const pem = try pki.path(alloc, pem_fn);
    defer alloc.free(pem);

    try runCmd(alloc, &.{
        "openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-out",    key,
    }, pki.dir);
    try runCmd(alloc, &.{
        "openssl", "req", "-new", "-key", key, "-subj", "/CN=identityd test server",
        "-out",    csr,
    }, pki.dir);
    try runCmd(alloc, &.{
        "openssl",     "x509",           "-req",    "-in",            csr,
        "-CA",         "ca-issuing.pem", "-CAkey",  "ca-issuing.key", "-CAcreateserial",
        "-days",       days,             "-sha256", "-extfile",       "server-variants.cnf",
        "-extensions", section,          "-out",    pem,
    }, pki.dir);
}

fn combinePaths(alloc: std.mem.Allocator, out_path: []const u8, inputs: []const []const u8) !void {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(alloc);
    for (inputs) |path| {
        const bytes = try std.fs.cwd().readFileAlloc(alloc, path, 1 << 20);
        defer alloc.free(bytes);
        try out.appendSlice(alloc, bytes);
    }
    try std.fs.cwd().writeFile(.{ .sub_path = out_path, .data = out.items });
}

fn makeCrl(alloc: std.mem.Allocator, pki: *Pki, name: []const u8, revoke: ?[]const u8) ![]u8 {
    const index_fn = try std.fmt.allocPrint(alloc, "{s}.index", .{name});
    defer alloc.free(index_fn);
    const number_fn = try std.fmt.allocPrint(alloc, "{s}.number", .{name});
    defer alloc.free(number_fn);
    const serial_fn = try std.fmt.allocPrint(alloc, "{s}.serial", .{name});
    defer alloc.free(serial_fn);
    const out_fn = try std.fmt.allocPrint(alloc, "{s}.crl", .{name});
    defer alloc.free(out_fn);
    const cnf_fn = try std.fmt.allocPrint(alloc, "{s}.cnf", .{name});
    defer alloc.free(cnf_fn);

    try pki.tmp.dir.writeFile(.{ .sub_path = index_fn, .data = "" });
    try pki.tmp.dir.writeFile(.{ .sub_path = number_fn, .data = "01\n" });
    try pki.tmp.dir.writeFile(.{ .sub_path = serial_fn, .data = "01\n" });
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
    try pki.tmp.dir.writeFile(.{ .sub_path = cnf_fn, .data = cnf });
    const cnf_path = try pki.path(alloc, cnf_fn);
    defer alloc.free(cnf_path);
    if (revoke) |cert| {
        try runCmd(alloc, &.{
            "openssl", "ca", "-config", cnf_path,
            "-revoke", cert, "-batch",
        }, pki.dir);
    }
    try runCmd(alloc, &.{
        "openssl",         "ca",              "-config",         cnf_path,          "-gencrl",
        "-crl_lastupdate", "20200101000000Z", "-crl_nextupdate", "20991231235959Z", "-out",
        out_fn,            "-batch",
    }, pki.dir);
    return pki.path(alloc, out_fn);
}

fn setNonblocking(fd: std.posix.fd_t) !void {
    var flags = try std.posix.fcntl(fd, std.posix.F.GETFL, 0);
    flags |= @as(usize, 1) << @bitOffsetOf(std.posix.O, "NONBLOCK");
    _ = try std.posix.fcntl(fd, std.posix.F.SETFL, flags);
}

const Interest = struct {
    ep: *born.EvPort,
    fd: std.posix.fd_t,
    read_armed: bool = false,
    write_armed: bool = false,

    fn wait(self: *Interest, read: bool, write: bool) !void {
        if (read and !self.read_armed) {
            self.ep.monitorRead(self.fd, null);
            self.read_armed = true;
        } else if (!read and self.read_armed) {
            self.ep.unmonitorRead(self.fd);
            self.read_armed = false;
        }
        if (write and !self.write_armed) {
            self.ep.wantWrite(self.fd, null);
            self.write_armed = true;
        } else if (!write and self.write_armed) {
            self.ep.cancelWrite(self.fd);
            self.write_armed = false;
        }
        var events: [4]born.Event = undefined;
        const count = try self.ep.wait(&events, 2000);
        var ready = false;
        for (events[0..count]) |event| {
            if (event.err) return error.WaitFailed;
            if (event.readable and read) ready = true;
            if (event.writable and write) {
                self.write_armed = false;
                ready = true;
            }
            if (event.eof and !event.readable) return error.ConnectionClosed;
        }
        if (!ready) return error.WaitNotReady;
    }
};

fn driveServerHandshake(conn: *tls.ServerConn, ep: *born.EvPort) !void {
    var interest = Interest{ .ep = ep, .fd = conn.fd };
    while (true) {
        switch (try conn.handshake()) {
            .done => return,
            .want_read => try interest.wait(true, false),
            .want_write => try interest.wait(false, true),
        }
    }
}

fn readExactServer(
    conn: *tls.ServerConn,
    interest: *Interest,
    buf: []u8,
) !bool {
    var total: usize = 0;
    while (total < buf.len) {
        switch (try conn.read(buf[total..])) {
            .data => |n| total += n,
            .want_read => try interest.wait(true, false),
            .want_write => try interest.wait(false, true),
            .closed => return false,
        }
    }
    return true;
}

fn readFrameServer(
    alloc: std.mem.Allocator,
    conn: *tls.ServerConn,
    interest: *Interest,
) !?protocol.Frame {
    var prefix: [protocol.LEN_PREFIX]u8 = undefined;
    if (!try readExactServer(conn, interest, &prefix)) return null;
    const len = std.mem.readInt(u32, &prefix, .little);
    if (len < protocol.MIN_FRAME_LEN) return error.FrameTooShort;
    if (len > protocol.MAX_FRAME_LEN) return error.FrameTooLarge;
    const raw = try alloc.alloc(u8, len);
    errdefer alloc.free(raw);
    if (!try readExactServer(conn, interest, raw)) {
        alloc.free(raw);
        return null;
    }
    return .{
        .request_id = std.mem.readInt(u32, raw[0..4], .little),
        .tag = @enumFromInt(raw[4]),
        .payload = raw[5..],
        .raw = raw,
    };
}

fn writeAllServer(conn: *tls.ServerConn, interest: *Interest, data: []const u8) !void {
    var chunk: [tls.CHUNK_SIZE]u8 = undefined;
    var offset: usize = 0;
    while (offset < data.len) {
        const result = try conn.write(&chunk, data[offset..]);
        offset += result.accepted;
        while (result.pending) {
            const retry = try conn.retry(&chunk);
            if (!retry.pending) break;
            try interest.wait(false, true);
        }
    }
}

fn encodeReplyWire(
    out: *[protocol.MAX_WIRE_LEN]u8,
    request_id: u32,
    tag: protocol.Tag,
    payload: []const u8,
) []const u8 {
    var header: [protocol.HEADER_LEN]u8 = undefined;
    protocol.encodeHeader(&header, request_id, tag, payload.len);
    @memcpy(out[0..protocol.HEADER_LEN], &header);
    @memcpy(out[protocol.HEADER_LEN..][0..payload.len], payload);
    return out[0 .. protocol.HEADER_LEN + payload.len];
}

fn writeReply(
    conn: *tls.ServerConn,
    interest: *Interest,
    request_id: u32,
    tag: protocol.Tag,
    payload: []const u8,
) !void {
    var wire: [protocol.MAX_WIRE_LEN]u8 = undefined;
    try writeAllServer(conn, interest, encodeReplyWire(&wire, request_id, tag, payload));
}

fn encodeStr(alloc: std.mem.Allocator, text: []const u8) ![]u8 {
    var enc = protocol.FieldEncoder.init(alloc);
    defer enc.deinit();
    try enc.writeStr(text);
    return enc.toOwnedSlice();
}

fn encodeIdList(alloc: std.mem.Allocator, ids: []const []const u8) ![]u8 {
    return protocol.buildIdList(alloc, ids);
}

fn encodeIdentity(alloc: std.mem.Allocator) ![]u8 {
    var enc = protocol.FieldEncoder.init(alloc);
    defer enc.deinit();
    try enc.writeStr("user:a");
    try enc.writeStr("Alice");
    try enc.writeOptionalStr("a@example.com");
    try enc.writeU8(0);
    try enc.writeU8(0);
    try enc.writeU64(1);
    try enc.writeU64(2);
    try enc.writeOptionalStr("alice");
    return enc.toOwnedSlice();
}

fn encodeGroup(alloc: std.mem.Allocator) ![]u8 {
    var enc = protocol.FieldEncoder.init(alloc);
    defer enc.deinit();
    try enc.writeStr("group:a");
    try enc.writeStr("admins");
    try enc.writeOptionalStr("Operators");
    try enc.writeU8(0);
    try enc.writeU64(1);
    try enc.writeU64(2);
    return enc.toOwnedSlice();
}

const ServerMode = enum {
    one_reply,
    all_methods,
    expect_no_request,
    stall_handshake,
    stall_reply,
    trickle_reply,
    late_reply,
    wrong_request_id,
    short_frame,
    oversized_frame,
    close_after_request,
    close_after_handshake,
    reset_after_handshake,
};

const ServerFlavor = enum {
    normal,
    skip_server_eku,
    tls12_only,
    tls13_ccm_only,
    tls13_other_group,
};

fn rawServerConfig(
    alloc: std.mem.Allocator,
    cert: []const u8,
    key: []const u8,
    ca: []const u8,
    flavor: ServerFlavor,
) !tls.TlsConfig {
    try openssl.initSsl();
    const method = openssl.serverMethod() orelse return error.ServerMethod;
    const ctx = openssl.ctxNew(method) orelse return error.CtxNew;
    errdefer openssl.ctxFree(ctx);
    openssl.ctxRefusePassphrase(ctx);
    const version: c_int = if (flavor == .tls12_only) 0x0303 else openssl.TLS1_3_VERSION;
    if (!openssl.ctxSetMinProtoVersion(ctx, version)) return error.ProtoVersion;
    if (!openssl.ctxSetMaxProtoVersion(ctx, version)) return error.ProtoVersion;
    if (flavor != .tls12_only) {
        const ciphers = if (flavor == .tls13_ccm_only)
            "TLS_AES_128_CCM_SHA256"
        else
            "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256";
        const groups = if (flavor == .tls13_other_group) "ffdhe2048" else "X25519:P-256";
        if (!openssl.ctxSetCiphersuites(ctx, ciphers)) return error.CipherSuites;
        if (!openssl.ctxSet1GroupsList(ctx, groups)) return error.Groups;
    }
    _ = openssl.ctxSetOptions(ctx, openssl.SSL_OP_NO_TICKET | openssl.SSL_OP_NO_RENEGOTIATION);
    const cert_z = try alloc.dupeZ(u8, cert);
    defer alloc.free(cert_z);
    const key_z = try alloc.dupeZ(u8, key);
    defer alloc.free(key_z);
    const ca_z = try alloc.dupeZ(u8, ca);
    defer alloc.free(ca_z);
    if (!openssl.ctxUseCertificateChainFile(ctx, cert_z)) return error.CertChain;
    if (!openssl.ctxUsePrivateKeyFile(ctx, key_z, openssl.SSL_FILETYPE_PEM))
        return error.PrivateKey;
    if (!openssl.ctxCheckPrivateKey(ctx)) return error.KeyMismatch;
    if (!openssl.ctxLoadVerifyLocations(ctx, ca_z, null)) return error.CaBundle;
    openssl.ctxSetVerifyCallback(
        ctx,
        openssl.SSL_VERIFY_PEER | openssl.SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
        null,
    );
    const param = openssl.ctxGet0Param(ctx) orelse return error.NoVerifyParam;
    if (!openssl.verifyParamSetFlags(param, openssl.X509_V_FLAG_PARTIAL_CHAIN)) {
        return error.VerifyFlags;
    }
    return .{
        .alloc = alloc,
        .ctx = ctx,
        .clients = &default_clients,
        .ktls = .prefer,
        .drain_threshold = tls.DRAIN_THRESHOLD_DEFAULT,
    };
}

const TestServer = struct {
    alloc: std.mem.Allocator,
    arena: std.heap.ArenaAllocator,
    listener: std.net.Server,
    config: tls.TlsConfig,
    mode: ServerMode,
    thread: std.Thread,
    joined: bool = false,
    err: ?anyerror = null,

    fn start(
        alloc: std.mem.Allocator,
        cert: []const u8,
        key: []const u8,
        ca: []const u8,
        mode: ServerMode,
        flavor: ServerFlavor,
    ) !*TestServer {
        const server = try alloc.create(TestServer);
        errdefer alloc.destroy(server);
        server.* = .{
            .alloc = alloc,
            .arena = std.heap.ArenaAllocator.init(std.heap.page_allocator),
            .listener = undefined,
            .config = undefined,
            .mode = mode,
            .thread = undefined,
        };
        var started = false;
        errdefer if (!started) server.arena.deinit();
        const addr = try std.net.Address.parseIp4("127.0.0.1", 0);
        server.listener = try addr.listen(.{});
        errdefer server.listener.stream.close();
        const server_alloc = server.arena.allocator();
        server.config = if (flavor == .normal)
            try tls.TlsConfig.init(server_alloc, .{
                .cert_file = cert,
                .cert_key = key,
                .ca_bundle = ca,
                .ktls = .prefer,
                .clients = &default_clients,
            })
        else
            try rawServerConfig(server_alloc, cert, key, ca, flavor);
        errdefer if (!started) server.config.deinit();
        server.thread = try std.Thread.spawn(.{}, TestServer.run, .{server});
        started = true;
        return server;
    }

    fn port(self: *const TestServer) u16 {
        return std.mem.bigToNative(u16, self.listener.listen_address.in.sa.port);
    }

    fn run(self: *TestServer) void {
        self.runInner() catch |err| {
            self.err = err;
        };
    }

    fn runInner(self: *TestServer) !void {
        defer self.listener.stream.close();
        defer self.config.deinit();
        var fd = try std.posix.accept(
            self.listener.stream.handle,
            null,
            null,
            std.posix.SOCK.CLOEXEC | std.posix.SOCK.NONBLOCK,
        );
        defer if (fd >= 0) std.posix.close(fd);
        try setNonblocking(fd);
        var ep = try born.EvPort.init(self.arena.allocator());
        defer ep.deinit();
        const conn = try self.config.newConn(fd);
        defer conn.destroy();
        var interest = Interest{ .ep = &ep, .fd = fd };

        if (self.mode == .stall_handshake) {
            std.Thread.sleep(250 * std.time.ns_per_ms);
            return;
        }
        try driveServerHandshake(conn, &ep);
        try conn.authorize();
        switch (self.mode) {
            .stall_handshake => unreachable,
            .one_reply => {
                var frame = (try readFrameServer(
                    self.arena.allocator(),
                    conn,
                    &interest,
                )) orelse
                    return error.NoRequest;
                defer frame.deinit(self.arena.allocator());
                const payload = [_]u8{1};
                try writeReply(conn, &interest, frame.request_id, .bool_result, &payload);
            },
            .all_methods => {
                var count: usize = 0;
                while (count < 24) : (count += 1) {
                    var frame = (try readFrameServer(
                        self.arena.allocator(),
                        conn,
                        &interest,
                    )) orelse
                        return error.NoRequest;
                    defer frame.deinit(self.arena.allocator());
                    try self.replyTo(conn, frame, &interest);
                }
            },
            .expect_no_request => {
                const maybe_frame = readFrameServer(
                    self.arena.allocator(),
                    conn,
                    &interest,
                ) catch |err| switch (err) {
                    error.ReadFailed, error.ConnectionClosed => return,
                    else => return err,
                };
                if (maybe_frame) |frame| {
                    var unexpected = frame;
                    defer unexpected.deinit(self.arena.allocator());
                    return error.RequestBeforeAuthorization;
                }
            },
            .stall_reply => {
                var frame = (try readFrameServer(
                    self.arena.allocator(),
                    conn,
                    &interest,
                )) orelse
                    return error.NoRequest;
                defer frame.deinit(self.arena.allocator());
                std.Thread.sleep(250 * std.time.ns_per_ms);
            },
            .trickle_reply => {
                var frame = (try readFrameServer(
                    self.arena.allocator(),
                    conn,
                    &interest,
                )) orelse
                    return error.NoRequest;
                defer frame.deinit(self.arena.allocator());
                var wire: [protocol.MAX_WIRE_LEN]u8 = undefined;
                const reply = encodeReplyWire(&wire, frame.request_id, .bool_result, &[_]u8{1});
                for (reply) |byte| {
                    try writeAllServer(conn, &interest, &[_]u8{byte});
                    std.Thread.sleep(10 * std.time.ns_per_ms);
                }
            },
            .late_reply => {
                var frame = (try readFrameServer(
                    self.arena.allocator(),
                    conn,
                    &interest,
                )) orelse
                    return error.NoRequest;
                defer frame.deinit(self.arena.allocator());
                var wire: [protocol.MAX_WIRE_LEN]u8 = undefined;
                const reply = encodeReplyWire(&wire, frame.request_id, .bool_result, &[_]u8{1});
                const split = reply.len - 1;
                try writeAllServer(conn, &interest, reply[0..split]);
                std.Thread.sleep(250 * std.time.ns_per_ms);
                try writeAllServer(conn, &interest, reply[split..]);
            },
            .wrong_request_id => {
                var frame = (try readFrameServer(
                    self.arena.allocator(),
                    conn,
                    &interest,
                )) orelse
                    return error.NoRequest;
                defer frame.deinit(self.arena.allocator());
                try writeReply(conn, &interest, frame.request_id +% 1, .bool_result, &[_]u8{1});
            },
            .short_frame => {
                var frame = (try readFrameServer(
                    self.arena.allocator(),
                    conn,
                    &interest,
                )) orelse
                    return error.NoRequest;
                defer frame.deinit(self.arena.allocator());
                var prefix: [protocol.LEN_PREFIX]u8 = undefined;
                std.mem.writeInt(u32, &prefix, protocol.MIN_FRAME_LEN - 1, .little);
                try writeAllServer(conn, &interest, &prefix);
            },
            .oversized_frame => {
                var frame = (try readFrameServer(
                    self.arena.allocator(),
                    conn,
                    &interest,
                )) orelse
                    return error.NoRequest;
                defer frame.deinit(self.arena.allocator());
                var prefix: [protocol.LEN_PREFIX]u8 = undefined;
                std.mem.writeInt(u32, &prefix, protocol.MAX_FRAME_LEN + 1, .little);
                try writeAllServer(conn, &interest, &prefix);
            },
            .close_after_request => {
                var frame = (try readFrameServer(
                    self.arena.allocator(),
                    conn,
                    &interest,
                )) orelse
                    return error.NoRequest;
                defer frame.deinit(self.arena.allocator());
            },
            .close_after_handshake => {},
            .reset_after_handshake => {
                // Close with SO_LINGER 0 to send a TCP RST without close_notify.
                const linger = extern struct { on: c_int, secs: c_int }{ .on = 1, .secs = 0 };
                try std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.LINGER, std.mem.asBytes(&linger));
                std.posix.close(fd);
                fd = -1;
                return;
            },
        }
    }

    fn replyTo(
        self: *TestServer,
        conn: *tls.ServerConn,
        frame: protocol.Frame,
        interest: *Interest,
    ) !void {
        switch (frame.tag) {
            .create_identity, .create_group => {
                const payload = try encodeStr(self.arena.allocator(), "user:assigned");
                defer self.arena.allocator().free(payload);
                try writeReply(conn, interest, frame.request_id, .ok, payload);
            },
            .get_identity => {
                const payload = try encodeIdentity(self.arena.allocator());
                defer self.arena.allocator().free(payload);
                try writeReply(conn, interest, frame.request_id, .identity_result, payload);
            },
            .lookup_by_handle, .lookup_by_email, .lookup_by_name => {
                const payload = try encodeIdList(self.arena.allocator(), &.{"user:a"});
                defer self.arena.allocator().free(payload);
                try writeReply(conn, interest, frame.request_id, .id_list_result, payload);
            },
            .get_group => {
                const payload = try encodeGroup(self.arena.allocator());
                defer self.arena.allocator().free(payload);
                try writeReply(conn, interest, frame.request_id, .group_result, payload);
            },
            .get_edge => {
                const payload = try encodeStr(self.arena.allocator(), "edge-data");
                defer self.arena.allocator().free(payload);
                try writeReply(conn, interest, frame.request_id, .edge_data_result, payload);
            },
            .reachable => {
                const payload = try encodeIdList(self.arena.allocator(), &.{ "user:a", "group:a" });
                defer self.arena.allocator().free(payload);
                try writeReply(conn, interest, frame.request_id, .id_list_result, payload);
            },
            .has_edge, .has_path, .verify_password, .verify_totp => {
                try writeReply(conn, interest, frame.request_id, .bool_result, &[_]u8{1});
            },
            .set_totp => {
                const secret = [_]u8{0x42} ** protocol.TOTP_SECRET_LEN;
                const payload = try encodeStr(self.arena.allocator(), &secret);
                defer self.arena.allocator().free(payload);
                try writeReply(conn, interest, frame.request_id, .ok, payload);
            },
            .backup => {
                const payload = try encodeStr(self.arena.allocator(), "/backups/one");
                defer self.arena.allocator().free(payload);
                try writeReply(conn, interest, frame.request_id, .ok, payload);
            },
            .get_scram_credential => {
                const credential = [_]u8{0x24} ** protocol.SCRAM_CREDENTIAL_LEN;
                const payload = try encodeStr(self.arena.allocator(), &credential);
                defer self.arena.allocator().free(payload);
                try writeReply(conn, interest, frame.request_id, .scram_credential_result, payload);
            },
            .audit_query => {
                var out_buf: [protocol.AUDIT_PAGE_BYTES_MAX]u8 = undefined;
                var page: protocol.AuditPageResult = .{};
                const payload = try protocol.encodeAuditPageResultFixed(&out_buf, .status, &page);
                try writeReply(conn, interest, frame.request_id, .audit_page_result, payload);
            },
            .set_handle,
            .delete_identity,
            .delete_group,
            .add_edge,
            .remove_edge,
            .set_password,
            .remove_credential,
            => try writeReply(conn, interest, frame.request_id, .ok, ""),
            else => return error.UnexpectedRequestTag,
        }
    }

    fn join(self: *TestServer) !void {
        if (self.joined) return;
        self.thread.join();
        self.joined = true;
        if (self.err) |err| return err;
    }

    fn destroy(self: *TestServer) void {
        if (!self.joined) {
            self.thread.join();
            self.joined = true;
        }
        self.arena.deinit();
        self.alloc.destroy(self);
    }
};

fn optionsFor(
    alloc: std.mem.Allocator,
    pki: *const Pki,
    server_uri: []const u8,
) !client.TlsOptions {
    return .{
        .host = "127.0.0.1",
        .port = 1,
        .cert_file = try pki.path(alloc, "client.pem"),
        .key_file = try pki.path(alloc, "client.key"),
        .ca_file = try pki.path(alloc, "ca-issuing.pem"),
        .server_uri = server_uri,
    };
}

fn expectTlsConnectError(
    allocator: std.mem.Allocator,
    opts: client.TlsOptions,
    expected: anyerror,
) !void {
    if (client.Client.connectTls(allocator, opts)) |connected| {
        var value = connected;
        value.close();
        return error.UnexpectedConnect;
    } else |err| {
        try testing.expectEqual(expected, err);
    }
}

fn serverPaths(
    alloc: std.mem.Allocator,
    pki: *const Pki,
    cert_name: []const u8,
    key_name: []const u8,
) !struct { cert: []u8, key: []u8 } {
    const chain_name = try std.fmt.allocPrint(alloc, "{s}-chain.pem", .{cert_name});
    defer alloc.free(chain_name);
    const leaf = try pki.path(alloc, cert_name);
    defer alloc.free(leaf);
    const issuing = try pki.path(alloc, "ca-issuing.pem");
    defer alloc.free(issuing);
    const chain = try pki.path(alloc, chain_name);
    try combinePaths(alloc, chain, &.{ leaf, issuing });
    return .{ .cert = chain, .key = try pki.path(alloc, key_name) };
}

fn startServer(
    alloc: std.mem.Allocator,
    pki: *const Pki,
    cert_name: []const u8,
    key_name: []const u8,
    ca_name: []const u8,
    mode: ServerMode,
) !*TestServer {
    const paths = try serverPaths(alloc, pki, cert_name, key_name);
    const ca = try pki.path(alloc, ca_name);
    return TestServer.start(alloc, paths.cert, paths.key, ca, mode, .normal);
}

test "TLS client rejects missing settings" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const base = client.TlsOptions{
        .host = "127.0.0.1",
        .port = 9443,
        .cert_file = "client.pem",
        .key_file = "client.key",
        .ca_file = "ca.pem",
        .server_uri = "identityd:server/main",
    };
    var opts = base;
    opts.host = "";
    try testing.expectError(error.MissingHost, client.Client.connectTls(alloc, opts));
    opts = base;
    opts.port = 0;
    try testing.expectError(error.MissingPort, client.Client.connectTls(alloc, opts));
    opts = base;
    opts.cert_file = "";
    try testing.expectError(error.MissingClientCertificate, client.Client.connectTls(alloc, opts));
    opts = base;
    opts.key_file = "";
    try testing.expectError(error.MissingClientKey, client.Client.connectTls(alloc, opts));
    opts = base;
    opts.ca_file = "";
    try testing.expectError(error.MissingServerCa, client.Client.connectTls(alloc, opts));
    opts = base;
    opts.server_uri = "";
    try testing.expectError(error.MissingServerUri, client.Client.connectTls(alloc, opts));
    opts = base;
    opts.connect_timeout_ms = 0;
    try testing.expectError(error.InvalidTimeout, client.Client.connectTls(alloc, opts));
    opts = base;
    opts.crl_file = "";
    try testing.expectError(error.InvalidCrlFile, client.Client.connectTls(alloc, opts));
}

test "failed TLS connects release resources at every stage" {
    var fixture = std.heap.ArenaAllocator.init(testing.allocator);
    defer fixture.deinit();
    const alloc = fixture.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();

    var opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.cert_file = try pki.path(alloc, "missing-client.pem");
    try expectTlsConnectError(testing.allocator, opts, error.ClientCertificateNotFound);

    opts = try optionsFor(alloc, &pki, "identityd:server/main");
    try expectTlsConnectError(testing.allocator, opts, error.CannotConnect);

    const stalled = try startServer(
        alloc,
        &pki,
        "server.pem",
        "server.key",
        "ca-issuing.pem",
        .stall_handshake,
    );
    defer stalled.destroy();
    opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.port = stalled.port();
    opts.handshake_timeout_ms = 50;
    try expectTlsConnectError(testing.allocator, opts, error.TimeLimitExceeded);

    const wrong_identity = try startServer(
        alloc,
        &pki,
        "server.pem",
        "server.key",
        "ca-issuing.pem",
        .expect_no_request,
    );
    defer wrong_identity.destroy();
    opts = try optionsFor(alloc, &pki, "identityd:server/wrong");
    opts.port = wrong_identity.port();
    try expectTlsConnectError(testing.allocator, opts, error.WrongServerIdentity);
}

test "TLS connect allocation failures release the TLS configuration" {
    var fixture = std.heap.ArenaAllocator.init(testing.allocator);
    defer fixture.deinit();
    const alloc = fixture.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    const opts = try optionsFor(alloc, &pki, "identityd:server/main");

    const max_attempts: usize = 64;
    var fail_index: usize = 0;
    var finished = false;
    while (fail_index < max_attempts) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(testing.allocator, .{
            .fail_index = fail_index,
        });
        if (client.Client.connectTls(failing.allocator(), opts)) |connected| {
            var value = connected;
            value.close();
            return error.UnexpectedConnect;
        } else |err| {
            if (!failing.has_induced_failure) {
                try testing.expectEqual(error.CannotConnect, err);
                try testing.expectEqual(failing.allocations, failing.deallocations);
                try testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
                finished = true;
                break;
            }
            try testing.expectEqual(failing.allocations, failing.deallocations);
            try testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        }
    }
    try testing.expect(finished);
}

test "TLS client enables SO_NOSIGPIPE on the connected descriptor" {
    if (comptime !@hasDecl(std.c.SO, "NOSIGPIPE")) return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    const server = try startServer(
        alloc,
        &pki,
        "server.pem",
        "server.key",
        "ca-issuing.pem",
        .one_reply,
    );
    defer server.destroy();
    var opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.port = server.port();
    var conn = try client.Client.connectTls(alloc, opts);
    defer conn.close();

    var value: c_int = 0;
    try std.posix.getsockopt(
        conn.fd,
        std.posix.SOL.SOCKET,
        std.c.SO.NOSIGPIPE,
        std.mem.asBytes(&value),
    );
    try testing.expect(value != 0);
    try testing.expect(try conn.hasEdge("a", "e", "b"));
    try server.join();
}

test "TLS configuration errors identify certificate key CA and CRL causes" {
    var fixture = std.heap.ArenaAllocator.init(testing.allocator);
    defer fixture.deinit();
    const alloc = fixture.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    try pki.tmp.dir.writeFile(.{ .sub_path = "wrong.pem", .data = "not a certificate or key\n" });
    const wrong = try pki.path(alloc, "wrong.pem");

    var opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.cert_file = wrong;
    try expectTlsConnectError(testing.allocator, opts, error.InvalidClientCertificate);

    opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.key_file = wrong;
    try expectTlsConnectError(testing.allocator, opts, error.InvalidClientKey);

    opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.key_file = try pki.path(alloc, "server.key");
    try expectTlsConnectError(testing.allocator, opts, error.ClientCertificateKeyMismatch);

    opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.ca_file = wrong;
    try expectTlsConnectError(testing.allocator, opts, error.InvalidServerCa);

    opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.crl_file = wrong;
    try expectTlsConnectError(testing.allocator, opts, error.InvalidCrlFile);
}

test "TLS client identifies encrypted keys and file access failures" {
    var fixture = std.heap.ArenaAllocator.init(testing.allocator);
    defer fixture.deinit();
    const alloc = fixture.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();

    const encrypted = try encryptKey(alloc, &pki, "client.key", "client-encrypted.key");
    var opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.key_file = encrypted;
    try expectTlsConnectError(testing.allocator, opts, error.EncryptedClientKey);

    const missing = try pki.path(alloc, "missing.pem");
    opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.cert_file = missing;
    try expectTlsConnectError(testing.allocator, opts, error.ClientCertificateNotFound);

    opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.key_file = missing;
    try expectTlsConnectError(testing.allocator, opts, error.ClientKeyNotFound);

    opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.ca_file = missing;
    try expectTlsConnectError(testing.allocator, opts, error.ServerCaNotFound);

    opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.crl_file = missing;
    try expectTlsConnectError(testing.allocator, opts, error.CrlFileNotFound);

    try pki.tmp.dir.makeDir("key-dir");
    const key_dir = try pki.path(alloc, "key-dir");
    opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.key_file = key_dir;
    try expectTlsConnectError(testing.allocator, opts, error.ClientKeyIsDirectory);

    if (std.posix.geteuid() != 0) {
        try std.fs.Dir.copyFile(pki.tmp.dir, "client.pem", pki.tmp.dir, "unreadable-cert.pem", .{});
        try std.fs.Dir.copyFile(pki.tmp.dir, "client.key", pki.tmp.dir, "unreadable-key.pem", .{});
        try std.fs.Dir.copyFile(
            pki.tmp.dir,
            "ca-issuing.pem",
            pki.tmp.dir,
            "unreadable-ca.pem",
            .{},
        );
        _ = try makeCrl(alloc, &pki, "unreadable", null);
        const UnreadableKind = enum { cert, key, ca, crl };
        const unreadable_files = [_]struct {
            path: []const u8,
            kind: UnreadableKind,
            err: anyerror,
        }{
            .{
                .path = "unreadable-cert.pem",
                .kind = .cert,
                .err = error.ClientCertificatePermissionDenied,
            },
            .{ .path = "unreadable-key.pem", .kind = .key, .err = error.ClientKeyPermissionDenied },
            .{ .path = "unreadable-ca.pem", .kind = .ca, .err = error.ServerCaPermissionDenied },
            .{ .path = "unreadable.crl", .kind = .crl, .err = error.CrlFilePermissionDenied },
        };
        for (unreadable_files) |case| {
            var file = try pki.tmp.dir.openFile(case.path, .{});
            defer file.close();
            try file.chmod(0);
            const path = try pki.path(alloc, case.path);
            opts = try optionsFor(alloc, &pki, "identityd:server/main");
            switch (case.kind) {
                .cert => opts.cert_file = path,
                .key => opts.key_file = path,
                .ca => opts.ca_file = path,
                .crl => opts.crl_file = path,
            }
            try expectTlsConnectError(testing.allocator, opts, case.err);
        }
    }
}

test "TLS target parsing accepts DNS, IPv4 and bracketed IPv6" {
    const host_opt = client.parseTlsTarget("identityd.example:9443");
    try testing.expect(host_opt != null);
    const host = host_opt.?;
    try testing.expectEqualStrings("identityd.example", host.host);
    try testing.expectEqual(@as(u16, 9443), host.port);
    const ipv4_opt = client.parseTlsTarget("127.0.0.1:1");
    try testing.expect(ipv4_opt != null);
    const ipv4 = ipv4_opt.?;
    try testing.expectEqualStrings("127.0.0.1", ipv4.host);
    const ipv6_opt = client.parseTlsTarget("[::1]:65535");
    try testing.expect(ipv6_opt != null);
    const ipv6 = ipv6_opt.?;
    try testing.expectEqualStrings("::1", ipv6.host);
    try testing.expect(client.parseTlsTarget("localhost") == null);
    try testing.expect(client.parseTlsTarget("localhost:0") == null);
    try testing.expect(client.parseTlsTarget("::1:9443") == null);
}

test "TLS client accepts every request method over mutual TLS" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    const server = try startServer(
        alloc,
        &pki,
        "server.pem",
        "server.key",
        "ca-issuing.pem",
        .all_methods,
    );
    defer server.destroy();
    var opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.port = server.port();
    var conn = try client.Client.connectTls(alloc, opts);
    defer conn.close();

    try testing.expect(conn.tls_conn.?.authorized);
    try testing.expectEqualStrings("TLSv1.3", conn.tls_conn.?.version());
    const cipher = conn.tls_conn.?.cipherName();
    try testing.expect(std.mem.eql(u8, cipher, "TLS_AES_256_GCM_SHA384") or
        std.mem.eql(u8, cipher, "TLS_CHACHA20_POLY1305_SHA256") or
        std.mem.eql(u8, cipher, "TLS_AES_128_GCM_SHA256"));
    try testing.expect(!conn.tls_conn.?.ktlsTx());
    try testing.expect(!conn.tls_conn.?.ktlsRx());
    try testing.expect(!conn.tls_config.?.ktlsRequested());

    const identity_id = try conn.createIdentity("", "Alice", null, 0, 0, 1, 2, null);
    defer alloc.free(identity_id);
    try testing.expectEqualStrings("user:assigned", identity_id);
    const identity = (try conn.getIdentity("user:a")).?;
    defer identity.deinit(alloc);
    try testing.expectEqualStrings("Alice", identity.display_name);
    const by_handle = (try conn.lookupByHandle("alice")).?;
    defer alloc.free(by_handle);
    try testing.expectEqualStrings("user:a", by_handle);
    try conn.setHandle("user:a", null, 3);
    try conn.deleteIdentity("user:a");
    const by_email = (try conn.lookupByEmail("a@example.com")).?;
    defer alloc.free(by_email);
    try testing.expectEqualStrings("user:a", by_email);
    const group_id = try conn.createGroup("", "admins", null, 0, 1, 2);
    defer alloc.free(group_id);
    try testing.expectEqualStrings("user:assigned", group_id);
    const group = (try conn.getGroup("group:a")).?;
    defer group.deinit(alloc);
    try testing.expectEqualStrings("admins", group.name);
    const by_name = (try conn.lookupByName("admins")).?;
    defer alloc.free(by_name);
    try testing.expectEqualStrings("user:a", by_name);
    try conn.deleteGroup("group:a");
    try conn.addEdge("user:a", "member_of", "group:a", "data");
    try conn.removeEdge("user:a", "member_of", "group:a");
    try testing.expect(try conn.hasEdge("user:a", "member_of", "group:a"));
    const edge = (try conn.getEdge("user:a", "member_of", "group:a")).?;
    defer alloc.free(edge);
    try testing.expectEqualStrings("edge-data", edge);
    try testing.expect(try conn.hasPath("user:a", "group:a", "member_of", 2));
    const reachable = try conn.reachable("user:a", "member_of", 2);
    defer reachable.deinit(alloc);
    try testing.expectEqual(@as(usize, 2), reachable.ids.len);
    try conn.setPassword("user:a", "password");
    try testing.expect(try conn.verifyPassword("user:a", "password"));
    const totp = try conn.setTotp("user:a", null);
    try testing.expectEqual(@as(u8, 0x42), totp[0]);
    try testing.expect(try conn.verifyTotp("user:a", "123456"));
    try conn.removeCredential("user:a", .password);
    const backup = try conn.backup();
    defer alloc.free(backup);
    try testing.expectEqualStrings("/backups/one", backup);
    const scram = (try conn.getScramCredential("user:a")).?;
    try testing.expectEqual(@as(u8, 0x24), scram[0]);
    var audit_frame = try conn.auditQueryFrame(&.{ .kind = .status });
    defer audit_frame.deinit(alloc);
    try testing.expectEqual(protocol.Tag.audit_page_result, audit_frame.tag);
    try server.join();
}

test "TLS client rejects an untrusted server" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var trusted = try Pki.init(alloc);
    defer trusted.deinit();
    var other = try Pki.init(alloc);
    defer other.deinit();
    const server = try startServer(
        alloc,
        &trusted,
        "server.pem",
        "server.key",
        "ca-issuing.pem",
        .one_reply,
    );
    defer server.destroy();
    var opts = try optionsFor(alloc, &trusted, "identityd:server/main");
    opts.port = server.port();
    opts.ca_file = try other.path(alloc, "ca-issuing.pem");
    try testing.expectError(error.ServerNotTrusted, client.Client.connectTls(alloc, opts));
}

test "TLS client rejects the wrong server URI before sending a request" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    const server = try startServer(
        alloc,
        &pki,
        "server.pem",
        "server.key",
        "ca-issuing.pem",
        .expect_no_request,
    );
    defer server.destroy();
    var opts = try optionsFor(alloc, &pki, "identityd:server/other");
    opts.port = server.port();
    try testing.expectError(error.WrongServerIdentity, client.Client.connectTls(alloc, opts));
    try server.join();
}

test "TLS client matches the complete server URI in both directions" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    for ([_][]const u8{
        "identityd:server/mai",
        "identityd:server/main/extra",
        "dentityd:server/main",
    }) |expected_uri| {
        const server = try startServer(
            alloc,
            &pki,
            "server.pem",
            "server.key",
            "ca-issuing.pem",
            .expect_no_request,
        );
        defer server.destroy();
        var opts = try optionsFor(alloc, &pki, expected_uri);
        opts.port = server.port();
        try testing.expectError(error.WrongServerIdentity, client.Client.connectTls(alloc, opts));
        try server.join();
    }
}

test "TLS client requires exactly one server URI SAN" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    for ([_][]const u8{ "noUri", "twoUri" }) |section| {
        const name = try std.fmt.allocPrint(alloc, "server-{s}", .{section});
        try makeServerLeaf(alloc, &pki, name, section, "30");
        const key_name = try std.fmt.allocPrint(alloc, "{s}.key", .{name});
        const pem_name = try std.fmt.allocPrint(alloc, "{s}.pem", .{name});
        const server = try startServer(
            alloc,
            &pki,
            pem_name,
            key_name,
            "ca-issuing.pem",
            .expect_no_request,
        );
        defer server.destroy();
        var opts = try optionsFor(alloc, &pki, "identityd:server/main");
        opts.port = server.port();
        try testing.expectError(error.WrongServerIdentity, client.Client.connectTls(alloc, opts));
        try server.join();
    }
}

test "TLS client requires serverAuth" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    for ([_][]const u8{ "wrongEku", "noEku" }) |section| {
        const name = try std.fmt.allocPrint(alloc, "server-{s}", .{section});
        try makeServerLeaf(alloc, &pki, name, section, "30");
        const key_name = try std.fmt.allocPrint(alloc, "{s}.key", .{name});
        const pem_name = try std.fmt.allocPrint(alloc, "{s}.pem", .{name});
        const paths = try serverPaths(alloc, &pki, pem_name, key_name);
        const ca = try pki.path(alloc, "ca-issuing.pem");
        const server = try TestServer.start(
            alloc,
            paths.cert,
            paths.key,
            ca,
            .one_reply,
            .skip_server_eku,
        );
        defer server.destroy();
        var opts = try optionsFor(alloc, &pki, "identityd:server/main");
        opts.port = server.port();
        try testing.expectError(error.ServerNotTrusted, client.Client.connectTls(alloc, opts));
    }
}

test "TLS client rejects an expired server certificate" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    try makeServerLeaf(alloc, &pki, "server-expired", "expired", "0");
    const server = try startServer(
        alloc,
        &pki,
        "server-expired.pem",
        "server-expired.key",
        "ca-issuing.pem",
        .one_reply,
    );
    defer server.destroy();
    var opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.port = server.port();
    try testing.expectError(error.ServerNotTrusted, client.Client.connectTls(alloc, opts));
}

test "TLS client rejects a TLS 1.2-only server" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    const paths = try serverPaths(alloc, &pki, "server.pem", "server.key");
    const ca = try pki.path(alloc, "ca-issuing.pem");
    const server = try TestServer.start(alloc, paths.cert, paths.key, ca, .one_reply, .tls12_only);
    defer server.destroy();
    var opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.port = server.port();
    try testing.expectError(error.HandshakeFailed, client.Client.connectTls(alloc, opts));
}

test "TLS client rejects an unconfigured cipher suite and group" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    const paths = try serverPaths(alloc, &pki, "server.pem", "server.key");
    const ca = try pki.path(alloc, "ca-issuing.pem");
    for ([_]ServerFlavor{ .tls13_ccm_only, .tls13_other_group }) |flavor| {
        const server = try TestServer.start(alloc, paths.cert, paths.key, ca, .one_reply, flavor);
        defer server.destroy();
        var opts = try optionsFor(alloc, &pki, "identityd:server/main");
        opts.port = server.port();
        try testing.expectError(error.HandshakeFailed, client.Client.connectTls(alloc, opts));
    }
}

test "TLS client reports a refused client certificate" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    var other = try Pki.init(alloc);
    defer other.deinit();
    const other_ca = try other.path(alloc, "ca-issuing.pem");
    const paths = try serverPaths(alloc, &pki, "server.pem", "server.key");
    const server = try TestServer.start(
        alloc,
        paths.cert,
        paths.key,
        other_ca,
        .one_reply,
        .normal,
    );
    defer server.destroy();
    var opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.port = server.port();
    var conn = try client.Client.connectTls(alloc, opts);
    defer conn.close();
    try testing.expectError(error.ClientCertificateRefused, conn.hasEdge("a", "e", "b"));
}

test "TLS client accepts a CA rotation bundle" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var old = try Pki.init(alloc);
    defer old.deinit();
    var new = try Pki.init(alloc);
    defer new.deinit();
    const server = try startServer(
        alloc,
        &new,
        "server.pem",
        "server.key",
        "ca-issuing.pem",
        .one_reply,
    );
    defer server.destroy();
    const old_ca = try old.path(alloc, "ca-issuing.pem");
    const new_ca = try new.path(alloc, "ca-issuing.pem");
    const bundle = try old.path(alloc, "rotation.pem");
    try combinePaths(alloc, bundle, &.{ old_ca, new_ca });
    var opts = try optionsFor(alloc, &new, "identityd:server/main");
    opts.port = server.port();
    opts.ca_file = bundle;
    var conn = try client.Client.connectTls(alloc, opts);
    defer conn.close();
    try testing.expect(try conn.hasEdge("a", "e", "b"));
    try server.join();
}

test "TLS client checks a configured CRL" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    const revoked = try makeCrl(alloc, &pki, "revoked-server", "server.pem");
    const fresh = try makeCrl(alloc, &pki, "fresh-server", null);

    const server = try startServer(
        alloc,
        &pki,
        "server.pem",
        "server.key",
        "ca-issuing.pem",
        .one_reply,
    );
    defer server.destroy();
    var opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.port = server.port();
    opts.crl_file = revoked;
    try testing.expectError(error.ServerNotTrusted, client.Client.connectTls(alloc, opts));

    const server2 = try startServer(
        alloc,
        &pki,
        "server.pem",
        "server.key",
        "ca-issuing.pem",
        .one_reply,
    );
    defer server2.destroy();
    opts.port = server2.port();
    opts.crl_file = fresh;
    var conn = try client.Client.connectTls(alloc, opts);
    defer conn.close();
    try testing.expect(try conn.hasEdge("a", "e", "b"));
    try server2.join();
}

test "TLS client honors handshake and reply deadlines" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();

    const stalled = try startServer(
        alloc,
        &pki,
        "server.pem",
        "server.key",
        "ca-issuing.pem",
        .stall_handshake,
    );
    defer stalled.destroy();
    var opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.port = stalled.port();
    opts.handshake_timeout_ms = 50;
    try testing.expectError(error.TimeLimitExceeded, client.Client.connectTls(alloc, opts));

    const silent = try startServer(
        alloc,
        &pki,
        "server.pem",
        "server.key",
        "ca-issuing.pem",
        .stall_reply,
    );
    defer silent.destroy();
    opts.port = silent.port();
    opts.handshake_timeout_ms = 1000;
    opts.reply_timeout_ms = 50;
    var conn = try client.Client.connectTls(alloc, opts);
    defer conn.close();
    try testing.expectError(error.TimeLimitExceeded, conn.hasEdge("a", "e", "b"));
    try testing.expectError(error.ConnectionUnusable, conn.hasEdge("a", "e", "b"));
}

test "TLS reply deadline is absolute across trickled bytes" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    const server = try startServer(
        alloc,
        &pki,
        "server.pem",
        "server.key",
        "ca-issuing.pem",
        .trickle_reply,
    );
    defer server.destroy();
    var opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.port = server.port();
    opts.reply_timeout_ms = 50;
    var conn = try client.Client.connectTls(alloc, opts);
    defer conn.close();
    try testing.expectError(error.TimeLimitExceeded, conn.hasEdge("a", "e", "b"));
    try testing.expectError(error.ConnectionUnusable, conn.hasEdge("a", "e", "b"));
}

test "TLS late reply bytes cannot satisfy a later request" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    const server = try startServer(
        alloc,
        &pki,
        "server.pem",
        "server.key",
        "ca-issuing.pem",
        .late_reply,
    );
    defer server.destroy();
    var opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.port = server.port();
    opts.reply_timeout_ms = 50;
    var conn = try client.Client.connectTls(alloc, opts);
    defer conn.close();
    try testing.expectError(error.TimeLimitExceeded, conn.hasEdge("a", "e", "b"));
    try testing.expectError(error.ConnectionUnusable, conn.verifyPassword("user:a", "password"));
}

test "TLS framing failures poison the connection" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    const cases = [_]struct { mode: ServerMode, err: anyerror }{
        .{ .mode = .wrong_request_id, .err = error.InvalidResponse },
        .{ .mode = .short_frame, .err = error.FrameTooShort },
        .{ .mode = .oversized_frame, .err = error.FrameTooLarge },
    };
    for (cases) |case| {
        const server = try startServer(
            alloc,
            &pki,
            "server.pem",
            "server.key",
            "ca-issuing.pem",
            case.mode,
        );
        defer server.destroy();
        var opts = try optionsFor(alloc, &pki, "identityd:server/main");
        opts.port = server.port();
        var conn = try client.Client.connectTls(alloc, opts);
        defer conn.close();
        try testing.expectError(case.err, conn.hasEdge("a", "e", "b"));
        try testing.expectError(error.ConnectionUnusable, conn.hasEdge("a", "e", "b"));
    }
}

test "TLS client reports a lost connection" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    const server = try startServer(
        alloc,
        &pki,
        "server.pem",
        "server.key",
        "ca-issuing.pem",
        .close_after_request,
    );
    defer server.destroy();
    var opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.port = server.port();
    var conn = try client.Client.connectTls(alloc, opts);
    defer conn.close();
    try testing.expectError(error.ConnectionLost, conn.hasEdge("a", "e", "b"));
    try testing.expectError(error.ConnectionUnusable, conn.hasEdge("a", "e", "b"));
    try server.join();
}

test "TLS client reports a refused TCP connection" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    const opts = try optionsFor(alloc, &pki, "identityd:server/main");
    try testing.expectError(error.CannotConnect, client.Client.connectTls(alloc, opts));
}

test "TLS client close after server close or reset returns promptly without SIGPIPE" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();

    const closed_server = try startServer(alloc, &pki, "server.pem", "server.key", "ca-issuing.pem", .close_after_handshake);
    defer closed_server.destroy();
    var opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.port = closed_server.port();
    var closed_conn = try client.Client.connectTls(alloc, opts);
    try closed_server.join();
    const t0 = std.time.milliTimestamp();
    closed_conn.close();
    closed_conn.close();
    try testing.expect(std.time.milliTimestamp() - t0 < 2000);

    const rst_server = try startServer(alloc, &pki, "server.pem", "server.key", "ca-issuing.pem", .reset_after_handshake);
    defer rst_server.destroy();
    opts.port = rst_server.port();
    var rst_conn = try client.Client.connectTls(alloc, opts);
    try rst_server.join();
    // The peer already sent RST; the client still considers the connection usable
    // and calls close_notify without SIGPIPE and without waiting.
    try testing.expect(!rst_conn.failed);
    const t1 = std.time.milliTimestamp();
    rst_conn.close();
    rst_conn.close();
    try testing.expect(std.time.milliTimestamp() - t1 < 2000);
}

test "TLS client close after reply timeout returns promptly without SSL_shutdown" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();

    const server = try startServer(alloc, &pki, "server.pem", "server.key", "ca-issuing.pem", .stall_reply);
    defer server.destroy();
    var opts = try optionsFor(alloc, &pki, "identityd:server/main");
    opts.port = server.port();
    opts.handshake_timeout_ms = 1000;
    opts.reply_timeout_ms = 50;
    var conn = try client.Client.connectTls(alloc, opts);
    try testing.expectError(error.TimeLimitExceeded, conn.hasEdge("a", "e", "b"));
    try testing.expect(conn.failed);

    const t0 = std.time.milliTimestamp();
    conn.close();
    conn.close();
    try testing.expect(std.time.milliTimestamp() - t0 < 2000);
    try server.join();
}
