//! # identityd Protocol Client
//!
//! Blocking client over the Unix socket or mutual TLS with typed request
//! methods, used by idctl. One request is in flight at a time: each call sends
//! a frame with the next request id and requires the response to echo it.
//! Every user of this module links OpenSSL, including Unix-only clients.
//! After a transport or framing failure the connection is permanently
//! unusable and later calls return `error.ConnectionUnusable`.

const std = @import("std");
const born = @import("born");
const protocol = @import("protocol");
const tls = @import("tls");

pub const ClientError = error{
    ServerError,
    NotFound,
    AlreadyExists,
    /// A server queue is full; retry later.
    Busy,
    /// A delete was refused: the entity has more edges than the server
    /// removes with it.
    HasEdges,
    /// A backup was cancelled before publication.
    Canceled,
    InvalidResponse,
    UnexpectedEof,
    FrameTooLarge,
    OutOfMemory,
};

pub const TransportError = error{
    CannotConnect,
    ServerNotTrusted,
    WrongServerIdentity,
    ClientCertificateRefused,
    TimeLimitExceeded,
    ConnectionLost,
    ConnectionUnusable,
    HandshakeFailed,
    IoFailed,
    ClockFailed,
    NoSigpipe,
};

pub const TlsConnectError = TransportError || error{
    MissingHost,
    MissingPort,
    MissingClientCertificate,
    MissingClientKey,
    MissingServerCa,
    MissingServerUri,
    InvalidServerCa,
    ServerCaNotFound,
    ServerCaPermissionDenied,
    ServerCaIsDirectory,
    InvalidCrlFile,
    CrlFileNotFound,
    CrlFilePermissionDenied,
    CrlFileIsDirectory,
    InvalidTimeout,
    InvalidClientCertificate,
    ClientCertificateNotFound,
    ClientCertificatePermissionDenied,
    ClientCertificateIsDirectory,
    InvalidClientKey,
    ClientKeyNotFound,
    ClientKeyPermissionDenied,
    ClientKeyIsDirectory,
    EncryptedClientKey,
    ClientCertificateKeyMismatch,
    TlsConfiguration,
    FrameTooLarge,
    FrameTooShort,
    OutOfMemory,
};

pub const TlsOptions = struct {
    pub const connect_timeout_default_ms: u32 = 5000;
    pub const handshake_timeout_default_ms: u32 = 5000;
    pub const reply_timeout_default_ms: u32 = 30000;

    host: []const u8,
    port: u16,
    cert_file: []const u8,
    key_file: []const u8,
    ca_file: []const u8,
    server_uri: []const u8,
    crl_file: ?[]const u8 = null,
    connect_timeout_ms: u32 = connect_timeout_default_ms,
    handshake_timeout_ms: u32 = handshake_timeout_default_ms,
    reply_timeout_ms: u32 = reply_timeout_default_ms,
};

pub const TlsTarget = struct {
    host: []const u8,
    port: u16,
};

/// Parse `HOST:PORT` or `[IPv6]:PORT`. The returned slices borrow `text`.
pub fn parseTlsTarget(text: []const u8) ?TlsTarget {
    if (text.len == 0) return null;
    if (text[0] == '[') {
        const close = std.mem.indexOfScalar(u8, text, ']') orelse return null;
        if (close + 1 >= text.len or text[close + 1] != ':') return null;
        const host = text[1..close];
        if (host.len == 0) return null;
        const port = std.fmt.parseInt(u16, text[close + 2 ..], 10) catch return null;
        if (port == 0) return null;
        return .{ .host = host, .port = port };
    }
    const colon = std.mem.lastIndexOfScalar(u8, text, ':') orelse return null;
    const host = text[0..colon];
    if (host.len == 0 or std.mem.indexOfScalar(u8, host, ':') != null) return null;
    const port = std.fmt.parseInt(u16, text[colon + 1 ..], 10) catch return null;
    if (port == 0) return null;
    return .{ .host = host, .port = port };
}

pub const LastError = struct {
    code: protocol.ErrorCode,
    message: []const u8,
};

const TIMER_ID: u32 = 1;
const TCP_NODELAY: u32 = 1;

fn noSigpipeSupported() bool {
    return @hasDecl(std.c.SO, "NOSIGPIPE");
}

fn setNoSigpipe(fd: std.posix.fd_t) !void {
    if (comptime !noSigpipeSupported()) return error.NoSigpipe;
    const one: c_int = 1;
    try std.posix.setsockopt(
        fd,
        std.posix.SOL.SOCKET,
        std.c.SO.NOSIGPIPE,
        std.mem.asBytes(&one),
    );
}

/// One blocking client connection. Calls are serialized by the caller and
/// must not run concurrently on the same `Client`.
pub const Client = struct {
    fd: std.posix.fd_t,
    allocator: std.mem.Allocator,
    /// Request id of the next request; starts at 1 and wraps.
    next_request_id: u32 = 1,
    last_error_code: ?protocol.ErrorCode = null,
    last_error_message_buf: [128]u8 = undefined,
    last_error_message_len: u8 = 0,
    tls_config: ?*tls.ClientConfig = null,
    tls_conn: ?*tls.ClientConn = null,
    ep: ?*born.EvPort = null,
    read_armed: bool = false,
    write_armed: bool = false,
    timer_armed: bool = false,
    reply_timeout_ms: u32 = 30000,
    failed: bool = false,

    pub fn connect(allocator: std.mem.Allocator, socket_path: []const u8) !Client {
        const addr = try std.net.Address.initUnix(socket_path);
        const sock = try std.posix.socket(
            std.posix.AF.UNIX,
            std.posix.SOCK.STREAM | std.posix.SOCK.CLOEXEC,
            0,
        );
        errdefer std.posix.close(sock);
        try std.posix.connect(sock, &addr.any, addr.getOsSockLen());

        return .{
            .fd = sock,
            .allocator = allocator,
        };
    }

    /// Connect over mutual TLS. The handshake and exact server URI SAN
    /// authorization finish before this returns, so no request can be sent to
    /// an unverified peer.
    pub fn connectTls(allocator: std.mem.Allocator, opts: TlsOptions) TlsConnectError!Client {
        try validateTlsOptions(opts);

        var client: Client = .{
            .fd = -1,
            .allocator = allocator,
            .reply_timeout_ms = opts.reply_timeout_ms,
        };
        // A failed connect never sends close_notify from its cleanup.
        errdefer {
            client.failed = true;
            client.close();
        }
        client.tls_config = try createTlsConfig(allocator, opts);
        client.ep = try createEventPort(allocator);

        const deadline = try deadlineFromMs(opts.connect_timeout_ms);
        const list = std.net.getAddressList(
            allocator,
            opts.host,
            opts.port,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.CannotConnect,
        };
        defer list.deinit();
        client.fd = try connectTcp(&client, list.addrs, deadline);
        client.tls_conn = client.tls_config.?.newConn(client.fd) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.SslNew, error.SetFd => return error.TlsConfiguration,
        };
        try client.handshakeTls(opts.handshake_timeout_ms);
        client.tls_conn.?.authorize() catch |err| return mapAuthorizeError(err);
        return client;
    }

    /// Close the connection and release resources. Safe to call more than once.
    /// On a usable TLS connection whose handshake completed, attempts
    /// `ClientConn.shutdown` once to send close_notify before destroying the
    /// connection. Never waits for the peer or retries on want_write, returns
    /// no error and uses the socket's `SO_NOSIGPIPE` protection. After a TLS,
    /// transport or framing failure or a timeout (`failed`) closes as before.
    pub fn close(self: *Client) void {
        if (self.ep) |ep| {
            if (self.fd >= 0) ep.purgeFd(self.fd);
            ep.cancelTimer(TIMER_ID);
        }
        if (self.tls_conn) |conn| {
            if (!self.failed and self.fd >= 0) {
                _ = conn.shutdown() catch {};
            }
            conn.destroy();
        }
        if (self.tls_config) |config| {
            config.deinit();
            self.allocator.destroy(config);
        }
        if (self.ep) |ep| {
            ep.deinit();
            self.allocator.destroy(ep);
        }
        if (self.fd >= 0) std.posix.close(self.fd);
        self.fd = -1;
        self.tls_conn = null;
        self.tls_config = null;
        self.ep = null;
        self.read_armed = false;
        self.write_armed = false;
        self.timer_armed = false;
        self.failed = true;
    }

    /// The error reply of the most recent request. The message is valid
    /// until the next request.
    pub fn lastError(self: *const Client) ?LastError {
        const code = self.last_error_code orelse return null;
        return .{
            .code = code,
            .message = self.last_error_message_buf[0..self.last_error_message_len],
        };
    }

    // -- Identity operations --

    /// Create an identity. For users and bots `id` is empty (or the bare
    /// type prefix) and the server assigns an opaque id; for other types
    /// `id` is caller-chosen. `handle` is only valid on users and bots.
    /// Returns the assigned id, owned by the caller.
    pub fn createIdentity(
        self: *Client,
        id: []const u8,
        display_name: []const u8,
        email: ?[]const u8,
        identity_type: u8,
        status: u8,
        created_at: u64,
        updated_at: u64,
        handle: ?[]const u8,
    ) ![]u8 {
        var enc = protocol.FieldEncoder.init(self.allocator);
        defer enc.deinit();
        try enc.writeStr(id);
        try enc.writeStr(display_name);
        try enc.writeOptionalStr(email);
        try enc.writeU8(identity_type);
        try enc.writeU8(status);
        try enc.writeU64(created_at);
        try enc.writeU64(updated_at);
        if (handle) |h| try enc.writeOptionalStr(h);
        const payload = try enc.toOwnedSlice();
        defer self.allocator.free(payload);

        return try self.sendAndReturnId(.create_identity, payload);
    }

    pub fn getIdentity(self: *Client, id: []const u8) !?IdentityResult {
        var enc = protocol.FieldEncoder.init(self.allocator);
        defer enc.deinit();
        try enc.writeStr(id);
        const payload = try enc.toOwnedSlice();
        defer self.allocator.free(payload);

        var frame = try self.roundTrip(.get_identity, payload);
        defer frame.deinit(self.allocator);

        if (frame.tag == .err) {
            if (self.isNotFound(frame.payload)) return null;
            return self.handleError(frame.payload);
        }
        if (frame.tag != .identity_result) return error.InvalidResponse;

        return try decodeIdentityResult(self.allocator, frame.payload);
    }

    /// Resolve a handle to an identity id (normalized server-side).
    /// Returns the id, owned by the caller, or null when unknown.
    pub fn lookupByHandle(self: *Client, handle: []const u8) !?[]const u8 {
        var enc = protocol.FieldEncoder.init(self.allocator);
        defer enc.deinit();
        try enc.writeStr(handle);
        const payload = try enc.toOwnedSlice();
        defer self.allocator.free(payload);

        var frame = try self.roundTrip(.lookup_by_handle, payload);
        defer frame.deinit(self.allocator);

        if (frame.tag == .err) return try self.handleErrorOrNull(frame.payload);
        if (frame.tag != .id_list_result) return error.InvalidResponse;

        if (frame.payload.len < 2) return null;
        const count = std.mem.readInt(u16, frame.payload[0..2], .little);
        if (count == 0) return null;
        var dec = protocol.FieldDecoder.init(frame.payload[2..]);
        const id_str = try dec.readStr();
        return try self.allocator.dupe(u8, id_str);
    }

    /// Set or clear (null) a user or bot's handle.
    pub fn setHandle(self: *Client, id: []const u8, handle: ?[]const u8, updated_at: u64) !void {
        var enc = protocol.FieldEncoder.init(self.allocator);
        defer enc.deinit();
        try enc.writeStr(id);
        try enc.writeOptionalStr(handle);
        try enc.writeU64(updated_at);
        const payload = try enc.toOwnedSlice();
        defer self.allocator.free(payload);

        try self.sendAndExpectOk(.set_handle, payload);
    }

    pub fn deleteIdentity(self: *Client, id: []const u8) !void {
        var enc = protocol.FieldEncoder.init(self.allocator);
        defer enc.deinit();
        try enc.writeStr(id);
        const payload = try enc.toOwnedSlice();
        defer self.allocator.free(payload);

        try self.sendAndExpectOk(.delete_identity, payload);
    }

    pub fn lookupByEmail(self: *Client, email: []const u8) !?[]const u8 {
        var enc = protocol.FieldEncoder.init(self.allocator);
        defer enc.deinit();
        try enc.writeStr(email);
        const payload = try enc.toOwnedSlice();
        defer self.allocator.free(payload);

        var frame = try self.roundTrip(.lookup_by_email, payload);
        defer frame.deinit(self.allocator);

        if (frame.tag == .err) return try self.handleErrorOrNull(frame.payload);
        if (frame.tag != .id_list_result) return error.InvalidResponse;

        // Read first ID from list
        if (frame.payload.len < 2) return null;
        const count = std.mem.readInt(u16, frame.payload[0..2], .little);
        if (count == 0) return null;
        var dec = protocol.FieldDecoder.init(frame.payload[2..]);
        const id_str = try dec.readStr();
        return try self.allocator.dupe(u8, id_str);
    }

    // -- Group operations --

    /// Create a group; `id` is empty (or "group:") and the server assigns
    /// an opaque id. Returns the assigned id, owned by the caller.
    pub fn createGroup(
        self: *Client,
        id: []const u8,
        name: []const u8,
        description: ?[]const u8,
        group_type: u8,
        created_at: u64,
        updated_at: u64,
    ) ![]u8 {
        var enc = protocol.FieldEncoder.init(self.allocator);
        defer enc.deinit();
        try enc.writeStr(id);
        try enc.writeStr(name);
        try enc.writeOptionalStr(description);
        try enc.writeU8(group_type);
        try enc.writeU64(created_at);
        try enc.writeU64(updated_at);
        const payload = try enc.toOwnedSlice();
        defer self.allocator.free(payload);

        return try self.sendAndReturnId(.create_group, payload);
    }

    /// Get a group by id. Returns null when the group does not exist.
    pub fn getGroup(self: *Client, id: []const u8) !?GroupResult {
        var enc = protocol.FieldEncoder.init(self.allocator);
        defer enc.deinit();
        try enc.writeStr(id);
        const payload = try enc.toOwnedSlice();
        defer self.allocator.free(payload);

        var frame = try self.roundTrip(.get_group, payload);
        defer frame.deinit(self.allocator);
        if (frame.tag == .err) {
            if (self.isNotFound(frame.payload)) return null;
            return self.handleError(frame.payload);
        }
        if (frame.tag != .group_result) return error.InvalidResponse;
        return try decodeGroupResult(self.allocator, frame.payload);
    }

    /// Resolve a group name to its id, owned by the caller.
    pub fn lookupByName(self: *Client, name: []const u8) !?[]u8 {
        var enc = protocol.FieldEncoder.init(self.allocator);
        defer enc.deinit();
        try enc.writeStr(name);
        const payload = try enc.toOwnedSlice();
        defer self.allocator.free(payload);

        var frame = try self.roundTrip(.lookup_by_name, payload);
        defer frame.deinit(self.allocator);
        if (frame.tag == .err) {
            if (self.isNotFound(frame.payload)) return null;
            return self.handleError(frame.payload);
        }
        if (frame.tag != .id_list_result) return error.InvalidResponse;
        return try decodeFirstId(self.allocator, frame.payload);
    }

    pub fn deleteGroup(self: *Client, id: []const u8) !void {
        var enc = protocol.FieldEncoder.init(self.allocator);
        defer enc.deinit();
        try enc.writeStr(id);
        const payload = try enc.toOwnedSlice();
        defer self.allocator.free(payload);

        try self.sendAndExpectOk(.delete_group, payload);
    }

    // -- Edge operations --

    pub fn addEdge(
        self: *Client,
        from: []const u8,
        edge_type: []const u8,
        to: []const u8,
        data: []const u8,
    ) !void {
        var enc = protocol.FieldEncoder.init(self.allocator);
        defer enc.deinit();
        try enc.writeStr(from);
        try enc.writeStr(edge_type);
        try enc.writeStr(to);
        try enc.writeStr(data);
        const payload = try enc.toOwnedSlice();
        defer self.allocator.free(payload);

        try self.sendAndExpectOk(.add_edge, payload);
    }

    pub fn removeEdge(
        self: *Client,
        from: []const u8,
        edge_type: []const u8,
        to: []const u8,
    ) !void {
        var enc = protocol.FieldEncoder.init(self.allocator);
        defer enc.deinit();
        try enc.writeStr(from);
        try enc.writeStr(edge_type);
        try enc.writeStr(to);
        const payload = try enc.toOwnedSlice();
        defer self.allocator.free(payload);

        try self.sendAndExpectOk(.remove_edge, payload);
    }

    pub fn hasEdge(self: *Client, from: []const u8, edge_type: []const u8, to: []const u8) !bool {
        var enc = protocol.FieldEncoder.init(self.allocator);
        defer enc.deinit();
        try enc.writeStr(from);
        try enc.writeStr(edge_type);
        try enc.writeStr(to);
        const payload = try enc.toOwnedSlice();
        defer self.allocator.free(payload);

        var frame = try self.roundTrip(.has_edge, payload);
        defer frame.deinit(self.allocator);

        if (frame.tag == .err) return self.handleError(frame.payload);
        if (frame.tag != .bool_result) return error.InvalidResponse;
        if (frame.payload.len < 1) return error.InvalidResponse;
        return frame.payload[0] != 0;
    }

    /// Get an edge's data, owned by the caller, or null when absent.
    pub fn getEdge(
        self: *Client,
        from: []const u8,
        edge_type: []const u8,
        to: []const u8,
    ) !?[]u8 {
        var enc = protocol.FieldEncoder.init(self.allocator);
        defer enc.deinit();
        try enc.writeStr(from);
        try enc.writeStr(edge_type);
        try enc.writeStr(to);
        const payload = try enc.toOwnedSlice();
        defer self.allocator.free(payload);

        var frame = try self.roundTrip(.get_edge, payload);
        defer frame.deinit(self.allocator);
        if (frame.tag == .err) {
            if (self.isNotFound(frame.payload)) return null;
            return self.handleError(frame.payload);
        }
        if (frame.tag != .edge_data_result) return error.InvalidResponse;
        var dec = protocol.FieldDecoder.init(frame.payload);
        return try self.allocator.dupe(u8, try dec.readStr());
    }

    // -- Graph queries --

    pub fn hasPath(
        self: *Client,
        start: []const u8,
        target: []const u8,
        edge_type: []const u8,
        max_depth: u8,
    ) !bool {
        var enc = protocol.FieldEncoder.init(self.allocator);
        defer enc.deinit();
        try enc.writeStr(start);
        try enc.writeStr(target);
        try enc.writeStr(edge_type);
        try enc.writeU8(max_depth);
        const payload = try enc.toOwnedSlice();
        defer self.allocator.free(payload);

        var frame = try self.roundTrip(.has_path, payload);
        defer frame.deinit(self.allocator);

        if (frame.tag == .err) return self.handleError(frame.payload);
        if (frame.tag != .bool_result) return error.InvalidResponse;
        if (frame.payload.len < 1) return error.InvalidResponse;
        return frame.payload[0] != 0;
    }

    /// List ids reachable from `start` through `edge_type` within
    /// `max_depth` hops. The result owns its ids; call `deinit`.
    pub fn reachable(
        self: *Client,
        start: []const u8,
        edge_type: []const u8,
        max_depth: u8,
    ) !IdList {
        var enc = protocol.FieldEncoder.init(self.allocator);
        defer enc.deinit();
        try enc.writeStr(start);
        try enc.writeStr(edge_type);
        try enc.writeU8(max_depth);
        const payload = try enc.toOwnedSlice();
        defer self.allocator.free(payload);

        var frame = try self.roundTrip(.reachable, payload);
        defer frame.deinit(self.allocator);
        if (frame.tag == .err) return self.handleError(frame.payload);
        if (frame.tag != .id_list_result) return error.InvalidResponse;
        return try decodeIdList(self.allocator, frame.payload);
    }

    // -- Credential operations --

    /// Set an identity's password. The password bytes are wiped from the
    /// request buffer before this method returns.
    pub fn setPassword(self: *Client, id: []const u8, password: []const u8) !void {
        var buf: [protocol.MAX_PAYLOAD_LEN]u8 = undefined;
        var enc = protocol.FixedEncoder.init(&buf);
        defer std.crypto.secureZero(u8, buf[0..enc.len]);
        enc.writeStr(id) catch return error.FrameTooLarge;
        enc.writeStr(password) catch return error.FrameTooLarge;
        try self.sendAndExpectOk(.set_password, enc.written());
    }

    /// Verify a password against an identity's stored credential.
    pub fn verifyPassword(self: *Client, id: []const u8, password: []const u8) !bool {
        var buf: [protocol.MAX_PAYLOAD_LEN]u8 = undefined;
        var enc = protocol.FixedEncoder.init(&buf);
        defer std.crypto.secureZero(u8, buf[0..enc.len]);
        enc.writeStr(id) catch return error.FrameTooLarge;
        enc.writeStr(password) catch return error.FrameTooLarge;
        return try self.sendAndReadBool(.verify_password, enc.written());
    }

    /// Set an identity's TOTP secret, or generate one when `secret` is null.
    /// Returns the secret stored by the server.
    pub fn setTotp(
        self: *Client,
        id: []const u8,
        secret: ?[]const u8,
    ) ![protocol.TOTP_SECRET_LEN]u8 {
        var buf: [protocol.MAX_PAYLOAD_LEN]u8 = undefined;
        var enc = protocol.FixedEncoder.init(&buf);
        defer std.crypto.secureZero(u8, buf[0..enc.len]);
        enc.writeStr(id) catch return error.FrameTooLarge;
        enc.writeOptionalStr(secret) catch return error.FrameTooLarge;

        var frame = try self.roundTrip(.set_totp, enc.written());
        defer self.deinitSensitiveFrame(&frame);
        if (frame.tag == .err) return self.handleError(frame.payload);
        if (frame.tag != .ok) return error.InvalidResponse;
        const stored = try readSizedStr(frame.payload, protocol.TOTP_SECRET_LEN);
        var out: [protocol.TOTP_SECRET_LEN]u8 = undefined;
        @memcpy(&out, stored);
        return out;
    }

    pub fn verifyTotp(self: *Client, id: []const u8, code: []const u8) !bool {
        var enc = protocol.FieldEncoder.init(self.allocator);
        defer enc.deinit();
        try enc.writeStr(id);
        try enc.writeStr(code);
        const payload = try enc.toOwnedSlice();
        defer self.allocator.free(payload);

        return try self.sendAndReadBool(.verify_totp, payload);
    }

    pub fn removeCredential(self: *Client, id: []const u8, kind: protocol.CredentialKind) !void {
        var enc = protocol.FieldEncoder.init(self.allocator);
        defer enc.deinit();
        try enc.writeStr(id);
        try enc.writeU8(@intFromEnum(kind));
        const payload = try enc.toOwnedSlice();
        defer self.allocator.free(payload);

        try self.sendAndExpectOk(.remove_credential, payload);
    }

    /// Request a hot backup. Returns the absolute path of the completed
    /// backup directory, owned by the caller.
    pub fn backup(self: *Client) ![]u8 {
        var frame = try self.roundTrip(.backup, "");
        defer frame.deinit(self.allocator);
        if (frame.tag == .err) return self.handleError(frame.payload);
        if (frame.tag != .ok) return error.InvalidResponse;
        var dec = protocol.FieldDecoder.init(frame.payload);
        const path = try dec.readStr();
        if (dec.remaining().len != 0) return error.InvalidResponse;
        return try self.allocator.dupe(u8, path);
    }

    /// Read an identity's SCRAM credential, or null when none is stored.
    pub fn getScramCredential(
        self: *Client,
        id: []const u8,
    ) !?[protocol.SCRAM_CREDENTIAL_LEN]u8 {
        var enc = protocol.FieldEncoder.init(self.allocator);
        defer enc.deinit();
        try enc.writeStr(id);
        const payload = try enc.toOwnedSlice();
        defer self.allocator.free(payload);

        var frame = try self.roundTrip(.get_scram_credential, payload);
        defer self.deinitSensitiveFrame(&frame);
        if (frame.tag == .err) {
            if (self.isNotFound(frame.payload)) return null;
            return self.handleError(frame.payload);
        }
        if (frame.tag != .scram_credential_result) return error.InvalidResponse;
        const stored = try readSizedStr(frame.payload, protocol.SCRAM_CREDENTIAL_LEN);
        var out: [protocol.SCRAM_CREDENTIAL_LEN]u8 = undefined;
        @memcpy(&out, stored);
        return out;
    }

    /// Send an `audit_query` and return its owned `audit_page_result` frame.
    /// Caller calls `frame.deinit(allocator)`; decoded item value slices borrow
    /// from `frame.payload` and are valid only until the frame is freed.
    pub fn auditQueryFrame(self: *Client, req: *const protocol.AuditQuery) !protocol.Frame {
        const payload = try protocol.encodeAuditQueryAlloc(self.allocator, req);
        defer self.allocator.free(payload);
        var frame = try self.roundTrip(.audit_query, payload);
        if (frame.tag == .err) {
            defer frame.deinit(self.allocator);
            return self.handleError(frame.payload);
        }
        if (frame.tag != .audit_page_result or
            frame.payload.len > protocol.AUDIT_PAGE_BYTES_MAX)
        {
            frame.deinit(self.allocator);
            return error.InvalidResponse;
        }
        return frame;
    }

    /// Send an `audit_expunge` request. Returns the owned 32-byte lowercase
    /// hex receipt id string carried by the immediate ok reply; caller frees.
    pub fn auditExpunge(self: *Client, target: []const u8) ![]u8 {
        var buf: [2 + 1024]u8 = undefined;
        var enc = protocol.FixedEncoder.init(&buf);
        try enc.writeStr(target);
        return self.sendAndReturnId(.audit_expunge, enc.written());
    }

    // -- TLS transport --

    fn handshakeTls(self: *Client, timeout_ms: u32) TlsConnectError!void {
        const conn = self.tls_conn.?;
        const deadline = try deadlineFromMs(timeout_ms);
        while (true) {
            switch (conn.handshake() catch |err| return mapHandshakeError(conn, err)) {
                .done => return,
                .want_read => try self.waitReady(true, false, deadline),
                .want_write => try self.waitReady(false, true, deadline),
            }
        }
    }

    fn waitReady(self: *Client, read: bool, write: bool, deadline_ns: u64) TlsConnectError!void {
        const ep = self.ep.?;
        while (true) {
            const remaining = try remainingNs(deadline_ns);
            self.setInterest(read, write);
            if (self.timer_armed) {
                ep.cancelTimer(TIMER_ID);
                self.timer_armed = false;
            }
            ep.addTimer(TIMER_ID, null, remaining, .once) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.IoFailed,
            };
            self.timer_armed = true;
            var events: [4]born.Event = undefined;
            const count = ep.wait(&events, null) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.IoFailed,
            };
            ep.cancelTimer(TIMER_ID);
            self.timer_armed = false;

            var ready = false;
            for (events[0..count]) |event| {
                if (event.timer) return error.TimeLimitExceeded;
                if (event.err) return error.ConnectionLost;
                if (event.readable and read) ready = true;
                if (event.writable and write) {
                    self.write_armed = false;
                    ready = true;
                }
                if (event.eof and !event.readable) return error.ConnectionLost;
            }
            if (ready) return;
        }
    }

    fn setInterest(self: *Client, read: bool, write: bool) void {
        const ep = self.ep.?;
        if (read) {
            if (!self.read_armed) {
                ep.monitorRead(self.fd, null);
                self.read_armed = true;
            }
        } else if (self.read_armed) {
            ep.unmonitorRead(self.fd);
            self.read_armed = false;
        }
        if (write) {
            if (!self.write_armed) {
                ep.wantWrite(self.fd, null);
                self.write_armed = true;
            }
        } else if (self.write_armed) {
            ep.cancelWrite(self.fd);
            self.write_armed = false;
        }
    }

    fn writeFrameTls(
        self: *Client,
        request_id: u32,
        tag: protocol.Tag,
        payload: []const u8,
    ) TlsConnectError!void {
        if (payload.len > protocol.MAX_PAYLOAD_LEN) return error.FrameTooLarge;
        var header: [protocol.HEADER_LEN]u8 = undefined;
        protocol.encodeHeader(&header, request_id, tag, payload.len);
        const deadline = try deadlineFromMs(self.reply_timeout_ms);
        try self.writeAllTls(&header, deadline);
        try self.writeAllTls(payload, deadline);
    }

    fn writeAllTls(self: *Client, data: []const u8, deadline_ns: u64) TlsConnectError!void {
        var offset: usize = 0;
        while (offset < data.len) {
            const count = @min(data.len - offset, tls.CHUNK_SIZE);
            const step = self.tls_conn.?.writeSome(data[offset..][0..count]) catch
                return mapIoError(self.tls_conn.?);
            switch (step) {
                .written => |n| {
                    if (n == 0) return error.ConnectionLost;
                    offset += n;
                },
                .want_write => try self.waitReady(false, true, deadline_ns),
                .want_read => try self.waitReady(true, false, deadline_ns),
            }
        }
    }

    fn readFrameTls(
        self: *Client,
        deadline_ns: u64,
    ) !?protocol.Frame {
        var prefix: [protocol.LEN_PREFIX]u8 = undefined;
        if (!try self.readExactTls(&prefix, deadline_ns)) return null;
        const len = std.mem.readInt(u32, &prefix, .little);
        if (len < protocol.MIN_FRAME_LEN) return error.FrameTooShort;
        if (len > protocol.MAX_FRAME_LEN) return error.FrameTooLarge;
        const raw = try self.allocator.alloc(u8, len);
        errdefer self.allocator.free(raw);
        if (!try self.readExactTls(raw, deadline_ns)) {
            self.allocator.free(raw);
            return null;
        }
        return .{
            .request_id = std.mem.readInt(u32, raw[0..4], .little),
            .tag = @enumFromInt(raw[4]),
            .payload = raw[5..],
            .raw = raw,
        };
    }

    fn readExactTls(self: *Client, buf: []u8, deadline_ns: u64) TlsConnectError!bool {
        var total: usize = 0;
        while (total < buf.len) {
            switch (self.tls_conn.?.read(buf[total..]) catch
                return mapIoError(self.tls_conn.?)) {
                .data => |n| {
                    if (n == 0) return false;
                    total += n;
                },
                .want_read => try self.waitReady(true, false, deadline_ns),
                .want_write => try self.waitReady(false, true, deadline_ns),
                .closed => return false,
            }
        }
        return true;
    }

    // -- Internal helpers --

    fn sendAndReadBool(self: *Client, tag: protocol.Tag, payload: []const u8) !bool {
        var frame = try self.roundTrip(tag, payload);
        defer frame.deinit(self.allocator);

        if (frame.tag == .err) return self.handleError(frame.payload);
        if (frame.tag != .bool_result) return error.InvalidResponse;
        if (frame.payload.len < 1) return error.InvalidResponse;
        return frame.payload[0] != 0;
    }

    fn deinitSensitiveFrame(self: *Client, frame: *protocol.Frame) void {
        std.crypto.secureZero(u8, frame.raw);
        frame.deinit(self.allocator);
    }

    /// Send one request and read its response. A response with another
    /// request id is `error.InvalidResponse`.
    fn roundTrip(self: *Client, tag: protocol.Tag, payload: []const u8) !protocol.Frame {
        if (self.failed or self.fd < 0) return error.ConnectionUnusable;
        if (payload.len > protocol.MAX_PAYLOAD_LEN) return error.FrameTooLarge;
        self.last_error_code = null;
        self.last_error_message_len = 0;
        const request_id = self.next_request_id;
        self.next_request_id +%= 1;
        var frame: protocol.Frame = undefined;
        if (self.tls_conn != null) {
            self.writeFrameTls(request_id, tag, payload) catch |err| {
                self.failed = true;
                return err;
            };
            const reply_deadline = deadlineFromMs(self.reply_timeout_ms) catch |err| {
                self.failed = true;
                return err;
            };
            const maybe_frame = self.readFrameTls(reply_deadline) catch |err| {
                self.failed = true;
                return err;
            };
            if (maybe_frame == null) {
                self.failed = true;
                return error.ConnectionLost;
            }
            frame = maybe_frame.?;
        } else {
            protocol.writeFrameFd(self.fd, request_id, tag, payload) catch |err| {
                self.failed = true;
                return err;
            };
            frame = (protocol.readFrameFd(self.allocator, self.fd) catch |err| {
                self.failed = true;
                return err;
            }) orelse {
                self.failed = true;
                return error.UnexpectedEof;
            };
        }
        errdefer {
            if (tag == .set_totp or tag == .get_scram_credential) {
                std.crypto.secureZero(u8, frame.raw);
            }
            frame.deinit(self.allocator);
        }
        switch (frame.tag) {
            .ok,
            .err,
            .bool_result,
            .identity_result,
            .group_result,
            .id_list_result,
            .edge_data_result,
            .scram_credential_result,
            .audit_page_result,
            => {},
            else => {
                self.failed = true;
                return error.InvalidResponse;
            },
        }
        if (frame.request_id != request_id) {
            self.failed = true;
            return error.InvalidResponse;
        }
        return frame;
    }

    fn sendAndExpectOk(self: *Client, tag: protocol.Tag, payload: []const u8) !void {
        var frame = try self.roundTrip(tag, payload);
        defer frame.deinit(self.allocator);

        if (frame.tag == .err) return self.handleError(frame.payload);
        if (frame.tag != .ok) return error.InvalidResponse;
    }

    /// Round trip a create and return the assigned id carried by the ok
    /// reply, allocated on this client's allocator.
    fn sendAndReturnId(self: *Client, tag: protocol.Tag, payload: []const u8) ![]u8 {
        var frame = try self.roundTrip(tag, payload);
        defer frame.deinit(self.allocator);

        if (frame.tag == .err) return self.handleError(frame.payload);
        if (frame.tag != .ok) return error.InvalidResponse;
        var dec = protocol.FieldDecoder.init(frame.payload);
        return try self.allocator.dupe(u8, try dec.readStr());
    }

    const ErrorReply = struct {
        code: protocol.ErrorCode,
        message: []const u8,
    };

    fn decodeErrorReply(payload: []const u8) ?ErrorReply {
        if (payload.len < 1) return null;
        const code = std.meta.intToEnum(protocol.ErrorCode, payload[0]) catch
            return null;
        var dec = protocol.FieldDecoder.init(payload[1..]);
        const message = dec.readStr() catch return null;
        return .{ .code = code, .message = message };
    }

    fn recordError(self: *Client, reply: ErrorReply) void {
        const len = @min(reply.message.len, self.last_error_message_buf.len);
        @memcpy(self.last_error_message_buf[0..len], reply.message[0..len]);
        self.last_error_message_len = @intCast(len);
        self.last_error_code = reply.code;
    }

    fn decodeAndRecordError(self: *Client, payload: []const u8) ?ErrorReply {
        const reply = decodeErrorReply(payload) orelse return null;
        self.recordError(reply);
        return reply;
    }

    fn errorForCode(code: protocol.ErrorCode) ClientError {
        return switch (code) {
            .not_found => error.NotFound,
            .already_exists => error.AlreadyExists,
            .busy => error.Busy,
            .has_edges => error.HasEdges,
            .canceled => error.Canceled,
            .unknown, .invalid_request, .internal, .key_too_long => error.ServerError,
        };
    }

    fn isNotFound(self: *Client, payload: []const u8) bool {
        const reply = self.decodeAndRecordError(payload) orelse return false;
        return reply.code == .not_found;
    }

    fn decodeFirstId(allocator: std.mem.Allocator, payload: []const u8) !?[]u8 {
        if (payload.len < 2) return null;
        const count = std.mem.readInt(u16, payload[0..2], .little);
        if (count == 0) return null;
        var dec = protocol.FieldDecoder.init(payload[2..]);
        return try allocator.dupe(u8, try dec.readStr());
    }

    fn handleError(self: *Client, payload: []const u8) ClientError {
        const reply = self.decodeAndRecordError(payload) orelse return error.ServerError;
        return errorForCode(reply.code);
    }

    fn handleErrorOrNull(self: *Client, payload: []const u8) ClientError!?[]const u8 {
        const reply = self.decodeAndRecordError(payload) orelse return error.ServerError;
        if (reply.code == .not_found) return null;
        return errorForCode(reply.code);
    }
};

fn createTlsConfig(allocator: std.mem.Allocator, opts: TlsOptions) !*tls.ClientConfig {
    const config = try allocator.create(tls.ClientConfig);
    errdefer allocator.destroy(config);
    config.* = tls.ClientConfig.init(allocator, .{
        .cert_file = opts.cert_file,
        .cert_key = opts.key_file,
        .ca_bundle = opts.ca_file,
        .host = "",
        .server_uri = opts.server_uri,
        .crl_file = opts.crl_file,
    }) catch |err| return mapTlsConfigError(err);
    return config;
}

fn createEventPort(allocator: std.mem.Allocator) !*born.EvPort {
    const ep = try allocator.create(born.EvPort);
    errdefer allocator.destroy(ep);
    ep.* = born.EvPort.init(allocator) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.IoFailed,
    };
    return ep;
}

fn validateTlsOptions(opts: TlsOptions) TlsConnectError!void {
    if (opts.host.len == 0) return error.MissingHost;
    if (opts.port == 0) return error.MissingPort;
    if (opts.cert_file.len == 0) return error.MissingClientCertificate;
    if (opts.key_file.len == 0) return error.MissingClientKey;
    if (opts.ca_file.len == 0) return error.MissingServerCa;
    if (opts.server_uri.len == 0) return error.MissingServerUri;
    if (opts.connect_timeout_ms == 0 or
        opts.handshake_timeout_ms == 0 or
        opts.reply_timeout_ms == 0)
    {
        return error.InvalidTimeout;
    }
    if (opts.crl_file) |path| {
        if (path.len == 0) return error.InvalidCrlFile;
    }
}

fn mapTlsConfigError(err: tls.ConfigError) TlsConnectError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.CertChain => error.InvalidClientCertificate,
        error.CertNotFound => error.ClientCertificateNotFound,
        error.CertPermissionDenied => error.ClientCertificatePermissionDenied,
        error.CertIsDirectory => error.ClientCertificateIsDirectory,
        error.PrivateKey => error.InvalidClientKey,
        error.KeyNotFound => error.ClientKeyNotFound,
        error.KeyPermissionDenied => error.ClientKeyPermissionDenied,
        error.KeyIsDirectory => error.ClientKeyIsDirectory,
        error.EncryptedKey => error.EncryptedClientKey,
        error.KeyMismatch => error.ClientCertificateKeyMismatch,
        error.CaBundle => error.InvalidServerCa,
        error.CaNotFound => error.ServerCaNotFound,
        error.CaPermissionDenied => error.ServerCaPermissionDenied,
        error.CaIsDirectory => error.ServerCaIsDirectory,
        error.CrlRead,
        error.CrlInvalid,
        error.CrlExpired,
        error.CrlLoad,
        error.CrlFlags,
        => error.InvalidCrlFile,
        error.CrlNotFound => error.CrlFileNotFound,
        error.CrlPermissionDenied => error.CrlFilePermissionDenied,
        error.CrlIsDirectory => error.CrlFileIsDirectory,
        error.SslInit,
        error.CtxNew,
        error.ProtoVersion,
        error.CipherSuites,
        error.Groups,
        error.NumTickets,
        error.ServerLeafEku,
        error.KtlsUnsupported,
        error.HostVerify,
        => error.TlsConfiguration,
    };
}

fn mapAuthorizeError(err: tls.ClientAuthorizeError) TlsConnectError {
    return switch (err) {
        error.HandshakeFailed => error.HandshakeFailed,
        error.VerifyFailed,
        error.NoPeerCert,
        error.EkuMissing,
        error.NotServerAuth,
        => error.ServerNotTrusted,
        error.NoUriSan, error.TooManyUriSans, error.UriMismatch => error.WrongServerIdentity,
        error.IdentityNotConfigured => error.TlsConfiguration,
    };
}

fn mapHandshakeError(
    conn: *const tls.ClientConn,
    err: error{HandshakeFailed},
) TlsConnectError {
    if (conn.verifyFailed()) return error.ServerNotTrusted;
    if (tls.isClientCertificateRefusal(conn.failureReasonCode())) {
        return error.ClientCertificateRefused;
    }
    return err;
}

fn mapIoError(conn: *const tls.ClientConn) TlsConnectError {
    if (tls.isClientCertificateRefusal(conn.failureReasonCode())) {
        return error.ClientCertificateRefused;
    }
    return error.ConnectionLost;
}

fn deadlineFromMs(ms: u32) TlsConnectError!u64 {
    const now = born.nowNs() catch return error.ClockFailed;
    const delta = @as(u64, ms) * std.time.ns_per_ms;
    if (delta > born.timer_after_ns_max) return error.InvalidTimeout;
    return now +| delta;
}

fn remainingNs(deadline_ns: u64) TlsConnectError!u64 {
    const now = born.nowNs() catch return error.ClockFailed;
    if (now >= deadline_ns) return error.TimeLimitExceeded;
    return deadline_ns - now;
}

fn connectTcp(
    client: *Client,
    addrs: []const std.net.Address,
    deadline_ns: u64,
) TlsConnectError!std.posix.fd_t {
    if (comptime !noSigpipeSupported()) return error.NoSigpipe;
    for (addrs) |addr| {
        const fd = std.posix.socket(
            addr.any.family,
            std.posix.SOCK.STREAM | std.posix.SOCK.CLOEXEC | std.posix.SOCK.NONBLOCK,
            std.posix.IPPROTO.TCP,
        ) catch continue;
        client.fd = fd;
        client.read_armed = false;
        client.write_armed = false;
        setNoSigpipe(fd) catch {
            closeConnectFd(client, fd);
            continue;
        };
        const one: c_int = 1;
        std.posix.setsockopt(
            fd,
            std.posix.IPPROTO.TCP,
            TCP_NODELAY,
            std.mem.asBytes(&one),
        ) catch {
            closeConnectFd(client, fd);
            continue;
        };
        std.posix.connect(fd, &addr.any, addr.getOsSockLen()) catch |err| {
            if (err != error.WouldBlock) {
                closeConnectFd(client, fd);
                continue;
            }
            client.waitReady(false, true, deadline_ns) catch |wait_err| {
                closeConnectFd(client, fd);
                if (wait_err == error.TimeLimitExceeded) return wait_err;
                continue;
            };
        };
        var so_error: c_int = 0;
        std.posix.getsockopt(
            fd,
            std.posix.SOL.SOCKET,
            std.posix.SO.ERROR,
            std.mem.asBytes(&so_error),
        ) catch {
            closeConnectFd(client, fd);
            continue;
        };
        if (so_error != 0) {
            closeConnectFd(client, fd);
            continue;
        }
        return fd;
    }
    return error.CannotConnect;
}

fn closeConnectFd(client: *Client, fd: std.posix.fd_t) void {
    if (client.ep) |ep| ep.purgeFd(fd);
    client.read_armed = false;
    client.write_armed = false;
    std.posix.close(fd);
    client.fd = -1;
}

pub const GroupResult = struct {
    id: []const u8,
    name: []const u8,
    description: ?[]const u8,
    group_type: u8,
    created_at: u64,
    updated_at: u64,

    pub fn deinit(self: *const GroupResult, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.name);
        if (self.description) |d| allocator.free(d);
    }
};

/// An owned id list result. Call `deinit` with the client's allocator.
pub const IdList = struct {
    ids: []const []const u8,

    pub fn deinit(self: *const IdList, allocator: std.mem.Allocator) void {
        for (self.ids) |id| allocator.free(id);
        allocator.free(self.ids);
    }
};

pub const IdentityResult = struct {
    id: []const u8,
    display_name: []const u8,
    email: ?[]const u8,
    identity_type: u8,
    status: u8,
    created_at: u64,
    updated_at: u64,
    handle: ?[]const u8,

    pub fn deinit(self: *const IdentityResult, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.display_name);
        if (self.email) |e| allocator.free(e);
        if (self.handle) |h| allocator.free(h);
    }
};

fn readSizedStr(payload: []const u8, len: usize) ![]const u8 {
    var dec = protocol.FieldDecoder.init(payload);
    const bytes = dec.readStr() catch return error.InvalidResponse;
    if (bytes.len != len) return error.InvalidResponse;
    return bytes;
}

fn decodeGroupResult(allocator: std.mem.Allocator, payload: []const u8) !GroupResult {
    var dec = protocol.FieldDecoder.init(payload);
    const id = try allocator.dupe(u8, try dec.readStr());
    errdefer allocator.free(id);
    const name = try allocator.dupe(u8, try dec.readStr());
    errdefer allocator.free(name);
    const raw_description = try dec.readOptionalStr();
    const description = if (raw_description) |d| try allocator.dupe(u8, d) else null;
    errdefer if (description) |d| allocator.free(d);
    return .{
        .id = id,
        .name = name,
        .description = description,
        .group_type = try dec.readU8(),
        .created_at = try dec.readU64(),
        .updated_at = try dec.readU64(),
    };
}

fn decodeIdList(allocator: std.mem.Allocator, payload: []const u8) !IdList {
    if (payload.len < 2) return error.InvalidResponse;
    const count = std.mem.readInt(u16, payload[0..2], .little);
    const ids = try allocator.alloc([]const u8, count);
    var filled: usize = 0;
    errdefer {
        for (ids[0..filled]) |id| allocator.free(id);
        allocator.free(ids);
    }
    var dec = protocol.FieldDecoder.init(payload[2..]);
    while (filled < count) : (filled += 1) {
        ids[filled] = try allocator.dupe(u8, try dec.readStr());
    }
    return .{ .ids = ids };
}

fn decodeIdentityResult(allocator: std.mem.Allocator, payload: []const u8) !IdentityResult {
    var dec = protocol.FieldDecoder.init(payload);
    const id = try allocator.dupe(u8, try dec.readStr());
    errdefer allocator.free(id);
    const display_name = try allocator.dupe(u8, try dec.readStr());
    errdefer allocator.free(display_name);
    const raw_email = try dec.readOptionalStr();
    const email = if (raw_email) |e| try allocator.dupe(u8, e) else null;
    errdefer if (email) |e| allocator.free(e);
    const identity_type = try dec.readU8();
    const status = try dec.readU8();
    const created_at = try dec.readU64();
    const updated_at = try dec.readU64();
    // The handle is a trailing optional field; older servers omit it.
    const raw_handle = if (dec.remaining().len > 0) try dec.readOptionalStr() else null;
    const handle = if (raw_handle) |h| try allocator.dupe(u8, h) else null;
    errdefer if (handle) |h| allocator.free(h);
    return .{
        .id = id,
        .display_name = display_name,
        .email = email,
        .identity_type = identity_type,
        .status = status,
        .created_at = created_at,
        .updated_at = updated_at,
        .handle = handle,
    };
}

// ============================================================================
// Tests
// ============================================================================

fn socketPair() ![2]std.posix.fd_t {
    var fds: [2]std.posix.fd_t = undefined;
    const kind = std.posix.SOCK.STREAM | std.posix.SOCK.CLOEXEC;
    if (std.c.socketpair(std.posix.AF.UNIX, kind, 0, &fds) != 0)
        return error.SocketPairFailed;
    return fds;
}

fn encodeErrorPayload(
    buf: []u8,
    code: protocol.ErrorCode,
    message: []const u8,
) []const u8 {
    buf[0] = @intFromEnum(code);
    std.mem.writeInt(u16, buf[1..3], @intCast(message.len), .little);
    @memcpy(buf[3..][0..message.len], message);
    return buf[0 .. 3 + message.len];
}

test "TLS waitReady honors an absolute deadline" {
    const fds = try socketPair();
    defer std.posix.close(fds[0]);
    defer std.posix.close(fds[1]);
    var ep = try born.EvPort.init(std.testing.allocator);
    defer ep.deinit();
    var client = Client{
        .fd = fds[0],
        .allocator = std.testing.allocator,
        .ep = &ep,
    };
    const deadline = try deadlineFromMs(10);
    try std.testing.expectError(error.TimeLimitExceeded, client.waitReady(true, false, deadline));
}

test "SIGPIPE probe child" {
    const marker = std.process.getEnvVarOwned(
        std.testing.allocator,
        "IDENTITYD_SIGPIPE_PROBE",
    ) catch |err| switch (err) {
        error.EnvironmentVariableNotFound => return,
        else => return err,
    };
    defer std.testing.allocator.free(marker);
    if (!std.mem.eql(u8, marker, "1")) return;
    if (comptime !noSigpipeSupported()) return error.SkipZigTest;

    const action = std.posix.Sigaction{
        .handler = .{ .handler = std.posix.SIG.DFL },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.PIPE, &action, null);

    var fds = try socketPair();
    defer std.posix.close(fds[0]);
    defer if (fds[1] >= 0) std.posix.close(fds[1]);
    try setNoSigpipe(fds[0]);
    std.posix.close(fds[1]);
    fds[1] = -1;
    try std.testing.expectError(error.BrokenPipe, std.posix.write(fds[0], "x"));
}

test "TLS descriptor suppresses SIGPIPE with the default disposition" {
    if (std.process.hasEnvVarConstant("IDENTITYD_SIGPIPE_PROBE")) return;
    if (comptime !noSigpipeSupported()) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const exe = try std.fs.selfExePathAlloc(allocator);
    defer allocator.free(exe);
    var env = try std.process.getEnvMap(allocator);
    defer env.deinit();
    try env.put("IDENTITYD_SIGPIPE_PROBE", "1");
    const result = try std.process.Child.run(.{
        .allocator = allocator,
        .argv = &.{exe},
        .env_map = &env,
    });
    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);
    switch (result.term) {
        .Exited => |code| {
            if (code != 0) std.debug.print("SIGPIPE probe stderr:\n{s}\n", .{result.stderr});
            try std.testing.expectEqual(@as(u8, 0), code);
        },
        else => {
            std.debug.print("SIGPIPE probe terminated with {any}\n", .{result.term});
            return error.SigpipeProbeFailed;
        },
    }
}

test "a response with another request id is rejected" {
    const fds = try socketPair();
    defer std.posix.close(fds[1]);
    var client = Client{ .fd = fds[0], .allocator = std.testing.allocator };
    defer client.close();

    // The peer answers request 1 with id 2.
    try protocol.writeFrameFd(fds[1], 2, .bool_result, &[_]u8{1});
    try std.testing.expectError(error.InvalidResponse, client.hasEdge("a", "b", "c"));
    try std.testing.expectEqual(@as(u32, 2), client.next_request_id);

    // The request reached the peer with id 1.
    var frame = (try protocol.readFrameFd(std.testing.allocator, fds[1])).?;
    defer frame.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u32, 1), frame.request_id);
    try std.testing.expectEqual(protocol.Tag.has_edge, frame.tag);
    try std.testing.expectError(error.ConnectionUnusable, client.hasEdge("a", "b", "c"));
}

test "an unknown error code is a ServerError" {
    const fds = try socketPair();
    defer std.posix.close(fds[1]);
    var client = Client{ .fd = fds[0], .allocator = std.testing.allocator };
    defer client.close();

    try protocol.writeFrameFd(fds[1], 1, .err, &[_]u8{ 0xee, 0, 0 });
    try std.testing.expectError(error.ServerError, client.deleteIdentity("alice"));
    try std.testing.expect(client.lastError() == null);
}

test "the last server error is kept and cleared by the next request" {
    const fds = try socketPair();
    defer std.posix.close(fds[1]);
    var client = Client{ .fd = fds[0], .allocator = std.testing.allocator };
    defer client.close();

    var error_buf: [64]u8 = undefined;
    const payload = encodeErrorPayload(&error_buf, .not_found, "GroupNotFound");
    try protocol.writeFrameFd(fds[1], 1, .err, payload);
    try std.testing.expect((try client.getGroup("group:missing")) == null);
    const last_error = client.lastError().?;
    try std.testing.expectEqual(protocol.ErrorCode.not_found, last_error.code);
    try std.testing.expectEqualStrings("GroupNotFound", last_error.message);

    try protocol.writeFrameFd(fds[1], 2, .bool_result, &[_]u8{1});
    try std.testing.expect(try client.hasEdge("user:a", "member_of", "group:g"));
    try std.testing.expect(client.lastError() == null);
}

test "the last server error message is truncated to 128 bytes" {
    const fds = try socketPair();
    defer std.posix.close(fds[1]);
    var client = Client{ .fd = fds[0], .allocator = std.testing.allocator };
    defer client.close();

    var long_message: [150]u8 = undefined;
    @memset(&long_message, 'x');
    var error_buf: [160]u8 = undefined;
    const payload = encodeErrorPayload(&error_buf, .invalid_request, &long_message);
    try protocol.writeFrameFd(fds[1], 1, .err, payload);
    try std.testing.expectError(error.ServerError, client.deleteIdentity("user:a"));
    const last_error = client.lastError().?;
    try std.testing.expectEqual(protocol.ErrorCode.invalid_request, last_error.code);
    try std.testing.expectEqual(@as(usize, 128), last_error.message.len);
    try std.testing.expectEqualStrings(long_message[0..128], last_error.message);
}

test "busy and has_edges map to their own client errors" {
    const fds = try socketPair();
    defer std.posix.close(fds[1]);
    var client = Client{ .fd = fds[0], .allocator = std.testing.allocator };
    defer client.close();

    const has_edges = @intFromEnum(protocol.ErrorCode.has_edges);
    try protocol.writeFrameFd(fds[1], 1, .err, &[_]u8{ has_edges, 0, 0 });
    try std.testing.expectError(error.HasEdges, client.deleteIdentity("alice"));
    const busy = @intFromEnum(protocol.ErrorCode.busy);
    try protocol.writeFrameFd(fds[1], 2, .err, &[_]u8{ busy, 0, 0 });
    try std.testing.expectError(error.Busy, client.deleteGroup("admins"));
}

test "busy on a lookup is retryable, not_found stays null" {
    const fds = try socketPair();
    defer std.posix.close(fds[1]);
    var client = Client{ .fd = fds[0], .allocator = std.testing.allocator };
    defer client.close();

    const busy = @intFromEnum(protocol.ErrorCode.busy);
    try protocol.writeFrameFd(fds[1], 1, .err, &[_]u8{ busy, 0, 0 });
    try std.testing.expectError(error.Busy, client.lookupByEmail("a@example.com"));
    try protocol.writeFrameFd(fds[1], 2, .err, &[_]u8{ busy, 0, 0 });
    try std.testing.expectError(error.Busy, client.lookupByHandle("alice"));

    const not_found = @intFromEnum(protocol.ErrorCode.not_found);
    try protocol.writeFrameFd(fds[1], 3, .err, &[_]u8{ not_found, 0, 0 });
    try std.testing.expect((try client.lookupByEmail("a@example.com")) == null);
    try protocol.writeFrameFd(fds[1], 4, .err, &[_]u8{ not_found, 0, 0 });
    try std.testing.expect((try client.lookupByHandle("alice")) == null);
}

fn expectRequestFields(
    fd: std.posix.fd_t,
    request_id: u32,
    tag: protocol.Tag,
    fields: []const []const u8,
) !void {
    var frame = (try protocol.readFrameFd(std.testing.allocator, fd)).?;
    defer frame.deinit(std.testing.allocator);
    try std.testing.expectEqual(request_id, frame.request_id);
    try std.testing.expectEqual(tag, frame.tag);
    var dec = protocol.FieldDecoder.init(frame.payload);
    for (fields) |field| {
        try std.testing.expectEqualStrings(field, try dec.readStr());
    }
}

fn expectRequestPayload(
    fd: std.posix.fd_t,
    request_id: u32,
    tag: protocol.Tag,
    payload: []const u8,
) !void {
    var frame = (try protocol.readFrameFd(std.testing.allocator, fd)).?;
    defer frame.deinit(std.testing.allocator);
    try std.testing.expectEqual(request_id, frame.request_id);
    try std.testing.expectEqual(tag, frame.tag);
    try std.testing.expectEqualSlices(u8, payload, frame.payload);
}

test "getGroup sends its id, decodes results, and rejects truncation" {
    const fds = try socketPair();
    defer std.posix.close(fds[1]);
    var client = Client{ .fd = fds[0], .allocator = std.testing.allocator };
    defer client.close();

    var enc = protocol.FieldEncoder.init(std.testing.allocator);
    defer enc.deinit();
    try enc.writeStr("group:one");
    try enc.writeStr("admins");
    try enc.writeOptionalStr("operators");
    try enc.writeU8(1);
    try enc.writeU64(2);
    try enc.writeU64(3);
    try protocol.writeFrameFd(fds[1], 1, .group_result, enc.buf.items);
    const group = (try client.getGroup("group:one")).?;
    defer group.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("group:one", group.id);
    try std.testing.expectEqualStrings("admins", group.name);
    try std.testing.expectEqualStrings("operators", group.description.?);
    try std.testing.expectEqual(@as(u8, 1), group.group_type);
    try expectRequestFields(fds[1], 1, .get_group, &.{"group:one"});

    const not_found = @intFromEnum(protocol.ErrorCode.not_found);
    try protocol.writeFrameFd(fds[1], 2, .err, &[_]u8{ not_found, 0, 0 });
    try std.testing.expect((try client.getGroup("group:missing")) == null);

    try protocol.writeFrameFd(fds[1], 3, .group_result, "\x03one");
    try std.testing.expectError(error.UnexpectedEof, client.getGroup("group:broken"));
}

test "lookupByName sends its name, decodes ids, and rejects truncation" {
    const fds = try socketPair();
    defer std.posix.close(fds[1]);
    var client = Client{ .fd = fds[0], .allocator = std.testing.allocator };
    defer client.close();

    const list = try protocol.buildIdList(std.testing.allocator, &.{"group:admins"});
    defer std.testing.allocator.free(list);
    try protocol.writeFrameFd(fds[1], 1, .id_list_result, list);
    const id = (try client.lookupByName("admins")).?;
    defer std.testing.allocator.free(id);
    try std.testing.expectEqualStrings("group:admins", id);
    try expectRequestFields(fds[1], 1, .lookup_by_name, &.{"admins"});

    const not_found = @intFromEnum(protocol.ErrorCode.not_found);
    try protocol.writeFrameFd(fds[1], 2, .err, &[_]u8{ not_found, 0, 0 });
    try std.testing.expect((try client.lookupByName("missing")) == null);

    try protocol.writeFrameFd(fds[1], 3, .id_list_result, &[_]u8{ 1, 0 });
    try std.testing.expectError(error.UnexpectedEof, client.lookupByName("broken"));
}

test "getEdge sends its key, decodes data, and rejects truncation" {
    const fds = try socketPair();
    defer std.posix.close(fds[1]);
    var client = Client{ .fd = fds[0], .allocator = std.testing.allocator };
    defer client.close();

    var enc = protocol.FieldEncoder.init(std.testing.allocator);
    defer enc.deinit();
    try enc.writeStr("edge-data");
    try protocol.writeFrameFd(fds[1], 1, .edge_data_result, enc.buf.items);
    const data = (try client.getEdge("user:a", "member_of", "group:g")).?;
    defer std.testing.allocator.free(data);
    try std.testing.expectEqualStrings("edge-data", data);
    try expectRequestFields(fds[1], 1, .get_edge, &.{ "user:a", "member_of", "group:g" });

    const not_found = @intFromEnum(protocol.ErrorCode.not_found);
    try protocol.writeFrameFd(fds[1], 2, .err, &[_]u8{ not_found, 0, 0 });
    try std.testing.expect((try client.getEdge("user:a", "member_of", "group:g")) == null);

    try protocol.writeFrameFd(fds[1], 3, .edge_data_result, "\x09short");
    try std.testing.expectError(error.UnexpectedEof, client.getEdge("u", "e", "g"));
}

test "reachable sends its query, decodes ids, and rejects truncation" {
    const fds = try socketPair();
    defer std.posix.close(fds[1]);
    var client = Client{ .fd = fds[0], .allocator = std.testing.allocator };
    defer client.close();

    const list = try protocol.buildIdList(std.testing.allocator, &.{ "one", "two" });
    defer std.testing.allocator.free(list);
    try protocol.writeFrameFd(fds[1], 1, .id_list_result, list);
    const result = try client.reachable("one", "member_of", 4);
    defer result.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 2), result.ids.len);
    try std.testing.expectEqualStrings("one", result.ids[0]);
    try std.testing.expectEqualStrings("two", result.ids[1]);

    var frame = (try protocol.readFrameFd(std.testing.allocator, fds[1])).?;
    defer frame.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u32, 1), frame.request_id);
    try std.testing.expectEqual(protocol.Tag.reachable, frame.tag);
    var dec = protocol.FieldDecoder.init(frame.payload);
    try std.testing.expectEqualStrings("one", try dec.readStr());
    try std.testing.expectEqualStrings("member_of", try dec.readStr());
    try std.testing.expectEqual(@as(u8, 4), try dec.readU8());

    const not_found = @intFromEnum(protocol.ErrorCode.not_found);
    try protocol.writeFrameFd(fds[1], 2, .err, &[_]u8{ not_found, 0, 0 });
    try std.testing.expectError(error.NotFound, client.reachable("one", "member_of", 4));

    try protocol.writeFrameFd(fds[1], 3, .id_list_result, &[_]u8{ 1, 0 });
    try std.testing.expectError(error.UnexpectedEof, client.reachable("one", "member_of", 4));
}

fn encodeTestStr(buf: []u8, bytes: []const u8) []const u8 {
    std.mem.writeInt(u16, buf[0..2], @intCast(bytes.len), .little);
    @memcpy(buf[2..][0..bytes.len], bytes);
    return buf[0 .. 2 + bytes.len];
}

test "password credential methods send exact requests and decode replies" {
    const fds = try socketPair();
    defer std.posix.close(fds[1]);
    var client = Client{ .fd = fds[0], .allocator = std.testing.allocator };
    defer client.close();

    try protocol.writeFrameFd(fds[1], 1, .ok, &.{});
    try client.setPassword("user:a", "correct horse");
    try expectRequestPayload(
        fds[1],
        1,
        .set_password,
        "\x06\x00user:a\x0d\x00correct horse",
    );

    try protocol.writeFrameFd(fds[1], 2, .bool_result, &[_]u8{1});
    try std.testing.expect(try client.verifyPassword("user:a", "bad"));
    try expectRequestPayload(fds[1], 2, .verify_password, "\x06\x00user:a\x03\x00bad");
}

test "TOTP credential methods send exact requests and decode replies" {
    const fds = try socketPair();
    defer std.posix.close(fds[1]);
    var client = Client{ .fd = fds[0], .allocator = std.testing.allocator };
    defer client.close();

    const secret = [_]u8{0x42} ** protocol.TOTP_SECRET_LEN;
    var reply_buf: [2 + protocol.TOTP_SECRET_LEN]u8 = undefined;
    const reply = encodeTestStr(&reply_buf, &secret);
    try protocol.writeFrameFd(fds[1], 1, .ok, reply);
    const stored = try client.setTotp("user:a", &secret);
    try std.testing.expectEqualSlices(u8, &secret, &stored);
    const want_set = "\x06\x00user:a\x01" ++ [_]u8{ protocol.TOTP_SECRET_LEN, 0 } ++ secret;
    try expectRequestPayload(fds[1], 1, .set_totp, want_set);

    try protocol.writeFrameFd(fds[1], 2, .bool_result, &[_]u8{1});
    try std.testing.expect(try client.verifyTotp("user:a", "123456"));
    try expectRequestPayload(fds[1], 2, .verify_totp, "\x06\x00user:a\x06\x00123456");

    try protocol.writeFrameFd(fds[1], 3, .ok, reply);
    const generated = try client.setTotp("user:a", null);
    try std.testing.expectEqualSlices(u8, &secret, &generated);
    try expectRequestPayload(fds[1], 3, .set_totp, "\x06\x00user:a\x00");
}

test "remove_credential and get_scram_credential use their wire formats" {
    const fds = try socketPair();
    defer std.posix.close(fds[1]);
    var client = Client{ .fd = fds[0], .allocator = std.testing.allocator };
    defer client.close();

    try protocol.writeFrameFd(fds[1], 1, .ok, &.{});
    try client.removeCredential("user:a", .password);
    try expectRequestPayload(fds[1], 1, .remove_credential, "\x06\x00user:a\x01");

    var credential: [protocol.SCRAM_CREDENTIAL_LEN]u8 = undefined;
    for (&credential, 0..) |*b, i| b.* = @intCast(i);
    var reply_buf: [2 + protocol.SCRAM_CREDENTIAL_LEN]u8 = undefined;
    const reply = encodeTestStr(&reply_buf, &credential);
    try protocol.writeFrameFd(fds[1], 2, .scram_credential_result, reply);
    const got = (try client.getScramCredential("user:a")).?;
    try std.testing.expectEqualSlices(u8, &credential, &got);
    try expectRequestPayload(fds[1], 2, .get_scram_credential, "\x06\x00user:a");
}

test "getScramCredential maps not_found to null" {
    const fds = try socketPair();
    defer std.posix.close(fds[1]);
    var client = Client{ .fd = fds[0], .allocator = std.testing.allocator };
    defer client.close();

    const not_found = @intFromEnum(protocol.ErrorCode.not_found);
    try protocol.writeFrameFd(fds[1], 1, .err, &[_]u8{ not_found, 0, 0 });
    try std.testing.expect((try client.getScramCredential("user:missing")) == null);
}

test "secret-bearing replies of the wrong length are invalid" {
    const fds = try socketPair();
    defer std.posix.close(fds[1]);
    var client = Client{ .fd = fds[0], .allocator = std.testing.allocator };
    defer client.close();

    const short_secret = [_]u8{1} ** (protocol.TOTP_SECRET_LEN - 1);
    var totp_reply_buf: [2 + protocol.TOTP_SECRET_LEN]u8 = undefined;
    const totp_reply = encodeTestStr(&totp_reply_buf, &short_secret);
    try protocol.writeFrameFd(fds[1], 1, .ok, totp_reply);
    try std.testing.expectError(error.InvalidResponse, client.setTotp("user:a", null));

    const short_scram = [_]u8{2} ** (protocol.SCRAM_CREDENTIAL_LEN - 1);
    var scram_reply_buf: [2 + protocol.SCRAM_CREDENTIAL_LEN]u8 = undefined;
    const scram_reply = encodeTestStr(&scram_reply_buf, &short_scram);
    try protocol.writeFrameFd(fds[1], 2, .scram_credential_result, scram_reply);
    try std.testing.expectError(error.InvalidResponse, client.getScramCredential("user:a"));
}

test "backup sends an empty payload and decodes a path; canceled maps to Canceled" {
    const fds = try socketPair();
    defer std.posix.close(fds[1]);
    var client = Client{ .fd = fds[0], .allocator = std.testing.allocator };
    defer client.close();

    const path = "/var/backups/identityd/backup-20261222T120000Z-1";
    var reply_buf: [2 + 256]u8 = undefined;
    const reply = encodeTestStr(&reply_buf, path);
    try protocol.writeFrameFd(fds[1], 1, .ok, reply);
    const got = try client.backup();
    defer std.testing.allocator.free(got);
    try std.testing.expectEqualStrings(path, got);
    try expectRequestPayload(fds[1], 1, .backup, "");

    const canceled = @intFromEnum(protocol.ErrorCode.canceled);
    try protocol.writeFrameFd(fds[1], 2, .err, &[_]u8{ canceled, 14, 0 } ++ "BackupCanceled".*);
    try std.testing.expectError(error.Canceled, client.backup());
    const last = client.lastError().?;
    try std.testing.expectEqual(protocol.ErrorCode.canceled, last.code);
    try std.testing.expectEqualStrings("BackupCanceled", last.message);
}

test "auditQueryFrame encodes query, returns page frame and records AuditForbidden" {
    const fds = try socketPair();
    defer std.posix.close(fds[1]);
    var client = Client{ .fd = fds[0], .allocator = std.testing.allocator };
    defer client.close();

    var page_res = protocol.AuditPageResult{
        .item_count = 1,
        .more = false,
        .scanned = 4,
        .matched = 1,
        .filters_probed = 3,
    };
    page_res.items[0] = .{ .sequence = 9, .part = 0, .value = "cb" };
    var out_buf: [protocol.AUDIT_PAGE_BYTES_MAX]u8 = undefined;
    const reply = try protocol.encodeAuditPageResultFixed(&out_buf, .by_id, &page_res);
    try protocol.writeFrameFd(fds[1], 1, .audit_page_result, reply);

    const req = protocol.AuditQuery{ .kind = .by_id, .value = "svc:9", .limit = 16 };
    var frame = try client.auditQueryFrame(&req);
    defer frame.deinit(std.testing.allocator);
    var got: protocol.AuditPageResult = undefined;
    try protocol.decodeAuditPageResult(frame.payload, .by_id, &got);
    try std.testing.expectEqual(@as(u16, 1), got.item_count);
    try std.testing.expectEqualStrings("cb", got.items[0].value);

    var wire: [protocol.MAX_WIRE_LEN]u8 = undefined;
    const n = try std.posix.recv(fds[1], &wire, 0);
    const parsed = (try protocol.parseFrame(wire[0..n])).?;
    try std.testing.expectEqual(protocol.Tag.audit_query, parsed.tag);
    const decoded_req = try protocol.decodeAuditQueryFields(parsed.payload);
    try std.testing.expectEqual(req.kind, decoded_req.kind);
    try std.testing.expectEqualStrings(req.value, decoded_req.value);
    try std.testing.expectEqual(req.limit, decoded_req.limit);

    const forbidden = @intFromEnum(protocol.ErrorCode.invalid_request);
    const forbidden_msg = "AuditForbidden";
    var err_payload: [3 + forbidden_msg.len]u8 = undefined;
    err_payload[0] = forbidden;
    std.mem.writeInt(u16, err_payload[1..3], forbidden_msg.len, .little);
    @memcpy(err_payload[3..], forbidden_msg);
    try protocol.writeFrameFd(fds[1], 2, .err, &err_payload);
    try std.testing.expectError(error.ServerError, client.auditQueryFrame(&req));
    const last = client.lastError().?;
    try std.testing.expectEqual(protocol.ErrorCode.invalid_request, last.code);
    try std.testing.expectEqualStrings("AuditForbidden", last.message);
}
