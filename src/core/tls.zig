//! # TLS connection core
//!
//! The TLS connection core: an `SSL_CTX` built from the listener config
//! and a single-connection object that drives a non-blocking TLS 1.3
//! handshake, authorizes the peer, and moves application bytes with a stable
//! output chunk and a server-owned sent-record bound.
//!
//! This module owns no listeners, no handshake threads and no workers. It is
//! exercised over a socketpair by unit tests. Every OpenSSL call goes through
//! the `openssl` C-interop module, which is pinned to the base system OpenSSL
//! in `/usr` (3.5, `libssl.so.35`).
//!
//! Fixed decisions this module implements (design sections 1-3):
//! - TLS 1.3 only; fixed cipher suites and the `X25519:P-256` group list.
//! - No session tickets or resumption; every connection is a full handshake.
//! - Client trust is only `client_ca` under `PARTIAL_CHAIN`; the system trust
//!   store is never loaded. Optional CRL checking uses `CRL_CHECK_ALL` and a
//!   verify callback that exempts only the anchor at the last depth.
//! - The peer must present a certificate whose Extended Key Usage extension is
//!   present and contains `clientAuth`, with exactly one URI SAN equal to a
//!   configured `cert_uri`.
//! - kTLS uses `SSL_OP_ENABLE_KTLS` set before `SSL_new`; offload is checked
//!   after every handshake. `require` refuses a connection without both
//!   offload flags, `prefer` continues in userland.
//! - Writes copy at most 16 KiB into one output chunk whose pointer and length
//!   never change during a retry (`SSL_MODE_ENABLE_PARTIAL_WRITE`, never
//!   `ACCEPT_MOVING_WRITE_BUFFER`).
//! - The server bounds its encrypted records from `SSL_write` results and
//!   drains at a threshold so clients reconnect with fresh keys.
//! - Clients must not send KeyUpdate and `SSL_key_update` is never called; a
//!   peer KeyUpdate ends the connection.

const std = @import("std");
const ossl = @import("openssl");
const build_options = @import("build_options");

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Output chunk size. A flush copies at most this many bytes and the chunk
/// pointer and length never change while a write is pending.
pub const CHUNK_SIZE: usize = 16 * 1024;

/// Default sent-record drain threshold. RFC 8446 5.5 caps AES-GCM at 2^24.5
/// full-size records; draining at 2^23 keeps a wide margin. The server counts
/// an upper bound of `1 + written / CHUNK_SIZE` records per `SSL_write`
/// return because kTLS chooses record boundaries in the kernel.
pub const DRAIN_THRESHOLD_DEFAULT: usize = 1 << 23;

/// Fixed TLS 1.3 cipher suites, all offloadable on FreeBSD (no AES-CCM).
const CIPHER_SUITES = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256";

/// Fixed key exchange groups; X25519 preferred, P-256 fallback.
const GROUPS = "X25519:P-256";

/// FreeBSD sysctl that gates kernel TLS offload.
const KTLS_SYSCTL = "kern.ipc.tls.enable";

/// Upper bound on CRLs loaded from one file; bounds parsing and store inserts.
const MAX_CRLS_PER_FILE: usize = 1024;

/// Upper bound on a CRL issuer name rendered for identity and logs.
pub const MAX_CRL_ISSUER_LEN: usize = 512;

/// Server connection objects created and not yet destroyed, for leak checks.
var live_server_connections: std.atomic.Value(usize) = .init(0);

pub fn liveServerConnections() usize {
    return live_server_connections.load(.monotonic);
}

/// TlsConfig SSL_CTX objects created and not yet released by TlsConfig.deinit.
var live_config_contexts: std.atomic.Value(usize) = .init(0);

pub fn liveConfigContexts() usize {
    return live_config_contexts.load(.monotonic);
}

// ---------------------------------------------------------------------------
// Policy and identity
// ---------------------------------------------------------------------------

/// `[tls] ktls`. `require` needs kernel offload on every connection; `prefer`
/// continues in userland when it is missing.
pub const KtlsPolicy = enum {
    require,
    prefer,

    pub fn parse(s: []const u8) ?KtlsPolicy {
        if (std.mem.eql(u8, s, "require")) return .require;
        if (std.mem.eql(u8, s, "prefer")) return .prefer;
        return null;
    }
};

/// One configured client: its name, the URI SAN its certificate must carry
/// and its index in the daemon's `[client.<name>]` list. The connection
/// stores that index as its client identity on every transport.
pub const ClientIdentity = struct {
    name: []const u8,
    cert_uri: []const u8,
    index: u32,
};

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

pub const ConfigError = error{
    SslInit,
    CtxNew,
    ProtoVersion,
    CipherSuites,
    Groups,
    NumTickets,
    CertChain,
    CertNotFound,
    CertPermissionDenied,
    CertIsDirectory,
    PrivateKey,
    KeyNotFound,
    KeyPermissionDenied,
    KeyIsDirectory,
    EncryptedKey,
    KeyMismatch,
    ServerLeafEku,
    CaBundle,
    CaNotFound,
    CaPermissionDenied,
    CaIsDirectory,
    CrlRead,
    CrlNotFound,
    CrlPermissionDenied,
    CrlIsDirectory,
    CrlInvalid,
    CrlExpired,
    CrlLoad,
    CrlFlags,
    KtlsUnsupported,
    HostVerify,
    OutOfMemory,
};

pub const HandshakeError = error{HandshakeFailed};

pub const AuthorizeError = error{
    VerifyFailed,
    NoPeerCert,
    EkuMissing,
    NotClientAuth,
    NoUriSan,
    TooManyUriSans,
    UriNotConfigured,
    KtlsMissing,
};

pub const ReadError = error{ PeerKeyUpdate, ReadFailed };
pub const WriteError = error{ PeerKeyUpdate, WriteFailed };
pub const ShutdownError = error{ShutdownFailed};

fn configFileMessage(
    allocator: std.mem.Allocator,
    label: []const u8,
    path: []const u8,
    reason: []const u8,
) ![]const u8 {
    return std.fmt.allocPrint(allocator, "{s} {s}: {s}", .{ label, path, reason });
}

/// Operator-facing message for a failed TLS configuration load or reload.
/// The caller owns the returned allocation.
pub fn configErrorMessage(
    allocator: std.mem.Allocator,
    source: *const ReloadSource,
    err: ConfigError,
) ![]const u8 {
    const cert = source.cert_file;
    const key = source.cert_key;
    const ca = source.ca_bundle;
    const crl = source.crl_file orelse "(unset)";
    return switch (err) {
        error.CertChain => std.fmt.allocPrint(
            allocator,
            "[tls] cert {s}: cannot load the server certificate chain",
            .{cert},
        ),
        error.CertNotFound => configFileMessage(allocator, "[tls] cert", cert, "no such file"),
        error.CertPermissionDenied => configFileMessage(
            allocator,
            "[tls] cert",
            cert,
            "permission denied",
        ),
        error.CertIsDirectory => configFileMessage(allocator, "[tls] cert", cert, "is a directory"),
        error.PrivateKey => std.fmt.allocPrint(
            allocator,
            "[tls] key {s}: cannot load the private key",
            .{key},
        ),
        error.KeyNotFound => configFileMessage(allocator, "[tls] key", key, "no such file"),
        error.KeyPermissionDenied => configFileMessage(
            allocator,
            "[tls] key",
            key,
            "permission denied",
        ),
        error.KeyIsDirectory => configFileMessage(allocator, "[tls] key", key, "is a directory"),
        error.EncryptedKey => std.fmt.allocPrint(
            allocator,
            "[tls] key {s}: the key is encrypted, a key without a passphrase is needed",
            .{key},
        ),
        error.KeyMismatch => std.fmt.allocPrint(
            allocator,
            "[tls] key {s} and [tls] cert {s}: the key does not match the certificate",
            .{ key, cert },
        ),
        error.ServerLeafEku => std.fmt.allocPrint(
            allocator,
            "[tls] cert {s}: server certificate needs an Extended Key Usage " ++
                "extension containing serverAuth",
            .{cert},
        ),
        error.CaBundle => std.fmt.allocPrint(
            allocator,
            "[tls] client_ca {s}: cannot load the client CA bundle or its CA name list",
            .{ca},
        ),
        error.CaNotFound => configFileMessage(allocator, "[tls] client_ca", ca, "no such file"),
        error.CaPermissionDenied => configFileMessage(
            allocator,
            "[tls] client_ca",
            ca,
            "permission denied",
        ),
        error.CaIsDirectory => configFileMessage(
            allocator,
            "[tls] client_ca",
            ca,
            "is a directory",
        ),
        error.CrlRead => std.fmt.allocPrint(
            allocator,
            "[tls] crl {s}: cannot read the CRL file",
            .{crl},
        ),
        error.CrlNotFound => configFileMessage(allocator, "[tls] crl", crl, "no such file"),
        error.CrlPermissionDenied => configFileMessage(
            allocator,
            "[tls] crl",
            crl,
            "permission denied",
        ),
        error.CrlIsDirectory => configFileMessage(allocator, "[tls] crl", crl, "is a directory"),
        error.CrlInvalid => std.fmt.allocPrint(
            allocator,
            "[tls] crl {s}: malformed, missing nextUpdate, or not yet valid",
            .{crl},
        ),
        error.CrlExpired => std.fmt.allocPrint(
            allocator,
            "[tls] crl {s}: expired",
            .{crl},
        ),
        error.CrlLoad => std.fmt.allocPrint(
            allocator,
            "[tls] crl {s}: cannot add a CRL to the verification store",
            .{crl},
        ),
        error.CrlFlags => std.fmt.allocPrint(
            allocator,
            "[tls] crl {s}: cannot set the CRL verification flags",
            .{crl},
        ),
        error.KtlsUnsupported => allocator.dupe(
            u8,
            "[tls] ktls = require: kernel TLS is unavailable " ++
                "(kern.ipc.tls.enable is 0 or the platform lacks it)",
        ),
        error.HostVerify => allocator.dupe(
            u8,
            "[tls] client verification: cannot apply the server host name",
        ),
        error.SslInit,
        error.CtxNew,
        error.ProtoVersion,
        error.CipherSuites,
        error.Groups,
        error.NumTickets,
        => allocator.dupe(u8, "[tls] configuration: cannot initialize the TLS context"),
        error.OutOfMemory => allocator.dupe(u8, "out of memory"),
    };
}

const FileKind = enum { cert, key, ca, crl };
const FileFailure = enum { not_found, permission_denied, is_directory };

fn classifyErrno(errno: c_int) ?FileFailure {
    if (errno == @as(c_int, @intFromEnum(std.posix.E.NOENT))) return .not_found;
    if (errno == @as(c_int, @intFromEnum(std.posix.E.ACCES))) return .permission_denied;
    if (errno == @as(c_int, @intFromEnum(std.posix.E.ISDIR))) return .is_directory;
    return null;
}

fn classifyPosixError(err: anyerror) ?FileFailure {
    return switch (err) {
        error.FileNotFound => .not_found,
        error.AccessDenied => .permission_denied,
        error.IsDir => .is_directory,
        else => null,
    };
}

/// Classify a failed PEM load from OpenSSL's system error. The fallback runs
/// only after the load failed and exists only to improve the diagnostic.
fn classifyFileFailure(path: []const u8, code: c_ulong) ?FileFailure {
    if (ossl.errorIsSystem(code)) {
        if (classifyErrno(ossl.errorReasonCode(code))) |failure| return failure;
    }
    const fd = std.posix.open(path, .{
        .ACCMODE = .RDONLY,
        .CLOEXEC = true,
        .NONBLOCK = true,
    }, 0) catch |err| return classifyPosixError(err);
    defer std.posix.close(fd);
    var byte: [1]u8 = undefined;
    _ = std.posix.read(fd, &byte) catch |err| return classifyPosixError(err);
    return null;
}

fn fileConfigError(kind: FileKind, failure: FileFailure) ConfigError {
    return switch (kind) {
        .cert => switch (failure) {
            .not_found => error.CertNotFound,
            .permission_denied => error.CertPermissionDenied,
            .is_directory => error.CertIsDirectory,
        },
        .key => switch (failure) {
            .not_found => error.KeyNotFound,
            .permission_denied => error.KeyPermissionDenied,
            .is_directory => error.KeyIsDirectory,
        },
        .ca => switch (failure) {
            .not_found => error.CaNotFound,
            .permission_denied => error.CaPermissionDenied,
            .is_directory => error.CaIsDirectory,
        },
        .crl => switch (failure) {
            .not_found => error.CrlNotFound,
            .permission_denied => error.CrlPermissionDenied,
            .is_directory => error.CrlIsDirectory,
        },
    };
}

fn invalidFileConfigError(kind: FileKind) ConfigError {
    return switch (kind) {
        .cert => error.CertChain,
        .key => error.PrivateKey,
        .ca => error.CaBundle,
        .crl => error.CrlRead,
    };
}

fn useCertificateChain(
    ctx: ?*ossl.SSL_CTX,
    path: []const u8,
    path_z: [*:0]const u8,
) ConfigError!void {
    if (ossl.ctxUseCertificateChainFile(ctx, path_z)) return;
    const code = ossl.peekLastError();
    ossl.clearErrors();
    if (classifyFileFailure(path, code)) |failure| return fileConfigError(.cert, failure);
    return invalidFileConfigError(.cert);
}

fn usePrivateKey(ctx: ?*ossl.SSL_CTX, path: []const u8, path_z: [*:0]const u8) ConfigError!void {
    if (ossl.ctxUsePrivateKeyFile(ctx, path_z, ossl.SSL_FILETYPE_PEM)) return;
    const code = ossl.peekLastError();
    const encrypted = ossl.consumeErrorQueueHasReason(
        ossl.ERR_LIB_PEM,
        &.{ ossl.PEM_R_BAD_PASSWORD_READ, ossl.PEM_R_PROBLEMS_GETTING_PASSWORD },
    );
    const reason = ossl.errorReasonCode(code);
    ossl.clearErrors();
    if (encrypted) return error.EncryptedKey;
    if (reason == ossl.X509_R_KEY_VALUES_MISMATCH) return error.KeyMismatch;
    if (classifyFileFailure(path, code)) |failure| return fileConfigError(.key, failure);
    return invalidFileConfigError(.key);
}

fn loadVerifyLocations(
    ctx: ?*ossl.SSL_CTX,
    path: []const u8,
    path_z: [*:0]const u8,
) ConfigError!void {
    if (ossl.ctxLoadVerifyLocations(ctx, path_z, null)) return;
    const code = ossl.peekLastError();
    ossl.clearErrors();
    if (classifyFileFailure(path, code)) |failure| return fileConfigError(.ca, failure);
    return invalidFileConfigError(.ca);
}

// ---------------------------------------------------------------------------
// TlsConfig
// ---------------------------------------------------------------------------

pub const InitOptions = struct {
    cert_file: []const u8,
    cert_key: []const u8,
    ca_bundle: []const u8,
    crl_file: ?[]const u8 = null,
    ktls: KtlsPolicy = .require,
    /// Configured clients for URI SAN authorization. Borrowed startup data
    /// that must outlive every configuration and connection using it.
    clients: []const ClientIdentity = &.{},
    /// Test seam: lower the sent-record drain threshold. 0 uses the default.
    drain_threshold: usize = 0,
    /// Test seam: override the platform kTLS probe. Null reads the OS.
    ktls_platform: ?bool = null,
    /// Test seam: make the first post-handshake read report WANT_WRITE
    /// once so the caller's read_want_write path can be exercised over TCP.
    read_want_write_once: bool = false,
};

/// Startup parameters that rebuild the TLS configuration on reload. Path
/// slices are borrowed from the owning configuration or reload runtime.
pub const ReloadSource = struct {
    cert_file: []const u8,
    cert_key: []const u8,
    ca_bundle: []const u8,
    crl_file: ?[]const u8 = null,
    ktls: KtlsPolicy = .require,
    clients: []const ClientIdentity = &.{},
    drain_threshold: usize = 0,
    ktls_platform: ?bool = null,
    read_want_write_once: bool = false,

    pub fn initOptions(self: *const ReloadSource) InitOptions {
        return .{
            .cert_file = self.cert_file,
            .cert_key = self.cert_key,
            .ca_bundle = self.ca_bundle,
            .crl_file = self.crl_file,
            .ktls = self.ktls,
            .clients = self.clients,
            .drain_threshold = self.drain_threshold,
            .ktls_platform = self.ktls_platform,
            .read_want_write_once = self.read_want_write_once,
        };
    }
};

/// One loaded CRL: its issuer, nextUpdate as Unix seconds UTC and the
/// matching UTC text. The issuer is owned by the configuration.
pub const CrlInfo = struct {
    issuer: []u8,
    next_update: i64,
    next_update_text: [20]u8,

    pub fn issuerSlice(self: *const CrlInfo) []const u8 {
        return self.issuer;
    }

    pub fn nextUpdateText(self: *const CrlInfo) []const u8 {
        return self.next_update_text[0..];
    }
};

/// A loaded TLS server configuration: one `SSL_CTX` plus the client identity
/// table, the kTLS policy and CRL metadata. Startup paths are owned so the
/// configuration can rebuild itself on reload.
pub const TlsConfig = struct {
    alloc: std.mem.Allocator,
    ctx: *ossl.SSL_CTX,
    clients: []const ClientIdentity,
    ktls: KtlsPolicy,
    drain_threshold: usize,
    read_want_write_once: bool = false,
    crls: []CrlInfo = &.{},
    cert_file: []u8 = &.{},
    cert_key: []u8 = &.{},
    ca_bundle: []u8 = &.{},
    crl_file: ?[]u8 = null,
    ktls_platform: ?bool = null,
    /// Guarded by the owning SharedConfig mutex; 0 while standalone.
    refs: usize = 0,
    /// Guarded by the owning SharedConfig mutex; true when the store
    /// allocated and must free this configuration.
    store_owned: bool = false,

    pub fn init(alloc: std.mem.Allocator, opts: InitOptions) ConfigError!TlsConfig {
        // A failing OpenSSL call can leave entries on the thread's error
        // queue; drain it on every error return so the next caller starts
        // clean.
        errdefer ossl.clearErrors();

        const cert_file = try alloc.dupe(u8, opts.cert_file);
        errdefer alloc.free(cert_file);
        const cert_key = try alloc.dupe(u8, opts.cert_key);
        errdefer alloc.free(cert_key);
        const ca_bundle = try alloc.dupe(u8, opts.ca_bundle);
        errdefer alloc.free(ca_bundle);
        const crl_file: ?[]u8 = if (opts.crl_file) |path|
            try alloc.dupe(u8, path)
        else
            null;
        errdefer if (crl_file) |path| alloc.free(path);

        ossl.initSsl() catch return error.SslInit;
        const method = ossl.serverMethod() orelse return error.CtxNew;
        const ctx = ossl.ctxNew(method) orelse return error.CtxNew;
        ossl.ctxRefusePassphrase(ctx);
        _ = live_config_contexts.fetchAdd(1, .monotonic);
        errdefer {
            ossl.ctxFree(ctx);
            _ = live_config_contexts.fetchSub(1, .monotonic);
        }

        // TLS 1.3 is the only protocol.
        if (!ossl.ctxSetMinProtoVersion(ctx, ossl.TLS1_3_VERSION)) return error.ProtoVersion;
        if (!ossl.ctxSetMaxProtoVersion(ctx, ossl.TLS1_3_VERSION)) return error.ProtoVersion;
        if (!ossl.ctxSetCiphersuites(ctx, CIPHER_SUITES)) return error.CipherSuites;
        if (!ossl.ctxSet1GroupsList(ctx, GROUPS)) return error.Groups;

        // No session tickets, no resumption, no renegotiation.
        _ = ossl.ctxSetOptions(ctx, ossl.SSL_OP_NO_TICKET | ossl.SSL_OP_NO_RENEGOTIATION);
        if (!ossl.ctxSetNumTickets(ctx, 0)) return error.NumTickets;
        _ = ossl.ctxCtrl(ctx, ossl.SSL_CTRL_SET_SESS_CACHE_MODE, ossl.SSL_SESS_CACHE_OFF, null);

        // kTLS offload is enabled before SSL_new when the platform supports
        // it; the policy decides whether a missing offload is fatal. `require`
        // refuses a platform without kernel TLS at startup, and `prefer`
        // continues with userland TLS.
        const ktls_available = opts.ktls_platform orelse ktlsPlatformSupported();
        if (opts.ktls == .require and !ktls_available) return error.KtlsUnsupported;
        if (ktls_available) _ = ossl.ctxSetOptions(ctx, ossl.SSL_OP_ENABLE_KTLS);
        if (opts.ktls == .prefer and !ktls_available) {
            std.log.scoped(.tls).warn("kernel TLS is unavailable; continuing in userland", .{});
        }

        // OpenSSL takes file paths as C strings; each call reads the file
        // immediately, so the sentinel-terminated copies are freed on return.
        const cert_z = try alloc.dupeZ(u8, cert_file);
        defer alloc.free(cert_z);
        const key_z = try alloc.dupeZ(u8, cert_key);
        defer alloc.free(key_z);
        const ca_z = try alloc.dupeZ(u8, ca_bundle);
        defer alloc.free(ca_z);

        // Server certificate and key.
        try useCertificateChain(ctx, cert_file, cert_z);
        try usePrivateKey(ctx, cert_key, key_z);
        if (!ossl.ctxCheckPrivateKey(ctx)) return error.KeyMismatch;

        // The server leaf must carry an EKU extension containing serverAuth.
        try checkServerLeafEku(ctx);

        // Client trust is only client_ca; the system store is never loaded.
        try loadVerifyLocations(ctx, ca_bundle, ca_z);
        const verify_mode = ossl.SSL_VERIFY_PEER | ossl.SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        ossl.ctxSetVerifyCallback(ctx, verify_mode, crlVerifyCallback);
        // PARTIAL_CHAIN makes every client_ca certificate a trust anchor.
        // CRL_CHECK_ALL checks every certificate in the chain; the verify
        // callback exempts the anchor at the last depth from CRL lookup and
        // validity errors and never exempts a revoked certificate.
        const param = ossl.ctxGet0Param(ctx) orelse return error.CrlFlags;
        var verify_flags: c_ulong = ossl.X509_V_FLAG_PARTIAL_CHAIN;
        if (crl_file != null) {
            verify_flags |= ossl.X509_V_FLAG_CRL_CHECK | ossl.X509_V_FLAG_CRL_CHECK_ALL;
        }
        if (!ossl.verifyParamSetFlags(param, verify_flags)) return error.CrlFlags;

        // Advertise the client CA names in the CertificateRequest.
        const names = ossl.loadClientCaFile(ca_z) orelse return error.CaBundle;
        ossl.ctxSetClientCaList(ctx, names);

        // Optional CRL: validate every CRL in the file, record its issuer and
        // nextUpdate, then add it to the verify store.
        var crls: []CrlInfo = &.{};
        errdefer freeCrlInfos(alloc, crls);
        if (crl_file) |path| {
            crls = try loadCrls(ctx, alloc, path);
        }

        return .{
            .alloc = alloc,
            .ctx = ctx,
            .clients = opts.clients,
            .ktls = opts.ktls,
            .drain_threshold = if (opts.drain_threshold != 0)
                opts.drain_threshold
            else
                DRAIN_THRESHOLD_DEFAULT,
            .read_want_write_once = opts.read_want_write_once,
            .crls = crls,
            .cert_file = cert_file,
            .cert_key = cert_key,
            .ca_bundle = ca_bundle,
            .crl_file = crl_file,
            .ktls_platform = opts.ktls_platform,
        };
    }

    pub fn deinit(self: *TlsConfig) void {
        ossl.ctxFree(self.ctx);
        _ = live_config_contexts.fetchSub(1, .monotonic);
        self.ctx = undefined;
        freeCrlInfos(self.alloc, self.crls);
        self.crls = &.{};
        if (self.cert_file.len != 0) self.alloc.free(self.cert_file);
        if (self.cert_key.len != 0) self.alloc.free(self.cert_key);
        if (self.ca_bundle.len != 0) self.alloc.free(self.ca_bundle);
        if (self.crl_file) |path| self.alloc.free(path);
        self.cert_file = self.cert_file[0..0];
        self.cert_key = self.cert_key[0..0];
        self.ca_bundle = self.ca_bundle[0..0];
        self.crl_file = null;
    }

    pub fn reloadSource(self: *const TlsConfig) ReloadSource {
        return .{
            .cert_file = self.cert_file,
            .cert_key = self.cert_key,
            .ca_bundle = self.ca_bundle,
            .crl_file = if (self.crl_file) |path| path else null,
            .ktls = self.ktls,
            .clients = self.clients,
            .drain_threshold = self.drain_threshold,
            .ktls_platform = self.ktls_platform,
            .read_want_write_once = self.read_want_write_once,
        };
    }

    /// The configured client index whose `cert_uri` equals `uri`, or null.
    pub fn clientIndexForUri(self: *const TlsConfig, uri: []const u8) ?u32 {
        return clientIndexIn(self.clients, uri);
    }

    /// Create a server connection over `fd`. The connection owns the `SSL`
    /// object and its output chunk; it does not close `fd`.
    pub fn newConn(self: *TlsConfig, fd: std.posix.fd_t) !*ServerConn {
        return ServerConn.init(self, fd);
    }
};

fn clientIndexIn(clients: []const ClientIdentity, uri: []const u8) ?u32 {
    for (clients) |client| {
        if (std.mem.eql(u8, client.cert_uri, uri)) return client.index;
    }
    return null;
}

fn freeCrlInfos(alloc: std.mem.Allocator, crls: []CrlInfo) void {
    if (crls.len == 0) return;
    for (crls) |*info| alloc.free(info.issuer);
    alloc.free(crls);
}

/// Mutex-protected current TLS configuration with reference counting. All
/// pointer and count changes happen under the mutex; no atomic pointer is
/// paired with a separate count.
pub const SharedConfig = struct {
    alloc: std.mem.Allocator,
    mutex: std.Thread.Mutex = .{},
    current: *TlsConfig,

    /// Wrap a caller-owned configuration. The configuration must outlive the
    /// store; the store frees only its own bookkeeping.
    pub fn initBorrowed(alloc: std.mem.Allocator, config: *TlsConfig) !SharedConfig {
        std.debug.assert(config.refs == 0);
        config.refs = 1;
        config.store_owned = false;
        return .{ .alloc = alloc, .current = config };
    }

    /// Take ownership of `initial`. On success the store frees it when its
    /// last reference drops; on error the caller still owns `initial`.
    pub fn initOwned(alloc: std.mem.Allocator, initial: TlsConfig) !SharedConfig {
        const config = try alloc.create(TlsConfig);
        errdefer alloc.destroy(config);
        config.* = initial;
        config.refs = 1;
        config.store_owned = true;
        return .{ .alloc = alloc, .current = config };
    }

    /// Release the current configuration and free the store. Handshake
    /// threads and the reload thread must be stopped before this is called.
    pub fn deinit(self: *SharedConfig) void {
        self.mutex.lock();
        const config = self.current;
        std.debug.assert(config.refs == 1);
        config.refs = 0;
        const owned = config.store_owned;
        self.mutex.unlock();
        if (owned) self.destroyOwned(config);
    }

    /// Lock the mutex, take one reference to the current configuration and
    /// return it. The caller must call `release`.
    pub fn acquire(self: *SharedConfig) *TlsConfig {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.current.refs += 1;
        return self.current;
    }

    /// Drop one reference. The configuration freed on the last reference when
    /// the store owns it; the current configuration always keeps the store's
    /// reference.
    pub fn release(self: *SharedConfig, config: *TlsConfig) void {
        var free_config: ?*TlsConfig = null;
        self.mutex.lock();
        std.debug.assert(config.refs > 0);
        config.refs -= 1;
        if (config.refs == 0) {
            std.debug.assert(config != self.current);
            if (config.store_owned) free_config = config;
        }
        self.mutex.unlock();
        if (free_config) |old| self.destroyOwned(old);
    }

    /// Swap in `new_config`, taking ownership on success and returning the
    /// new current configuration (valid until the next swap). On error the
    /// caller still owns `new_config`.
    pub fn replace(self: *SharedConfig, new_config: TlsConfig) !*TlsConfig {
        const config = try self.alloc.create(TlsConfig);
        errdefer self.alloc.destroy(config);
        config.* = new_config;
        config.refs = 1;
        config.store_owned = true;
        var old_free: ?*TlsConfig = null;
        self.mutex.lock();
        const prev = self.current;
        self.current = config;
        std.debug.assert(prev.refs > 0);
        prev.refs -= 1;
        if (prev.refs == 0 and prev.store_owned) old_free = prev;
        self.mutex.unlock();
        if (old_free) |old| self.destroyOwned(old);
        return config;
    }

    fn destroyOwned(self: *SharedConfig, config: *TlsConfig) void {
        config.deinit();
        self.alloc.destroy(config);
    }
};

/// True when the platform can offload TLS to the kernel. On FreeBSD this is
/// the `kern.ipc.tls.enable` sysctl; any read failure counts as unsupported.
fn ktlsPlatformSupported() bool {
    var value: c_int = 0;
    var len: usize = @sizeOf(c_int);
    std.posix.sysctlbynameZ(KTLS_SYSCTL, &value, &len, null, 0) catch return false;
    return value != 0;
}

/// The server leaf must have an Extended Key Usage extension that contains
/// serverAuth. A missing extension is refused even though a purpose check
/// alone would accept it.
fn checkServerLeafEku(ctx: ?*ossl.SSL_CTX) ConfigError!void {
    const leaf = ossl.ctxGet0Certificate(ctx) orelse return error.ServerLeafEku;
    if (ossl.x509GetExtByNid(leaf, ossl.NID_ext_key_usage) < 0) return error.ServerLeafEku;
    if (!ossl.x509CheckPurpose(leaf, ossl.X509_PURPOSE_SSL_SERVER)) return error.ServerLeafEku;
}

/// Read every CRL in `path` with OpenSSL, validate its validity window,
/// record its issuer and nextUpdate and add it to the context store. A
/// malformed, expired or not-yet-valid CRL rejects the whole file. The
/// caller set the CRL verification flags on the context's X509_VERIFY_PARAM.
fn loadCrls(
    ctx: ?*ossl.SSL_CTX,
    alloc: std.mem.Allocator,
    path: []const u8,
) ConfigError![]CrlInfo {
    const path_z = try alloc.dupeZ(u8, path);
    defer alloc.free(path_z);
    ossl.clearErrors();
    const bio = ossl.bioNewFile(path_z) orelse {
        const code = ossl.peekLastError();
        ossl.clearErrors();
        if (classifyFileFailure(path, code)) |failure| return fileConfigError(.crl, failure);
        return error.CrlRead;
    };
    defer ossl.bioFree(bio);

    var crls: std.ArrayList(*ossl.X509_CRL) = .empty;
    defer {
        for (crls.items) |crl| ossl.crlFree(crl);
        crls.deinit(alloc);
    }
    var infos: std.ArrayList(CrlInfo) = .empty;
    errdefer {
        for (infos.items) |info| alloc.free(info.issuer);
        infos.deinit(alloc);
    }
    try readCrls(alloc, bio, path, &crls, &infos);

    const store = ossl.ctxGetCertStore(ctx) orelse return error.CrlLoad;
    for (crls.items) |crl| {
        if (!ossl.storeAddCrl(store, crl)) return error.CrlLoad;
    }
    return infos.toOwnedSlice(alloc) catch return error.OutOfMemory;
}

/// Read every PEM CRL from `bio` into `crls` and its metadata into `infos`,
/// validating each window before the caller adds anything to the store. The
/// caller frees the collected CRLs and metadata.
fn readCrls(
    alloc: std.mem.Allocator,
    bio: ?*ossl.BIO,
    path: []const u8,
    crls: *std.ArrayList(*ossl.X509_CRL),
    infos: *std.ArrayList(CrlInfo),
) ConfigError!void {
    const now: std.c.time_t = std.time.timestamp();
    while (crls.items.len <= MAX_CRLS_PER_FILE) {
        ossl.clearErrors();
        const crl = ossl.crlReadBio(bio) orelse {
            const code = ossl.peekLastError();
            const reason = ossl.errorReasonCode(code);
            ossl.clearErrors();
            if (reason == ossl.PEM_R_NO_START_LINE and ossl.bioEof(bio)) break;
            if (classifyFileFailure(path, code)) |failure| return fileConfigError(.crl, failure);
            if (reason == ossl.PEM_R_NO_START_LINE) return error.CrlRead;
            return error.CrlInvalid;
        };
        if (crls.items.len == MAX_CRLS_PER_FILE) {
            ossl.crlFree(crl);
            return error.CrlInvalid;
        }
        crls.append(alloc, crl) catch |err| {
            ossl.crlFree(crl);
            return err;
        };
        try checkCrlWindow(crl, now);
        const info = try describeCrl(alloc, crl);
        infos.append(alloc, info) catch |err| {
            alloc.free(info.issuer);
            return err;
        };
    }
    if (crls.items.len == 0) return error.CrlInvalid;
}

/// Require `lastUpdate <= now < nextUpdate` using OpenSSL's time comparison.
/// A missing nextUpdate or unreadable time is invalid; a passed nextUpdate is
/// expired.
fn checkCrlWindow(crl: *ossl.X509_CRL, now: std.c.time_t) ConfigError!void {
    const last = ossl.crlLastUpdate(crl) orelse return error.CrlInvalid;
    switch (ossl.asn1TimeCmpTimeT(last, now)) {
        -1, 0 => {},
        else => return error.CrlInvalid,
    }
    const next = ossl.crlNextUpdate(crl) orelse return error.CrlInvalid;
    switch (ossl.asn1TimeCmpTimeT(next, now)) {
        -1, 0 => return error.CrlExpired,
        1 => {},
        else => return error.CrlInvalid,
    }
}

/// Extract a CRL's issuer, nextUpdate and UTC text. A missing or malformed
/// nextUpdate or an unrenderable issuer is invalid.
fn describeCrl(alloc: std.mem.Allocator, crl: *ossl.X509_CRL) ConfigError!CrlInfo {
    const next = ossl.crlNextUpdate(crl) orelse return error.CrlInvalid;
    var tm: ossl.Tm = .{};
    if (!ossl.asn1TimeToTm(next, &tm)) return error.CrlInvalid;
    const next_unix = tmToUnix(&tm) orelse return error.CrlInvalid;
    var text: [20]u8 = undefined;
    const rendered = std.fmt.bufPrint(
        &text,
        "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z",
        .{
            @as(u32, @intCast(tm.tm_year + 1900)),
            @as(u32, @intCast(tm.tm_mon + 1)),
            @as(u32, @intCast(tm.tm_mday)),
            @as(u32, @intCast(tm.tm_hour)),
            @as(u32, @intCast(tm.tm_min)),
            @as(u32, @intCast(tm.tm_sec)),
        },
    ) catch return error.CrlInvalid;
    if (rendered.len != text.len) return error.CrlInvalid;

    var name_buf: [MAX_CRL_ISSUER_LEN]u8 = undefined;
    const issuer_name = ossl.crlIssuer(crl) orelse return error.CrlInvalid;
    const name = ossl.x509NameOneline(issuer_name, &name_buf) orelse return error.CrlInvalid;
    const issuer = alloc.dupe(u8, name) catch return error.OutOfMemory;
    return .{
        .issuer = issuer,
        .next_update = next_unix,
        .next_update_text = text,
    };
}

/// Convert a UTC `struct tm` to Unix seconds. Returns null when a field is
/// outside the range an ASN.1 time may validly describe.
fn tmToUnix(tm: *const ossl.Tm) ?i64 {
    const year = @as(i64, tm.tm_year) + 1900;
    const mon = @as(i64, tm.tm_mon) + 1;
    if (year < 1970 or year > 9999) return null;
    if (mon < 1 or mon > 12) return null;
    if (tm.tm_mday < 1 or tm.tm_mday > 31) return null;
    if (tm.tm_hour < 0 or tm.tm_hour > 23) return null;
    if (tm.tm_min < 0 or tm.tm_min > 59) return null;
    if (tm.tm_sec < 0 or tm.tm_sec > 60) return null;
    // Days from 1970-01-01 for a civil date (Howard Hinnant's algorithm).
    const y = year - @as(i64, if (mon <= 2) 1 else 0);
    const era = @divFloor(y, 400);
    const yoe = y - era * 400;
    const mp = mon + (if (mon > 2) @as(i64, -3) else 9);
    const doy = @divFloor(153 * mp + 2, 5) + @as(i64, tm.tm_mday) - 1;
    const doe = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    const days = era * 146097 + doe - 719468;
    return days * 86400 + @as(i64, tm.tm_hour) * 3600 +
        @as(i64, tm.tm_min) * 60 + @as(i64, tm.tm_sec);
}

/// Verification callback for CRL checking. CRL_CHECK_ALL checks every
/// certificate in the verified chain, including the PARTIAL_CHAIN trust
/// anchor at the last depth; CRL lookup and validity errors at that anchor
/// depth are ignored. A revoked certificate and every error at a lower
/// depth remain fatal.
fn crlVerifyCallback(
    preverify_ok: c_int,
    store_ctx: ?*ossl.X509_STORE_CTX,
) callconv(.c) c_int {
    if (preverify_ok != 0) return 1;
    const ctx = store_ctx orelse return 0;
    if (!isAnchorCrlError(ctx, ossl.storeCtxError(ctx))) return 0;
    ossl.storeCtxSetError(ctx, @intCast(ossl.X509_V_OK));
    return 1;
}

fn isAnchorCrlError(store_ctx: *ossl.X509_STORE_CTX, err: c_int) bool {
    if (!isCrlVerifyError(err)) return false;
    const chain = ossl.storeCtxChain(store_ctx) orelse return false;
    const count = ossl.skNum(chain);
    if (count == 0) return false;
    const depth = ossl.storeCtxErrorDepth(store_ctx);
    // The last depth is the anchor, but depth 0 is the client certificate
    // itself and is never exempt even when it is the only chain entry.
    if (depth <= 0) return false;
    return @as(usize, @intCast(depth)) + 1 == count;
}

fn isCrlVerifyError(err: c_int) bool {
    // X509_V_ERR_CERT_REVOKED is deliberately absent: a revoked certificate
    // is never exempt at any depth.
    return switch (err) {
        ossl.X509_V_ERR_UNABLE_TO_GET_CRL,
        ossl.X509_V_ERR_UNABLE_TO_DECRYPT_CRL_SIGNATURE,
        ossl.X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY,
        ossl.X509_V_ERR_CRL_SIGNATURE_FAILURE,
        ossl.X509_V_ERR_CRL_NOT_YET_VALID,
        ossl.X509_V_ERR_CRL_HAS_EXPIRED,
        ossl.X509_V_ERR_ERROR_IN_CRL_LAST_UPDATE_FIELD,
        ossl.X509_V_ERR_ERROR_IN_CRL_NEXT_UPDATE_FIELD,
        ossl.X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER,
        ossl.X509_V_ERR_KEYUSAGE_NO_CRL_SIGN,
        ossl.X509_V_ERR_UNHANDLED_CRITICAL_CRL_EXTENSION,
        ossl.X509_V_ERR_DIFFERENT_CRL_SCOPE,
        ossl.X509_V_ERR_CRL_PATH_VALIDATION_ERROR,
        => true,
        else => false,
    };
}

// ---------------------------------------------------------------------------
// ServerConn
// ---------------------------------------------------------------------------

/// Connection lifecycle. `handshaking` becomes `open` once authorization and
/// the kTLS check pass; `draining` stops new requests; `closed` is terminal.
pub const State = enum {
    created,
    handshaking,
    open,
    draining,
    closed,
};

/// Details of a failed SSL_* call, kept for the caller's error log: the
/// `SSL_get_error` class, `errno` captured immediately for
/// `SSL_ERROR_SYSCALL`, and the first OpenSSL error code read before the
/// queue was drained.
pub const SslFailure = struct {
    class: c_int,
    errno: std.posix.E,
    error_code: c_ulong,
};

pub const PEER_BYTES_IPV4: usize = 7;
pub const PEER_BYTES_IPV6: usize = 19;
pub const PEER_BYTES_MAX: usize = PEER_BYTES_IPV6;

/// One server-side TLS connection over a descriptor. The handshake is driven
/// non-blocking by the caller; `read`, `write` and `shutdown` are likewise
/// non-blocking.
pub const ServerConn = struct {
    /// Immutable values copied from the configuration at creation so the
    /// configuration can be freed after reload while the SSL keeps SSL_CTX.
    alloc: std.mem.Allocator,
    clients: []const ClientIdentity,
    ktls: KtlsPolicy,
    drain_threshold: usize,
    fd: std.posix.fd_t,
    ssl: ?*ossl.SSL,
    state: State,
    /// Numeric peer family, port and address captured once at init.
    peer_bytes: [PEER_BYTES_MAX]u8 = [_]u8{0} ** PEER_BYTES_MAX,
    peer_len: u8 = 0,

    // Output chunk: borrowed from the caller, CHUNK_SIZE bytes, whose pointer
    // and length never change while a write is pending.
    chunk: []u8,
    chunk_len: usize,
    chunk_off: usize,
    flushing: bool,

    // Server-owned sent-record bound.
    sent_records: usize,
    draining: bool,

    // Peer KeyUpdate detection (message callback).
    saw_key_update: bool,

    // kTLS offload state, checked after the handshake.
    ktls_tx: bool,
    ktls_rx: bool,

    // Authorized client index in the daemon's `[client.<name>]` list, set
    // by authorize on success.
    client: ?u32,

    // Details of the last failed SSL_* call on this connection.
    last_failure: ?SslFailure,

    // Certificate verification result of the handshake.
    verify_error: c_long,
    test_read_want_write: bool = false,

    fn init(config: *TlsConfig, fd: std.posix.fd_t) !*ServerConn {
        const self = try config.alloc.create(ServerConn);
        errdefer config.alloc.destroy(self);

        const ssl = ossl.sslNew(config.ctx) orelse return error.SslNew;
        errdefer ossl.sslFree(ssl);
        if (!ossl.sslSetFd(ssl, fd)) return error.SetFd;
        // Partial writes only; ACCEPT_MOVING_WRITE_BUFFER is never used so the
        // chunk pointer and length stay fixed across retries.
        if (!ossl.sslSetMode(ssl, ossl.SSL_MODE_ENABLE_PARTIAL_WRITE)) return error.SetMode;
        // Detect a peer KeyUpdate (clients must not send one).
        ossl.sslSetMsgCallback(ssl, peerKeyUpdateCallback);
        if (!ossl.sslSetMsgCallbackArg(ssl, @ptrCast(self))) return error.SetMsgArg;

        self.* = .{
            .alloc = config.alloc,
            .clients = config.clients,
            .ktls = config.ktls,
            .drain_threshold = config.drain_threshold,
            .fd = fd,
            .ssl = ssl,
            .state = .created,
            .chunk = &.{},
            .chunk_len = 0,
            .chunk_off = 0,
            .flushing = false,
            .sent_records = 0,
            .draining = false,
            .saw_key_update = false,
            .ktls_tx = false,
            .ktls_rx = false,
            .client = null,
            .last_failure = null,
            .verify_error = ossl.X509_V_OK,
            .test_read_want_write = config.read_want_write_once,
        };
        try capturePeerAddress(fd, &self.peer_bytes, &self.peer_len);
        _ = live_server_connections.fetchAdd(1, .monotonic);
        return self;
    }

    fn capturePeerAddress(
        fd: std.posix.fd_t,
        out: *[PEER_BYTES_MAX]u8,
        out_len: *u8,
    ) !void {
        var addr: std.net.Address = undefined;
        var len: std.posix.socklen_t = @sizeOf(std.net.Address);
        try std.posix.getpeername(fd, &addr.any, &len);
        switch (addr.any.family) {
            std.posix.AF.INET => {
                out[0] = 4;
                std.mem.writeInt(
                    u16,
                    out[1..3],
                    std.mem.bigToNative(u16, addr.in.sa.port),
                    .big,
                );
                @memcpy(out[3..7], std.mem.asBytes(&addr.in.sa.addr)[0..4]);
                out_len.* = PEER_BYTES_IPV4;
            },
            std.posix.AF.INET6 => {
                out[0] = 6;
                std.mem.writeInt(
                    u16,
                    out[1..3],
                    std.mem.bigToNative(u16, addr.in6.sa.port),
                    .big,
                );
                @memcpy(out[3..19], &addr.in6.sa.addr);
                out_len.* = PEER_BYTES_IPV6;
            },
            else => {},
        }
    }

    pub fn peerBytes(self: *const ServerConn) []const u8 {
        return self.peer_bytes[0..self.peer_len];
    }

    pub fn deinit(self: *ServerConn) void {
        if (self.ssl) |ssl| {
            ossl.sslFree(ssl); // never closes fd (socket BIO is NOCLOSE)
            self.ssl = null;
        }
        self.chunk = &.{};
        self.state = .closed;
    }

    /// Free the connection and its descriptor-independent resources. The fd is
    /// owned by the caller and is not closed here.
    pub fn destroy(self: *ServerConn) void {
        self.deinit();
        const prev = live_server_connections.fetchSub(1, .monotonic);
        std.debug.assert(prev > 0);
        self.alloc.destroy(self);
    }

    /// Drive the server handshake one non-blocking step. `done` means the
    /// handshake completed and `authorize` may run; `want_read`/`want_write`
    /// mean retry on the next event.
    pub fn handshake(self: *ServerConn) !HandshakeStep {
        if (self.state != .created and self.state != .handshaking) return error.HandshakeFailed;
        self.state = .handshaking;
        ossl.clearErrors();
        const r = ossl.sslAccept(self.ssl.?);
        if (r == 1) return .done;
        const sys_errno = sysErrnoAfter(r);
        const class = ossl.sslGetError(self.ssl.?, r);
        switch (class) {
            ossl.SSL_ERROR_WANT_READ => return .want_read,
            ossl.SSL_ERROR_WANT_WRITE => return .want_write,
            else => {
                self.verify_error = ossl.sslGetVerifyResult(self.ssl.?);
                self.recordFailure(class, sys_errno);
                return error.HandshakeFailed;
            },
        }
    }

    /// `errno` for SSL_ERROR_SYSCALL, captured immediately after the call.
    fn sysErrnoAfter(ret: c_int) std.posix.E {
        if (ret == -1) return std.posix.errno(ret);
        return .SUCCESS;
    }

    /// Record a failed SSL call for the caller's error log. The queue was
    /// cleared before the call; this reads the first queued error code and
    /// drains the rest so the next connection starts clean.
    fn recordFailure(self: *ServerConn, class: c_int, sys_errno: std.posix.E) void {
        const code = ossl.lastError();
        ossl.clearErrors();
        self.last_failure = .{ .class = class, .errno = sys_errno, .error_code = code };
    }

    /// Post-handshake authorization: chain result, clientAuth EKU, exactly one
    /// URI SAN matching a configured `cert_uri`, and the kTLS offload policy.
    pub fn authorize(self: *ServerConn) AuthorizeError!void {
        const ssl = self.ssl.?;
        self.verify_error = ossl.sslGetVerifyResult(ssl);
        if (self.verify_error != ossl.X509_V_OK) return error.VerifyFailed;

        const peer = ossl.sslGet1PeerCertificate(ssl) orelse return error.NoPeerCert;
        defer ossl.x509Free(peer);

        // The EKU extension must be present and contain clientAuth.
        if (ossl.x509GetExtByNid(peer, ossl.NID_ext_key_usage) < 0) return error.EkuMissing;
        if (!ossl.x509CheckPurpose(peer, ossl.X509_PURPOSE_SSL_CLIENT)) return error.NotClientAuth;

        // Exactly one URI SAN, equal to a configured cert_uri.
        const san = ossl.x509GetSan(peer) orelse return error.NoUriSan;
        defer ossl.generalNamesFree(san);
        var uri_count: usize = 0;
        var matched_uri: ?[]const u8 = null;
        const n = ossl.skNum(san);
        var i: usize = 0;
        while (i < n) : (i += 1) {
            const gn: *const ossl.GeneralName = @ptrCast(@alignCast(ossl.skValue(san, i).?));
            if (gn.type != ossl.GEN_URI) continue;
            uri_count += 1;
            if (matched_uri == null) {
                matched_uri = ossl.asn1StringData(gn.d.uniformResourceIdentifier);
            }
        }
        if (uri_count == 0) return error.NoUriSan;
        if (uri_count > 1) return error.TooManyUriSans;
        self.client = clientIndexIn(self.clients, matched_uri.?) orelse
            return error.UriNotConfigured;

        // kTLS offload policy.
        self.ktls_tx = ossl.bioKtlsSend(ossl.sslGetWbio(ssl));
        self.ktls_rx = ossl.bioKtlsRecv(ossl.sslGetRbio(ssl));
        if (self.ktls == .require and !(self.ktls_tx and self.ktls_rx)) {
            return error.KtlsMissing;
        }
        self.state = .open;
    }

    /// Read decrypted bytes into `buf`. Returns how many were read, or the
    /// non-blocking / closed state.
    pub fn read(self: *ServerConn, buf: []u8) ReadError!ReadStep {
        if (self.test_read_want_write) {
            self.test_read_want_write = false;
            return .want_write;
        }
        ossl.clearErrors();
        const n = ossl.sslRead(self.ssl.?, buf);
        if (self.saw_key_update) return error.PeerKeyUpdate;
        if (n > 0) return .{ .data = @intCast(n) };
        const sys_errno = sysErrnoAfter(n);
        const class = ossl.sslGetError(self.ssl.?, n);
        switch (class) {
            ossl.SSL_ERROR_WANT_READ => return .want_read,
            ossl.SSL_ERROR_WANT_WRITE => return .want_write,
            ossl.SSL_ERROR_ZERO_RETURN => return .closed,
            else => {
                self.recordFailure(class, sys_errno);
                return error.ReadFailed;
            },
        }
    }

    /// Queue `data` for sending. At most CHUNK_SIZE bytes are copied into
    /// `chunk`; `accepted` reports how many were taken. When `pending` is set
    /// the chunk holds unwritten bytes and `retry` must be called on the next
    /// writable event with the same chunk. Reaching the sent-record threshold
    /// sets `draining`.
    pub fn write(self: *ServerConn, chunk: []u8, data: []const u8) WriteError!WriteResult {
        std.debug.assert(chunk.len == CHUNK_SIZE);
        // A pending chunk is retried first; no new data is accepted until it
        // drains so the chunk pointer and length never move mid-write.
        if (self.flushing) {
            std.debug.assert(self.chunk.ptr == chunk.ptr);
            const r = try self.writeChunk();
            if (r.draining) self.markDraining();
            if (r.pending) {
                return .{
                    .accepted = 0,
                    .written = r.written,
                    .pending = true,
                    .draining = self.draining,
                };
            }
            self.flushing = false;
        }
        if (data.len == 0) {
            return .{
                .accepted = 0,
                .written = 0,
                .pending = false,
                .draining = self.draining,
            };
        }
        self.chunk = chunk;
        const n = @min(data.len, CHUNK_SIZE);
        @memcpy(chunk[0..n], data[0..n]);
        self.chunk_len = n;
        self.chunk_off = 0;
        const r = try self.writeChunk();
        if (r.draining) self.markDraining();
        // Clear flushing once the chunk is fully written; leaving it set would
        // make the next write retry an empty chunk.
        self.flushing = r.pending;
        return .{
            .accepted = n,
            .written = r.written,
            .pending = r.pending,
            .draining = self.draining,
        };
    }

    /// Retry the pending chunk after a WANT_WRITE or partial write. The chunk
    /// pointer and length are unchanged.
    pub fn retry(self: *ServerConn, chunk: []u8) WriteError!WriteResult {
        std.debug.assert(chunk.len == CHUNK_SIZE);
        if (!self.flushing) {
            return .{
                .accepted = 0,
                .written = 0,
                .pending = false,
                .draining = self.draining,
            };
        }
        std.debug.assert(self.chunk.ptr == chunk.ptr);
        const r = try self.writeChunk();
        if (r.draining) self.markDraining();
        if (!r.pending) self.flushing = false;
        return .{
            .accepted = 0,
            .written = r.written,
            .pending = r.pending,
            .draining = self.draining,
        };
    }

    fn markDraining(self: *ServerConn) void {
        self.draining = true;
        self.state = .draining;
    }

    const ChunkResult = struct {
        written: usize,
        pending: bool,
        draining: bool,
    };

    fn writeChunk(self: *ServerConn) WriteError!ChunkResult {
        // A fully-written chunk has nothing to send; never hand SSL_write an
        // empty slice (it returns 0, which is not a valid write result).
        if (self.chunk_off >= self.chunk_len) {
            return .{ .written = 0, .pending = false, .draining = self.draining };
        }
        const slice = self.chunk[self.chunk_off..self.chunk_len];
        ossl.clearErrors();
        const n = ossl.sslWrite(self.ssl.?, slice);
        if (n > 0) {
            const written: usize = @intCast(n);
            // Upper bound on records this return encrypted: kTLS chooses the
            // boundaries, so each SSL_write adds 1 + written / CHUNK_SIZE.
            self.sent_records += 1 + written / CHUNK_SIZE;
            self.chunk_off += written;
            const pending = self.chunk_off < self.chunk_len;
            if (self.sent_records >= self.drain_threshold) {
                return .{ .written = written, .pending = pending, .draining = true };
            }
            return .{ .written = written, .pending = pending, .draining = false };
        }
        const sys_errno = sysErrnoAfter(n);
        const class = ossl.sslGetError(self.ssl.?, n);
        switch (class) {
            ossl.SSL_ERROR_WANT_WRITE => {
                return .{ .written = 0, .pending = true, .draining = false };
            },
            ossl.SSL_ERROR_WANT_READ => {
                self.recordFailure(class, sys_errno);
                return error.WriteFailed;
            },
            else => {
                if (self.saw_key_update) return error.PeerKeyUpdate;
                self.recordFailure(class, sys_errno);
                return error.WriteFailed;
            },
        }
    }

    /// Begin an orderly shutdown: send close_notify after a completed
    /// handshake. Returns `done` once the close_notify is sent (the
    /// connection then closes without waiting for the peer's), or
    /// `want_write` to retry on the next writable event. SSL and syscall
    /// errors are reported as ShutdownFailed for the caller to count.
    pub fn shutdown(self: *ServerConn) ShutdownError!ShutdownStep {
        if (!ossl.sslIsInitFinished(self.ssl.?)) return error.ShutdownFailed;
        ossl.clearErrors();
        const r = ossl.sslShutdown(self.ssl.?);
        if (r == 1 or r == 0) return .done;
        const sys_errno = sysErrnoAfter(r);
        const class = ossl.sslGetError(self.ssl.?, r);
        if (class == ossl.SSL_ERROR_SSL or class == ossl.SSL_ERROR_SYSCALL) {
            self.recordFailure(class, sys_errno);
        }
        return shutdownResultForClass(class);
    }

    /// Map an SSL_get_error class from a failed SSL_shutdown to the shutdown
    /// step. SSL and syscall errors are failures the caller counts.
    pub fn shutdownResultForClass(class: c_int) ShutdownError!ShutdownStep {
        return switch (class) {
            ossl.SSL_ERROR_WANT_WRITE => .want_write,
            ossl.SSL_ERROR_SSL, ossl.SSL_ERROR_SYSCALL => error.ShutdownFailed,
            else => .done,
        };
    }

    /// One token per connection describing kTLS offload state.
    pub fn offloadToken(self: *const ServerConn) []const u8 {
        if (self.ktls_tx and self.ktls_rx) return "ktls";
        if (self.ktls_tx) return "ktls-tx";
        if (self.ktls_rx) return "ktls-rx";
        return "sw";
    }

    pub fn version(self: *const ServerConn) []const u8 {
        return ossl.sslVersion(self.ssl.?);
    }

    pub fn cipherName(self: *const ServerConn) []const u8 {
        return ossl.sslCipherName(self.ssl.?);
    }

    pub fn failureReason(self: *const ServerConn) []const u8 {
        return failureReasonFor(self.last_failure);
    }

    /// True when certificate verification failed for this connection.
    pub fn verifyFailed(self: *const ServerConn) bool {
        return self.verify_error != ossl.X509_V_OK;
    }

    /// True when a failed verify result names a CRL lookup or validity error.
    pub fn isCrlVerifyFailure(self: *const ServerConn) bool {
        return switch (self.verify_error) {
            ossl.X509_V_ERR_UNABLE_TO_GET_CRL,
            ossl.X509_V_ERR_UNABLE_TO_DECRYPT_CRL_SIGNATURE,
            ossl.X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY,
            ossl.X509_V_ERR_CRL_SIGNATURE_FAILURE,
            ossl.X509_V_ERR_CRL_NOT_YET_VALID,
            ossl.X509_V_ERR_CRL_HAS_EXPIRED,
            ossl.X509_V_ERR_ERROR_IN_CRL_LAST_UPDATE_FIELD,
            ossl.X509_V_ERR_ERROR_IN_CRL_NEXT_UPDATE_FIELD,
            ossl.X509_V_ERR_CERT_REVOKED,
            ossl.X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER,
            ossl.X509_V_ERR_KEYUSAGE_NO_CRL_SIGN,
            ossl.X509_V_ERR_UNHANDLED_CRITICAL_CRL_EXTENSION,
            ossl.X509_V_ERR_DIFFERENT_CRL_SCOPE,
            ossl.X509_V_ERR_CRL_PATH_VALIDATION_ERROR,
            => true,
            else => false,
        };
    }
};

pub const HandshakeStep = union(enum) {
    done,
    want_read,
    want_write,
};

pub const ReadStep = union(enum) {
    data: usize,
    want_read,
    want_write,
    closed,
};

pub const WriteResult = struct {
    accepted: usize,
    written: usize,
    pending: bool,
    draining: bool,
};

pub const ShutdownStep = union(enum) {
    done,
    want_write,
};

fn failureReasonFor(failure: ?SslFailure) []const u8 {
    const f = failure orelse return "(no failure)";
    return ossl.errorReason(f.error_code);
}

/// Message callback: flag a peer KeyUpdate. Clients must not send one and
/// `SSL_key_update` is never called by the server; on a kTLS connection a peer
/// KeyUpdate cannot rekey and ends the connection, and `prefer` closes it too.
fn peerKeyUpdateCallback(
    write_p: c_int,
    version: c_int,
    content_type: c_int,
    buf: ?*const anyopaque,
    len: usize,
    ssl: ?*ossl.SSL,
    arg: ?*anyopaque,
) callconv(.c) void {
    if (write_p != 0) return;
    _ = version;
    _ = ssl;
    const conn: *ServerConn = @ptrCast(@alignCast(arg orelse return));
    if (content_type != ossl.TLS1_RT_HANDSHAKE) return;
    if (buf == null or len == 0) return;
    const bytes: [*]const u8 = @ptrCast(buf.?);
    // A TLS 1.3 KeyUpdate is handshake type 24. The callback buffer for an
    // incoming handshake message begins with the message type.
    if (bytes[0] == ossl.SSL_MT_KEY_UPDATE) conn.saw_key_update = true;
}

// ---------------------------------------------------------------------------
// Client (bench and loopback tests)
// ---------------------------------------------------------------------------

pub const ClientInitOptions = struct {
    cert_file: []const u8,
    cert_key: []const u8,
    ca_bundle: []const u8,
    /// Server DNS name or IP literal for the benchmark client. The identityd
    /// client leaves this empty and authenticates the server URI SAN instead.
    host: []const u8,
    /// Exact URI SAN the server certificate must contain. When set, the peer
    /// must also have a serverAuth EKU and `host` is not used for identity.
    server_uri: ?[]const u8 = null,
    /// Optional PEM CRL bundle for server certificate revocation checks.
    crl_file: ?[]const u8 = null,
};

/// Client-side TLS 1.3 context for the load generator, integration tests and
/// the identityd client. It verifies the server certificate against
/// `ca_bundle` and either `host` or the exact `server_uri`, and never enables
/// kTLS.
pub const ClientConfig = struct {
    alloc: std.mem.Allocator,
    ctx: *ossl.SSL_CTX,
    server_uri: ?[]u8,

    pub fn init(alloc: std.mem.Allocator, opts: ClientInitOptions) ConfigError!ClientConfig {
        errdefer ossl.clearErrors();
        const server_uri: ?[]u8 = if (opts.server_uri) |uri|
            try alloc.dupe(u8, uri)
        else
            null;
        errdefer if (server_uri) |uri| alloc.free(uri);

        ossl.initSsl() catch return error.SslInit;
        const method = ossl.clientMethod() orelse return error.CtxNew;
        const ctx = ossl.ctxNew(method) orelse return error.CtxNew;
        ossl.ctxRefusePassphrase(ctx);
        errdefer ossl.ctxFree(ctx);

        const cert_z = try alloc.dupeZ(u8, opts.cert_file);
        defer alloc.free(cert_z);
        const key_z = try alloc.dupeZ(u8, opts.cert_key);
        defer alloc.free(key_z);
        const ca_z = try alloc.dupeZ(u8, opts.ca_bundle);
        defer alloc.free(ca_z);

        if (!ossl.ctxSetMinProtoVersion(ctx, ossl.TLS1_3_VERSION)) return error.ProtoVersion;
        if (!ossl.ctxSetMaxProtoVersion(ctx, ossl.TLS1_3_VERSION)) return error.ProtoVersion;
        if (!ossl.ctxSetCiphersuites(ctx, CIPHER_SUITES)) return error.CipherSuites;
        if (!ossl.ctxSet1GroupsList(ctx, GROUPS)) return error.Groups;
        _ = ossl.ctxSetOptions(ctx, ossl.SSL_OP_NO_TICKET | ossl.SSL_OP_NO_RENEGOTIATION);
        if (!ossl.ctxSetNumTickets(ctx, 0)) return error.NumTickets;
        _ = ossl.ctxCtrl(ctx, ossl.SSL_CTRL_SET_SESS_CACHE_MODE, ossl.SSL_SESS_CACHE_OFF, null);
        try useCertificateChain(ctx, opts.cert_file, cert_z);
        try usePrivateKey(ctx, opts.cert_key, key_z);
        if (!ossl.ctxCheckPrivateKey(ctx)) return error.KeyMismatch;
        try loadVerifyLocations(ctx, opts.ca_bundle, ca_z);
        ossl.ctxSetVerifyCallback(
            ctx,
            ossl.SSL_VERIFY_PEER,
            if (opts.crl_file != null) crlVerifyCallback else null,
        );

        const param = ossl.ctxGet0Param(ctx) orelse return error.CtxNew;
        var verify_flags: c_ulong = if (server_uri != null)
            ossl.X509_V_FLAG_PARTIAL_CHAIN
        else
            0;
        if (opts.crl_file) |path| {
            verify_flags |= ossl.X509_V_FLAG_CRL_CHECK | ossl.X509_V_FLAG_CRL_CHECK_ALL;
            const infos = try loadCrls(ctx, alloc, path);
            defer freeCrlInfos(alloc, infos);
        }
        if (!ossl.verifyParamSetFlags(param, verify_flags)) return error.CrlFlags;

        if (server_uri == null) {
            if (isIpLiteral(opts.host)) {
                const host_z = try alloc.dupeZ(u8, opts.host);
                defer alloc.free(host_z);
                if (!ossl.verifyParamSet1IpAsc(param, host_z)) return error.HostVerify;
            } else if (!ossl.verifyParamSet1Host(param, opts.host)) {
                return error.HostVerify;
            }
        }
        return .{ .alloc = alloc, .ctx = ctx, .server_uri = server_uri };
    }

    pub fn deinit(self: *ClientConfig) void {
        ossl.ctxFree(self.ctx);
        self.ctx = undefined;
        if (self.server_uri) |uri| self.alloc.free(uri);
        self.server_uri = null;
    }

    pub fn newConn(
        self: *ClientConfig,
        fd: std.posix.fd_t,
    ) error{ OutOfMemory, SslNew, SetFd }!*ClientConn {
        return ClientConn.init(self, fd);
    }

    /// True when the context requested kernel TLS. The identityd client and
    /// benchmark always leave this false.
    pub fn ktlsRequested(self: *const ClientConfig) bool {
        return (ossl.ctxGetOptions(self.ctx) & ossl.SSL_OP_ENABLE_KTLS) != 0;
    }
};

fn isIpLiteral(host: []const u8) bool {
    if (std.net.Ip4Address.parse(host, 0)) |_| {
        return true;
    } else |_| {}
    if (std.net.Ip6Address.parse(host, 0)) |_| {
        return true;
    } else |_| {}
    return false;
}

pub const ClientWriteStep = union(enum) {
    written: usize,
    want_write,
    want_read,
};

pub const ClientAuthorizeError = error{
    HandshakeFailed,
    VerifyFailed,
    NoPeerCert,
    EkuMissing,
    NotServerAuth,
    NoUriSan,
    TooManyUriSans,
    UriMismatch,
    IdentityNotConfigured,
};

/// True for TLS alerts that mean the server rejected the client certificate.
pub fn isClientCertificateRefusal(reason: c_int) bool {
    return switch (reason) {
        ossl.SSL_R_SSLV3_ALERT_BAD_CERTIFICATE,
        ossl.SSL_R_SSLV3_ALERT_UNSUPPORTED_CERTIFICATE,
        ossl.SSL_R_SSLV3_ALERT_CERTIFICATE_REVOKED,
        ossl.SSL_R_SSLV3_ALERT_CERTIFICATE_EXPIRED,
        ossl.SSL_R_SSLV3_ALERT_CERTIFICATE_UNKNOWN,
        ossl.SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED,
        ossl.SSL_R_TLSV1_ALERT_UNKNOWN_CA,
        => true,
        else => false,
    };
}

/// One client-side TLS connection. Non-blocking like the server side.
pub const ClientConn = struct {
    config: *ClientConfig,
    fd: std.posix.fd_t,
    ssl: ?*ossl.SSL,
    last_failure: ?SslFailure = null,
    authorized: bool = false,

    const InitError = error{ OutOfMemory, SslNew, SetFd };

    fn init(config: *ClientConfig, fd: std.posix.fd_t) InitError!*ClientConn {
        const self = try config.alloc.create(ClientConn);
        errdefer config.alloc.destroy(self);
        const ssl = ossl.sslNew(config.ctx) orelse return error.SslNew;
        errdefer ossl.sslFree(ssl);
        if (!ossl.sslSetFd(ssl, fd)) return error.SetFd;
        self.* = .{ .config = config, .fd = fd, .ssl = ssl };
        return self;
    }

    pub fn destroy(self: *ClientConn) void {
        if (self.ssl) |ssl| {
            ossl.sslFree(ssl);
            self.ssl = null;
        }
        self.config.alloc.destroy(self);
    }

    fn recordFailure(self: *ClientConn, class: c_int) void {
        const code = ossl.lastError();
        ossl.clearErrors();
        self.last_failure = .{ .class = class, .errno = .SUCCESS, .error_code = code };
    }

    pub fn failureReason(self: *const ClientConn) []const u8 {
        return failureReasonFor(self.last_failure);
    }

    pub fn handshake(self: *ClientConn) error{HandshakeFailed}!HandshakeStep {
        ossl.clearErrors();
        const r = ossl.sslConnect(self.ssl.?);
        if (r == 1) return .done;
        const class = ossl.sslGetError(self.ssl.?, r);
        switch (class) {
            ossl.SSL_ERROR_WANT_READ => return .want_read,
            ossl.SSL_ERROR_WANT_WRITE => return .want_write,
            else => {
                self.recordFailure(class);
                return error.HandshakeFailed;
            },
        }
    }

    /// Verify the server purpose and exact URI SAN after the handshake. The
    /// caller must complete this before writing any application bytes.
    pub fn authorize(self: *ClientConn) ClientAuthorizeError!void {
        const ssl = self.ssl.?;
        if (!ossl.sslIsInitFinished(ssl)) return error.HandshakeFailed;
        if (ossl.sslGetVerifyResult(ssl) != ossl.X509_V_OK) return error.VerifyFailed;
        const expected_uri = self.config.server_uri orelse return error.IdentityNotConfigured;
        const peer = ossl.sslGet1PeerCertificate(ssl) orelse return error.NoPeerCert;
        defer ossl.x509Free(peer);

        if (ossl.x509GetExtByNid(peer, ossl.NID_ext_key_usage) < 0) return error.EkuMissing;
        if (!ossl.x509CheckPurpose(peer, ossl.X509_PURPOSE_SSL_SERVER)) return error.NotServerAuth;

        const san = ossl.x509GetSan(peer) orelse return error.NoUriSan;
        defer ossl.generalNamesFree(san);
        var uri_count: usize = 0;
        var matched_uri: ?[]const u8 = null;
        const n = ossl.skNum(san);
        var i: usize = 0;
        while (i < n) : (i += 1) {
            const gn: *const ossl.GeneralName = @ptrCast(@alignCast(ossl.skValue(san, i).?));
            if (gn.type != ossl.GEN_URI) continue;
            uri_count += 1;
            if (matched_uri == null) {
                matched_uri = ossl.asn1StringData(gn.d.uniformResourceIdentifier);
            }
        }
        if (uri_count == 0) return error.NoUriSan;
        if (uri_count > 1) return error.TooManyUriSans;
        if (!std.mem.eql(u8, matched_uri.?, expected_uri)) return error.UriMismatch;
        self.authorized = true;
    }

    pub fn version(self: *const ClientConn) []const u8 {
        return ossl.sslVersion(self.ssl.?);
    }

    pub fn cipherName(self: *const ClientConn) []const u8 {
        return ossl.sslCipherName(self.ssl.?);
    }

    pub fn ktlsTx(self: *const ClientConn) bool {
        return ossl.bioKtlsSend(ossl.sslGetWbio(self.ssl.?));
    }

    pub fn ktlsRx(self: *const ClientConn) bool {
        return ossl.bioKtlsRecv(ossl.sslGetRbio(self.ssl.?));
    }

    pub fn failureReasonCode(self: *const ClientConn) c_int {
        const failure = self.last_failure orelse return 0;
        return ossl.errorReasonCode(failure.error_code);
    }

    pub fn verifyFailed(self: *const ClientConn) bool {
        return ossl.sslGetVerifyResult(self.ssl.?) != ossl.X509_V_OK;
    }

    pub fn read(self: *ClientConn, buf: []u8) ReadError!ReadStep {
        ossl.clearErrors();
        const n = ossl.sslRead(self.ssl.?, buf);
        if (n > 0) return .{ .data = @intCast(n) };
        const class = ossl.sslGetError(self.ssl.?, n);
        switch (class) {
            ossl.SSL_ERROR_WANT_READ => return .want_read,
            ossl.SSL_ERROR_WANT_WRITE => return .want_write,
            ossl.SSL_ERROR_ZERO_RETURN => return .closed,
            else => {
                self.recordFailure(class);
                return error.ReadFailed;
            },
        }
    }

    /// One SSL_write attempt over `data` (at most CHUNK_SIZE bytes). On
    /// want_write the caller retries the same pointer and length.
    pub fn writeSome(self: *ClientConn, data: []const u8) error{WriteFailed}!ClientWriteStep {
        ossl.clearErrors();
        const n = ossl.sslWrite(self.ssl.?, data);
        if (n > 0) return .{ .written = @intCast(n) };
        const class = ossl.sslGetError(self.ssl.?, n);
        switch (class) {
            ossl.SSL_ERROR_WANT_WRITE => return .want_write,
            ossl.SSL_ERROR_WANT_READ => return .want_read,
            else => {
                self.recordFailure(class);
                return error.WriteFailed;
            },
        }
    }

    pub fn shutdown(self: *ClientConn) ShutdownError!ShutdownStep {
        if (!ossl.sslIsInitFinished(self.ssl.?)) return error.ShutdownFailed;
        ossl.clearErrors();
        const r = ossl.sslShutdown(self.ssl.?);
        if (r == 1 or r == 0) return .done;
        const class = ossl.sslGetError(self.ssl.?, r);
        if (class == ossl.SSL_ERROR_SSL or class == ossl.SSL_ERROR_SYSCALL) {
            self.recordFailure(class);
            return error.ShutdownFailed;
        }
        return ServerConn.shutdownResultForClass(class);
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

/// The client identity the standard test PKI's client certificate carries.
const default_clients = [_]ClientIdentity{
    .{ .name = "test", .cert_uri = "identityd:client/test", .index = 0 },
};

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

fn runCmd(alloc: std.mem.Allocator, argv: []const []const u8, cwd: ?[]const u8) !void {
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

extern "c" fn mallctl(
    name: [*:0]const u8,
    oldp: ?*anyopaque,
    oldlenp: ?*usize,
    newp: ?*anyopaque,
    newlen: usize,
) c_int;

/// Bytes currently allocated through the libc allocator.
fn heapAllocated() !usize {
    var epoch: u64 = 1;
    var epoch_len: usize = @sizeOf(u64);
    if (mallctl("epoch", @ptrCast(&epoch), &epoch_len, @ptrCast(&epoch), epoch_len) != 0) {
        return error.MallctlFailed;
    }
    var value: usize = 0;
    var len: usize = @sizeOf(usize);
    if (mallctl("stats.allocated", @ptrCast(&value), &len, null, 0) != 0) {
        return error.MallctlFailed;
    }
    return value;
}

/// Leave a stale OpenSSL error entry on the thread's error queue.
fn leaveDummyError() !void {
    try testing.expect(ossl.bioNewFile("/nonexistent/identityd-test.crl") == null);
}

/// Extension sections for the refusal-variant client/server leaves.
const variants_cnf =
    \\[clientAuth]
    \\basicConstraints = critical, CA:FALSE
    \\keyUsage = critical, digitalSignature
    \\extendedKeyUsage = clientAuth
    \\subjectAltName = URI:identityd:client/test
    \\
    \\[serverAuth]
    \\basicConstraints = critical, CA:FALSE
    \\keyUsage = critical, digitalSignature
    \\extendedKeyUsage = serverAuth
    \\subjectAltName = URI:identityd:client/test
    \\
    \\[noEku]
    \\basicConstraints = critical, CA:FALSE
    \\keyUsage = critical, digitalSignature
    \\subjectAltName = URI:identityd:client/test
    \\
    \\[noSan]
    \\basicConstraints = critical, CA:FALSE
    \\keyUsage = critical, digitalSignature
    \\extendedKeyUsage = clientAuth
    \\
    \\[twoUri]
    \\basicConstraints = critical, CA:FALSE
    \\keyUsage = critical, digitalSignature
    \\extendedKeyUsage = clientAuth
    \\subjectAltName = URI:identityd:client/a,URI:identityd:client/b
    \\
    \\[otherUri]
    \\basicConstraints = critical, CA:FALSE
    \\keyUsage = critical, digitalSignature
    \\extendedKeyUsage = clientAuth
    \\subjectAltName = URI:identityd:client/other
    \\
    \\[serverWrongEku]
    \\basicConstraints = critical, CA:FALSE
    \\keyUsage = critical, digitalSignature
    \\extendedKeyUsage = clientAuth
    \\subjectAltName = DNS:localhost
    \\
    \\[serverNoEku]
    \\basicConstraints = critical, CA:FALSE
    \\keyUsage = critical, digitalSignature
    \\subjectAltName = DNS:localhost
    \\
;

/// A throwaway mTLS PKI generated by test/pki/gen.sh into a testing tmpDir.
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

fn writeVariantsCnf(pki: *Pki) !void {
    var file = try pki.tmp.dir.createFile("variants.cnf", .{});
    defer file.close();
    try file.writeAll(variants_cnf);
}

/// Sign a new leaf with the test issuing CA using one of the variants.cnf
/// sections. Produces <name>.pem / <name>.key in the PKI directory.
fn makeLeaf(alloc: std.mem.Allocator, pki: *Pki, name: []const u8, ext_section: []const u8) !void {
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
        "openssl",  "genpkey",                 "-algorithm", "EC",
        "-pkeyopt", "ec_paramgen_curve:P-256", "-out",       key,
    }, pki.dir);
    try runCmd(alloc, &.{
        "openssl", "req",                     "-new", "-key", key,
        "-subj",   "/CN=identityd test leaf", "-out", csr,
    }, pki.dir);
    try runCmd(alloc, &.{
        "openssl",     "x509",           "-req",    "-in",            csr,
        "-CA",         "ca-issuing.pem", "-CAkey",  "ca-issuing.key", "-CAcreateserial",
        "-days",       "30",             "-sha256", "-extfile",       "variants.cnf",
        "-extensions", ext_section,      "-out",    pem,
    }, pki.dir);
}

/// Sign a self-signed leaf using one of the variants.cnf sections. Produces
/// <name>.pem / <name>.key in the PKI directory.
fn makeSelfSignedLeaf(
    alloc: std.mem.Allocator,
    pki: *Pki,
    name: []const u8,
    ext_section: []const u8,
) !void {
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
        "openssl",  "genpkey",                 "-algorithm", "EC",
        "-pkeyopt", "ec_paramgen_curve:P-256", "-out",       key,
    }, pki.dir);
    try runCmd(alloc, &.{
        "openssl", "req",                     "-new", "-key", key,
        "-subj",   "/CN=identityd test leaf", "-out", csr,
    }, pki.dir);
    try runCmd(alloc, &.{
        "openssl", "x509", "-req",    "-in",      csr,            "-signkey",    key,
        "-days",   "30",   "-sha256", "-extfile", "variants.cnf", "-extensions", ext_section,
        "-out",    pem,
    }, pki.dir);
}

/// CRL fixture generated inside the test PKI for handshake tests.
const CrlFixture = enum {
    fresh,
    revoked,
    root_only,
    multiple,
    intermediate_full,
    intermediate_missing_root,
    intermediate_root_revoked,
};

const CrlIssuer = enum { issuing, root };

const CrlSpec = struct {
    name: []const u8,
    issuer: CrlIssuer = .issuing,
    revoke: ?[]const u8 = null,
    last_update: []const u8 = "20200101000000Z",
    next_update: []const u8 = "20991231235959Z",
};

/// Generate a signed PEM CRL at `<name>.crl` in the PKI directory.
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

    try pki.tmp.dir.writeFile(.{ .sub_path = index_fn, .data = "" });
    try pki.tmp.dir.writeFile(.{ .sub_path = number_fn, .data = "01\n" });
    try pki.tmp.dir.writeFile(.{ .sub_path = serial_fn, .data = "01\n" });
    const issuer = @tagName(spec.issuer);
    const cnf = try std.fmt.allocPrint(alloc,
        \\[ ca ]
        \\default_ca = CA_default
        \\
        \\[ CA_default ]
        \\dir = {s}
        \\database = $dir/{s}
        \\new_certs_dir = $dir
        \\certificate = $dir/ca-{s}.pem
        \\private_key = $dir/ca-{s}.key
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
    , .{ pki.dir, index_fn, issuer, issuer, serial_fn, number_fn });
    defer alloc.free(cnf);
    try pki.tmp.dir.writeFile(.{ .sub_path = cnf_fn, .data = cnf });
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

/// Largest test PEM file read when combining CRLs.
const max_crl_pem_bytes: usize = 1 << 20;

/// Concatenate CRL PEM files into `<out_name>` in the PKI directory.
fn combineFiles(
    alloc: std.mem.Allocator,
    pki: *Pki,
    out_name: []const u8,
    inputs: []const []const u8,
) !void {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(alloc);
    for (inputs) |name| {
        const path = try pki.path(alloc, name);
        defer alloc.free(path);
        const bytes = try std.fs.cwd().readFileAlloc(alloc, path, max_crl_pem_bytes);
        defer alloc.free(bytes);
        try out.appendSlice(alloc, bytes);
    }
    try pki.tmp.dir.writeFile(.{ .sub_path = out_name, .data = out.items });
}

fn derElement(alloc: std.mem.Allocator, tag: u8, content: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    try out.append(alloc, tag);
    if (content.len < 0x80) {
        try out.append(alloc, @intCast(content.len));
    } else if (content.len <= 0xff) {
        try out.append(alloc, 0x81);
        try out.append(alloc, @intCast(content.len));
    } else if (content.len <= 0xffff) {
        try out.append(alloc, 0x82);
        try out.append(alloc, @intCast(content.len >> 8));
        try out.append(alloc, @intCast(content.len & 0xff));
    } else {
        return error.ContentTooLong;
    }
    try out.appendSlice(alloc, content);
    return out.toOwnedSlice(alloc);
}

fn derConcat(alloc: std.mem.Allocator, parts: []const []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    for (parts) |part| try out.appendSlice(alloc, part);
    return out.toOwnedSlice(alloc);
}

fn pemEncodeCrl(alloc: std.mem.Allocator, der: []const u8) ![]u8 {
    const b64 = try alloc.alloc(u8, std.base64.standard.Encoder.calcSize(der.len));
    defer alloc.free(b64);
    _ = std.base64.standard.Encoder.encode(b64, der);
    var pem: std.ArrayList(u8) = .empty;
    errdefer pem.deinit(alloc);
    try pem.appendSlice(alloc, "-----BEGIN X509 CRL-----\n");
    var i: usize = 0;
    while (i < b64.len) : (i += 64) {
        const end = @min(i + 64, b64.len);
        try pem.appendSlice(alloc, b64[i..end]);
        try pem.append(alloc, '\n');
    }
    try pem.appendSlice(alloc, "-----END X509 CRL-----\n");
    return pem.toOwnedSlice(alloc);
}

/// Write a structurally valid CRL whose nextUpdate is absent. OpenSSL parses
/// it, and the startup rule must reject it as invalid.
fn writeCrlWithoutNextUpdate(alloc: std.mem.Allocator, pki: *Pki, name: []const u8) !void {
    const alg_oid = try derElement(
        alloc,
        0x06,
        &.{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 },
    );
    const alg = try derElement(alloc, 0x30, alg_oid);
    const cn_oid = try derElement(alloc, 0x06, &.{ 0x55, 0x04, 0x03 });
    const cn_value = try derElement(alloc, 0x0c, "Acme Client CA");
    const atv = try derElement(alloc, 0x30, try derConcat(alloc, &.{ cn_oid, cn_value }));
    const rdn = try derElement(alloc, 0x31, atv);
    const issuer = try derElement(alloc, 0x30, rdn);
    const version = try derElement(alloc, 0x02, &.{1});
    const this_update = try derElement(alloc, 0x17, "200101000000Z");
    const tbs = try derElement(alloc, 0x30, try derConcat(alloc, &.{
        version, alg, issuer, this_update,
    }));
    const signature = try derElement(alloc, 0x03, &.{ 0x00, 0x01 });
    const der = try derElement(alloc, 0x30, try derConcat(alloc, &.{ tbs, alg, signature }));
    const pem = try pemEncodeCrl(alloc, der);
    try pki.tmp.dir.writeFile(.{ .sub_path = name, .data = pem });
}

fn setupCrlFixture(
    alloc: std.mem.Allocator,
    pki: *Pki,
    fixture: ?CrlFixture,
) !?[]u8 {
    const kind = fixture orelse return null;
    switch (kind) {
        .fresh => try makeCrl(alloc, pki, .{ .name = "fresh" }),
        .revoked => try makeCrl(alloc, pki, .{ .name = "revoked", .revoke = "client.pem" }),
        .root_only => try makeCrl(alloc, pki, .{ .name = "root", .issuer = .root }),
        .multiple => {
            try makeCrl(alloc, pki, .{ .name = "multi-root", .issuer = .root });
            try makeCrl(alloc, pki, .{ .name = "multi-issuing" });
            try combineFiles(
                alloc,
                pki,
                "multiple.crl",
                &.{ "multi-root.crl", "multi-issuing.crl" },
            );
        },
        .intermediate_full => {
            try makeCrl(alloc, pki, .{ .name = "inter-root", .issuer = .root });
            try makeCrl(alloc, pki, .{ .name = "inter-issuing" });
            try combineFiles(
                alloc,
                pki,
                "inter-full.crl",
                &.{ "inter-root.crl", "inter-issuing.crl" },
            );
        },
        .intermediate_missing_root => {
            try makeCrl(alloc, pki, .{ .name = "inter-issuing-only" });
        },
        .intermediate_root_revoked => {
            try makeCrl(alloc, pki, .{
                .name = "inter-root-revoked",
                .issuer = .root,
                .revoke = "ca-issuing.pem",
            });
            try makeCrl(alloc, pki, .{ .name = "inter-issuing-for-revoked" });
            try combineFiles(
                alloc,
                pki,
                "inter-root-revoked-full.crl",
                &.{ "inter-root-revoked.crl", "inter-issuing-for-revoked.crl" },
            );
        },
    }
    const filename = switch (kind) {
        .fresh => "fresh.crl",
        .revoked => "revoked.crl",
        .root_only => "root.crl",
        .multiple => "multiple.crl",
        .intermediate_full => "inter-full.crl",
        .intermediate_missing_root => "inter-issuing-only.crl",
        .intermediate_root_revoked => "inter-root-revoked-full.crl",
    };
    return try pki.path(alloc, filename);
}

/// AF_UNIX = 1 and SOCK_STREAM = 1 on FreeBSD (<sys/socket.h>).
fn socketPair() ![2]std.posix.fd_t {
    var fds: [2]std.posix.fd_t = undefined;
    if (std.c.socketpair(1, 1, 0, &fds) != 0) return error.SocketpairFailed;
    return .{ fds[0], fds[1] };
}

fn setNonblocking(fd: std.posix.fd_t) !void {
    var flags = try std.posix.fcntl(fd, std.posix.F.GETFL, 0);
    flags |= @as(usize, 1) << @bitOffsetOf(std.posix.O, "NONBLOCK");
    _ = try std.posix.fcntl(fd, std.posix.F.SETFL, flags);
}

/// A minimal TLS client used to drive the server side over a socketpair or a
/// TCP loopback connection. It never enables kTLS, so a socketpair or loopback
/// test never puts kTLS on both ends. Exported so the handshake-pool tests
/// can drive a real TCP connection.
pub const TestClient = struct {
    alloc: std.mem.Allocator,
    ctx: *ossl.SSL_CTX,
    ssl: *ossl.SSL,
    done: bool,

    pub fn init(
        alloc: std.mem.Allocator,
        fd: std.posix.fd_t,
        cert: ?[]const u8,
        key: ?[]const u8,
        min_ver: c_int,
        max_ver: c_int,
    ) !*TestClient {
        const self = try alloc.create(TestClient);
        errdefer alloc.destroy(self);
        const method = ossl.clientMethod() orelse return error.ClientMethod;
        const ctx = ossl.ctxNew(method) orelse return error.CtxNew;
        ossl.ctxRefusePassphrase(ctx);
        errdefer ossl.ctxFree(ctx);
        _ = ossl.ctxSetMinProtoVersion(ctx, min_ver);
        _ = ossl.ctxSetMaxProtoVersion(ctx, max_ver);
        _ = ossl.ctxSetCiphersuites(ctx, CIPHER_SUITES);
        _ = ossl.ctxSet1GroupsList(ctx, GROUPS);
        _ = ossl.ctxSetOptions(ctx, ossl.SSL_OP_NO_TICKET | ossl.SSL_OP_NO_RENEGOTIATION);
        if (cert) |cert_path| {
            const cert_z = try alloc.dupeZ(u8, cert_path);
            defer alloc.free(cert_z);
            if (!ossl.ctxUseCertificateChainFile(ctx, cert_z)) return error.ClientCert;
        }
        if (key) |key_path| {
            const key_z = try alloc.dupeZ(u8, key_path);
            defer alloc.free(key_z);
            if (!ossl.ctxUsePrivateKeyFile(ctx, key_z, ossl.SSL_FILETYPE_PEM)) {
                return error.ClientKey;
            }
        }
        const ssl = ossl.sslNew(ctx) orelse return error.SslNew;
        errdefer ossl.sslFree(ssl);
        if (!ossl.sslSetFd(ssl, fd)) return error.SetFd;
        self.* = .{ .alloc = alloc, .ctx = ctx, .ssl = ssl, .done = false };
        return self;
    }

    pub fn step(self: *TestClient) !HandshakeStep {
        if (self.done) return .done;
        ossl.clearErrors();
        const r = ossl.sslConnect(self.ssl);
        if (r == 1) {
            self.done = true;
            return .done;
        }
        switch (ossl.sslGetError(self.ssl, r)) {
            ossl.SSL_ERROR_WANT_READ => return .want_read,
            ossl.SSL_ERROR_WANT_WRITE => return .want_write,
            else => return error.ClientHandshakeFailed,
        }
    }

    pub fn read(self: *TestClient, buf: []u8) !ReadStep {
        ossl.clearErrors();
        const n = ossl.sslRead(self.ssl, buf);
        if (n > 0) return .{ .data = @intCast(n) };
        switch (ossl.sslGetError(self.ssl, n)) {
            ossl.SSL_ERROR_WANT_READ => return .want_read,
            ossl.SSL_ERROR_WANT_WRITE => return .want_write,
            ossl.SSL_ERROR_ZERO_RETURN => return .closed,
            else => return error.ClientReadFailed,
        }
    }

    pub fn write(self: *TestClient, data: []const u8) !usize {
        ossl.clearErrors();
        const n = ossl.sslWrite(self.ssl, data);
        if (n > 0) return @intCast(n);
        switch (ossl.sslGetError(self.ssl, n)) {
            ossl.SSL_ERROR_WANT_WRITE => return error.WouldBlock,
            else => return error.ClientWriteFailed,
        }
    }

    /// Send a close_notify without waiting for the peer's close_notify.
    pub fn shutdown(self: *TestClient) !void {
        if (!ossl.sslIsInitFinished(self.ssl)) return error.ShutdownFailed;
        var guard: usize = 0;
        while (guard < 16) : (guard += 1) {
            ossl.clearErrors();
            const r = ossl.sslShutdown(self.ssl);
            if (r == 1 or r == 0) return;
            switch (ossl.sslGetError(self.ssl, r)) {
                ossl.SSL_ERROR_WANT_READ,
                ossl.SSL_ERROR_WANT_WRITE,
                => continue,
                else => return error.ShutdownFailed,
            }
        }
        return error.ShutdownFailed;
    }

    pub fn keyUpdate(self: *TestClient) !void {
        if (ossl.sslKeyUpdate(self.ssl, ossl.SSL_KEY_UPDATE_REQUESTED) != 1) {
            return error.KeyUpdateFailed;
        }
        // SSL_key_update only queues the KeyUpdate message; a write flushes it
        // (and any later data) to the peer. Without this the server never sees
        // the message.
        var guard: usize = 0;
        while (guard < 32) : (guard += 1) {
            ossl.clearErrors();
            const w = ossl.sslWrite(self.ssl, "ku");
            if (w > 0) return;
            switch (ossl.sslGetError(self.ssl, w)) {
                ossl.SSL_ERROR_WANT_READ, ossl.SSL_ERROR_WANT_WRITE => continue,
                else => return error.KeyUpdateFlushFailed,
            }
        }
        return error.KeyUpdateFlushFailed;
    }

    pub fn destroy(self: *TestClient) void {
        ossl.sslFree(self.ssl);
        ossl.ctxFree(self.ctx);
        self.alloc.destroy(self);
    }
};

/// Drive both ends of a socketpair handshake to completion. Refusals surface
/// as an error from either side.
fn handshakeBoth(server: *ServerConn, client: *TestClient) !void {
    var server_done = false;
    var guard: usize = 0;
    while (!server_done or !client.done) {
        guard += 1;
        if (guard > 200) return error.HandshakeStalled;
        if (!client.done) _ = try client.step();
        if (!server_done) {
            if (try server.handshake() == .done) server_done = true;
        }
    }
}

/// Read exactly `want` bytes into `buf`, tolerating WANT_READ/WANT_WRITE. The
/// guard turns a missing peer into a test failure instead of a hang.
fn readExact(conn: anytype, buf: []u8, want: usize) !void {
    var got: usize = 0;
    var guard: usize = 0;
    while (got < want) {
        guard += 1;
        if (guard > 4096) return error.ReadStalled;
        switch (try conn.read(buf[got..])) {
            .data => |n| got += n,
            .want_read, .want_write => continue,
            .closed => return error.UnexpectedClose,
        }
    }
}

const EnvOpts = struct {
    ktls: KtlsPolicy = .prefer,
    drain_threshold: usize = 0,
    server_cert: []const u8 = "server.pem",
    /// A variants.cnf section for the client leaf; null uses the standard one.
    client_leaf: ?[]const u8 = null,
    client_load_cert: bool = true,
    client_min_ver: c_int = ossl.TLS1_3_VERSION,
    client_max_ver: c_int = ossl.TLS1_3_VERSION,
    crl: ?CrlFixture = null,
    ca_file: []const u8 = "ca-issuing.pem",
    client_chain: bool = false,
    client_self_signed: bool = false,
};

fn initEnvConfig(
    alloc: std.mem.Allocator,
    pki: *Pki,
    opts: EnvOpts,
    crl_path: ?[]const u8,
) !*TlsConfig {
    const config = try alloc.create(TlsConfig);
    errdefer alloc.destroy(config);
    const server_cert = try pki.path(alloc, opts.server_cert);
    defer alloc.free(server_cert);
    const server_key = try pki.path(alloc, "server.key");
    defer alloc.free(server_key);
    const ca_bundle = try pki.path(alloc, opts.ca_file);
    defer alloc.free(ca_bundle);
    config.* = try TlsConfig.init(alloc, .{
        .cert_file = server_cert,
        .cert_key = server_key,
        .ca_bundle = ca_bundle,
        .crl_file = crl_path,
        .ktls = opts.ktls,
        .clients = &default_clients,
        .drain_threshold = opts.drain_threshold,
    });
    return config;
}

/// A full server+client pair over a socketpair with a loaded config.
const Env = struct {
    alloc: std.mem.Allocator,
    pki: Pki,
    config: *TlsConfig,
    fds: [2]std.posix.fd_t,
    server: *ServerConn,
    client: *TestClient,

    fn setup(alloc: std.mem.Allocator, opts: EnvOpts) !Env {
        var pki = try Pki.init(alloc);
        errdefer pki.deinit();

        if (opts.client_leaf) |ext| {
            try writeVariantsCnf(&pki);
            if (opts.client_self_signed) {
                try makeSelfSignedLeaf(alloc, &pki, "vclient", ext);
            } else {
                try makeLeaf(alloc, &pki, "vclient", ext);
            }
        }
        if (opts.client_chain) {
            try combineFiles(
                alloc,
                &pki,
                "client-chain.pem",
                &.{ "client.pem", "ca-issuing.pem" },
            );
        }
        const crl_path = try setupCrlFixture(alloc, &pki, opts.crl);
        defer if (crl_path) |p| alloc.free(p);

        const config = try initEnvConfig(alloc, &pki, opts, crl_path);
        errdefer {
            config.deinit();
            alloc.destroy(config);
        }

        const fds = try socketPair();
        errdefer {
            std.posix.close(fds[0]);
            std.posix.close(fds[1]);
        }
        try setNonblocking(fds[0]);
        try setNonblocking(fds[1]);

        const server = try config.newConn(fds[0]);
        errdefer server.destroy();

        const client_cert_name = if (opts.client_leaf != null)
            "vclient.pem"
        else if (opts.client_chain)
            "client-chain.pem"
        else
            "client.pem";
        const client_cert = try pki.path(alloc, client_cert_name);
        defer alloc.free(client_cert);
        const client_key_name = if (opts.client_leaf != null) "vclient.key" else "client.key";
        const client_key = try pki.path(alloc, client_key_name);
        defer alloc.free(client_key);
        const client = try TestClient.init(
            alloc,
            fds[1],
            if (opts.client_load_cert) client_cert else null,
            if (opts.client_load_cert) client_key else null,
            opts.client_min_ver,
            opts.client_max_ver,
        );
        errdefer client.destroy();

        return .{
            .alloc = alloc,
            .pki = pki,
            .config = config,
            .fds = fds,
            .server = server,
            .client = client,
        };
    }

    fn handshake(self: *Env) !void {
        return handshakeBoth(self.server, self.client);
    }

    fn deinit(self: *Env) void {
        self.client.destroy();
        self.server.destroy();
        self.config.deinit();
        self.alloc.destroy(self.config);
        if (self.fds[0] >= 0) std.posix.close(self.fds[0]);
        if (self.fds[1] >= 0) std.posix.close(self.fds[1]);
        self.pki.deinit();
    }
};

fn newTestArena() std.heap.ArenaAllocator {
    return std.heap.ArenaAllocator.init(testing.allocator);
}

const ClientPair = struct {
    server_config: *TlsConfig,
    client_config: *ClientConfig,
    fds: [2]std.posix.fd_t,
    server: *ServerConn,
    client: *ClientConn,

    fn setup(alloc: std.mem.Allocator, pki: *Pki, host: []const u8) !ClientPair {
        try combineFiles(
            alloc,
            pki,
            "server-chain.pem",
            &.{ "server.pem", "ca-issuing.pem" },
        );
        const server_cert = try pki.path(alloc, "server-chain.pem");
        defer alloc.free(server_cert);
        const server_key = try pki.path(alloc, "server.key");
        defer alloc.free(server_key);
        const ca_issuing = try pki.path(alloc, "ca-issuing.pem");
        defer alloc.free(ca_issuing);
        const client_cert = try pki.path(alloc, "client.pem");
        defer alloc.free(client_cert);
        const client_key = try pki.path(alloc, "client.key");
        defer alloc.free(client_key);
        const ca_root = try pki.path(alloc, "ca-root.pem");
        defer alloc.free(ca_root);

        const server_config = try alloc.create(TlsConfig);
        errdefer alloc.destroy(server_config);
        server_config.* = try TlsConfig.init(alloc, .{
            .cert_file = server_cert,
            .cert_key = server_key,
            .ca_bundle = ca_issuing,
            .ktls = .prefer,
            .clients = &default_clients,
        });
        errdefer server_config.deinit();
        const client_config = try alloc.create(ClientConfig);
        errdefer alloc.destroy(client_config);
        client_config.* = try ClientConfig.init(alloc, .{
            .cert_file = client_cert,
            .cert_key = client_key,
            .ca_bundle = ca_root,
            .host = host,
        });
        errdefer client_config.deinit();
        const fds = try socketPair();
        errdefer {
            std.posix.close(fds[0]);
            std.posix.close(fds[1]);
        }
        try setNonblocking(fds[0]);
        try setNonblocking(fds[1]);
        const server = try server_config.newConn(fds[0]);
        errdefer server.destroy();
        const client = try client_config.newConn(fds[1]);
        errdefer client.destroy();
        return .{
            .server_config = server_config,
            .client_config = client_config,
            .fds = fds,
            .server = server,
            .client = client,
        };
    }

    fn deinit(self: *ClientPair) void {
        self.client.destroy();
        self.server.destroy();
        const sc_alloc = self.server_config.alloc;
        const cc_alloc = self.client_config.alloc;
        self.client_config.deinit();
        self.server_config.deinit();
        sc_alloc.destroy(self.server_config);
        cc_alloc.destroy(self.client_config);
        std.posix.close(self.fds[0]);
        std.posix.close(self.fds[1]);
    }

    fn handshake(self: *ClientPair) !void {
        var server_done = false;
        var client_done = false;
        var guard: usize = 0;
        while (!server_done or !client_done) {
            guard += 1;
            if (guard > 200) return error.HandshakeStalled;
            if (!client_done) {
                switch (try self.client.handshake()) {
                    .done => client_done = true,
                    .want_read, .want_write => {},
                }
            }
            if (!server_done) {
                switch (try self.server.handshake()) {
                    .done => server_done = true,
                    .want_read, .want_write => {},
                }
            }
        }
        try self.server.authorize();
    }
};

fn readClientData(conn: *ServerConn, buf: []u8) !usize {
    var guard: usize = 0;
    while (guard < 64) : (guard += 1) {
        switch (try conn.read(buf)) {
            .data => |n| return n,
            .want_read, .want_write => continue,
            .closed => return error.UnexpectedClose,
        }
    }
    return error.ReadStalled;
}

fn readServerData(conn: *ClientConn, buf: []u8) !usize {
    var guard: usize = 0;
    while (guard < 64) : (guard += 1) {
        switch (try conn.read(buf)) {
            .data => |n| return n,
            .want_read, .want_write => continue,
            .closed => return error.UnexpectedClose,
        }
    }
    return error.ReadStalled;
}

fn runClientRoundTrip(alloc: std.mem.Allocator, pki: *Pki, host: []const u8) !void {
    var pair = try ClientPair.setup(alloc, pki, host);
    defer pair.deinit();
    try pair.handshake();

    const ping = "ping";
    const wrote = try pair.client.writeSome(ping);
    try testing.expectEqual(@as(usize, ping.len), wrote.written);
    var in_buf: [16]u8 = undefined;
    const got = try readClientData(pair.server, &in_buf);
    try testing.expectEqualStrings(ping, in_buf[0..got]);

    var chunk: [CHUNK_SIZE]u8 = undefined;
    const out = try pair.server.write(&chunk, "pong");
    try testing.expectEqual(@as(usize, 4), out.accepted);
    try testing.expect(!out.pending);
    const got_reply = try readServerData(pair.client, &in_buf);
    try testing.expectEqualStrings("pong", in_buf[0..got_reply]);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// The lookup returns the config.clients index stored on the identity, not
// the identity's position in the lookup list.
test "clientIndexForUri returns the config client index" {
    var arena = newTestArena();
    defer arena.deinit();
    const clients = [_]ClientIdentity{
        .{ .name = "alice", .cert_uri = "identityd:client/alice", .index = 2 },
        .{ .name = "bob", .cert_uri = "identityd:client/bob", .index = 5 },
    };
    var config: TlsConfig = .{
        .alloc = arena.allocator(),
        .ctx = undefined,
        .clients = &clients,
        .ktls = .prefer,
        .drain_threshold = DRAIN_THRESHOLD_DEFAULT,
    };
    _ = &config;
    try testing.expectEqual(@as(?u32, 2), config.clientIndexForUri("identityd:client/alice"));
    try testing.expectEqual(@as(?u32, 5), config.clientIndexForUri("identityd:client/bob"));
    try testing.expect(config.clientIndexForUri("identityd:client/carol") == null);
    try testing.expect(config.clientIndexForUri("identityd:client/") == null);
}

test "TLS client verifies a DNS name and an IP literal and round trips" {
    var arena = newTestArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    try runClientRoundTrip(alloc, &pki, "localhost");
    try runClientRoundTrip(alloc, &pki, "127.0.0.1");
}

test "TLS client refuses a server certificate for another host" {
    var arena = newTestArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    var pair = try ClientPair.setup(alloc, &pki, "wrong.example");
    defer pair.deinit();

    var client_failed = false;
    var server_failed = false;
    var guard: usize = 0;
    while (!client_failed and !server_failed and guard < 200) : (guard += 1) {
        if (pair.client.handshake()) |_| {} else |err| switch (err) {
            error.HandshakeFailed => {
                client_failed = true;
                try testing.expect(pair.client.last_failure != null);
            },
        }
        if (pair.server.handshake()) |_| {} else |_| {
            server_failed = true;
        }
    }
    try testing.expect(client_failed);
}

test "valid mTLS handshake and full round trip" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{});
    defer env.deinit();
    try env.handshake();
    try env.server.authorize();

    try testing.expectEqual(@as(?u32, 0), env.server.client);
    try testing.expectEqualStrings("TLSv1.3", ossl.sslVersion(env.server.ssl.?));
    try testing.expectEqual(State.open, env.server.state);

    // Server to client.
    const msg1 = "hello from server";
    var chunk: [CHUNK_SIZE]u8 = undefined;
    const w1 = try env.server.write(&chunk, msg1);
    try testing.expectEqual(@as(usize, msg1.len), w1.accepted);
    try testing.expect(!w1.pending);
    var buf: [256]u8 = undefined;
    try readExact(env.client, &buf, msg1.len);
    try testing.expectEqualStrings(msg1, buf[0..msg1.len]);

    // Client to server.
    const msg2 = "hello from client";
    try testing.expectEqual(@as(usize, msg2.len), try env.client.write(msg2));
    try readExact(env.server, &buf, msg2.len);
    try testing.expectEqualStrings(msg2, buf[0..msg2.len]);
}

test "server refuses a client with no certificate" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{ .client_load_cert = false });
    defer env.deinit();
    try testing.expectError(error.HandshakeFailed, env.handshake());
}

test "server refuses TLS 1.2" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{
        .client_min_ver = 0x0303, // TLS 1.2
        .client_max_ver = 0x0303,
    });
    defer env.deinit();
    try testing.expectError(error.HandshakeFailed, env.handshake());
}

test "server refuses a serverAuth client certificate in the handshake" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{ .client_leaf = "serverAuth" });
    defer env.deinit();
    // OpenSSL verifies the client certificate with the sslclient purpose
    // during the handshake, so the connection is refused there.
    try testing.expectError(error.HandshakeFailed, env.handshake());
}

test "server refuses a client certificate without EKU" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{ .client_leaf = "noEku" });
    defer env.deinit();
    try env.handshake();
    try testing.expectError(error.EkuMissing, env.server.authorize());
}

test "server refuses a client with no URI SAN" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{ .client_leaf = "noSan" });
    defer env.deinit();
    try env.handshake();
    try testing.expectError(error.NoUriSan, env.server.authorize());
}

test "server refuses a client with two URI SANs" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{ .client_leaf = "twoUri" });
    defer env.deinit();
    try env.handshake();
    try testing.expectError(error.TooManyUriSans, env.server.authorize());
}

test "server refuses a client URI SAN that is not configured" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{ .client_leaf = "otherUri" });
    defer env.deinit();
    try env.handshake();
    try testing.expectError(error.UriNotConfigured, env.server.authorize());
}

test "write is bounded to the 16 KiB output chunk" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{});
    defer env.deinit();
    try env.handshake();

    const big = try arena.allocator().alloc(u8, CHUNK_SIZE * 2);
    @memset(big, 'x');
    // A flush copies at most one chunk; the remainder stays with the caller.
    var chunk: [CHUNK_SIZE]u8 = undefined;
    const w = try env.server.write(&chunk, big);
    try testing.expectEqual(@as(usize, CHUNK_SIZE), w.accepted);
    try testing.expect(w.accepted < big.len);
    try testing.expectEqual(@as(usize, CHUNK_SIZE), env.server.chunk_len);
}

test "sent-record bound drains at the threshold" {
    var arena = newTestArena();
    defer arena.deinit();
    // Lowered threshold so a handful of small writes reach it.
    var env = try Env.setup(arena.allocator(), .{ .drain_threshold = 8 });
    defer env.deinit();
    try env.handshake();

    const msg = "ping";
    var chunk: [CHUNK_SIZE]u8 = undefined;
    var i: usize = 0;
    var drained = false;
    while (i < 64 and !drained) : (i += 1) {
        const w = try env.server.write(&chunk, msg);
        drained = w.draining;
    }
    try testing.expect(drained);
    try testing.expect(env.server.sent_records >= 8);
    try testing.expectEqual(State.draining, env.server.state);
}

test "half-close sends close_notify" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{});
    defer env.deinit();
    try env.handshake();

    const s = try env.server.shutdown();
    try testing.expectEqual(ShutdownStep.done, s);
}

test "shutdown before a completed handshake is refused" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{});
    defer env.deinit();
    try testing.expectError(error.ShutdownFailed, env.server.shutdown());
    // The guard refuses before touching SSL_shutdown.
    try testing.expect(env.server.last_failure == null);
}

test "shutdown classifies SSL and syscall errors as ShutdownFailed" {
    try testing.expectError(
        error.ShutdownFailed,
        ServerConn.shutdownResultForClass(ossl.SSL_ERROR_SSL),
    );
    try testing.expectError(
        error.ShutdownFailed,
        ServerConn.shutdownResultForClass(ossl.SSL_ERROR_SYSCALL),
    );
    try testing.expectEqual(
        ShutdownStep.want_write,
        try ServerConn.shutdownResultForClass(ossl.SSL_ERROR_WANT_WRITE),
    );
    try testing.expectEqual(
        ShutdownStep.done,
        try ServerConn.shutdownResultForClass(ossl.SSL_ERROR_WANT_READ),
    );
}

test "shutdown reports a write syscall failure as ShutdownFailed" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{});
    defer env.deinit();
    try env.handshake();
    std.posix.close(env.fds[0]);
    env.fds[0] = -1;
    try testing.expectError(error.ShutdownFailed, env.server.shutdown());
    try testing.expect(env.server.last_failure != null);
    try testing.expectEqual(@as(c_int, ossl.SSL_ERROR_SYSCALL), env.server.last_failure.?.class);
}

test "server config refuses an encrypted private key without prompting" {
    var arena = newTestArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    const encrypted = try encryptKey(alloc, &pki, "server.key", "server-encrypted.key");
    defer alloc.free(encrypted);
    const cert = try pki.path(alloc, "server.pem");
    defer alloc.free(cert);
    const ca = try pki.path(alloc, "ca-issuing.pem");
    defer alloc.free(ca);

    try testing.expectError(error.EncryptedKey, TlsConfig.init(alloc, .{
        .cert_file = cert,
        .cert_key = encrypted,
        .ca_bundle = ca,
        .ktls = .prefer,
    }));
}

test "server config identifies certificate key and CA file failures" {
    var arena = newTestArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    const cert = try pki.path(alloc, "server.pem");
    defer alloc.free(cert);
    const key = try pki.path(alloc, "server.key");
    defer alloc.free(key);
    const ca = try pki.path(alloc, "ca-issuing.pem");
    defer alloc.free(ca);
    const missing = try pki.path(alloc, "missing.pem");
    defer alloc.free(missing);

    try testing.expectError(error.CertNotFound, TlsConfig.init(alloc, .{
        .cert_file = missing,
        .cert_key = key,
        .ca_bundle = ca,
        .ktls = .prefer,
    }));
    try testing.expectError(error.KeyNotFound, TlsConfig.init(alloc, .{
        .cert_file = cert,
        .cert_key = missing,
        .ca_bundle = ca,
        .ktls = .prefer,
    }));
    try testing.expectError(error.CaNotFound, TlsConfig.init(alloc, .{
        .cert_file = cert,
        .cert_key = key,
        .ca_bundle = missing,
        .ktls = .prefer,
    }));

    try pki.tmp.dir.makeDir("key-dir");
    const key_dir = try pki.path(alloc, "key-dir");
    defer alloc.free(key_dir);
    try testing.expectError(error.KeyIsDirectory, TlsConfig.init(alloc, .{
        .cert_file = cert,
        .cert_key = key_dir,
        .ca_bundle = ca,
        .ktls = .prefer,
    }));

    if (std.posix.geteuid() != 0) {
        try std.fs.Dir.copyFile(pki.tmp.dir, "server.pem", pki.tmp.dir, "unreadable-cert.pem", .{});
        try std.fs.Dir.copyFile(pki.tmp.dir, "server.key", pki.tmp.dir, "unreadable-key.pem", .{});
        try std.fs.Dir.copyFile(
            pki.tmp.dir,
            "ca-issuing.pem",
            pki.tmp.dir,
            "unreadable-ca.pem",
            .{},
        );
        const files = [_]struct { path: []const u8, err: ConfigError }{
            .{ .path = "unreadable-cert.pem", .err = error.CertPermissionDenied },
            .{ .path = "unreadable-key.pem", .err = error.KeyPermissionDenied },
            .{ .path = "unreadable-ca.pem", .err = error.CaPermissionDenied },
        };
        for (files) |case| {
            var file = try pki.tmp.dir.openFile(case.path, .{});
            defer file.close();
            try file.chmod(0);
            const path = try pki.path(alloc, case.path);
            const selected_cert = if (case.err == error.CertPermissionDenied) path else cert;
            const selected_key = if (case.err == error.KeyPermissionDenied) path else key;
            const selected_ca = if (case.err == error.CaPermissionDenied) path else ca;
            try testing.expectError(case.err, TlsConfig.init(alloc, .{
                .cert_file = selected_cert,
                .cert_key = selected_key,
                .ca_bundle = selected_ca,
                .ktls = .prefer,
            }));
        }
    }
}

test "ktls require fails config load when the platform probe is false" {
    var arena = newTestArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    const cert = try pki.path(alloc, "server.pem");
    defer alloc.free(cert);
    const key = try pki.path(alloc, "server.key");
    defer alloc.free(key);
    const ca = try pki.path(alloc, "ca-issuing.pem");
    defer alloc.free(ca);

    try testing.expectError(error.KtlsUnsupported, TlsConfig.init(alloc, .{
        .cert_file = cert,
        .cert_key = key,
        .ca_bundle = ca,
        .ktls = .require,
        .ktls_platform = false,
    }));
    var preferred = try TlsConfig.init(alloc, .{
        .cert_file = cert,
        .cert_key = key,
        .ca_bundle = ca,
        .ktls = .prefer,
        .ktls_platform = false,
    });
    preferred.deinit();
}

test "ktls require refuses a connection without kernel offload" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{ .ktls = .require });
    defer env.deinit();
    try env.handshake();
    // AF_UNIX never offloads, so authorize refuses after reading both flags.
    try testing.expectError(error.KtlsMissing, env.server.authorize());
    try testing.expect(!env.server.ktls_tx);
    try testing.expect(!env.server.ktls_rx);
}

test "peer KeyUpdate ends the connection" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{});
    defer env.deinit();
    try env.handshake();

    // The client must not send a KeyUpdate; the server flags it and the
    // connection ends.
    try env.client.keyUpdate();
    var buf: [64]u8 = undefined;
    var guard: usize = 0;
    var saw_key_update = false;
    while (guard < 32) : (guard += 1) {
        const r = env.server.read(buf[0..]);
        if (r) |step| {
            switch (step) {
                .closed, .data => {},
                .want_read, .want_write => continue,
            }
        } else |err| {
            if (err == error.PeerKeyUpdate) {
                saw_key_update = true;
                break;
            }
            return err;
        }
    }
    try testing.expect(saw_key_update);
    try testing.expect(env.server.saw_key_update);
}

test "config refuses a server leaf without serverAuth or with the wrong EKU" {
    var arena = newTestArena();
    defer arena.deinit();
    const alloc = arena.allocator();

    var pki = try Pki.init(alloc);
    defer pki.deinit();
    try writeVariantsCnf(&pki);
    const sections = [_][]const u8{ "serverNoEku", "serverWrongEku" };
    for (sections) |section| {
        try makeLeaf(alloc, &pki, "badserver", section);
        const cert = try pki.path(alloc, "badserver.pem");
        defer alloc.free(cert);
        const key = try pki.path(alloc, "badserver.key");
        defer alloc.free(key);
        const ca = try pki.path(alloc, "ca-issuing.pem");
        defer alloc.free(ca);

        try testing.expectError(
            error.ServerLeafEku,
            TlsConfig.init(alloc, .{
                .cert_file = cert,
                .cert_key = key,
                .ca_bundle = ca,
                .ktls = .prefer,
            }),
        );
    }
}

fn configWithCrl(
    alloc: std.mem.Allocator,
    pki: *Pki,
    crl_path: ?[]const u8,
) !TlsConfig {
    const cert = try pki.path(alloc, "server.pem");
    defer alloc.free(cert);
    const key = try pki.path(alloc, "server.key");
    defer alloc.free(key);
    const ca = try pki.path(alloc, "ca-issuing.pem");
    defer alloc.free(ca);
    return TlsConfig.init(alloc, .{
        .cert_file = cert,
        .cert_key = key,
        .ca_bundle = ca,
        .crl_file = crl_path,
        .ktls = .prefer,
        .clients = &default_clients,
    });
}

test "CRL EOF does not reopen a removed path" {
    var arena = newTestArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    try makeCrl(alloc, &pki, .{ .name = "eof" });
    const path = try pki.path(alloc, "eof.crl");
    defer alloc.free(path);
    const path_z = try alloc.dupeZ(u8, path);
    defer alloc.free(path_z);
    const bio = ossl.bioNewFile(path_z) orelse return error.BioNew;
    defer ossl.bioFree(bio);
    try pki.tmp.dir.deleteFile("eof.crl");

    var crls: std.ArrayList(*ossl.X509_CRL) = .empty;
    defer {
        for (crls.items) |crl| ossl.crlFree(crl);
        crls.deinit(alloc);
    }
    var infos: std.ArrayList(CrlInfo) = .empty;
    defer {
        for (infos.items) |info| alloc.free(info.issuer);
        infos.deinit(alloc);
    }
    try readCrls(alloc, bio, path, &crls, &infos);
    try testing.expectEqual(@as(usize, 1), crls.items.len);
    try testing.expectEqual(@as(usize, 1), infos.items.len);
}

test "config identifies missing and directory CRL paths and refuses empty CRL files" {
    var arena = newTestArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();

    const absent = try pki.path(alloc, "absent.crl");
    defer alloc.free(absent);
    try testing.expectError(error.CrlNotFound, configWithCrl(alloc, &pki, absent));

    try pki.tmp.dir.makeDir("crl-dir");
    const dir_path = try pki.path(alloc, "crl-dir");
    defer alloc.free(dir_path);
    try testing.expectError(error.CrlIsDirectory, configWithCrl(alloc, &pki, dir_path));

    try pki.tmp.dir.writeFile(.{ .sub_path = "empty.crl", .data = "" });
    const empty = try pki.path(alloc, "empty.crl");
    defer alloc.free(empty);
    try testing.expectError(error.CrlInvalid, configWithCrl(alloc, &pki, empty));

    try pki.tmp.dir.writeFile(.{ .sub_path = "text.crl", .data = "not a crl\n" });
    const text = try pki.path(alloc, "text.crl");
    defer alloc.free(text);
    try testing.expectError(error.CrlInvalid, configWithCrl(alloc, &pki, text));

    if (std.posix.geteuid() != 0) {
        try makeCrl(alloc, &pki, .{ .name = "unreadable" });
        var file = try pki.tmp.dir.openFile("unreadable.crl", .{});
        defer file.close();
        try file.chmod(0);
        const unreadable = try pki.path(alloc, "unreadable.crl");
        defer alloc.free(unreadable);
        try testing.expectError(error.CrlPermissionDenied, configWithCrl(alloc, &pki, unreadable));
    }
}

test "config refuses malformed CRLs and CRLs without nextUpdate" {
    var arena = newTestArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();

    const bad_pem = "-----BEGIN X509 CRL-----\n!!!!\n-----END X509 CRL-----\n";
    try pki.tmp.dir.writeFile(.{ .sub_path = "bad.crl", .data = bad_pem });
    const bad = try pki.path(alloc, "bad.crl");
    defer alloc.free(bad);
    try testing.expectError(error.CrlInvalid, configWithCrl(alloc, &pki, bad));

    try writeCrlWithoutNextUpdate(alloc, &pki, "nonext.crl");
    const nonext = try pki.path(alloc, "nonext.crl");
    defer alloc.free(nonext);
    try testing.expectError(error.CrlInvalid, configWithCrl(alloc, &pki, nonext));
}

test "config refuses expired and not-yet-valid CRLs" {
    var arena = newTestArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();

    try makeCrl(alloc, &pki, .{
        .name = "expired",
        .last_update = "20200101000000Z",
        .next_update = "20210101000000Z",
    });
    const expired = try pki.path(alloc, "expired.crl");
    defer alloc.free(expired);
    try testing.expectError(error.CrlExpired, configWithCrl(alloc, &pki, expired));

    try makeCrl(alloc, &pki, .{
        .name = "future",
        .last_update = "20990101000000Z",
        .next_update = "20991231235959Z",
    });
    const future = try pki.path(alloc, "future.crl");
    defer alloc.free(future);
    try testing.expectError(error.CrlInvalid, configWithCrl(alloc, &pki, future));
}

test "config validates every CRL in one file" {
    var arena = newTestArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();

    try makeCrl(alloc, &pki, .{ .name = "good" });
    try makeCrl(alloc, &pki, .{
        .name = "expired",
        .last_update = "20200101000000Z",
        .next_update = "20210101000000Z",
    });
    try makeCrl(alloc, &pki, .{ .name = "root", .issuer = .root });
    try pki.tmp.dir.writeFile(.{
        .sub_path = "bad.crl",
        .data = "-----BEGIN X509 CRL-----\n!!!!\n-----END X509 CRL-----\n",
    });

    try combineFiles(
        alloc,
        &pki,
        "good-expired.crl",
        &.{ "good.crl", "expired.crl" },
    );
    const good_expired = try pki.path(alloc, "good-expired.crl");
    defer alloc.free(good_expired);
    try testing.expectError(error.CrlExpired, configWithCrl(alloc, &pki, good_expired));

    try combineFiles(
        alloc,
        &pki,
        "expired-good.crl",
        &.{ "expired.crl", "good.crl" },
    );
    const expired_good = try pki.path(alloc, "expired-good.crl");
    defer alloc.free(expired_good);
    try testing.expectError(error.CrlExpired, configWithCrl(alloc, &pki, expired_good));

    try combineFiles(alloc, &pki, "good-bad.crl", &.{ "good.crl", "bad.crl" });
    const good_bad = try pki.path(alloc, "good-bad.crl");
    defer alloc.free(good_bad);
    try testing.expectError(error.CrlInvalid, configWithCrl(alloc, &pki, good_bad));

    try combineFiles(
        alloc,
        &pki,
        "root-good.crl",
        &.{ "root.crl", "good.crl" },
    );
    const root_good = try pki.path(alloc, "root-good.crl");
    defer alloc.free(root_good);
    var config = try configWithCrl(alloc, &pki, root_good);
    defer config.deinit();
}

test "valid CRL accepts an unrevoked client" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{ .crl = .fresh });
    defer env.deinit();
    try env.handshake();
    try env.server.authorize();
    try testing.expectEqual(@as(?u32, 0), env.server.client);
}

test "CRL refuses a revoked client certificate" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{ .crl = .revoked });
    defer env.deinit();
    try testing.expectError(error.HandshakeFailed, env.handshake());
}

test "a client whose issuer has no CRL is refused" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{ .crl = .root_only });
    defer env.deinit();
    try testing.expectError(error.HandshakeFailed, env.handshake());
}

test "multi-CRL file loads every CRL for handshakes" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{ .crl = .multiple });
    defer env.deinit();
    try env.handshake();
    try env.server.authorize();
    try testing.expectEqual(@as(?u32, 0), env.server.client);
}

test "intermediate certificate chain requires CRLs for every issuer" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{
        .crl = .intermediate_full,
        .ca_file = "ca-root.pem",
        .client_chain = true,
    });
    defer env.deinit();
    try env.handshake();
    try env.server.authorize();
    try testing.expectEqual(@as(?u32, 0), env.server.client);
}

test "missing intermediate CRL is refused" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{
        .crl = .intermediate_missing_root,
        .ca_file = "ca-root.pem",
        .client_chain = true,
    });
    defer env.deinit();
    try testing.expectError(error.HandshakeFailed, env.handshake());
}

test "root CRL revoking the issuing CA refuses the client" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{
        .crl = .intermediate_root_revoked,
        .ca_file = "ca-root.pem",
        .client_chain = true,
    });
    defer env.deinit();
    try testing.expectError(error.HandshakeFailed, env.handshake());
}

// X509_V_ERR_CERT_REVOKED is never exempt, even at the anchor depth: the
// issuing CA is the trust anchor and the root CRL revokes it.
test "a revoked trust anchor is refused" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{
        .crl = .intermediate_root_revoked,
    });
    defer env.deinit();
    try testing.expectError(error.HandshakeFailed, env.handshake());
}

// A self-signed client certificate that is itself the client_ca trust anchor
// passes verification when no CRL is configured.
test "a self-signed client that is its own trust anchor is accepted" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{
        .ca_file = "vclient.pem",
        .client_leaf = "clientAuth",
        .client_self_signed = true,
    });
    defer env.deinit();
    try env.handshake();
    try env.server.authorize();
    try testing.expectEqual(@as(?u32, 0), env.server.client);
}

// Depth 0 is never CRL-exempt: a self-signed client that is itself the
// client_ca trust anchor still needs a CRL for its own issuer.
test "a self-signed client trust anchor is not CRL-exempt" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{
        .crl = .root_only,
        .ca_file = "vclient.pem",
        .client_leaf = "clientAuth",
        .client_self_signed = true,
    });
    defer env.deinit();
    try testing.expectError(error.HandshakeFailed, env.handshake());
}

// authorize decodes the peer subjectAltName on every call; repeating it must
// not grow the heap per call (freeing the stack alone leaks the entries).
test "authorize frees the decoded subjectAltName" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{});
    defer env.deinit();
    try env.handshake();
    try env.server.authorize();
    const before = try heapAllocated();
    var i: usize = 0;
    while (i < 20_000) : (i += 1) try env.server.authorize();
    const after = try heapAllocated();
    // Leaking the decoded SAN holds about 1.6 MiB per 20k calls; freeing it
    // stays in a small working set.
    try testing.expect(after <= before + 512 * 1024);
}

// A leftover entry on the thread's OpenSSL error queue must not turn a
// server WANT_READ/WANT_WRITE into a fatal error; every classified call
// clears the queue first.
test "a stale OpenSSL error does not fail the server connection" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{});
    defer env.deinit();
    var server_done = false;
    var guard: usize = 0;
    while (!server_done or !env.client.done) {
        guard += 1;
        if (guard > 200) return error.HandshakeStalled;
        if (!env.client.done) _ = try env.client.step();
        if (!server_done) {
            try leaveDummyError();
            if (try env.server.handshake() == .done) server_done = true;
        }
    }
    var buf: [16]u8 = undefined;
    // No data is waiting yet: the read reports want_read, not ReadFailed,
    // even though a stale error was left before the call.
    try leaveDummyError();
    switch (try env.server.read(&buf)) {
        .want_read => {},
        else => return error.TestUnexpectedResult,
    }

    try leaveDummyError();
    var chunk: [CHUNK_SIZE]u8 = undefined;
    const w = try env.server.write(&chunk, "ping");
    try testing.expectEqual(@as(usize, 4), w.accepted);
    try readExact(env.client, &buf, 4);
    try testing.expectEqualStrings("ping", buf[0..4]);

    _ = try env.client.write("pong");
    try leaveDummyError();
    try readExact(env.server, &buf, 4);
    try testing.expectEqualStrings("pong", buf[0..4]);

    try leaveDummyError();
    try testing.expectEqual(ShutdownStep.done, try env.server.shutdown());
}

// A failed config load leaves the thread's OpenSSL error queue empty for the
// next caller.
test "config refuses a CA file with no certificate for the client CA name list" {
    var arena = newTestArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    try makeCrl(alloc, &pki, .{ .name = "only-crl" });
    const crl = try pki.path(alloc, "only-crl.crl");
    defer alloc.free(crl);
    const cert = try pki.path(alloc, "server.pem");
    defer alloc.free(cert);
    const key = try pki.path(alloc, "server.key");
    defer alloc.free(key);
    try testing.expectError(error.CaBundle, TlsConfig.init(alloc, .{
        .cert_file = cert,
        .cert_key = key,
        .ca_bundle = crl,
        .ktls = .prefer,
    }));
    try testing.expectEqual(@as(c_ulong, 0), ossl.peekLastError());
}

test "a failed config load drains the OpenSSL error queue" {
    var arena = newTestArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    const cert = try pki.path(alloc, "server.pem");
    defer alloc.free(cert);
    const key = try pki.path(alloc, "server.key");
    defer alloc.free(key);
    const missing = try pki.path(alloc, "no-such-file.pem");
    defer alloc.free(missing);

    try testing.expectError(error.CaNotFound, TlsConfig.init(alloc, .{
        .cert_file = cert,
        .cert_key = key,
        .ca_bundle = missing,
        .ktls = .prefer,
    }));
    try testing.expectEqual(@as(c_ulong, 0), ossl.peekLastError());

    try testing.expectError(error.CrlNotFound, configWithCrl(alloc, &pki, missing));
    try testing.expectEqual(@as(c_ulong, 0), ossl.peekLastError());
}

test "CRL metadata records issuer and nextUpdate" {
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{ .crl = .fresh });
    defer env.deinit();
    try testing.expectEqual(@as(usize, 1), env.config.crls.len);
    try testing.expect(std.mem.indexOf(
        u8,
        env.config.crls[0].issuerSlice(),
        "issuing",
    ) != null);
    try testing.expectEqualStrings("2099-12-31T23:59:59Z", env.config.crls[0].nextUpdateText());
    try testing.expect(env.config.crls[0].next_update > 4_000_000_000);
}

test "SharedConfig keeps an old configuration alive until references release" {
    var arena = newTestArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();
    const baseline = liveConfigContexts();

    const p1 = try initEnvConfig(alloc, &pki, .{}, null);
    const first = p1.*;
    alloc.destroy(p1);
    var store = try SharedConfig.initOwned(alloc, first);
    try testing.expectEqual(baseline + 1, liveConfigContexts());
    const old = store.acquire();

    const p2 = try initEnvConfig(alloc, &pki, .{}, null);
    const second = p2.*;
    alloc.destroy(p2);
    try testing.expectEqual(baseline + 2, liveConfigContexts());
    const new = try store.replace(second);
    try testing.expect(new != old);
    try testing.expectEqual(baseline + 2, liveConfigContexts());
    try testing.expectEqual(@as(?u32, 0), old.clientIndexForUri("identityd:client/test"));

    store.release(old);
    try testing.expectEqual(baseline + 1, liveConfigContexts());
    try testing.expectEqual(@as(?u32, 0), new.clientIndexForUri("identityd:client/test"));

    store.deinit();
    try testing.expectEqual(baseline, liveConfigContexts());
}

test "a connection keeps working after its configuration is deinitialized" {
    var arena = newTestArena();
    defer arena.deinit();
    const alloc = arena.allocator();
    var pki = try Pki.init(alloc);
    defer pki.deinit();

    const config = try initEnvConfig(alloc, &pki, .{ .drain_threshold = 3 }, null);
    var config_alive = true;
    defer if (config_alive) {
        config.deinit();
        alloc.destroy(config);
    };
    const fds = try socketPair();
    defer std.posix.close(fds[0]);
    defer std.posix.close(fds[1]);
    try setNonblocking(fds[0]);
    try setNonblocking(fds[1]);
    const server = try config.newConn(fds[0]);
    var server_alive = true;
    defer if (server_alive) server.destroy();
    const client_cert = try pki.path(alloc, "client.pem");
    defer alloc.free(client_cert);
    const client_key = try pki.path(alloc, "client.key");
    defer alloc.free(client_key);
    const client = try TestClient.init(
        alloc,
        fds[1],
        client_cert,
        client_key,
        ossl.TLS1_3_VERSION,
        ossl.TLS1_3_VERSION,
    );
    defer client.destroy();
    try handshakeBoth(server, client);

    config.deinit();
    @memset(std.mem.asBytes(config), 0xaa);
    alloc.destroy(config);
    config_alive = false;

    try server.authorize();
    try testing.expectEqual(@as(?u32, 0), server.client);
    var chunk: [CHUNK_SIZE]u8 = undefined;
    var drained = false;
    for (0..3) |_| {
        const w = try server.write(&chunk, "x");
        if (w.draining) drained = true;
    }
    try testing.expect(drained);
    var buf: [16]u8 = undefined;
    try readExact(client, &buf, 3);
    try testing.expectEqualStrings("xxx", buf[0..3]);

    server.destroy();
    server_alive = false;
}

fn tlsEmptyPipeHandler(_: i32) callconv(.c) void {}

fn installTlsEmptyPipeHandler() void {
    const sa = std.posix.Sigaction{
        .handler = .{ .handler = tlsEmptyPipeHandler },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.PIPE, &sa, null);
}

test "empty SIGPIPE handler lets a TLS handshake fail against a closed peer" {
    installTlsEmptyPipeHandler();
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{});
    defer env.deinit();

    // Emit the ClientHello into the socketpair, then close the peer before
    // the server writes its handshake response.
    _ = try env.client.step();
    std.posix.close(env.fds[1]);
    env.fds[1] = -1;

    var failed = false;
    var guard: usize = 0;
    while (guard < 32) : (guard += 1) {
        _ = env.server.handshake() catch |err| {
            try testing.expectEqual(error.HandshakeFailed, err);
            failed = true;
            break;
        };
    }
    try testing.expect(failed);
    try testing.expect(env.server.last_failure != null);
}

test "empty SIGPIPE handler lets a TLS write fail against a closed peer" {
    installTlsEmptyPipeHandler();
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{});
    defer env.deinit();
    try env.handshake();
    std.posix.close(env.fds[1]);
    env.fds[1] = -1;

    var chunk: [CHUNK_SIZE]u8 = undefined;
    try testing.expectError(error.WriteFailed, env.server.write(&chunk, "hello"));
    try testing.expect(env.server.last_failure != null);
}

test "empty SIGPIPE handler lets a TLS shutdown fail against a closed peer" {
    installTlsEmptyPipeHandler();
    var arena = newTestArena();
    defer arena.deinit();
    var env = try Env.setup(arena.allocator(), .{});
    defer env.deinit();
    try env.handshake();
    std.posix.close(env.fds[1]);
    env.fds[1] = -1;

    try testing.expectError(error.ShutdownFailed, env.server.shutdown());
    try testing.expect(env.server.last_failure != null);
}

test "capturePeerAddress reports getpeername failures" {
    const fds = try std.posix.pipe();
    defer std.posix.close(fds[0]);
    defer std.posix.close(fds[1]);
    var bytes = [_]u8{0} ** PEER_BYTES_MAX;
    var len: u8 = 0;
    const result = ServerConn.capturePeerAddress(fds[0], &bytes, &len);
    try testing.expect(std.meta.isError(result));
    try testing.expectEqual(@as(u8, 0), len);
}
