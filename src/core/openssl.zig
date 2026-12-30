//! # OpenSSL C-interop
//!
//! The one module that touches the base system OpenSSL C API. Every other
//! module reaches OpenSSL only through the declarations and helpers here.
//! The build pins the base system headers and libraries in `/usr`
//! (OpenSSL 3.5, `libssl.so.35`); the `/usr/local` OpenSSL 3.0.22
//! (`libssl.so.12`) tree must never be picked up. Declarations are hand
//! written so no header is parsed at build time and the linked library is
//! exactly the one pinned.
//!
//! Constants mirror `/usr/include/openssl` (OpenSSL 3.5.6). Function
//! signatures match the C declarations; each C object type is its own
//! opaque type so one object pointer cannot be passed where another
//! belongs. Return conventions: `1` success, `0`/`-1` failure with
//! `SSL_get_error` or the error queue describing why.

const std = @import("std");

/// Distinct opaque types for the OpenSSL objects this module passes around.
pub const SSL = opaque {};
pub const SSL_CTX = opaque {};
pub const SSL_METHOD = opaque {};
pub const SSL_CIPHER = opaque {};
pub const X509 = opaque {};
pub const X509_NAME = opaque {};
pub const X509_CRL = opaque {};
pub const X509_STORE = opaque {};
pub const X509_STORE_CTX = opaque {};
pub const X509_VERIFY_PARAM = opaque {};
pub const ASN1_STRING = opaque {};
pub const ASN1_TIME = opaque {};
pub const BIO = opaque {};
pub const STACK = opaque {};

// ---------------------------------------------------------------------------
// Constants (OpenSSL 3.5.6, /usr/include/openssl)
// ---------------------------------------------------------------------------

/// TLS 1.3 is the only protocol: min and max version.
pub const TLS1_3_VERSION: c_int = 0x0304;

/// SSL_OP_* bits (SSL_OP_BIT(n) is 1 << n).
pub const SSL_OP_NO_TICKET: u64 = 1 << 14;
pub const SSL_OP_NO_RENEGOTIATION: u64 = 1 << 30;
/// FreeBSD kTLS offload. Must be set on the context before SSL_new.
pub const SSL_OP_ENABLE_KTLS: u64 = 1 << 3;

pub const SSL_VERIFY_PEER: c_int = 0x01;
pub const SSL_VERIFY_FAIL_IF_NO_PEER_CERT: c_int = 0x02;

pub const SSL_SESS_CACHE_OFF: c_long = 0x0000;
pub const SSL_CTRL_SET_SESS_CACHE_MODE: c_int = 44;

/// SSL_MODE bits. ENABLE_PARTIAL_WRITE lets SSL_write return fewer bytes
/// than requested; ACCEPT_MOVING_WRITE_BUFFER is deliberately never used:
/// the output chunk pointer and length must not change during a retry.
pub const SSL_MODE_ENABLE_PARTIAL_WRITE: c_long = 0x00000001;
pub const SSL_CTRL_MODE: c_int = 33;

pub const SSL_FILETYPE_PEM: c_int = 1;

pub const X509_V_OK: c_long = 0;
/// X509_V_FLAG_* verification flags.
pub const X509_V_FLAG_CRL_CHECK: c_ulong = 0x4;
pub const X509_V_FLAG_CRL_CHECK_ALL: c_ulong = 0x8;
pub const X509_V_FLAG_PARTIAL_CHAIN: c_ulong = 0x80000;

/// X509_V_ERR_* verification errors. `X509_V_ERR_CERT_REVOKED` is never
/// exempt at any depth of the chain.
pub const X509_V_ERR_UNABLE_TO_GET_CRL: c_int = 3;
pub const X509_V_ERR_UNABLE_TO_DECRYPT_CRL_SIGNATURE: c_int = 5;
pub const X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY: c_int = 6;
pub const X509_V_ERR_CRL_SIGNATURE_FAILURE: c_int = 8;
pub const X509_V_ERR_CRL_NOT_YET_VALID: c_int = 11;
pub const X509_V_ERR_CRL_HAS_EXPIRED: c_int = 12;
pub const X509_V_ERR_ERROR_IN_CRL_LAST_UPDATE_FIELD: c_int = 15;
pub const X509_V_ERR_ERROR_IN_CRL_NEXT_UPDATE_FIELD: c_int = 16;
pub const X509_V_ERR_CERT_REVOKED: c_int = 23;
pub const X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER: c_int = 33;
pub const X509_V_ERR_KEYUSAGE_NO_CRL_SIGN: c_int = 35;
pub const X509_V_ERR_UNHANDLED_CRITICAL_CRL_EXTENSION: c_int = 36;
pub const X509_V_ERR_DIFFERENT_CRL_SCOPE: c_int = 44;
pub const X509_V_ERR_CRL_PATH_VALIDATION_ERROR: c_int = 54;

/// SSL_get_error results.
pub const SSL_ERROR_SSL: c_int = 1;
pub const SSL_ERROR_WANT_READ: c_int = 2;
pub const SSL_ERROR_WANT_WRITE: c_int = 3;
pub const SSL_ERROR_SYSCALL: c_int = 5;
pub const SSL_ERROR_ZERO_RETURN: c_int = 6;

/// BIO_ctrl operations for the kTLS offload state of a socket BIO, and for
/// checking whether a file BIO reached end of file.
pub const BIO_CTRL_GET_KTLS_SEND: c_int = 73;
pub const BIO_CTRL_GET_KTLS_RECV: c_int = 76;
pub const BIO_CTRL_EOF: c_int = 2;

/// PEM reason code pushed when no PEM block starts before end of input.
pub const PEM_R_NO_START_LINE: c_int = 108;

/// X509 reason code when a private key does not match the certificate.
pub const X509_R_KEY_VALUES_MISMATCH: c_int = 116;

/// OpenSSL PEM library and reason codes used when a private key needs a passphrase.
pub const ERR_LIB_PEM: c_int = 9;
pub const PEM_R_BAD_PASSWORD_READ: c_int = 104;
pub const PEM_R_PROBLEMS_GETTING_PASSWORD: c_int = 109;

/// TLS alert reason codes used to identify a server refusal of the client
/// certificate. The values are SSL_R_* reason codes from OpenSSL's error queue.
pub const SSL_R_SSLV3_ALERT_BAD_CERTIFICATE: c_int = 1042;
pub const SSL_R_SSLV3_ALERT_UNSUPPORTED_CERTIFICATE: c_int = 1043;
pub const SSL_R_SSLV3_ALERT_CERTIFICATE_REVOKED: c_int = 1044;
pub const SSL_R_SSLV3_ALERT_CERTIFICATE_EXPIRED: c_int = 1045;
pub const SSL_R_SSLV3_ALERT_CERTIFICATE_UNKNOWN: c_int = 1046;
pub const SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED: c_int = 1116;
pub const SSL_R_TLSV1_ALERT_UNKNOWN_CA: c_int = 1048;

/// X509 purpose and extension OIDs.
pub const X509_PURPOSE_SSL_CLIENT: c_int = 1;
pub const X509_PURPOSE_SSL_SERVER: c_int = 2;
pub const NID_subject_alt_name: c_int = 85;
pub const NID_ext_key_usage: c_int = 126;
/// GENERAL_NAME.type for a URI subject alternative name.
pub const GEN_URI: c_int = 6;

/// Message callback content types and the TLS 1.3 KeyUpdate handshake
/// type, used to detect a peer KeyUpdate (clients must not send one).
pub const TLS1_RT_HANDSHAKE: c_int = 22;
pub const SSL_MT_KEY_UPDATE: u8 = 24;

/// SSL_set_msg_callback_arg is SSL_ctrl with this command.
pub const SSL_CTRL_SET_MSG_CALLBACK_ARG: c_int = 16;

/// SSL_CTX_set1_groups_list, SSL_CTX_set_min_proto_version and
/// SSL_CTX_set_max_proto_version are macros over SSL_CTX_ctrl in OpenSSL 3.5;
/// these are the command values they pass.
pub const SSL_CTRL_SET_GROUPS_LIST: c_int = 92;
pub const SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123;
pub const SSL_CTRL_SET_MAX_PROTO_VERSION: c_int = 124;

/// SSL_key_update request types (the server never calls it; a test client
/// uses SSL_KEY_UPDATE_REQUESTED to provoke a peer KeyUpdate).
pub const SSL_KEY_UPDATE_NOT_REQUESTED: c_int = 0;
pub const SSL_KEY_UPDATE_REQUESTED: c_int = 1;

// ---------------------------------------------------------------------------
// Error queue
// ---------------------------------------------------------------------------

extern "c" fn ERR_get_error() c_ulong;
extern "c" fn ERR_peek_error() c_ulong;
extern "c" fn ERR_peek_last_error() c_ulong;
extern "c" fn ERR_clear_error() void;
extern "c" fn ERR_reason_error_string(e: c_ulong) ?[*:0]const u8;

/// The oldest queued OpenSSL error code, or 0 when the queue is empty. The
/// entry is removed; callers drain the rest with `clearErrors`.
pub fn lastError() c_ulong {
    return ERR_get_error();
}

/// The most recent queued OpenSSL error code, or 0 when the queue is empty.
/// The queue is left intact.
pub fn peekLastError() c_ulong {
    return ERR_peek_last_error();
}

/// The reason code from an OpenSSL error code (ERR_GET_REASON).
pub fn errorReasonCode(code: c_ulong) c_int {
    const system_flag: c_ulong = 0x80000000;
    const system_mask: c_ulong = 0x7fffffff;
    const reason_mask: c_ulong = 0x7fffff;
    const reason = if ((code & system_flag) != 0) code & system_mask else code & reason_mask;
    return @intCast(reason);
}

/// The OpenSSL library identifier from an error code (ERR_GET_LIB).
pub fn errorLibraryCode(code: c_ulong) c_int {
    return @intCast((code >> 23) & 0xff);
}

/// Drain the error queue until a matching library/reason entry is found.
/// Entries after a match remain queued.
pub fn consumeErrorQueueHasReason(library: c_int, reasons: []const c_int) bool {
    while (ERR_peek_error() != 0) {
        const code = ERR_get_error();
        if (errorLibraryCode(code) != library) continue;
        const reason = errorReasonCode(code);
        for (reasons) |wanted| {
            if (reason == wanted) return true;
        }
    }
    return false;
}

/// Whether an OpenSSL error code carries a system errno instead of a library reason.
pub fn errorIsSystem(code: c_ulong) bool {
    return (code & 0x80000000) != 0;
}

pub fn clearErrors() void {
    ERR_clear_error();
}

/// A human readable reason for `code`, or a placeholder when OpenSSL has
/// no string for it. The returned slice points into OpenSSL memory and is
/// only valid until the next OpenSSL call.
pub fn errorReason(code: c_ulong) []const u8 {
    if (code == 0) return "(no OpenSSL error)";
    const s = ERR_reason_error_string(code) orelse return "(unknown OpenSSL error)";
    return std.mem.sliceTo(s, 0);
}

// ---------------------------------------------------------------------------
// Library init
// ---------------------------------------------------------------------------

extern "c" fn OPENSSL_init_ssl(opts: u64, settings: ?*anyopaque) c_int;
extern "c" fn OpenSSL_version_num() c_ulong;

/// Initialize OpenSSL for TLS use. Idempotent; safe to call once at startup.
pub fn initSsl() !void {
    if (OPENSSL_init_ssl(0, null) != 1) return error.OpenSSLInitFailed;
}

// ---------------------------------------------------------------------------
// SSL_METHOD and SSL_CTX
// ---------------------------------------------------------------------------

extern "c" fn TLS_server_method() ?*const SSL_METHOD;
extern "c" fn TLS_client_method() ?*const SSL_METHOD;
extern "c" fn SSL_CTX_new(method: ?*const SSL_METHOD) ?*SSL_CTX;
extern "c" fn SSL_CTX_free(ctx: ?*SSL_CTX) void;
extern "c" fn SSL_CTX_get_options(ctx: ?*const SSL_CTX) u64;

extern "c" fn SSL_CTX_set_ciphersuites(ctx: ?*SSL_CTX, str: [*:0]const u8) c_int;
/// Returns the new option bits (never fails); pass the bits to OR in.
extern "c" fn SSL_CTX_set_options(ctx: ?*SSL_CTX, op: u64) u64;
extern "c" fn SSL_CTX_set_num_tickets(ctx: ?*SSL_CTX, num: usize) c_int;
extern "c" fn SSL_CTX_ctrl(ctx: ?*SSL_CTX, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long;

extern "c" fn SSL_CTX_use_certificate_chain_file(ctx: ?*SSL_CTX, file: [*:0]const u8) c_int;
extern "c" fn SSL_CTX_use_PrivateKey_file(
    ctx: ?*SSL_CTX,
    file: [*:0]const u8,
    filetype: c_int,
) c_int;
extern "c" fn SSL_CTX_check_private_key(ctx: ?*SSL_CTX) c_int;
extern "c" fn SSL_CTX_load_verify_locations(
    ctx: ?*SSL_CTX,
    file: ?[*:0]const u8,
    dir: ?[*:0]const u8,
) c_int;
pub const VerifyCallback = fn (preverify_ok: c_int, store_ctx: ?*X509_STORE_CTX) callconv(.c) c_int;
extern "c" fn SSL_CTX_set_verify(
    ctx: ?*SSL_CTX,
    mode: c_int,
    callback: ?*const VerifyCallback,
) void;
extern "c" fn SSL_CTX_set_default_passwd_cb(
    ctx: ?*SSL_CTX,
    cb: ?*const PemPasswordCallback,
) void;
pub const PemPasswordCallback = fn (
    buf: [*]u8,
    size: c_int,
    rwflag: c_int,
    userdata: ?*anyopaque,
) callconv(.c) c_int;
extern "c" fn SSL_CTX_get_cert_store(ctx: ?*SSL_CTX) ?*X509_STORE;
extern "c" fn SSL_CTX_get0_certificate(ctx: ?*SSL_CTX) ?*X509;
extern "c" fn SSL_CTX_get0_param(ctx: ?*SSL_CTX) ?*X509_VERIFY_PARAM;
extern "c" fn SSL_load_client_CA_file(file: [*:0]const u8) ?*STACK;
extern "c" fn SSL_CTX_set_client_CA_list(ctx: ?*SSL_CTX, names: ?*STACK) void;

pub fn serverMethod() ?*const SSL_METHOD {
    return TLS_server_method();
}

pub fn clientMethod() ?*const SSL_METHOD {
    return TLS_client_method();
}

pub fn ctxNew(method: ?*const SSL_METHOD) ?*SSL_CTX {
    return SSL_CTX_new(method);
}

pub fn ctxFree(ctx: ?*SSL_CTX) void {
    SSL_CTX_free(ctx);
}

pub fn ctxGetOptions(ctx: ?*const SSL_CTX) u64 {
    return SSL_CTX_get_options(ctx);
}

/// The context's leaf certificate (for the server EKU check). Borrowed.
pub fn ctxGet0Certificate(ctx: ?*SSL_CTX) ?*X509 {
    return SSL_CTX_get0_certificate(ctx);
}

/// The context's X509_VERIFY_PARAM (for verification flags). Borrowed.
pub fn ctxGet0Param(ctx: ?*SSL_CTX) ?*X509_VERIFY_PARAM {
    return SSL_CTX_get0_param(ctx);
}

/// The context's certificate store (trust anchors and CRLs). Borrowed.
pub fn ctxGetCertStore(ctx: ?*SSL_CTX) ?*X509_STORE {
    return SSL_CTX_get_cert_store(ctx);
}

pub fn ctxSetMinProtoVersion(ctx: ?*SSL_CTX, version: c_int) bool {
    return SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, version, null) == 1;
}

pub fn ctxSetMaxProtoVersion(ctx: ?*SSL_CTX, version: c_int) bool {
    return SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MAX_PROTO_VERSION, version, null) == 1;
}

pub fn ctxSetCiphersuites(ctx: ?*SSL_CTX, str: [*:0]const u8) bool {
    return SSL_CTX_set_ciphersuites(ctx, str) == 1;
}

pub fn ctxSet1GroupsList(ctx: ?*SSL_CTX, str: [*:0]const u8) bool {
    // The C macro casts the group list to (char *); mirror that const drop.
    return SSL_CTX_ctrl(ctx, SSL_CTRL_SET_GROUPS_LIST, 0, @ptrCast(@constCast(str))) == 1;
}

/// Sets option bits and returns the new value; never fails.
pub fn ctxSetOptions(ctx: ?*SSL_CTX, op: u64) u64 {
    return SSL_CTX_set_options(ctx, op);
}

pub fn ctxSetNumTickets(ctx: ?*SSL_CTX, num: usize) bool {
    return SSL_CTX_set_num_tickets(ctx, num) == 1;
}

pub fn ctxCtrl(ctx: ?*SSL_CTX, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long {
    return SSL_CTX_ctrl(ctx, cmd, larg, parg);
}

pub fn ctxUseCertificateChainFile(ctx: ?*SSL_CTX, file: [*:0]const u8) bool {
    return SSL_CTX_use_certificate_chain_file(ctx, file) == 1;
}

pub fn ctxUsePrivateKeyFile(ctx: ?*SSL_CTX, file: [*:0]const u8, filetype: c_int) bool {
    return SSL_CTX_use_PrivateKey_file(ctx, file, filetype) == 1;
}

pub fn ctxCheckPrivateKey(ctx: ?*SSL_CTX) bool {
    return SSL_CTX_check_private_key(ctx) == 1;
}

pub fn ctxLoadVerifyLocations(ctx: ?*SSL_CTX, file: ?[*:0]const u8, dir: ?[*:0]const u8) bool {
    return SSL_CTX_load_verify_locations(ctx, file, dir) == 1;
}

pub fn ctxSetVerifyCallback(
    ctx: ?*SSL_CTX,
    mode: c_int,
    callback: ?*const VerifyCallback,
) void {
    SSL_CTX_set_verify(ctx, mode, callback);
}

fn refusePassphrase(
    buf: [*]u8,
    size: c_int,
    rwflag: c_int,
    userdata: ?*anyopaque,
) callconv(.c) c_int {
    _ = buf;
    _ = size;
    _ = rwflag;
    _ = userdata;
    return -1;
}

/// Refuse encrypted PEM private keys without prompting or reading stdin.
pub fn ctxRefusePassphrase(ctx: ?*SSL_CTX) void {
    SSL_CTX_set_default_passwd_cb(ctx, refusePassphrase);
}

/// The client CA name stack loaded from a PEM file (the CertificateRequest
/// name list). Caller passes it to ctxSetClientCaList; OpenSSL takes ownership.
pub fn loadClientCaFile(file: [*:0]const u8) ?*STACK {
    return SSL_load_client_CA_file(file);
}

pub fn ctxSetClientCaList(ctx: ?*SSL_CTX, names: ?*STACK) void {
    SSL_CTX_set_client_CA_list(ctx, names);
}

// ---------------------------------------------------------------------------
// X509_STORE (trust anchors and CRLs)
// ---------------------------------------------------------------------------

extern "c" fn X509_STORE_add_crl(xs: ?*X509_STORE, crl: ?*X509_CRL) c_int;
extern "c" fn X509_STORE_free(xs: ?*X509_STORE) void;
extern "c" fn X509_STORE_CTX_get_error(ctx: ?*const X509_STORE_CTX) c_int;
extern "c" fn X509_STORE_CTX_set_error(ctx: ?*X509_STORE_CTX, err: c_int) void;
extern "c" fn X509_STORE_CTX_get_error_depth(ctx: ?*const X509_STORE_CTX) c_int;
extern "c" fn X509_STORE_CTX_get0_chain(ctx: ?*const X509_STORE_CTX) ?*STACK;

pub fn storeAddCrl(store: ?*X509_STORE, crl: ?*X509_CRL) bool {
    return X509_STORE_add_crl(store, crl) == 1;
}

pub fn storeFree(store: ?*X509_STORE) void {
    X509_STORE_free(store);
}

pub fn storeCtxError(store_ctx: ?*X509_STORE_CTX) c_int {
    return X509_STORE_CTX_get_error(store_ctx);
}

pub fn storeCtxSetError(store_ctx: ?*X509_STORE_CTX, err: c_int) void {
    X509_STORE_CTX_set_error(store_ctx, err);
}

pub fn storeCtxErrorDepth(store_ctx: ?*X509_STORE_CTX) c_int {
    return X509_STORE_CTX_get_error_depth(store_ctx);
}

pub fn storeCtxChain(store_ctx: ?*X509_STORE_CTX) ?*STACK {
    return X509_STORE_CTX_get0_chain(store_ctx);
}

// ---------------------------------------------------------------------------
// X509_CRL (PEM)
// ---------------------------------------------------------------------------

extern "c" fn PEM_read_bio_X509_CRL(
    bio: ?*BIO,
    ret: ?*?*X509_CRL,
    cb: ?*const anyopaque,
    u: ?*anyopaque,
) ?*X509_CRL;
extern "c" fn X509_CRL_get0_lastUpdate(crl: ?*const X509_CRL) ?*const ASN1_TIME;
extern "c" fn X509_CRL_get0_nextUpdate(crl: ?*const X509_CRL) ?*const ASN1_TIME;
extern "c" fn X509_CRL_get_issuer(crl: ?*const X509_CRL) ?*X509_NAME;
extern "c" fn X509_CRL_free(crl: ?*X509_CRL) void;
extern "c" fn ASN1_TIME_cmp_time_t(s: ?*const ASN1_TIME, t: std.c.time_t) c_int;
extern "c" fn ASN1_TIME_to_tm(s: ?*const ASN1_TIME, tm: *Tm) c_int;

/// POSIX `struct tm` layout on the supported targets (FreeBSD, Linux, macOS
/// all place the UTC offset and zone name after the nine int fields).
pub const Tm = extern struct {
    tm_sec: c_int = 0,
    tm_min: c_int = 0,
    tm_hour: c_int = 0,
    tm_mday: c_int = 0,
    tm_mon: c_int = 0,
    tm_year: c_int = 0,
    tm_wday: c_int = 0,
    tm_yday: c_int = 0,
    tm_isdst: c_int = 0,
    tm_gmtoff: c_long = 0,
    tm_zone: ?[*:0]const u8 = null,
};

pub fn crlFree(crl: ?*X509_CRL) void {
    X509_CRL_free(crl);
}

pub fn crlReadBio(bio: ?*BIO) ?*X509_CRL {
    return PEM_read_bio_X509_CRL(bio, null, null, null);
}

/// The CRL's lastUpdate time, borrowed from the CRL, or null.
pub fn crlLastUpdate(crl: ?*const X509_CRL) ?*const ASN1_TIME {
    return X509_CRL_get0_lastUpdate(crl);
}

/// The CRL's nextUpdate time, borrowed from the CRL, or null when absent.
pub fn crlNextUpdate(crl: ?*const X509_CRL) ?*const ASN1_TIME {
    return X509_CRL_get0_nextUpdate(crl);
}

/// The CRL's issuer name, borrowed from the CRL, or null.
pub fn crlIssuer(crl: ?*const X509_CRL) ?*X509_NAME {
    return X509_CRL_get_issuer(crl);
}

/// Compare an ASN.1 time with a Unix time: -1 before, 0 equal, 1 after,
/// -2 on error.
pub fn asn1TimeCmpTimeT(time: ?*const ASN1_TIME, when: std.c.time_t) c_int {
    return ASN1_TIME_cmp_time_t(time, when);
}

/// Decode an ASN.1 time as UTC into `tm`.
pub fn asn1TimeToTm(time: ?*const ASN1_TIME, tm: *Tm) bool {
    return ASN1_TIME_to_tm(time, tm) == 1;
}

// ---------------------------------------------------------------------------
// BIO (file reading for PEM)
// ---------------------------------------------------------------------------

extern "c" fn BIO_new_file(filename: [*:0]const u8, mode: ?[*:0]const u8) ?*BIO;
extern "c" fn BIO_free(bio: ?*BIO) c_int;
extern "c" fn BIO_ctrl(bp: ?*BIO, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long;

pub fn bioNewFile(path: [*:0]const u8) ?*BIO {
    return BIO_new_file(path, "r");
}

pub fn bioFree(bio: ?*BIO) void {
    _ = BIO_free(bio);
}

/// True when the BIO has reached end of file.
pub fn bioEof(bio: ?*BIO) bool {
    return BIO_ctrl(bio, BIO_CTRL_EOF, 0, null) > 0;
}

/// kTLS offload state of a socket BIO: true when the kernel offloads that
/// direction. BIO_get_ktls_send/recv are BIO_ctrl with these commands.
pub fn bioKtlsSend(bio: ?*BIO) bool {
    return BIO_ctrl(bio, BIO_CTRL_GET_KTLS_SEND, 0, null) > 0;
}

pub fn bioKtlsRecv(bio: ?*BIO) bool {
    return BIO_ctrl(bio, BIO_CTRL_GET_KTLS_RECV, 0, null) > 0;
}

// ---------------------------------------------------------------------------
// SSL
// ---------------------------------------------------------------------------

extern "c" fn SSL_new(ctx: ?*SSL_CTX) ?*SSL;
extern "c" fn SSL_free(ssl: ?*SSL) void;
extern "c" fn SSL_set_fd(ssl: ?*SSL, fd: c_int) c_int;
extern "c" fn SSL_get_fd(ssl: ?*const SSL) c_int;
extern "c" fn SSL_do_handshake(ssl: ?*SSL) c_int;
extern "c" fn SSL_accept(ssl: ?*SSL) c_int;
extern "c" fn SSL_connect(ssl: ?*SSL) c_int;
extern "c" fn SSL_key_update(ssl: ?*SSL, update_type: c_int) c_int;
extern "c" fn SSL_get_verify_result(ssl: ?*const SSL) c_long;
extern "c" fn SSL_is_init_finished(ssl: ?*const SSL) c_int;
extern "c" fn SSL_read(ssl: ?*SSL, buf: [*]u8, num: c_int) c_int;
extern "c" fn SSL_write(ssl: ?*SSL, buf: [*]const u8, num: c_int) c_int;
extern "c" fn SSL_shutdown(ssl: ?*SSL) c_int;
extern "c" fn SSL_get_error(ssl: ?*const SSL, ret: c_int) c_int;
extern "c" fn SSL_ctrl(ssl: ?*SSL, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long;
extern "c" fn SSL_set_options(ssl: ?*SSL, op: u64) u64;
extern "c" fn SSL_get0_param(ssl: ?*SSL) ?*X509_VERIFY_PARAM;
extern "c" fn SSL_get_wbio(ssl: ?*const SSL) ?*BIO;
extern "c" fn SSL_get_rbio(ssl: ?*const SSL) ?*BIO;
extern "c" fn SSL_get1_peer_certificate(ssl: ?*const SSL) ?*X509;
extern "c" fn SSL_get_version(ssl: ?*const SSL) ?[*:0]const u8;
/// SSL_get_cipher_name is the macro SSL_CIPHER_get_name(SSL_get_current_cipher(s)).
extern "c" fn SSL_get_current_cipher(ssl: ?*const SSL) ?*const SSL_CIPHER;
extern "c" fn SSL_CIPHER_get_name(cipher: ?*const SSL_CIPHER) ?[*:0]const u8;

/// The OpenSSL message callback. `write_p` is 1 for outgoing and 0 for
/// incoming messages; `content_type` is a TLS record content type; `buf`
/// and `len` describe the message. `arg` is the value set with
/// SSL_set_msg_callback_arg.
pub const MsgCallback = fn (
    write_p: c_int,
    version: c_int,
    content_type: c_int,
    buf: ?*const anyopaque,
    len: usize,
    ssl: ?*SSL,
    arg: ?*anyopaque,
) callconv(.c) void;

extern "c" fn SSL_set_msg_callback(ssl: ?*SSL, cb: ?*const MsgCallback) void;
extern "c" fn SSL_CTX_set_msg_callback(ctx: ?*SSL_CTX, cb: ?*const MsgCallback) void;

pub fn sslNew(ctx: ?*SSL_CTX) ?*SSL {
    return SSL_new(ctx);
}

pub fn sslFree(ssl: ?*SSL) void {
    SSL_free(ssl);
}

pub fn sslSetFd(ssl: ?*SSL, fd: c_int) bool {
    return SSL_set_fd(ssl, fd) == 1;
}

pub fn sslDoHandshake(ssl: ?*SSL) c_int {
    return SSL_do_handshake(ssl);
}

/// Server-side handshake entry point. On a non-blocking fd it returns 1 on
/// completion or <= 0 with SSL_ERROR_WANT_READ / SSL_ERROR_WANT_WRITE.
pub fn sslAccept(ssl: ?*SSL) c_int {
    return SSL_accept(ssl);
}

/// Client-side handshake entry point (test clients only).
pub fn sslConnect(ssl: ?*SSL) c_int {
    return SSL_connect(ssl);
}

/// Ask the peer to update its traffic key. The server never calls this; a
/// test client uses SSL_KEY_UPDATE_REQUESTED to provoke a peer KeyUpdate.
pub fn sslKeyUpdate(ssl: ?*SSL, update_type: c_int) c_int {
    return SSL_key_update(ssl, update_type);
}

/// The certificate verification result; X509_V_OK when the chain is valid.
pub fn sslGetVerifyResult(ssl: ?*const SSL) c_long {
    return SSL_get_verify_result(ssl);
}

/// A new reference to the peer certificate, or null. Caller frees with
/// x509Free.
pub fn sslGet1PeerCertificate(ssl: ?*const SSL) ?*X509 {
    return SSL_get1_peer_certificate(ssl);
}

/// True once the handshake has completed.
pub fn sslIsInitFinished(ssl: ?*const SSL) bool {
    return SSL_is_init_finished(ssl) == 1;
}

pub fn sslRead(ssl: ?*SSL, buf: []u8) c_int {
    if (buf.len == 0) return 0;
    return SSL_read(ssl, buf.ptr, @intCast(buf.len));
}

pub fn sslWrite(ssl: ?*SSL, buf: []const u8) c_int {
    if (buf.len == 0) return 0;
    return SSL_write(ssl, buf.ptr, @intCast(buf.len));
}

pub fn sslShutdown(ssl: ?*SSL) c_int {
    return SSL_shutdown(ssl);
}

pub fn sslGetError(ssl: ?*const SSL, ret: c_int) c_int {
    return SSL_get_error(ssl, ret);
}

/// SSL_set_mode: SSL_ctrl with SSL_CTRL_MODE. It returns the new mode bits,
/// not a success flag, so this confirms every requested bit is set. Only
/// ENABLE_PARTIAL_WRITE is ever set here; ACCEPT_MOVING_WRITE_BUFFER is never
/// used so the output chunk pointer and length stay fixed across retries.
pub fn sslSetMode(ssl: ?*SSL, mode: c_long) bool {
    const result = SSL_ctrl(ssl, SSL_CTRL_MODE, mode, null);
    return (result & mode) == mode;
}

pub fn sslGetWbio(ssl: ?*const SSL) ?*BIO {
    return SSL_get_wbio(ssl);
}

pub fn sslGetRbio(ssl: ?*const SSL) ?*BIO {
    return SSL_get_rbio(ssl);
}

pub fn sslGet0Param(ssl: ?*SSL) ?*X509_VERIFY_PARAM {
    return SSL_get0_param(ssl);
}

pub fn sslSetMsgCallback(ssl: ?*SSL, cb: ?*const MsgCallback) void {
    SSL_set_msg_callback(ssl, cb);
}

pub fn ctxSetMsgCallback(ctx: ?*SSL_CTX, cb: ?*const MsgCallback) void {
    SSL_CTX_set_msg_callback(ctx, cb);
}

/// Attach `arg` to the message callback (SSL_ctrl SSL_CTRL_SET_MSG_CALLBACK_ARG).
pub fn sslSetMsgCallbackArg(ssl: ?*SSL, arg: ?*anyopaque) bool {
    return SSL_ctrl(ssl, SSL_CTRL_SET_MSG_CALLBACK_ARG, 0, arg) == 1;
}

/// The negotiated protocol name (for example "TLSv1.3"), or null.
pub fn sslVersion(ssl: ?*const SSL) []const u8 {
    const v = SSL_get_version(ssl) orelse return "(unknown)";
    return std.mem.sliceTo(v, 0);
}

/// The negotiated cipher name, or null.
pub fn sslCipherName(ssl: ?*const SSL) []const u8 {
    const cipher = SSL_get_current_cipher(ssl) orelse return "(unknown)";
    const c = SSL_CIPHER_get_name(cipher) orelse return "(unknown)";
    return std.mem.sliceTo(c, 0);
}

// ---------------------------------------------------------------------------
// X509 (peer certificate inspection)
// ---------------------------------------------------------------------------

extern "c" fn X509_free(x: ?*X509) void;
extern "c" fn X509_get_ext_by_NID(x: ?*const X509, nid: c_int, lastpos: c_int) c_int;
extern "c" fn X509_get_ext_d2i(
    x: ?*const X509,
    nid: c_int,
    crit: ?*c_int,
    idx: ?*c_int,
) ?*anyopaque;
extern "c" fn X509_check_purpose(x: ?*X509, id: c_int, ca: c_int) c_int;
extern "c" fn OPENSSL_sk_num(sk: ?*const STACK) c_int;
extern "c" fn OPENSSL_sk_value(sk: ?*const STACK, idx: c_int) ?*anyopaque;
extern "c" fn X509_VERIFY_PARAM_set_flags(param: ?*X509_VERIFY_PARAM, flags: c_ulong) c_int;
extern "c" fn X509_VERIFY_PARAM_set1_host(
    param: ?*X509_VERIFY_PARAM,
    name: ?[*]const u8,
    namelen: usize,
) c_int;
extern "c" fn X509_VERIFY_PARAM_set1_ip_asc(
    param: ?*X509_VERIFY_PARAM,
    ipasc: [*:0]const u8,
) c_int;
extern "c" fn ASN1_STRING_length(x: ?*const ASN1_STRING) c_int;
extern "c" fn ASN1_STRING_get0_data(x: ?*const ASN1_STRING) ?[*]const u8;
extern "c" fn X509_get_subject_name(x: ?*const X509) ?*X509_NAME;
extern "c" fn X509_NAME_oneline(name: ?*const X509_NAME, buf: ?[*]u8, size: c_int) ?[*:0]u8;
extern "c" fn GENERAL_NAMES_free(names: ?*STACK) void;

pub fn x509Free(x: ?*X509) void {
    X509_free(x);
}

/// Render a name into `buf` as a NUL-terminated one-line string. Returns
/// null when the name cannot be rendered or does not fit in `buf`.
pub fn x509NameOneline(name: ?*const X509_NAME, buf: []u8) ?[]const u8 {
    if (buf.len == 0) return null;
    const rendered = X509_NAME_oneline(name, buf.ptr, @intCast(buf.len)) orelse return null;
    _ = rendered;
    const end = std.mem.indexOfScalar(u8, buf, 0) orelse return null;
    return buf[0..end];
}

/// Index of the extension with `nid`, or -1 when absent.
pub fn x509GetExtByNid(x: ?*const X509, nid: c_int) c_int {
    return X509_get_ext_by_NID(x, nid, -1);
}

/// Decode the extension with `nid` into its ASN.1 structure, or null.
pub fn x509GetExtD2i(x: ?*const X509, nid: c_int) ?*anyopaque {
    return X509_get_ext_d2i(x, nid, null, null);
}

/// True when the certificate is valid for `purpose`. A missing Extended Key
/// Usage extension is accepted, so callers that require the extension also
/// check X509_get_ext_by_Nid first.
pub fn x509CheckPurpose(x: ?*X509, purpose: c_int) bool {
    return X509_check_purpose(x, purpose, 0) == 1;
}

pub fn skNum(sk: ?*const STACK) usize {
    const n = OPENSSL_sk_num(sk);
    if (n <= 0) return 0;
    return @intCast(n);
}

pub fn skValue(sk: ?*const STACK, idx: usize) ?*anyopaque {
    return OPENSSL_sk_value(sk, @intCast(idx));
}

pub fn verifyParamSetFlags(param: ?*X509_VERIFY_PARAM, flags: c_ulong) bool {
    return X509_VERIFY_PARAM_set_flags(param, flags) == 1;
}

/// Check the peer certificate name against a DNS hostname.
pub fn verifyParamSet1Host(param: ?*X509_VERIFY_PARAM, host: []const u8) bool {
    return X509_VERIFY_PARAM_set1_host(param, host.ptr, host.len) == 1;
}

/// Check the peer certificate IP SAN against an IP literal string.
pub fn verifyParamSet1IpAsc(param: ?*X509_VERIFY_PARAM, ip: [*:0]const u8) bool {
    return X509_VERIFY_PARAM_set1_ip_asc(param, ip) == 1;
}

/// The bytes of an ASN.1 string (URI, DNS name), or empty when null.
pub fn asn1StringData(s: ?*const ASN1_STRING) []const u8 {
    const p = ASN1_STRING_get0_data(s) orelse return &.{};
    const n = ASN1_STRING_length(s);
    if (n <= 0) return &.{};
    return p[0..@intCast(n)];
}

/// A stack of GENERAL_NAME (the decoded subjectAltName extension).
pub const GeneralName = extern struct {
    type: c_int,
    /// Union of name pointers; the URI member is an ASN1_IA5STRING*. All
    /// members are pointers, so the union is one word.
    d: extern union {
        uniformResourceIdentifier: ?*ASN1_STRING,
        iPAddress: ?*ASN1_STRING,
        dNSName: ?*ASN1_STRING,
    },
};

/// The subjectAltName of `x` decoded to a stack of GENERAL_NAME, or null.
/// The caller must free it with `generalNamesFree`; `STACK` is the
/// GENERAL_NAMES alias.
pub fn x509GetSan(x: ?*const X509) ?*STACK {
    return @ptrCast(X509_get_ext_d2i(x, NID_subject_alt_name, null, null));
}

pub fn generalNamesFree(names: ?*STACK) void {
    GENERAL_NAMES_free(names);
}

test "constants match the pinned headers" {
    // Values are taken from /usr/include/openssl (OpenSSL 3.5.6); a mismatch
    // here would silently talk to the wrong ABI.
    try std.testing.expectEqual(@as(c_int, 0x0304), TLS1_3_VERSION);
    try std.testing.expectEqual(@as(u64, 8), SSL_OP_ENABLE_KTLS);
    try std.testing.expectEqual(@as(u64, 1 << 14), SSL_OP_NO_TICKET);
    try std.testing.expectEqual(@as(c_int, 73), BIO_CTRL_GET_KTLS_SEND);
    try std.testing.expectEqual(@as(c_int, 76), BIO_CTRL_GET_KTLS_RECV);
    try std.testing.expectEqual(@as(c_int, 2), BIO_CTRL_EOF);
    try std.testing.expectEqual(@as(c_int, 108), PEM_R_NO_START_LINE);
    try std.testing.expectEqual(@as(c_int, 108), errorReasonCode((9 << 23) | 108));
    try std.testing.expectEqual(@as(c_int, 1116), SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED);
    try std.testing.expectEqual(@as(c_int, 1048), SSL_R_TLSV1_ALERT_UNKNOWN_CA);
    try std.testing.expectEqual(@as(c_int, 3), X509_V_ERR_UNABLE_TO_GET_CRL);
    try std.testing.expectEqual(@as(c_int, 12), X509_V_ERR_CRL_HAS_EXPIRED);
    try std.testing.expectEqual(@as(c_int, 23), X509_V_ERR_CERT_REVOKED);
    try std.testing.expectEqual(@as(c_int, 33), SSL_CTRL_MODE);
    try std.testing.expectEqual(@as(c_int, 44), SSL_CTRL_SET_SESS_CACHE_MODE);
    try std.testing.expectEqual(@as(c_int, 85), NID_subject_alt_name);
    try std.testing.expectEqual(@as(c_int, 126), NID_ext_key_usage);
    try std.testing.expectEqual(@as(c_int, 6), GEN_URI);
}

extern "c" fn EVP_MD_CTX_new() ?*anyopaque;
extern "c" fn EVP_MD_CTX_free(ctx: ?*anyopaque) void;
extern "c" fn EVP_sha256() ?*const anyopaque;
extern "c" fn EVP_DigestInit_ex(
    ctx: ?*anyopaque,
    md: ?*const anyopaque,
    engine: ?*anyopaque,
) c_int;
extern "c" fn EVP_DigestUpdate(ctx: ?*anyopaque, data: ?*const anyopaque, len: usize) c_int;
extern "c" fn EVP_DigestFinal_ex(ctx: ?*anyopaque, md: *[32]u8, len: *c_uint) c_int;

/// Incremental SHA-256 using the linked OpenSSL EVP implementation.
pub const Sha256 = struct {
    ctx: ?*anyopaque = null,

    pub const Error = error{ OutOfMemory, HashInitFailed, HashUpdateFailed, HashFinalFailed };

    pub fn init() Error!Sha256 {
        const ctx = EVP_MD_CTX_new() orelse return error.OutOfMemory;
        if (EVP_DigestInit_ex(ctx, EVP_sha256(), null) != 1) {
            EVP_MD_CTX_free(ctx);
            return error.HashInitFailed;
        }
        return .{ .ctx = ctx };
    }

    pub fn update(self: *Sha256, data: []const u8) Error!void {
        if (EVP_DigestUpdate(self.ctx, data.ptr, data.len) != 1) return error.HashUpdateFailed;
    }

    pub fn final(self: *Sha256, out: *[32]u8) Error!void {
        var len: c_uint = 0;
        if (EVP_DigestFinal_ex(self.ctx, out, &len) != 1 or len != 32) {
            return error.HashFinalFailed;
        }
    }

    pub fn deinit(self: *Sha256) void {
        if (self.ctx) |ctx| EVP_MD_CTX_free(ctx);
        self.ctx = null;
    }
};

test "linked OpenSSL is the 3.5 series" {
    // The build pins /usr OpenSSL 3.5; a different linked library fails here.
    try std.testing.expectEqual(@as(c_ulong, 0x305), OpenSSL_version_num() >> 20);
}
