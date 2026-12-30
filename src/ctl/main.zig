//! # idctl: Identity Database Control Tool
//!
//! CLI management tool for identityd. Commands: adduser, deluser, getuser,
//! sethandle, addgroup, delgroup, getgroup, addedge, deledge, hasedge,
//! getedge, haspath, reachable, passwd, verify, totp, rmcred, keygen, backup,
//! restore and audit.

const std = @import("std");
const builtin = @import("builtin");
const client_mod = @import("client");
const config_mod = @import("config");
const credential_crypto = @import("credential_crypto");
const credential_key = @import("credential_key");
const crypto = @import("crypto");
const protocol = @import("protocol");
const stack_guard = @import("stack_guard");
const backup_manifest = @import("backup_manifest");
const backup_validate = @import("backup_validate");
const restore_mod = @import("restore");
const audit_store = @import("audit_store");

const Client = client_mod.Client;
const DEFAULT_SOCKET_PATH = "/var/run/identityd/identityd.sock";
const ARGS_MAX = 16;
const MAX_CONFIG_BYTES = 1024 * 1024;
const TOTP_SECRET_BASE32_LEN = crypto.base32Len(protocol.TOTP_SECRET_LEN);
comptime {
    std.debug.assert(TOTP_SECRET_BASE32_LEN == 32);
}

pub const Diagnostic = struct {
    /// Static text; `arg` is the offending argument or empty.
    message: []const u8 = "",
    arg: []const u8 = "",
};
pub const UserKey = union(enum) {
    id: []const u8,
    handle: []const u8,
    email: []const u8,
};
pub const GroupKey = union(enum) { id: []const u8, name: []const u8 };
pub const Edge = struct { from: []const u8, edge_type: []const u8, to: []const u8 };
pub const Command = union(enum) {
    help,
    adduser: struct { handle: []const u8, display_name: []const u8, email: ?[]const u8 },
    deluser: []const u8,
    getuser: UserKey,
    sethandle: struct { id: []const u8, handle: ?[]const u8 },
    addgroup: struct { name: []const u8, description: ?[]const u8, group_type: u8 },
    delgroup: []const u8,
    getgroup: GroupKey,
    addedge: struct { edge: Edge, data: []const u8 },
    deledge: Edge,
    hasedge: Edge,
    getedge: Edge,
    haspath: struct {
        start: []const u8,
        target: []const u8,
        edge_type: []const u8,
        max_depth: u8,
    },
    reachable: struct { start: []const u8, edge_type: []const u8, max_depth: u8 },
    passwd: []const u8,
    verify: []const u8,
    totp: struct { id: []const u8, code: ?[]const u8 },
    rmcred: struct { id: []const u8, kind: protocol.CredentialKind },
    keygen: struct { out: []const u8 },
    backup,
    restore: RestoreOptions,
    audit: AuditOptions,
};

pub const AuditMode = enum { status, all, by_id, by_client, time_range, expunge };

pub const AuditOptions = struct {
    mode: AuditMode = .status,
    value: []const u8 = "",
    start_sec: u64 = 0,
    end_sec: u64 = 0,
    limit: u16 = protocol.AUDIT_PAGE_RECORDS_MAX,
    max_pages: u32 = AUDIT_MAX_PAGES_DEFAULT,
};

/// Default client safety bound on export pages per command; `--max-pages`
/// overrides it. Hitting it while the server still has `more = true` is an
/// incomplete export and exits non-zero.
pub const AUDIT_MAX_PAGES_DEFAULT: u32 = 10_000_000;
pub const RestoreOptions = struct {
    check: bool,
    replace: bool = false,
    config_path: []const u8,
    backup_path: []const u8,
};
pub const Invocation = struct {
    socket_path: []const u8,
    tls: ?client_mod.TlsOptions = null,
    command: Command,
};

const Name = enum {
    adduser,
    deluser,
    getuser,
    sethandle,
    addgroup,
    delgroup,
    getgroup,
    addedge,
    deledge,
    hasedge,
    getedge,
    haspath,
    reachable,
    passwd,
    verify,
    totp,
    rmcred,
    keygen,
    backup,
    restore,
    audit,
};

const Scan = struct {
    pos: [4][]const u8 = undefined,
    pos_len: usize = 0,
    opts: [2]?[]const u8 = .{ null, null },
};

const Ctx = struct {
    allocator: std.mem.Allocator,
    client: *Client,
    out: *std.Io.Writer,
};

fn fail(diag: *Diagnostic, message: []const u8, arg: []const u8) error{Usage} {
    diag.* = .{ .message = message, .arg = arg };
    return error.Usage;
}

fn scan(
    args: []const []const u8,
    allowed: []const []const u8,
    diag: *Diagnostic,
) error{Usage}!Scan {
    var out: Scan = .{};
    std.debug.assert(allowed.len <= out.opts.len);
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (arg.len > 2 and arg[0] == '-' and arg[1] == '-') {
            var index: ?usize = null;
            for (allowed, 0..) |name, n| {
                if (std.mem.eql(u8, arg, name)) {
                    index = n;
                    break;
                }
            }
            const n = index orelse return fail(diag, "unknown option", arg);
            if (out.opts[n] != null) return fail(diag, "repeated option", arg);
            i += 1;
            if (i >= args.len) return fail(diag, "missing option value", arg);
            out.opts[n] = args[i];
        } else {
            if (out.pos_len == out.pos.len)
                return fail(diag, "wrong number of arguments", arg);
            out.pos[out.pos_len] = arg;
            out.pos_len += 1;
        }
    }
    return out;
}

fn arity(s: Scan, n: usize, diag: *Diagnostic) error{Usage}!void {
    if (s.pos_len != n) return fail(diag, "wrong number of arguments", "");
}

fn opt(s: Scan, n: usize) ?[]const u8 {
    return if (n < s.opts.len) s.opts[n] else null;
}

fn parseDepth(text: ?[]const u8, diag: *Diagnostic) error{Usage}!u8 {
    const raw = text orelse return 8;
    const n = std.fmt.parseInt(u8, raw, 10) catch
        return fail(diag, "bad --depth", raw);
    if (n == 0) return fail(diag, "bad --depth", raw);
    return n;
}

fn parseType(text: ?[]const u8, diag: *Diagnostic) error{Usage}!u8 {
    const raw = text orelse return 0;
    if (std.mem.eql(u8, raw, "group")) return 0;
    if (std.mem.eql(u8, raw, "role")) return 1;
    if (std.mem.eql(u8, raw, "ou")) return 2;
    return fail(diag, "bad --type", raw);
}

fn edgeOf(s: Scan) Edge {
    return .{ .from = s.pos[0], .edge_type = s.pos[1], .to = s.pos[2] };
}

fn parseAdduser(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    const s = try scan(a, &.{"--email"}, diag);
    try arity(s, 2, diag);
    return .{ .adduser = .{
        .handle = s.pos[0],
        .display_name = s.pos[1],
        .email = opt(s, 0),
    } };
}

fn parseDeluser(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    const s = try scan(a, &.{}, diag);
    try arity(s, 1, diag);
    return .{ .deluser = s.pos[0] };
}

fn parseGetuser(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    const s = try scan(a, &.{ "--handle", "--email" }, diag);
    if (s.pos_len == 1 and opt(s, 0) == null and opt(s, 1) == null)
        return .{ .getuser = .{ .id = s.pos[0] } };
    if (s.pos_len == 0 and opt(s, 0) != null and opt(s, 1) == null)
        return .{ .getuser = .{ .handle = opt(s, 0).? } };
    if (s.pos_len == 0 and opt(s, 0) == null and opt(s, 1) != null)
        return .{ .getuser = .{ .email = opt(s, 1).? } };
    return fail(diag, "wrong number of arguments", "");
}

fn parseSethandle(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    if (a.len == 2 and std.mem.eql(u8, a[1], "--clear"))
        return .{ .sethandle = .{ .id = a[0], .handle = null } };
    const s = try scan(a, &.{}, diag);
    try arity(s, 2, diag);
    return .{ .sethandle = .{ .id = s.pos[0], .handle = s.pos[1] } };
}

fn parseAddgroup(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    const s = try scan(a, &.{ "--description", "--type" }, diag);
    try arity(s, 1, diag);
    return .{ .addgroup = .{
        .name = s.pos[0],
        .description = opt(s, 0),
        .group_type = try parseType(opt(s, 1), diag),
    } };
}

fn parseDelgroup(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    const s = try scan(a, &.{}, diag);
    try arity(s, 1, diag);
    return .{ .delgroup = s.pos[0] };
}

fn parseGetgroup(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    const s = try scan(a, &.{"--name"}, diag);
    if (s.pos_len == 1 and opt(s, 0) == null)
        return .{ .getgroup = .{ .id = s.pos[0] } };
    if (s.pos_len == 0 and opt(s, 0) != null)
        return .{ .getgroup = .{ .name = opt(s, 0).? } };
    return fail(diag, "wrong number of arguments", "");
}

fn parseAddedge(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    const s = try scan(a, &.{"--data"}, diag);
    try arity(s, 3, diag);
    return .{ .addedge = .{ .edge = edgeOf(s), .data = opt(s, 0) orelse "" } };
}

fn parseEdge(a: []const []const u8, diag: *Diagnostic) error{Usage}!Edge {
    const s = try scan(a, &.{}, diag);
    try arity(s, 3, diag);
    return edgeOf(s);
}

fn parseDeledge(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    return .{ .deledge = try parseEdge(a, diag) };
}

fn parseHasedge(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    return .{ .hasedge = try parseEdge(a, diag) };
}

fn parseGetedge(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    return .{ .getedge = try parseEdge(a, diag) };
}

fn parseHaspath(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    const s = try scan(a, &.{"--depth"}, diag);
    try arity(s, 3, diag);
    return .{ .haspath = .{
        .start = s.pos[0],
        .target = s.pos[1],
        .edge_type = s.pos[2],
        .max_depth = try parseDepth(opt(s, 0), diag),
    } };
}

fn parseReachable(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    const s = try scan(a, &.{"--depth"}, diag);
    try arity(s, 2, diag);
    return .{ .reachable = .{
        .start = s.pos[0],
        .edge_type = s.pos[1],
        .max_depth = try parseDepth(opt(s, 0), diag),
    } };
}

fn parsePasswd(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    const s = try scan(a, &.{}, diag);
    try arity(s, 1, diag);
    return .{ .passwd = s.pos[0] };
}

fn parseVerify(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    const s = try scan(a, &.{}, diag);
    try arity(s, 1, diag);
    return .{ .verify = s.pos[0] };
}

fn parseTotp(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    const s = try scan(a, &.{"--verify"}, diag);
    try arity(s, 1, diag);
    return .{ .totp = .{ .id = s.pos[0], .code = opt(s, 0) } };
}

fn parseCredentialKind(text: []const u8, diag: *Diagnostic) error{Usage}!protocol.CredentialKind {
    if (std.mem.eql(u8, text, "all")) return .all;
    if (std.mem.eql(u8, text, "password")) return .password;
    if (std.mem.eql(u8, text, "totp")) return .totp;
    if (std.mem.eql(u8, text, "webauthn")) return .webauthn;
    return fail(diag, "unknown credential kind", text);
}

fn parseRmcred(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    const s = try scan(a, &.{}, diag);
    try arity(s, 2, diag);
    return .{ .rmcred = .{
        .id = s.pos[0],
        .kind = try parseCredentialKind(s.pos[1], diag),
    } };
}

fn parseKeygen(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    const s = try scan(a, &.{"--out"}, diag);
    try arity(s, 0, diag);
    const out = opt(s, 0) orelse return fail(diag, "missing option", "--out");
    return .{ .keygen = .{ .out = out } };
}

fn parseBackup(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    const s = try scan(a, &.{}, diag);
    try arity(s, 0, diag);
    return .backup;
}

fn parseRestore(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    var config_path: ?[]const u8 = null;
    var backup_path: ?[]const u8 = null;
    var check = false;
    var replace = false;
    var i: usize = 0;
    while (i < a.len) {
        const arg = a[i];
        if (std.mem.eql(u8, arg, "--check")) {
            check = true;
            i += 1;
        } else if (std.mem.eql(u8, arg, "--replace")) {
            replace = true;
            i += 1;
        } else if (std.mem.eql(u8, arg, "--config") or std.mem.eql(u8, arg, "--backup")) {
            if (i + 1 >= a.len) return fail(diag, "missing option value", arg);
            if (std.mem.eql(u8, arg, "--config")) {
                if (config_path != null) return fail(diag, "repeated option", arg);
                config_path = a[i + 1];
            } else {
                if (backup_path != null) return fail(diag, "repeated option", arg);
                backup_path = a[i + 1];
            }
            i += 2;
        } else if (arg.len > 2 and arg[0] == '-' and arg[1] == '-') {
            return fail(diag, "unknown option", arg);
        } else {
            return fail(diag, "wrong number of arguments", arg);
        }
    }
    if (check and replace) return fail(diag, "--replace cannot be combined with --check", "--replace");
    const config_path_value = config_path orelse return fail(diag, "missing option", "--config");
    const backup_path_value = backup_path orelse return fail(diag, "missing option", "--backup");
    return .{ .restore = .{
        .check = check,
        .replace = replace,
        .config_path = config_path_value,
        .backup_path = backup_path_value,
    } };
}

fn parseAudit(a: []const []const u8, diag: *Diagnostic) error{Usage}!Command {
    if (a.len > 0 and std.mem.eql(u8, a[0], "expunge")) {
        if (a.len != 2) return fail(diag, "usage: audit expunge <id>", "");
        if (a[1].len == 0 or a[1].len > 200) {
            return fail(diag, "bad expunge id", a[1]);
        }
        return .{ .audit = .{ .mode = .expunge, .value = a[1] } };
    }
    const PosWord = enum { status, list, export_ };
    var pos: ?PosWord = null;
    var i: usize = 0;
    if (a.len > 0 and !(a[0].len > 2 and a[0][0] == '-' and a[0][1] == '-')) {
        if (std.mem.eql(u8, a[0], "status")) {
            pos = .status;
        } else if (std.mem.eql(u8, a[0], "list")) {
            pos = .list;
        } else if (std.mem.eql(u8, a[0], "export")) {
            pos = .export_;
        } else {
            return fail(diag, "unknown audit argument", a[0]);
        }
        i = 1;
    }

    var seen: u8 = 0;
    var id_text: ?[]const u8 = null;
    var client_text: ?[]const u8 = null;
    var start_sec: ?u64 = null;
    var end_sec: ?u64 = null;
    var limit: u16 = protocol.AUDIT_PAGE_RECORDS_MAX;
    var max_pages: u32 = AUDIT_MAX_PAGES_DEFAULT;

    while (i < a.len) : (i += 2) {
        const arg = a[i];
        if (!(arg.len > 2 and arg[0] == '-' and arg[1] == '-')) {
            return fail(diag, "wrong number of arguments", arg);
        }
        const bit: u8 = if (std.mem.eql(u8, arg, "--id"))
            1
        else if (std.mem.eql(u8, arg, "--client"))
            2
        else if (std.mem.eql(u8, arg, "--start"))
            4
        else if (std.mem.eql(u8, arg, "--end"))
            8
        else if (std.mem.eql(u8, arg, "--limit"))
            16
        else if (std.mem.eql(u8, arg, "--max-pages"))
            32
        else
            return fail(diag, "unknown option", arg);
        if (seen & bit != 0) return fail(diag, "repeated option", arg);
        seen |= bit;
        if (i + 1 >= a.len) return fail(diag, "missing option value", arg);
        const val = a[i + 1];
        if (bit == 1) {
            id_text = val;
        } else if (bit == 2) {
            client_text = val;
        } else if (bit == 4) {
            start_sec = std.fmt.parseInt(u64, val, 10) catch
                return fail(diag, "bad --start", val);
        } else if (bit == 8) {
            end_sec = std.fmt.parseInt(u64, val, 10) catch
                return fail(diag, "bad --end", val);
        } else if (bit == 16) {
            const n = std.fmt.parseInt(u16, val, 10) catch
                return fail(diag, "bad --limit", val);
            if (n == 0 or n > protocol.AUDIT_PAGE_RECORDS_MAX) {
                return fail(diag, "bad --limit", val);
            }
            limit = n;
        } else {
            const n = std.fmt.parseInt(u32, val, 10) catch
                return fail(diag, "bad --max-pages", val);
            if (n == 0) return fail(diag, "bad --max-pages", val);
            max_pages = n;
        }
    }

    if (pos == .status) {
        if (seen != 0) return fail(diag, "status takes no options", "");
        return .{ .audit = .{ .mode = .status, .max_pages = max_pages } };
    }

    if (id_text) |id| {
        if (pos != null or client_text != null or start_sec != null or end_sec != null) {
            return fail(diag, "incompatible audit options", "--id");
        }
        return .{ .audit = .{
            .mode = .by_id,
            .value = id,
            .limit = limit,
            .max_pages = max_pages,
        } };
    }

    if (client_text) |client| {
        if (pos != null) return fail(diag, "incompatible audit options", "--client");
        if (!config_mod.validClientName(client)) {
            return fail(diag, "bad --client", client);
        }
        if (start_sec != null or end_sec != null) {
            const s = start_sec orelse return fail(diag, "--start requires --end", "");
            const e = end_sec orelse return fail(diag, "--end requires --start", "");
            if (s > e) return fail(diag, "bad time range", "");
            if (s == 0 and e == 0) return fail(diag, "client time range cannot be 0 0", "");
            return .{ .audit = .{
                .mode = .by_client,
                .value = client,
                .start_sec = s,
                .end_sec = e,
                .limit = limit,
                .max_pages = max_pages,
            } };
        }
        return .{ .audit = .{
            .mode = .by_client,
            .value = client,
            .limit = limit,
            .max_pages = max_pages,
        } };
    }

    if (start_sec != null or end_sec != null) {
        const s = start_sec orelse return fail(diag, "--start requires --end", "");
        const e = end_sec orelse return fail(diag, "--end requires --start", "");
        if (s > e) return fail(diag, "bad time range", "");
        return .{ .audit = .{
            .mode = .time_range,
            .start_sec = s,
            .end_sec = e,
            .limit = limit,
            .max_pages = max_pages,
        } };
    }

    const mode: AuditMode = if (pos == .list or pos == .export_) .all else .status;
    return .{ .audit = .{
        .mode = mode,
        .limit = limit,
        .max_pages = max_pages,
    } };
}

pub fn parseArgs(args: []const []const u8, diag: *Diagnostic) error{Usage}!Invocation {
    var rest: [ARGS_MAX][]const u8 = undefined;
    var len: usize = 0;
    var socket_path: []const u8 = DEFAULT_SOCKET_PATH;
    var socket_seen = false;
    var tls_option_seen = false;
    var tls_target: ?client_mod.TlsTarget = null;
    var tls_cert: ?[]const u8 = null;
    var tls_key: ?[]const u8 = null;
    var tls_ca: ?[]const u8 = null;
    var tls_server_uri: ?[]const u8 = null;
    var tls_crl: ?[]const u8 = null;
    var connect_timeout_ms: u32 = client_mod.TlsOptions.connect_timeout_default_ms;
    var handshake_timeout_ms: u32 = client_mod.TlsOptions.handshake_timeout_default_ms;
    var reply_timeout_ms: u32 = client_mod.TlsOptions.reply_timeout_default_ms;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h"))
            return .{ .socket_path = socket_path, .command = .help };
        if (std.mem.eql(u8, arg, "--socket")) {
            i += 1;
            if (i >= args.len) return fail(diag, "missing option value", "--socket");
            socket_path = args[i];
            socket_seen = true;
        } else if (std.mem.eql(u8, arg, "--tls")) {
            if (tls_target != null) return fail(diag, "repeated option", arg);
            i += 1;
            if (i >= args.len) return fail(diag, "missing option value", arg);
            tls_target = client_mod.parseTlsTarget(args[i]) orelse
                return fail(diag, "bad --tls", args[i]);
            tls_option_seen = true;
        } else if (std.mem.eql(u8, arg, "--tls-cert") or
            std.mem.eql(u8, arg, "--tls-key") or
            std.mem.eql(u8, arg, "--tls-ca") or
            std.mem.eql(u8, arg, "--tls-server-uri") or
            std.mem.eql(u8, arg, "--tls-crl"))
        {
            const slot = if (std.mem.eql(u8, arg, "--tls-cert"))
                &tls_cert
            else if (std.mem.eql(u8, arg, "--tls-key"))
                &tls_key
            else if (std.mem.eql(u8, arg, "--tls-ca"))
                &tls_ca
            else if (std.mem.eql(u8, arg, "--tls-server-uri"))
                &tls_server_uri
            else
                &tls_crl;
            if (slot.* != null) return fail(diag, "repeated option", arg);
            i += 1;
            if (i >= args.len) return fail(diag, "missing option value", arg);
            slot.* = args[i];
            tls_option_seen = true;
        } else if (std.mem.eql(u8, arg, "--connect-timeout-ms") or
            std.mem.eql(u8, arg, "--handshake-timeout-ms") or
            std.mem.eql(u8, arg, "--reply-timeout-ms"))
        {
            const slot = if (std.mem.eql(u8, arg, "--connect-timeout-ms"))
                &connect_timeout_ms
            else if (std.mem.eql(u8, arg, "--handshake-timeout-ms"))
                &handshake_timeout_ms
            else
                &reply_timeout_ms;
            i += 1;
            if (i >= args.len) return fail(diag, "missing option value", arg);
            const value = std.fmt.parseInt(u32, args[i], 10) catch
                return fail(diag, "bad timeout", args[i]);
            if (value == 0) return fail(diag, "bad timeout", args[i]);
            slot.* = value;
            tls_option_seen = true;
        } else {
            if (len == ARGS_MAX) return fail(diag, "too many arguments", arg);
            rest[len] = arg;
            len += 1;
        }
    }
    if (len == 0) return fail(diag, "missing command", "");
    if (socket_seen and tls_option_seen) {
        return fail(diag, "--socket cannot be combined with TLS options", "--socket");
    }
    const names = std.StaticStringMap(Name).initComptime(.{
        .{ "adduser", .adduser },     .{ "deluser", .deluser },
        .{ "getuser", .getuser },     .{ "sethandle", .sethandle },
        .{ "addgroup", .addgroup },   .{ "delgroup", .delgroup },
        .{ "getgroup", .getgroup },   .{ "addedge", .addedge },
        .{ "deledge", .deledge },     .{ "hasedge", .hasedge },
        .{ "getedge", .getedge },     .{ "haspath", .haspath },
        .{ "reachable", .reachable }, .{ "passwd", .passwd },
        .{ "verify", .verify },       .{ "totp", .totp },
        .{ "rmcred", .rmcred },       .{ "keygen", .keygen },
        .{ "backup", .backup },       .{ "restore", .restore },
        .{ "audit", .audit },
    });
    const tag = names.get(rest[0]) orelse return fail(diag, "unknown command", rest[0]);
    const a = rest[1..len];
    const command = switch (tag) {
        .adduser => try parseAdduser(a, diag),
        .deluser => try parseDeluser(a, diag),
        .getuser => try parseGetuser(a, diag),
        .sethandle => try parseSethandle(a, diag),
        .addgroup => try parseAddgroup(a, diag),
        .delgroup => try parseDelgroup(a, diag),
        .getgroup => try parseGetgroup(a, diag),
        .addedge => try parseAddedge(a, diag),
        .deledge => try parseDeledge(a, diag),
        .hasedge => try parseHasedge(a, diag),
        .getedge => try parseGetedge(a, diag),
        .haspath => try parseHaspath(a, diag),
        .reachable => try parseReachable(a, diag),
        .passwd => try parsePasswd(a, diag),
        .verify => try parseVerify(a, diag),
        .totp => try parseTotp(a, diag),
        .rmcred => try parseRmcred(a, diag),
        .keygen => try parseKeygen(a, diag),
        .backup => try parseBackup(a, diag),
        .restore => try parseRestore(a, diag),
        .audit => try parseAudit(a, diag),
    };

    var tls_opts: ?client_mod.TlsOptions = null;
    if (tls_option_seen) {
        const target = tls_target orelse return fail(diag, "missing option", "--tls");
        const cert = tls_cert orelse return fail(diag, "missing option", "--tls-cert");
        const key = tls_key orelse return fail(diag, "missing option", "--tls-key");
        const ca = tls_ca orelse return fail(diag, "missing option", "--tls-ca");
        const server_uri = tls_server_uri orelse
            return fail(diag, "missing option", "--tls-server-uri");
        if (cert.len == 0) return fail(diag, "empty option value", "--tls-cert");
        if (key.len == 0) return fail(diag, "empty option value", "--tls-key");
        if (ca.len == 0) return fail(diag, "empty option value", "--tls-ca");
        if (server_uri.len == 0) return fail(diag, "empty option value", "--tls-server-uri");
        if (tls_crl) |path| {
            if (path.len == 0) return fail(diag, "empty option value", "--tls-crl");
        }
        tls_opts = .{
            .host = target.host,
            .port = target.port,
            .cert_file = cert,
            .key_file = key,
            .ca_file = ca,
            .server_uri = server_uri,
            .crl_file = tls_crl,
            .connect_timeout_ms = connect_timeout_ms,
            .handshake_timeout_ms = handshake_timeout_ms,
            .reply_timeout_ms = reply_timeout_ms,
        };
    }
    return .{ .socket_path = socket_path, .tls = tls_opts, .command = command };
}

fn now() u64 {
    return @intCast(@max(std.time.timestamp(), 0));
}

const ReadLineError = error{ Empty, TooLong, ReadFailed };

fn readLine(reader: *std.Io.Reader, out: []u8) ReadLineError![]const u8 {
    std.debug.assert(out.len >= protocol.MAX_PASSWORD_LEN + 1);
    var len: usize = 0;
    while (true) {
        const byte = reader.takeByte() catch |err| switch (err) {
            error.EndOfStream => break,
            error.ReadFailed => return error.ReadFailed,
        };
        if (byte == '\n') {
            if (len > 0 and out[len - 1] == '\r') len -= 1;
            break;
        }
        if (len == protocol.MAX_PASSWORD_LEN + 1) return error.TooLong;
        out[len] = byte;
        len += 1;
    }
    if (len > protocol.MAX_PASSWORD_LEN) return error.TooLong;
    if (len == 0) return error.Empty;
    return out[0..len];
}

const PasswordInputError = error{
    Empty,
    TooLong,
    ReadFailed,
    WriteFailed,
    TermiosFailed,
    Mismatch,
};

fn writeStderr(bytes: []const u8) PasswordInputError!void {
    std.fs.File.stderr().writeAll(bytes) catch return error.WriteFailed;
}

fn restoreTermios(fd: std.posix.fd_t, original: std.posix.termios) void {
    std.posix.tcsetattr(fd, .NOW, original) catch |err| {
        std.debug.print("idctl: could not restore terminal settings: {s}\n", .{@errorName(err)});
    };
}

fn readPassword(
    prompt: []const u8,
    confirm: ?[]const u8,
    out: *[protocol.MAX_PASSWORD_LEN + 2]u8,
) PasswordInputError![]const u8 {
    var stdin_buffer: [protocol.MAX_PASSWORD_LEN + 2]u8 = undefined;
    defer crypto.secureZero(&stdin_buffer);
    errdefer crypto.secureZero(out);
    const input_file = std.fs.File.stdin();
    var input = input_file.reader(&stdin_buffer);
    const reader = &input.interface;
    if (!input_file.isTty()) return try readLine(reader, out);

    try writeStderr(prompt);
    const original = std.posix.tcgetattr(input_file.handle) catch return error.TermiosFailed;
    var hidden = original;
    hidden.lflag.ECHO = false;
    std.posix.tcsetattr(input_file.handle, .NOW, hidden) catch return error.TermiosFailed;
    defer restoreTermios(input_file.handle, original);

    const password = try readLine(reader, out);
    try writeStderr("\n");
    if (confirm) |confirm_prompt| {
        try writeStderr(confirm_prompt);
        var retype: [protocol.MAX_PASSWORD_LEN + 2]u8 = undefined;
        defer crypto.secureZero(&retype);
        const repeated = try readLine(reader, &retype);
        try writeStderr("\n");
        if (!std.mem.eql(u8, password, repeated)) return error.Mismatch;
    }
    return password;
}

fn passwordInputError(err: PasswordInputError) error{Reported} {
    switch (err) {
        error.Empty => std.debug.print("error: empty password\n", .{}),
        error.TooLong => std.debug.print("error: password too long\n", .{}),
        error.Mismatch => std.debug.print("error: passwords do not match\n", .{}),
        error.ReadFailed,
        error.WriteFailed,
        error.TermiosFailed,
        => std.debug.print("error: could not read password: {s}\n", .{@errorName(err)}),
    }
    return error.Reported;
}

fn writeClientError(
    w: *std.Io.Writer,
    client: *const client_mod.Client,
    err: anytype,
    what: []const u8,
) !void {
    switch (err) {
        error.NotFound => try w.print("error: not found ({s})\n", .{what}),
        error.AlreadyExists => try w.print("error: already exists ({s})\n", .{what}),
        error.Busy => {
            if (client.lastError()) |last_error| {
                if (last_error.message.len > 0) {
                    try w.print("error: server busy: {s} ({s})\n", .{ last_error.message, what });
                    return;
                }
            }
            try w.print("error: server busy, retry later ({s})\n", .{what});
        },
        error.HasEdges => try w.print(
            "error: has edges, remove its edges first ({s})\n",
            .{what},
        ),
        else => {
            if (client.lastError()) |last_error| {
                try w.print(
                    "error: {s}: {s} ({s})\n",
                    .{ @tagName(last_error.code), last_error.message, what },
                );
            } else {
                try w.print("error: {s} ({s})\n", .{ @errorName(err), what });
            }
        },
    }
}

fn clientError(client: *const client_mod.Client, err: anytype, what: []const u8) error{Reported} {
    var buf: [1024]u8 = undefined;
    const w = std.debug.lockStderrWriter(&buf);
    defer std.debug.unlockStderrWriter();
    writeClientError(w, client, err, what) catch {};
    return error.Reported;
}

test "clientError busy output shows server reason when present" {
    const testing = std.testing;
    var c: client_mod.Client = .{ .fd = -1, .allocator = testing.allocator };
    var buf: [512]u8 = undefined;

    const busy_err: anyerror = error.Busy;
    // Busy without a recorded server reply keeps the generic retry message.
    {
        var w: std.Io.Writer = .fixed(&buf);
        try writeClientError(&w, &c, busy_err, "set password");
        try testing.expectEqualStrings("error: server busy, retry later (set password)\n", w.buffered());
    }

    // Busy with AuditExpungeBusy detail names the server reason.
    c.last_error_code = .busy;
    const detail = "AuditExpungeBusy";
    @memcpy(c.last_error_message_buf[0..detail.len], detail);
    c.last_error_message_len = detail.len;
    {
        var w: std.Io.Writer = .fixed(&buf);
        try writeClientError(&w, &c, busy_err, "remove credential");
        try testing.expectEqualStrings("error: server busy: AuditExpungeBusy (remove credential)\n", w.buffered());
    }

    // Busy with an empty server message falls back to the generic message.
    c.last_error_message_len = 0;
    {
        var w: std.Io.Writer = .fixed(&buf);
        try writeClientError(&w, &c, busy_err, "set handle");
        try testing.expectEqualStrings("error: server busy, retry later (set handle)\n", w.buffered());
    }

    // Non-busy errors still print code and server message.
    c.last_error_code = .not_found;
    const nf = "IdentityNotFound";
    @memcpy(c.last_error_message_buf[0..nf.len], nf);
    c.last_error_message_len = nf.len;
    {
        var w: std.Io.Writer = .fixed(&buf);
        const nf_err: anyerror = error.NotFound;
        try writeClientError(&w, &c, nf_err, "set password");
        try testing.expectEqualStrings("error: not found (set password)\n", w.buffered());
    }
}

test "writeAuditRecordJson emits restore record fields and null for non-restore" {
    const testing = std.testing;
    const rid = [_]u8{0x4a} ** 16;
    const md = [_]u8{0xbc} ** 32;
    var buf: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
    const raw = try audit_store.encodeRecord(&buf, &.{
        .op = .restore,
        .wall_sec = 500,
        .guard_sec = 400,
        .log_id = [_]u8{0x12} ** 16,
        .restore = .{ .manifest_digest = md, .restore_id = rid },
    });
    const d = try audit_store.decodeRecord(raw);
    const item = protocol.AuditPageItem{ .sequence = 7, .part = 0, .value = raw };

    var out_buf: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_buf);
    try writeAuditRecordJson(&w, &item, &d);
    var parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, w.buffered(), .{});
    defer parsed.deinit();
    try testing.expectEqualStrings("restore", parsed.value.object.get("op").?.string);
    try testing.expect(parsed.value.object.get("client").? == .null);
    try testing.expect(parsed.value.object.get("id").? == .null);
    const rid_hex = std.fmt.bytesToHex(rid, .lower);
    const md_hex = std.fmt.bytesToHex(md, .lower);
    try testing.expectEqualStrings(&rid_hex, parsed.value.object.get("restore_id").?.string);
    try testing.expectEqualStrings(&md_hex, parsed.value.object.get("restore_manifest_digest").?.string);

    // Non-restore record emits null restore fields.
    var buf2: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
    const raw2 = try audit_store.encodeRecord(&buf2, &.{
        .op = .set_password,
        .wall_sec = 500,
        .guard_sec = 400,
        .log_id = [_]u8{0x12} ** 16,
        .client = "c",
        .transport = 1,
        .peer_uid = 1,
        .id = "u:x",
    });
    const d2 = try audit_store.decodeRecord(raw2);
    var out2: [4096]u8 = undefined;
    var w2: std.Io.Writer = .fixed(&out2);
    try writeAuditRecordJson(&w2, &item, &d2);
    var p2 = try std.json.parseFromSlice(std.json.Value, testing.allocator, w2.buffered(), .{});
    defer p2.deinit();
    try testing.expect(p2.value.object.get("restore_id").? == .null);
    try testing.expect(p2.value.object.get("restore_manifest_digest").? == .null);
}

fn missing(what: []const u8) error{Reported} {
    std.debug.print("error: not found ({s})\n", .{what});
    return error.Reported;
}

fn printIdentity(out: *std.Io.Writer, r: client_mod.IdentityResult) !void {
    try out.print("id:           {s}\n", .{r.id});
    try out.print("display_name: {s}\n", .{r.display_name});
    try out.print("email:        {s}\n", .{r.email orelse "(none)"});
    try out.print("handle:       {s}\n", .{r.handle orelse "(none)"});
    try out.print("type:         {d}\n", .{r.identity_type});
    try out.print("status:       {d}\n", .{r.status});
}

fn printGroup(out: *std.Io.Writer, r: client_mod.GroupResult) !void {
    try out.print("id:          {s}\n", .{r.id});
    try out.print("name:        {s}\n", .{r.name});
    try out.print("description: {s}\n", .{r.description orelse "(none)"});
    try out.print("group_type:  {d}\n", .{r.group_type});
}

fn cmdAdduser(ctx: *Ctx, c: anytype) !void {
    const id = ctx.client.createIdentity(
        "",
        c.display_name,
        c.email,
        0,
        0,
        now(),
        now(),
        c.handle,
    ) catch |e| return clientError(ctx.client, e, "create identity");
    defer ctx.allocator.free(id);
    try ctx.out.print("created identity: {s}\n", .{id});
}

fn cmdDeluser(ctx: *Ctx, id: []const u8) !void {
    ctx.client.deleteIdentity(id) catch |e| return clientError(ctx.client, e, "delete identity");
    try ctx.out.print("deleted identity: {s}\n", .{id});
}

fn lookupUser(ctx: *Ctx, key: UserKey) ![]const u8 {
    switch (key) {
        .id => |v| return try ctx.allocator.dupe(u8, v),
        .handle => |v| {
            const found = ctx.client.lookupByHandle(v) catch |e|
                return clientError(ctx.client, e, "lookup by handle");
            return found orelse return missing(v);
        },
        .email => |v| {
            const found = ctx.client.lookupByEmail(v) catch |e|
                return clientError(ctx.client, e, "lookup by email");
            return found orelse return missing(v);
        },
    }
}

fn cmdGetuser(ctx: *Ctx, key: UserKey) !void {
    const id = try lookupUser(ctx, key);
    defer ctx.allocator.free(id);
    const found = ctx.client.getIdentity(id) catch |e|
        return clientError(ctx.client, e, "get identity");
    const r = found orelse return missing(id);
    defer r.deinit(ctx.allocator);
    try printIdentity(ctx.out, r);
}

fn cmdSethandle(ctx: *Ctx, c: anytype) !void {
    ctx.client.setHandle(c.id, c.handle, now()) catch |e|
        return clientError(ctx.client, e, "set handle");
    if (c.handle) |h| {
        try ctx.out.print("handle set: {s} -> {s}\n", .{ c.id, h });
    } else {
        try ctx.out.print("handle cleared: {s}\n", .{c.id});
    }
}

fn cmdAddgroup(ctx: *Ctx, c: anytype) !void {
    const id = ctx.client.createGroup(
        "",
        c.name,
        c.description,
        c.group_type,
        now(),
        now(),
    ) catch |e| return clientError(ctx.client, e, "create group");
    defer ctx.allocator.free(id);
    try ctx.out.print("created group: {s}\n", .{id});
}

fn cmdDelgroup(ctx: *Ctx, id: []const u8) !void {
    ctx.client.deleteGroup(id) catch |e| return clientError(ctx.client, e, "delete group");
    try ctx.out.print("deleted group: {s}\n", .{id});
}

fn cmdGetgroup(ctx: *Ctx, key: GroupKey) !void {
    const id = switch (key) {
        .id => |v| try ctx.allocator.dupe(u8, v),
        .name => |v| blk: {
            const found = ctx.client.lookupByName(v) catch |e|
                return clientError(ctx.client, e, "lookup group");
            break :blk found orelse return missing(v);
        },
    };
    defer ctx.allocator.free(id);
    const found = ctx.client.getGroup(id) catch |e|
        return clientError(ctx.client, e, "get group");
    const r = found orelse return missing(id);
    defer r.deinit(ctx.allocator);
    try printGroup(ctx.out, r);
}

fn cmdAddedge(ctx: *Ctx, c: anytype) !void {
    const e3 = c.edge;
    ctx.client.addEdge(e3.from, e3.edge_type, e3.to, c.data) catch |e|
        return clientError(ctx.client, e, "add edge");
    try ctx.out.print("added edge: {s} --[{s}]--> {s}\n", .{ e3.from, e3.edge_type, e3.to });
}

fn cmdDeledge(ctx: *Ctx, e3: Edge) !void {
    ctx.client.removeEdge(e3.from, e3.edge_type, e3.to) catch |e|
        return clientError(ctx.client, e, "remove edge");
    try ctx.out.print("removed edge: {s} --[{s}]--> {s}\n", .{ e3.from, e3.edge_type, e3.to });
}

fn cmdHasedge(ctx: *Ctx, e3: Edge) !void {
    const yes = ctx.client.hasEdge(e3.from, e3.edge_type, e3.to) catch |e|
        return clientError(ctx.client, e, "has edge");
    try ctx.out.print("{s}\n", .{if (yes) "true" else "false"});
}

fn cmdGetedge(ctx: *Ctx, e3: Edge) !void {
    const found = ctx.client.getEdge(e3.from, e3.edge_type, e3.to) catch |e|
        return clientError(ctx.client, e, "get edge");
    const data = found orelse return missing("edge");
    defer ctx.client.allocator.free(data);
    try ctx.out.print("{s}\n", .{data});
}

fn cmdHaspath(ctx: *Ctx, c: anytype) !void {
    const yes = ctx.client.hasPath(
        c.start,
        c.target,
        c.edge_type,
        c.max_depth,
    ) catch |e| return clientError(ctx.client, e, "has path");
    try ctx.out.print("{s}\n", .{if (yes) "true" else "false"});
}

fn cmdReachable(ctx: *Ctx, c: anytype) !void {
    const list = ctx.client.reachable(c.start, c.edge_type, c.max_depth) catch |e|
        return clientError(ctx.client, e, "reachable");
    defer list.deinit(ctx.client.allocator);
    for (list.ids) |id| try ctx.out.print("{s}\n", .{id});
}

fn cmdPasswd(ctx: *Ctx, id: []const u8) !void {
    var password_buf: [protocol.MAX_PASSWORD_LEN + 2]u8 = undefined;
    const password = readPassword(
        "New password: ",
        "Retype new password: ",
        &password_buf,
    ) catch |e| return passwordInputError(e);
    defer crypto.secureZero(&password_buf);
    ctx.client.setPassword(id, password) catch |e|
        return clientError(ctx.client, e, "set password");
    try ctx.out.print("password set: {s}\n", .{id});
}

fn cmdVerify(ctx: *Ctx, id: []const u8) !void {
    var password_buf: [protocol.MAX_PASSWORD_LEN + 2]u8 = undefined;
    const password = readPassword("Password: ", null, &password_buf) catch |e|
        return passwordInputError(e);
    defer crypto.secureZero(&password_buf);
    const yes = ctx.client.verifyPassword(id, password) catch |e|
        return clientError(ctx.client, e, "verify password");
    try ctx.out.print("{s}\n", .{if (yes) "true" else "false"});
}

fn cmdTotp(ctx: *Ctx, c: anytype) !void {
    if (c.code) |code| {
        const yes = ctx.client.verifyTotp(c.id, code) catch |e|
            return clientError(ctx.client, e, "verify totp");
        try ctx.out.print("{s}\n", .{if (yes) "true" else "false"});
        return;
    }

    var secret = ctx.client.setTotp(c.id, null) catch |e|
        return clientError(ctx.client, e, "set totp");
    defer crypto.secureZero(&secret);
    var encoded_buf: [TOTP_SECRET_BASE32_LEN]u8 = undefined;
    defer crypto.secureZero(&encoded_buf);
    const encoded = crypto.base32Encode(&encoded_buf, &secret);
    try ctx.out.print("secret: {s}\n", .{encoded});
    try ctx.out.flush();
}

fn cmdRmcred(ctx: *Ctx, c: anytype) !void {
    ctx.client.removeCredential(c.id, c.kind) catch |e|
        return clientError(ctx.client, e, "remove credential");
    try ctx.out.print("removed {s} credential: {s}\n", .{ @tagName(c.kind), c.id });
}

fn backupError(client: *const client_mod.Client, err: anyerror) error{Reported} {
    if (client.lastError()) |last_error| {
        std.debug.print("error: {s}: {s}\n", .{
            @tagName(last_error.code),
            last_error.message,
        });
    } else {
        std.debug.print("error: {s}\n", .{@errorName(err)});
    }
    return error.Reported;
}

fn cmdBackup(ctx: *Ctx) !void {
    const path = ctx.client.backup() catch |e| return backupError(ctx.client, e);
    defer ctx.allocator.free(path);
    try ctx.out.print("{s}\n", .{path});
}

fn writeEscaped(out: *std.Io.Writer, text: []const u8) !void {
    for (text) |byte| {
        switch (byte) {
            '\\' => try out.writeAll("\\\\"),
            '\n' => try out.writeAll("\\n"),
            '\r' => try out.writeAll("\\r"),
            '\t' => try out.writeAll("\\t"),
            0x20...0x5b, 0x5d...0x7e => try out.writeByte(byte),
            else => {
                var buf: [4]u8 = undefined;
                const escape = std.fmt.bufPrint(&buf, "\\x{x:0>2}", .{byte}) catch unreachable;
                try out.writeAll(escape);
            },
        }
    }
}

// -- Audit JSON and bounded paging --

const AuditPageFn = *const fn (
    ctx: *anyopaque,
    req: *const protocol.AuditQuery,
    out: *protocol.AuditPageResult,
    scratch: []u8,
) anyerror!void;

const AuditPageIo = struct {
    ctx: *anyopaque,
    query_fn: AuditPageFn,
    allocator: std.mem.Allocator,
};

const AuditRunSummary = struct {
    pages: u64 = 0,
    emitted: u64 = 0,
};

const RealAuditPageCtx = struct {
    client: *Client,
    allocator: std.mem.Allocator,
};

fn realAuditPage(
    raw_ctx: *anyopaque,
    req: *const protocol.AuditQuery,
    out: *protocol.AuditPageResult,
    scratch: []u8,
) anyerror!void {
    const ctx: *RealAuditPageCtx = @ptrCast(@alignCast(raw_ctx));
    var frame = try ctx.client.auditQueryFrame(req);
    defer frame.deinit(ctx.allocator);
    try protocol.decodeAuditPageResult(frame.payload, req.kind, out);
    var used: usize = 0;
    for (out.items[0..out.item_count]) |*item| {
        if (used + item.value.len > scratch.len) return error.InvalidResponse;
        @memcpy(scratch[used..][0..item.value.len], item.value);
        item.value = scratch[used..][0..item.value.len];
        used += item.value.len;
    }
}

fn writeUnicodeEscape(w: *std.Io.Writer, cp: u21) !void {
    const hex = "0123456789abcdef";
    const wide: u32 = cp;
    if (wide <= 0xffff) {
        const bytes = [_]u8{
            '\\',                              'u',
            hex[@intCast((wide >> 12) & 0xf)], hex[@intCast((wide >> 8) & 0xf)],
            hex[@intCast((wide >> 4) & 0xf)],  hex[@intCast(wide & 0xf)],
        };
        try w.writeAll(&bytes);
        return;
    }
    const v = wide - 0x10000;
    const hi: u32 = 0xd800 + (v >> 10);
    const lo: u32 = 0xdc00 + (v & 0x3ff);
    const bytes = [_]u8{
        '\\',                            'u',
        hex[@intCast((hi >> 12) & 0xf)], hex[@intCast((hi >> 8) & 0xf)],
        hex[@intCast((hi >> 4) & 0xf)],  hex[@intCast(hi & 0xf)],
        '\\',                            'u',
        hex[@intCast((lo >> 12) & 0xf)], hex[@intCast((lo >> 8) & 0xf)],
        hex[@intCast((lo >> 4) & 0xf)],  hex[@intCast(lo & 0xf)],
    };
    try w.writeAll(&bytes);
}

/// Write a JSON string as ASCII only. Every control character, non-ASCII
/// codepoint, quote and backslash is escaped, so no terminal control byte or
/// sequence can be emitted from record text. JSON parsers recover the exact
/// original string.
fn writeJsonString(w: *std.Io.Writer, text: []const u8) !void {
    try w.writeByte('"');
    var i: usize = 0;
    while (i < text.len) {
        const raw_len = std.unicode.utf8ByteSequenceLength(text[i]) catch {
            try writeUnicodeEscape(w, text[i]);
            i += 1;
            continue;
        };
        const n: usize = raw_len;
        if (i + n > text.len) {
            try writeUnicodeEscape(w, text[i]);
            i += 1;
            continue;
        }
        const cp = std.unicode.utf8Decode(text[i..][0..n]) catch {
            try writeUnicodeEscape(w, text[i]);
            i += 1;
            continue;
        };
        i += n;
        switch (cp) {
            '"' => try w.writeAll("\\\""),
            '\\' => try w.writeAll("\\\\"),
            0x20...0x21, 0x23...0x5b, 0x5d...0x7e => try w.writeByte(@intCast(cp)),
            else => try writeUnicodeEscape(w, cp),
        }
    }
    try w.writeByte('"');
}

fn writeJsonHex(w: *std.Io.Writer, bytes: []const u8) !void {
    const hex = "0123456789abcdef";
    try w.writeByte('"');
    for (bytes) |b| {
        const pair = [_]u8{ hex[b >> 4], hex[b & 0x0f] };
        try w.writeAll(&pair);
    }
    try w.writeByte('"');
}

fn writeOptU64(w: *std.Io.Writer, value: ?u64) !void {
    if (value) |v| try w.print("{d}", .{v}) else try w.writeAll("null");
}

fn writeOptU8(w: *std.Io.Writer, value: ?u8) !void {
    if (value) |v| try w.print("{d}", .{v}) else try w.writeAll("null");
}

fn writeOptU16(w: *std.Io.Writer, value: ?u16) !void {
    if (value) |v| try w.print("{d}", .{v}) else try w.writeAll("null");
}

fn writeOptBool(w: *std.Io.Writer, value: ?bool) !void {
    if (value) |v| {
        try w.writeAll(if (v) "true" else "false");
    } else try w.writeAll("null");
}

fn writeOptStr(w: *std.Io.Writer, value: ?[]const u8) !void {
    if (value) |s| try writeJsonString(w, s) else try w.writeAll("null");
}

const JsonObj = struct {
    w: *std.Io.Writer,
    first: bool = true,

    fn field(self: *JsonObj, name: []const u8) !void {
        if (!self.first) try self.w.writeByte(',');
        self.first = false;
        try self.w.writeByte('"');
        try self.w.writeAll(name);
        try self.w.writeAll("\":");
    }
};

fn writeAuditRecordJson(
    w: *std.Io.Writer,
    item: *const protocol.AuditPageItem,
    d: *const audit_store.DecodedRecord,
) !void {
    try w.writeByte('{');
    var j = JsonObj{ .w = w };
    try j.field("seq");
    try w.print("{d}", .{item.sequence});
    try j.field("part");
    try w.print("{d}", .{item.part});
    try j.field("version");
    try w.print("{d}", .{d.version});
    try j.field("op");
    try writeJsonString(w, @tagName(d.op));
    try j.field("wall_sec");
    try w.print("{d}", .{d.wall_sec});
    try j.field("wall_nsec");
    try w.print("{d}", .{d.wall_nsec});
    try j.field("guard_sec");
    try w.print("{d}", .{d.guard_sec});
    try j.field("guard_nsec");
    try w.print("{d}", .{d.guard_nsec});
    try j.field("client");
    if (d.client.len == 0) try writeOptStr(w, null) else try writeJsonString(w, d.client);
    try j.field("transport");
    const transport_text: ?[]const u8 = switch (d.transport) {
        1 => "unix",
        2 => "tls",
        else => null,
    };
    try writeOptStr(w, transport_text);
    try j.field("peer_uid");
    try writeOptU64(w, d.peer_uint);
    try j.field("peer_bytes");
    if (d.peer_bytes.len == 0) try w.writeAll("null") else try writeJsonHex(w, d.peer_bytes);
    try j.field("id");
    try writeOptStr(w, d.id);
    try j.field("from");
    try writeOptStr(w, d.from);
    try j.field("edge_type");
    try writeOptStr(w, d.edge_type);
    try j.field("to");
    try writeOptStr(w, d.to);
    try j.field("credential_kind");
    try writeOptU8(w, d.credential_kind);
    try j.field("credential_types");
    try writeOptU8(w, d.credential_types);
    try j.field("edges");
    try w.writeByte('[');
    for (0..@as(usize, d.edge_count)) |i| {
        if (i > 0) try w.writeByte(',');
        const e = d.edges[i];
        try w.writeByte('[');
        try writeJsonString(w, e.from);
        try w.writeByte(',');
        try writeJsonString(w, e.edge_type);
        try w.writeByte(',');
        try writeJsonString(w, e.to);
        try w.writeByte(']');
    }
    try w.writeByte(']');
    try j.field("delete_part");
    try writeOptU16(w, d.part);
    try j.field("more_parts");
    try writeOptBool(w, d.more);
    try j.field("redaction_count");
    try writeOptU64(w, d.redaction_count);
    try j.field("type");
    try writeOptU8(w, d.kind_type);
    try j.field("log_id");
    try writeJsonHex(w, &d.log_id);
    try j.field("restore_manifest_digest");
    if (d.restore) |ri| try writeJsonHex(w, &ri.manifest_digest) else try w.writeAll("null");
    try j.field("restore_id");
    if (d.restore) |ri| try writeJsonHex(w, &ri.restore_id) else try w.writeAll("null");
    try w.writeAll("}\n");
}

fn writeStatusOptU64(w: *std.Io.Writer, j: *JsonObj, name: []const u8, value: ?u64) !void {
    try j.field(name);
    if (value) |v| {
        try w.print("{d}", .{v});
    } else {
        try writeJsonString(w, "not_available");
    }
}

fn writeAuditStatusJson(w: *std.Io.Writer, s: *const protocol.AuditStatus) !void {
    try w.writeByte('{');
    var j = JsonObj{ .w = w };
    try j.field("has_records");
    try w.writeAll(if (s.has_records) "true" else "false");
    try j.field("oldest_seq");
    try w.print("{d}", .{s.oldest_seq});
    try j.field("oldest_wall_sec");
    try w.print("{d}", .{s.oldest_wall_sec});
    try j.field("oldest_wall_nsec");
    try w.print("{d}", .{s.oldest_wall_nsec});
    try j.field("newest_seq");
    try w.print("{d}", .{s.newest_seq});
    try j.field("newest_wall_sec");
    try w.print("{d}", .{s.newest_wall_sec});
    try j.field("newest_wall_nsec");
    try w.print("{d}", .{s.newest_wall_nsec});
    try j.field("record_count");
    try w.print("{d}", .{s.record_count});
    try j.field("audit_bytes");
    try w.print("{d}", .{s.audit_bytes});
    try j.field("prune_floor");
    try w.print("{d}", .{s.prune_floor});
    try j.field("ranges_evicted");
    try w.print("{d}", .{s.ranges_evicted});
    try j.field("log_id");
    try writeJsonHex(w, &s.log_id);
    try j.field("next_seq");
    try w.print("{d}", .{s.next_seq});
    try j.field("prune_guard_sec");
    try w.print("{d}", .{s.prune_guard_sec});
    try j.field("prune_guard_nsec");
    try w.print("{d}", .{s.prune_guard_nsec});
    try j.field("prune_cursor_seq");
    try w.print("{d}", .{s.prune_cursor_seq});
    try j.field("prune_cursor_part");
    try w.print("{d}", .{s.prune_cursor_part});
    try j.field("removed_records");
    try w.print("{d}", .{s.removed_records});
    try j.field("removed_bytes");
    try w.print("{d}", .{s.removed_bytes});
    try j.field("removed_ranges");
    try w.writeByte('[');
    for (s.ranges[0..s.ranges_len], 0..) |range, i| {
        if (i > 0) try w.writeByte(',');
        try w.print("{{\"first_seq\":{d},\"last_seq\":{d}}}", .{
            range.first_seq, range.last_seq,
        });
    }
    try w.writeByte(']');
    try j.field("retention");
    switch (s.retention) {
        .not_available => try writeJsonString(w, "not_available"),
        .days => |days| try w.print("{d}", .{days}),
        .forever => try writeJsonString(w, "forever"),
    }
    try writeStatusOptU64(w, &j, "file_size_bytes", s.file_size_bytes);
    try writeStatusOptU64(w, &j, "fs_total_bytes", s.fs_total_bytes);
    try writeStatusOptU64(w, &j, "fs_free_bytes", s.fs_free_bytes);
    try writeStatusOptU64(w, &j, "fs_available_bytes", s.fs_available_bytes);
    try writeStatusOptU64(w, &j, "fs_free_percent", s.fs_free_percent);
    try writeStatusOptU64(w, &j, "fs_available_percent", s.fs_available_percent);
    try writeStatusOptU64(w, &j, "warning_threshold_bytes", s.warning_threshold_bytes);
    try j.field("warning_state");
    try writeJsonString(w, switch (s.warning_state) {
        .not_available => "not_available",
        .ok => "ok",
        .warning => "warning",
    });
    try j.field("expunge_running");
    try w.writeAll(if (s.expunge_running) "true" else "false");
    try j.field("expunge_blocked");
    try w.writeAll(if (s.expunge_blocked) "true" else "false");
    try j.field("expunge_blocked_seq");
    try w.print("{d}", .{s.expunge_blocked_seq});
    try j.field("expunge_cursor_seq");
    try w.print("{d}", .{s.expunge_cursor_seq});
    try j.field("expunge_filters_probed");
    try w.print("{d}", .{s.expunge_filters_probed});
    try j.field("expunge_examined");
    try w.print("{d}", .{s.expunge_examined});
    try j.field("expunge_records_changed");
    try w.print("{d}", .{s.expunge_records_changed});
    try j.field("expunge_fields_redacted");
    try w.print("{d}", .{s.expunge_fields_redacted});
    try j.field("expunge_steps");
    try w.print("{d}", .{s.expunge_steps});
    try j.field("expunge_write_txns");
    try w.print("{d}", .{s.expunge_write_txns});
    try j.field("expunge_failures");
    try w.print("{d}", .{s.expunge_failures});
    try j.field("expunge_last_error");
    try writeJsonString(w, switch (s.expunge_last_error) {
        0 => "none",
        1 => "decode",
        2 => "write",
        else => "meta",
    });
    try j.field("expunge_last_receipt_id");
    if (s.expunge_last_receipt_id) |rid| {
        var hex: [32]u8 = undefined;
        const digits = "0123456789abcdef";
        for (rid, 0..) |byte, i| {
            hex[2 * i] = digits[byte >> 4];
            hex[2 * i + 1] = digits[byte & 0x0f];
        }
        try writeJsonString(w, &hex);
    } else {
        try writeJsonString(w, "not_available");
    }
    try j.field("expunge_last_records_changed");
    try w.print("{d}", .{s.expunge_last_records_changed});
    try j.field("expunge_last_fields_redacted");
    try w.print("{d}", .{s.expunge_last_fields_redacted});
    try j.field("expunge_last_wall_sec");
    try w.print("{d}", .{s.expunge_last_wall_sec});
    try j.field("expunge_last_wall_nsec");
    try w.print("{d}", .{s.expunge_last_wall_nsec});
    try j.field("expunge_blocks_skipped");
    try w.print("{d}", .{s.expunge_blocks_skipped});
    try j.field("expunge_last_filters_probed");
    try w.print("{d}", .{s.expunge_last_filters_probed});
    try j.field("expunge_last_steps");
    try w.print("{d}", .{s.expunge_last_steps});
    try j.field("expunge_last_blocks_skipped");
    try w.print("{d}", .{s.expunge_last_blocks_skipped});
    try w.writeAll("}\n");
}

fn runAuditPager(
    io: AuditPageIo,
    options: AuditOptions,
    out: *std.Io.Writer,
) !AuditRunSummary {
    const scratch = try io.allocator.alloc(u8, protocol.AUDIT_PAGE_BYTES_MAX);
    defer io.allocator.free(scratch);

    if (options.mode == .status) {
        const req = protocol.AuditQuery{
            .kind = .status,
            .limit = options.limit,
        };
        var res: protocol.AuditPageResult = undefined;
        try io.query_fn(io.ctx, &req, &res, scratch);
        if (res.more or res.item_count != 0) return error.InvalidResponse;
        try writeAuditStatusJson(out, &res.status);
        return .{ .pages = 1, .emitted = 0 };
    }

    var req = switch (options.mode) {
        .status, .expunge => unreachable,
        .all, .by_client => protocol.AuditQuery{
            .kind = .all,
            .start_sec = options.start_sec,
            .end_sec = options.end_sec,
            .limit = options.limit,
        },
        .by_id => protocol.AuditQuery{
            .kind = .by_id,
            .value = options.value,
            .limit = options.limit,
        },
        .time_range => protocol.AuditQuery{
            .kind = .time_range,
            .start_sec = options.start_sec,
            .end_sec = options.end_sec,
            .limit = options.limit,
        },
    };

    var cursor: protocol.AuditCursor = .{};
    var pages_sent: u64 = 0;
    var emitted: u64 = 0;
    while (true) {
        if (pages_sent >= @as(u64, options.max_pages)) {
            return error.AuditExportIncomplete;
        }
        req.cursor = cursor;
        const req_cursor = req.cursor;
        var res: protocol.AuditPageResult = undefined;
        try io.query_fn(io.ctx, &req, &res, scratch);
        if (res.filters_probed > protocol.AUDIT_FILTER_PROBES_MAX or
            res.block_states_read > protocol.AUDIT_BLOCK_STATES_MAX or
            res.scanned > protocol.AUDIT_PAGE_RECORDS_MAX or
            res.item_count > protocol.AUDIT_PAGE_RECORDS_MAX)
        {
            return error.AuditExportIncomplete;
        }
        for (res.items[0..res.item_count]) |*item| {
            const d = audit_store.decodeRecord(item.value) catch
                return error.InvalidResponse;
            if (options.mode == .by_client and
                !std.mem.eql(u8, d.client, options.value)) continue;
            try writeAuditRecordJson(out, item, &d);
            emitted += 1;
        }
        pages_sent += 1;
        if (!res.more) break;
        if (std.meta.eql(res.next_cursor, req_cursor)) {
            return error.AuditExportIncomplete;
        }
        cursor = res.next_cursor;
    }
    return .{ .pages = pages_sent, .emitted = emitted };
}

fn auditReportError(client: *const Client, err: anyerror) error{Reported} {
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    w.writeAll("error: ") catch {};
    if (client.lastError()) |last_error| {
        w.print("{s}: ", .{@tagName(last_error.code)}) catch {};
        writeEscaped(&w, last_error.message) catch {};
    } else {
        writeEscaped(&w, @errorName(err)) catch {};
    }
    w.writeByte('\n') catch {};
    std.debug.print("{s}", .{w.buffered()});
    return error.Reported;
}

fn cmdAuditExpunge(ctx: *Ctx, target: []const u8) !void {
    var typed_buf: [protocol.MAX_PASSWORD_LEN + 2]u8 = undefined;
    defer crypto.secureZero(&typed_buf);
    var stdin_buffer: [protocol.MAX_PASSWORD_LEN + 2]u8 = undefined;
    const input_file = std.fs.File.stdin();
    var input = input_file.reader(&stdin_buffer);
    const is_tty = input_file.isTty();
    if (is_tty) {
        std.fs.File.stderr().writeAll("Retype id to expunge: ") catch
            return error.WriteFailed;
    }
    const typed = readLine(&input.interface, &typed_buf) catch |err| {
        std.debug.print("error: expunge confirmation input: {s}\n", .{@errorName(err)});
        return error.Reported;
    };
    if (is_tty) std.fs.File.stderr().writeAll("\n") catch {};
    if (!std.mem.eql(u8, typed, target)) {
        std.debug.print("error: expunge confirmation does not match id\n", .{});
        return error.Reported;
    }
    const receipt_hex = ctx.client.auditExpunge(target) catch |err|
        return auditReportError(ctx.client, err);
    defer ctx.allocator.free(receipt_hex);
    try ctx.out.print("{{\"receipt_id\":\"{s}\"}}\n", .{receipt_hex});
}

fn cmdAudit(ctx: *Ctx, options: AuditOptions) !void {
    if (options.mode == .expunge) return cmdAuditExpunge(ctx, options.value);
    var rctx = RealAuditPageCtx{ .client = ctx.client, .allocator = ctx.allocator };
    const io = AuditPageIo{
        .ctx = &rctx,
        .query_fn = realAuditPage,
        .allocator = ctx.allocator,
    };
    _ = runAuditPager(io, options, ctx.out) catch |err|
        return auditReportError(ctx.client, err);
}

fn writeRestoreFailureLineLabel(
    out: *std.Io.Writer,
    label: []const u8,
    backup_path: []const u8,
    failure: *const backup_validate.Failure,
) !void {
    const ns = if (failure.namespace().len > 0) failure.namespace() else "-";
    const kind = if (failure.recordKind().len > 0) failure.recordKind() else "-";
    const file_name = if (failure.file().len > 0) failure.file() else "-";
    try out.writeAll("idctl: ");
    try out.writeAll(label);
    try out.writeAll(": ");
    try writeEscaped(out, backup_path);
    try out.writeAll(": ");
    try writeEscaped(out, failure.name());
    try out.writeAll(": file=");
    try writeEscaped(out, file_name);
    try out.writeAll(" namespace=");
    try writeEscaped(out, ns);
    try out.writeAll(" record=");
    try writeEscaped(out, kind);
    try out.writeAll(": ");
    try writeEscaped(out, failure.detail());
    try out.writeByte('\n');
}

fn writeRestoreFailureLine(
    out: *std.Io.Writer,
    backup_path: []const u8,
    failure: *const backup_validate.Failure,
) !void {
    return writeRestoreFailureLineLabel(out, "restore --check", backup_path, failure);
}

fn writeRestoreTargetSentence(
    out: *std.Io.Writer,
    target_changed: bool,
    target_path: []const u8,
    preserved_name: []const u8,
) !void {
    if (target_changed) {
        try out.writeAll("target: changed: new data.mdb is active; ");
        if (preserved_name.len != 0) {
            try out.writeAll("preserved old database: ");
            try writeEscaped(out, trimTrailingSlashes(target_path));
            try out.writeByte('/');
            try writeEscaped(out, preserved_name);
            try out.writeByte('\n');
        } else {
            try out.writeAll("no old database was preserved\n");
        }
    } else {
        try out.writeAll("target: unchanged: no database file was replaced\n");
    }
}

fn printRestoreFailureFor(
    options: RestoreOptions,
    failure: *const backup_validate.Failure,
    target_changed: bool,
    preserved_name: []const u8,
    target_path: []const u8,
) void {
    var buf: [2048]u8 = undefined;
    const w = std.debug.lockStderrWriter(&buf);
    defer std.debug.unlockStderrWriter();
    if (options.check) {
        writeRestoreFailureLine(w, options.backup_path, failure) catch return;
    } else {
        writeRestoreFailureLineLabel(w, "restore", options.backup_path, failure) catch return;
        writeRestoreTargetSentence(w, target_changed, target_path, preserved_name) catch return;
    }
}

fn printRestoreFailure(backup_path: []const u8, failure: *const backup_validate.Failure) void {
    var buf: [1024]u8 = undefined;
    const w = std.debug.lockStderrWriter(&buf);
    defer std.debug.unlockStderrWriter();
    writeRestoreFailureLine(w, backup_path, failure) catch return;
}

fn printRestoreNameTime(out: *std.Io.Writer, backup_path: []const u8) !void {
    var trimmed = backup_path;
    while (trimmed.len > 1 and trimmed[trimmed.len - 1] == '/') {
        trimmed = trimmed[0 .. trimmed.len - 1];
    }
    const base = std.fs.path.basename(trimmed);
    if (backup_manifest.parseBackupNameTime(base)) |t| {
        var time_buf: [20]u8 = undefined;
        try out.print("creation time: {s}\n", .{backup_manifest.formatBackupNameTime(&time_buf, t)});
    } else {
        try out.writeAll("creation time: unknown (directory name is not backup-<UTC>-<counter>)\n");
    }
}

fn writeUnverifiedGapWarnings(
    out: *std.Io.Writer,
    res: *const backup_validate.CheckResult,
) !void {
    for (res.unverified_gaps[0..res.unverified_gaps_len]) |g| {
        try out.print("warning: UnverifiedGap sequences {d}..{d}\n", .{ g.first_seq, g.last_seq });
    }
    if (res.unverified_gaps_total > res.unverified_gaps_len) {
        try out.print("warning: UnverifiedGap unverified gap count {d} exceeds listed {d}\n", .{
            res.unverified_gaps_total,
            res.unverified_gaps_len,
        });
    }
}

fn printRestoreReport(out: *std.Io.Writer, backup_path: []const u8, res: *const backup_validate.CheckResult) !void {
    try out.writeAll("path: ");
    try writeEscaped(out, backup_path);
    try out.writeByte('\n');
    try printRestoreNameTime(out, backup_path);
    const digest_hex = std.fmt.bytesToHex(res.digest, .lower);
    try out.print("size: {d} bytes\n", .{res.data_size});
    try out.print("digest: {s}\n", .{digest_hex[0..]});
    try out.print(
        "records: identities={d} identity_idx={d} groups={d} group_idx={d} edges={d} edges_rev={d} credentials={d}\n",
        .{
            res.namespace_counts[0],
            res.namespace_counts[1],
            res.namespace_counts[2],
            res.namespace_counts[3],
            res.namespace_counts[5],
            res.namespace_counts[6],
            res.namespace_counts[4],
        },
    );
    if (res.status == .verified) {
        try out.print(
            "credentials: {d} user records, {d} check records\n",
            .{ res.credential_count, res.check_record_count },
        );
        try out.writeAll("key ids:");
        if (res.key_ids_len == 0) {
            try out.writeAll(" (none)");
        } else {
            for (res.key_ids[0..res.key_ids_len], 0..) |id, i| {
                if (i != 0) try out.writeAll(",");
                try out.print(" {x:0>8}", .{id});
            }
        }
        try out.writeAll("\n");
    } else {
        try out.print(
            "credentials: {d} user records, {d} check records (not checked)\n",
            .{ res.credential_count, res.check_record_count },
        );
        try out.writeAll("key ids: not checked\n");
    }
    try out.print(
        "map size: backup {d} bytes, configured {d} bytes, mapped {d} bytes",
        .{ res.map_size_backup, res.map_size_configured, res.map_size_mapped },
    );
    if (!backup_validate.mapSizeMatchesConfigured(res.map_size_backup, res.map_size_configured)) {
        try out.writeAll(" (backup map size differs from configured target map size)");
    } else {
        try out.writeAll(" (backup map size matches configured or reserved target map size)");
    }
    if (res.map_size_mapped != res.map_size_configured) {
        try out.writeAll("; LMDB mapped the committed file size");
    }
    try out.writeAll("\n");
    try writeUnverifiedGapWarnings(out, res);
}

fn trimTrailingSlashes(path: []const u8) []const u8 {
    var end = path.len;
    while (end > 1 and path[end - 1] == '/') end -= 1;
    return path[0..end];
}

fn printRestoreSuccess(
    out: *std.Io.Writer,
    options: RestoreOptions,
    target_path: []const u8,
    res: *const backup_validate.CheckResult,
    preserved_name: []const u8,
) !void {
    try out.writeAll("restored: ");
    try writeEscaped(out, options.backup_path);
    try out.writeByte('\n');
    try printRestoreNameTime(out, options.backup_path);
    try out.writeAll("target: ");
    try writeEscaped(out, target_path);
    try out.writeByte('\n');
    try out.print("size: {d} bytes\n", .{res.data_size});
    const digest_hex = std.fmt.bytesToHex(res.digest, .lower);
    try out.print("digest: {s}\n", .{digest_hex[0..]});
    try out.print(
        "records: identities={d} identity_idx={d} groups={d} group_idx={d} edges={d} edges_rev={d} credentials={d}\n",
        .{
            res.namespace_counts[0],
            res.namespace_counts[1],
            res.namespace_counts[2],
            res.namespace_counts[3],
            res.namespace_counts[5],
            res.namespace_counts[6],
            res.namespace_counts[4],
        },
    );
    try out.print(
        "credentials: {d} user records, {d} check records\n",
        .{ res.credential_count, res.check_record_count },
    );
    try out.writeAll("key ids:");
    if (res.key_ids_len == 0) {
        try out.writeAll(" (none)");
    } else {
        for (res.key_ids[0..res.key_ids_len], 0..) |id, i| {
            if (i != 0) try out.writeAll(",");
            try out.print(" {x:0>8}", .{id});
        }
    }
    try out.writeByte('\n');
    try out.writeAll("preserved: ");
    if (preserved_name.len == 0) {
        try out.writeAll("(none)\n");
    } else {
        try writeEscaped(out, trimTrailingSlashes(target_path));
        try out.writeByte('/');
        try writeEscaped(out, preserved_name);
        try out.writeByte('\n');
    }
    try out.writeAll("warning: changes made after the backup are gone; old passwords and TOTP codes are valid again.\n");
    try out.writeAll("warning: inspect resurrected data, force password resets or TOTP re-enrollment as needed, and remove the preserved file only when satisfied.\n");
    try writeUnverifiedGapWarnings(out, res);
}

fn writeRestoreOutputFailure(
    w: *std.Io.Writer,
    target_path: []const u8,
    preserved_name: []const u8,
    err: anyerror,
) !void {
    try w.writeAll("idctl: restore: output failed (");
    try writeEscaped(w, @errorName(err));
    try w.writeAll("); restore completed; new data.mdb is active; ");
    if (preserved_name.len == 0) {
        try w.writeAll("no old database was preserved\n");
    } else {
        try w.writeAll("preserved old database: ");
        try writeEscaped(w, trimTrailingSlashes(target_path));
        try w.writeByte('/');
        try writeEscaped(w, preserved_name);
        try w.writeByte('\n');
    }
}

fn reportRestoreOutputFailure(
    target_path: []const u8,
    preserved_name: []const u8,
    err: anyerror,
) void {
    var buf: [2048]u8 = undefined;
    const w = std.debug.lockStderrWriter(&buf);
    defer std.debug.unlockStderrWriter();
    writeRestoreOutputFailure(w, target_path, preserved_name, err) catch return;
}

fn emitRestoreSuccess(
    out: *std.Io.Writer,
    options: RestoreOptions,
    target_path: []const u8,
    res: *const backup_validate.CheckResult,
    preserved_name: []const u8,
) bool {
    printRestoreSuccess(out, options, target_path, res, preserved_name) catch |err| {
        reportRestoreOutputFailure(target_path, preserved_name, err);
        return false;
    };
    out.flush() catch |err| {
        reportRestoreOutputFailure(target_path, preserved_name, err);
        return false;
    };
    return true;
}

fn cmdRestore(allocator: std.mem.Allocator, options: RestoreOptions, out: *std.Io.Writer, failure: *backup_validate.Failure) !void {
    backup_validate.disableCoreDumps() catch {
        failure.set("CoreDumpControlFailed", "validation process", null, "process", "cannot disable core dumps", .{});
        printRestoreFailureFor(options, failure, false, "", "");
        return error.Reported;
    };
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const config_text = std.fs.cwd().readFileAlloc(arena, options.config_path, MAX_CONFIG_BYTES) catch |err| {
        if (err == error.OutOfMemory) {
            failure.set("OutOfMemory", options.config_path, null, "config", "out of memory reading config", .{});
        } else {
            const reason = if (err == error.FileTooBig) "FileTooBig" else @errorName(err);
            failure.set("ConfigUnreadable", options.config_path, null, "config", "{s}", .{reason});
        }
        printRestoreFailureFor(options, failure, false, "", "");
        return error.Reported;
    };
    var diag: config_mod.Diagnostic = .{};
    const config = config_mod.parse(arena, config_text, &diag) catch |err| {
        if (err == error.OutOfMemory) {
            failure.set("OutOfMemory", options.config_path, null, "config", "out of memory parsing config", .{});
        } else if (diag.line > 0) {
            failure.set("ConfigInvalid", options.config_path, null, "config", "line {d}: {s}", .{ diag.line, diag.message });
        } else {
            failure.set("ConfigInvalid", options.config_path, null, "config", "{s}", .{@errorName(err)});
        }
        printRestoreFailureFor(options, failure, false, "", "");
        return error.Reported;
    };
    if (config.credentials.key_file) |key_path| {
        credential_key.checkKeyPathOutsideDatabase(arena, key_path, config.database.path) catch |err| {
            const name = if (err == error.KeyInsideDatabase) "KeyInsideDatabase" else "KeyPathInvalid";
            failure.set(
                name,
                key_path,
                "credentials",
                "key file",
                "key file must be outside database directory {s} ({s})",
                .{ config.database.path, @errorName(err) },
            );
            printRestoreFailureFor(options, failure, false, "", config.database.path);
            return error.Reported;
        };
    }
    const expected_uid: u32 = @intCast(std.posix.geteuid());
    if (!options.check) {
        const outcome = restore_mod.run(.{
            .backup_path = options.backup_path,
            .target_path = config.database.path,
            .map_size = config.database.map_size,
            .key_file = config.credentials.key_file,
            .expected_uid = expected_uid,
            .replace = options.replace,
        });
        switch (outcome) {
            .failed => |failed| {
                failure.* = failed.failure;
                printRestoreFailureFor(
                    options,
                    failure,
                    failed.target_changed,
                    failed.preservedName(),
                    config.database.path,
                );
                return error.Reported;
            },
            .ok => |res| {
                if (!emitRestoreSuccess(out, options, config.database.path, &res.check, res.preservedName())) {
                    return error.RestoreCompleted;
                }
                return;
            },
        }
    }
    const directory = backup_validate.openDirectory(options.backup_path, expected_uid, failure) orelse {
        printRestoreFailureFor(options, failure, false, "", config.database.path);
        return error.Reported;
    };
    defer std.posix.close(directory.fd);
    const outcome = backup_validate.validateBackupDirectory(directory, .{
        .map_size = config.database.map_size,
        .key_file = config.credentials.key_file,
        .expected_uid = expected_uid,
    });
    switch (outcome) {
        .failed => |f| {
            failure.* = f;
            printRestoreFailureFor(options, failure, false, "", config.database.path);
            return error.Reported;
        },
        .ok => |res| {
            if (res.status == .credential_checks_not_run) {
                switch (res.partial_reason) {
                    .key_file_not_configured => failure.set(
                        "CredentialChecksNotRun",
                        "data.mdb",
                        "credentials",
                        "credential check record",
                        "[credentials] key_file is not configured; structural checks passed; credential checks were not run; backup is not fully verified",
                        .{},
                    ),
                    .key_file_not_found => failure.set(
                        "CredentialChecksNotRun",
                        "data.mdb",
                        "credentials",
                        "credential check record",
                        "key file {s} not found; structural checks passed; credential checks were not run; backup is not fully verified",
                        .{config.credentials.key_file orelse "(unset)"},
                    ),
                    .none => failure.set(
                        "CredentialChecksNotRun",
                        "data.mdb",
                        "credentials",
                        "credential check record",
                        "structural checks passed; credential checks were not run; backup is not fully verified",
                        .{},
                    ),
                }
                printRestoreFailureFor(options, failure, false, "", config.database.path);
                try printRestoreReport(out, options.backup_path, &res);
                try out.writeAll("verified: no (credential checks were not run)\n");
                return error.Reported;
            }
            try printRestoreReport(out, options.backup_path, &res);
            try out.writeAll("verified: yes\n");
        },
    }
}

fn writeKeygenInvalidFile(
    w: *std.Io.Writer,
    path: []const u8,
    err: anyerror,
    diag: *const credential_key.Diagnostic,
) !void {
    switch (err) {
        error.OwnerMismatch, error.InvalidMode => try w.print(
            "idctl: keygen: {s}: created file is invalid ({s}): " ++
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
        else => try w.print(
            "idctl: keygen: {s}: created file is invalid ({s}, line {d}: {s})\n",
            .{ path, @errorName(err), diag.line, diag.reason },
        ),
    }
}

fn printKeygenInvalidFile(
    path: []const u8,
    err: anyerror,
    diag: *const credential_key.Diagnostic,
) void {
    var buf: [256]u8 = undefined;
    const w = std.debug.lockStderrWriter(&buf);
    defer std.debug.unlockStderrWriter();
    writeKeygenInvalidFile(w, path, err, diag) catch return;
}

fn removeKeygenFile(path: []const u8, cause: anyerror) error{Reported} {
    std.posix.unlink(path) catch |cleanup_err| {
        std.debug.print(
            "idctl: keygen: {s}: created key file exists and could not be removed " ++
                "after {s} (unlink failed: {s})\n",
            .{ path, @errorName(cause), @errorName(cleanup_err) },
        );
        return error.Reported;
    };
    return error.Reported;
}

fn reportKeygenPrintFailure(path: []const u8, err: anyerror) error{Reported} {
    std.debug.print(
        "idctl: keygen: {s}: created key file exists but the key id could not be printed ({s})\n",
        .{ path, @errorName(err) },
    );
    return error.Reported;
}

fn cmdKeygen(allocator: std.mem.Allocator, c: anytype, out: *std.Io.Writer) !void {
    var key: [credential_crypto.KEY_BYTES]u8 = undefined;
    defer crypto.secureZero(&key);
    std.crypto.random.bytes(&key);
    var key_id: u32 = 0;
    var attempts: u8 = 0;
    while (key_id == 0) {
        if (attempts == 8) {
            std.debug.print(
                "idctl: keygen: {s}: could not draw a nonzero key id\n",
                .{c.out},
            );
            return error.Reported;
        }
        attempts += 1;
        std.crypto.random.bytes(std.mem.asBytes(&key_id));
    }
    var failure: credential_key.SyscallFailure = .{};
    credential_key.createKeyFile(c.out, key_id, &key, &failure) catch |err| {
        if (failure.call.len != 0) {
            std.debug.print(
                "idctl: keygen: {s}: {s} ({s}, errno {d})\n",
                .{ c.out, @errorName(err), failure.call, @intFromEnum(failure.errno) },
            );
        } else {
            std.debug.print(
                "idctl: keygen: {s}: {s}\n",
                .{ c.out, @errorName(err) },
            );
        }
        return error.Reported;
    };

    var ring: credential_crypto.KeyRing = .{};
    defer ring.wipe();
    var diag: credential_key.Diagnostic = .{};
    const expected_uid: u32 = @intCast(std.posix.geteuid());
    credential_key.loadKeyFile(allocator, c.out, expected_uid, &ring, &diag) catch |err| {
        printKeygenInvalidFile(c.out, err, &diag);
        return removeKeygenFile(c.out, err);
    };
    const stored = ring.lookup(key_id) orelse {
        std.debug.print(
            "idctl: keygen: {s}: created file does not contain the key\n",
            .{c.out},
        );
        return removeKeygenFile(c.out, error.VerificationFailed);
    };
    if (ring.active_key_id != key_id or !std.mem.eql(u8, stored, &key)) {
        std.debug.print(
            "idctl: keygen: {s}: created file does not match the key\n",
            .{c.out},
        );
        return removeKeygenFile(c.out, error.VerificationFailed);
    }
    out.print("{x:0>8}\n", .{key_id}) catch |err|
        return reportKeygenPrintFailure(c.out, err);
    out.flush() catch |err| return reportKeygenPrintFailure(c.out, err);
}

fn run(ctx: *Ctx, command: Command) !void {
    switch (command) {
        .help => try printUsage(ctx.out),
        .adduser => |c| try cmdAdduser(ctx, c),
        .deluser => |c| try cmdDeluser(ctx, c),
        .getuser => |c| try cmdGetuser(ctx, c),
        .sethandle => |c| try cmdSethandle(ctx, c),
        .addgroup => |c| try cmdAddgroup(ctx, c),
        .delgroup => |c| try cmdDelgroup(ctx, c),
        .getgroup => |c| try cmdGetgroup(ctx, c),
        .addedge => |c| try cmdAddedge(ctx, c),
        .deledge => |c| try cmdDeledge(ctx, c),
        .hasedge => |c| try cmdHasedge(ctx, c),
        .getedge => |c| try cmdGetedge(ctx, c),
        .haspath => |c| try cmdHaspath(ctx, c),
        .reachable => |c| try cmdReachable(ctx, c),
        .passwd => |id| try cmdPasswd(ctx, id),
        .verify => |id| try cmdVerify(ctx, id),
        .totp => |c| try cmdTotp(ctx, c),
        .rmcred => |c| try cmdRmcred(ctx, c),
        .keygen => |c| try cmdKeygen(ctx.allocator, c, ctx.out),
        .backup => try cmdBackup(ctx),
        .audit => |c| try cmdAudit(ctx, c),
        .restore => unreachable,
    }
}

fn printUsage(out: *std.Io.Writer) !void {
    try out.writeAll(
        \\idctl: Identity Database Control Tool
        \\Usage: idctl [--socket <path> | --tls <host:port> <tls options>] <command> [options]
        \\TLS options:
        \\  --tls HOST:PORT             mutual-TLS server (IPv6: [address]:port)
        \\  --tls-cert PATH            client certificate chain (required with --tls)
        \\  --tls-key PATH             client private key (required with --tls)
        \\  --tls-ca PATH              server CA bundle (required with --tls)
        \\  --tls-server-uri URI       exact server URI SAN (required with --tls)
        \\  --tls-crl PATH             optional server certificate CRL bundle
        \\  --connect-timeout-ms N     TCP connect deadline (default 5000)
        \\  --handshake-timeout-ms N   TLS handshake deadline (default 5000)
        \\  --reply-timeout-ms N       request write and reply deadline (default 30000)
        \\--socket and all TLS options are mutually exclusive.
        \\Commands:
        \\  adduser <handle> <display_name> [--email <email>]
        \\  deluser <id>
        \\  getuser <id> | --handle <handle> | --email <email>
        \\  sethandle <id> <handle> | sethandle <id> --clear
        \\  addgroup <name> [--description <text>] [--type group|role|ou]
        \\  delgroup <id>
        \\  getgroup <id> | --name <name>
        \\  addedge <from> <edge_type> <to> [--data <data>]
        \\  deledge <from> <edge_type> <to>
        \\  hasedge <from> <edge_type> <to>
        \\  getedge <from> <edge_type> <to>
        \\  haspath <start> <target> <edge_type> [--depth N]
        \\  reachable <start> <edge_type> [--depth N]
        \\  passwd <id>
        \\  verify <id>
        \\  totp <id> [--verify <code>]
        \\  rmcred <id> password|totp|webauthn|all
        \\  keygen --out <path>          create a key file offline
        \\  backup                       take a hot backup now
        \\  audit [status]               audit status as JSON
        \\  audit list|export [--limit N] [--start SEC --end SEC] [--max-pages N]
        \\                               export audit pages as JSON lines
        \\  audit --id <id> [--limit N] [--max-pages N]
        \\                               lookup records naming id via block filters
        \\  audit --client <name> [--start SEC --end SEC] [--limit N] [--max-pages N]
        \\                               export pages and filter client locally
        \\  audit --start SEC --end SEC [--limit N] [--max-pages N]
        \\                               query an inclusive second time range
        \\  audit expunge <id>           expunge id from audit log (Unix only;
        \\                               prompts for the id a second time and
        \\                               prints its summary receipt id)
        \\  restore --config <path> --backup <dir> [--replace]
        \\                               restore a backup offline
        \\  restore --check --config <path> --backup <dir>
        \\                               verify a backup offline (read only)
        \\restore --check exits 0 only when fully verified; restore exits 0 only
        \\after restoring; both exit 1 on failure or partial verification (for
        \\example when credential checks do not run), and 2 on usage. Named
        \\failures report file, namespace and record kind; see
        \\doc/design/backup-restore.md section 10 for verification failures and
        \\section 8 for restore failures.
        \\Use --help with any command position for this text.
        \\
    );
}

fn writeUsageError(out: *std.Io.Writer, diag: Diagnostic) !void {
    try out.writeAll("idctl: ");
    try writeEscaped(out, diag.message);
    if (diag.arg.len != 0) {
        try out.writeAll(": ");
        try writeEscaped(out, diag.arg);
    }
    try out.writeByte('\n');
    try out.writeAll(
        "usage: idctl [--socket <path> | --tls <host:port> <tls options>] " ++
            "<command> [options]\n",
    );
}

fn usageError(diag: Diagnostic) void {
    var buf: [1024]u8 = undefined;
    const w = std.debug.lockStderrWriter(&buf);
    defer std.debug.unlockStderrWriter();
    writeUsageError(w, diag) catch return;
}

fn reportRunFailure(err: anyerror) void {
    if (err != error.Reported)
        std.debug.print("idctl: {s}\n", .{@errorName(err)});
}

fn reportTlsFileError(option: []const u8, path: []const u8, reason: []const u8) void {
    std.debug.print("idctl: {s}: cannot use {s}: {s}\n", .{ option, path, reason });
}

fn reportTlsConnectError(opts: client_mod.TlsOptions, err: anyerror) void {
    switch (err) {
        error.InvalidClientCertificate => reportTlsFileError(
            "--tls-cert",
            opts.cert_file,
            "invalid certificate chain",
        ),
        error.ClientCertificateNotFound => reportTlsFileError(
            "--tls-cert",
            opts.cert_file,
            "no such file",
        ),
        error.ClientCertificatePermissionDenied => reportTlsFileError(
            "--tls-cert",
            opts.cert_file,
            "permission denied",
        ),
        error.ClientCertificateIsDirectory => reportTlsFileError(
            "--tls-cert",
            opts.cert_file,
            "is a directory",
        ),
        error.InvalidClientKey => reportTlsFileError(
            "--tls-key",
            opts.key_file,
            "invalid private key",
        ),
        error.ClientKeyNotFound => reportTlsFileError("--tls-key", opts.key_file, "no such file"),
        error.ClientKeyPermissionDenied => reportTlsFileError(
            "--tls-key",
            opts.key_file,
            "permission denied",
        ),
        error.ClientKeyIsDirectory => reportTlsFileError(
            "--tls-key",
            opts.key_file,
            "is a directory",
        ),
        error.EncryptedClientKey => reportTlsFileError(
            "--tls-key",
            opts.key_file,
            "the key is encrypted, a key without a passphrase is needed",
        ),
        error.ClientCertificateKeyMismatch => std.debug.print(
            "idctl: --tls-cert {s} and --tls-key {s}: key does not match certificate\n",
            .{ opts.cert_file, opts.key_file },
        ),
        error.InvalidServerCa => reportTlsFileError("--tls-ca", opts.ca_file, "invalid CA bundle"),
        error.ServerCaNotFound => reportTlsFileError("--tls-ca", opts.ca_file, "no such file"),
        error.ServerCaPermissionDenied => reportTlsFileError(
            "--tls-ca",
            opts.ca_file,
            "permission denied",
        ),
        error.ServerCaIsDirectory => reportTlsFileError(
            "--tls-ca",
            opts.ca_file,
            "is a directory",
        ),
        error.InvalidCrlFile => reportTlsFileError(
            "--tls-crl",
            opts.crl_file orelse "(unset)",
            "invalid CRL bundle",
        ),
        error.CrlFileNotFound => reportTlsFileError(
            "--tls-crl",
            opts.crl_file orelse "(unset)",
            "no such file",
        ),
        error.CrlFilePermissionDenied => reportTlsFileError(
            "--tls-crl",
            opts.crl_file orelse "(unset)",
            "permission denied",
        ),
        error.CrlFileIsDirectory => reportTlsFileError(
            "--tls-crl",
            opts.crl_file orelse "(unset)",
            "is a directory",
        ),
        else => std.debug.print(
            "idctl: cannot connect to {s}:{d}: {s}\n",
            .{ opts.host, opts.port, @errorName(err) },
        ),
    }
}

fn realMain(allocator: std.mem.Allocator) u8 {
    const args = std.process.argsAlloc(allocator) catch {
        std.debug.print("idctl: out of memory while reading arguments\n", .{});
        return 1;
    };
    defer std.process.argsFree(allocator, args);
    var stdout_buf: [4096]u8 = undefined;
    defer crypto.secureZero(&stdout_buf);
    // Streaming stdout honors a redirected file offset shared with earlier output.
    var stdout_file = std.fs.File.stdout().writerStreaming(&stdout_buf);
    const out = &stdout_file.interface;
    var diag: Diagnostic = .{};
    const invocation = parseArgs(args, &diag) catch {
        usageError(diag);
        return 2;
    };
    if (invocation.command == .help) {
        printUsage(out) catch return 1;
        out.flush() catch return 1;
        return 0;
    }
    if (invocation.command == .keygen) {
        cmdKeygen(allocator, invocation.command.keygen, out) catch |e| {
            reportRunFailure(e);
            return 1;
        };
        return 0;
    }
    if (invocation.command == .restore) {
        const sa = std.posix.Sigaction{
            .handler = .{ .handler = std.posix.SIG.IGN },
            .mask = std.posix.sigemptyset(),
            .flags = 0,
        };
        std.posix.sigaction(std.posix.SIG.PIPE, &sa, null);
        var restore_failure: backup_validate.Failure = .{};
        cmdRestore(allocator, invocation.command.restore, out, &restore_failure) catch |e| {
            if (e == error.RestoreCompleted) return 0;
            out.flush() catch {};
            reportRunFailure(e);
            return 1;
        };
        out.flush() catch return 1;
        return 0;
    }
    var client: Client = undefined;
    if (invocation.tls) |tls_opts| {
        client = Client.connectTls(allocator, tls_opts) catch |e| {
            reportTlsConnectError(tls_opts, e);
            return 1;
        };
    } else {
        client = Client.connect(allocator, invocation.socket_path) catch |e| {
            std.debug.print(
                "idctl: cannot connect to {s}: {s}\n",
                .{ invocation.socket_path, @errorName(e) },
            );
            return 1;
        };
    }
    defer client.close();
    var ctx: Ctx = .{ .allocator = allocator, .client = &client, .out = out };
    return runCommandExit(&ctx, invocation.command);
}

fn runCommandExit(ctx: *Ctx, command: Command) u8 {
    run(ctx, command) catch |e| {
        reportRunFailure(e);
        return 1;
    };
    ctx.out.flush() catch return 1;
    return 0;
}

test "audit command parses modes and rejects invalid combinations" {
    try std.testing.expectEqual(AuditMode.status, (try parseTestInvocation(&.{
        "idctl", "audit",
    })).command.audit.mode);
    try std.testing.expectEqual(AuditMode.status, (try parseTestInvocation(&.{
        "idctl", "audit", "status",
    })).command.audit.mode);
    try std.testing.expectEqual(AuditMode.all, (try parseTestInvocation(&.{
        "idctl", "audit", "export",
    })).command.audit.mode);
    const by_id = try parseTestInvocation(&.{ "idctl", "audit", "--id", "svc:a", "--limit", "7" });
    try std.testing.expectEqual(AuditMode.by_id, by_id.command.audit.mode);
    try std.testing.expectEqual(@as(u16, 7), by_id.command.audit.limit);
    const by_client = try parseTestInvocation(&.{
        "idctl", "audit", "--client", "smoke", "--start", "10", "--end", "20",
    });
    try std.testing.expectEqual(AuditMode.by_client, by_client.command.audit.mode);
    try std.testing.expectEqual(@as(u64, 10), by_client.command.audit.start_sec);
    try std.testing.expectEqual(@as(u64, 20), by_client.command.audit.end_sec);
    const export_default = (try parseTestInvocation(&.{ "idctl", "audit", "export" })).command.audit;
    try std.testing.expectEqual(@as(u16, protocol.AUDIT_PAGE_RECORDS_MAX), export_default.limit);
    const limit_max = (try parseTestInvocation(&.{ "idctl", "audit", "export", "--limit", "16" })).command.audit;
    try std.testing.expectEqual(@as(u16, 16), limit_max.limit);
    const tr = try parseTestInvocation(&.{
        "idctl", "audit", "--start", "1", "--end", "2",
    });
    try std.testing.expectEqual(AuditMode.time_range, tr.command.audit.mode);

    const cases = [_]struct { args: []const []const u8, message: []const u8 }{
        .{ .args = &.{ "idctl", "audit", "status", "--limit", "5" }, .message = "status takes no options" },
        .{ .args = &.{ "idctl", "audit", "--id", "a", "--client", "c" }, .message = "incompatible audit options" },
        .{ .args = &.{ "idctl", "audit", "--client", "bad name" }, .message = "bad --client" },
        .{ .args = &.{ "idctl", "audit", "--limit", "17" }, .message = "bad --limit" },
        .{ .args = &.{ "idctl", "audit", "--limit", "65" }, .message = "bad --limit" },
        .{ .args = &.{ "idctl", "audit", "--limit", "0" }, .message = "bad --limit" },
        .{ .args = &.{ "idctl", "audit", "--start", "5" }, .message = "--end requires --start" },
        .{ .args = &.{ "idctl", "audit", "--end", "5" }, .message = "--start requires --end" },
        .{ .args = &.{ "idctl", "audit", "--start", "9", "--end", "5" }, .message = "bad time range" },
        .{ .args = &.{ "idctl", "audit", "--client", "smoke", "--start", "0", "--end", "0" }, .message = "client time range cannot be 0 0" },
        .{ .args = &.{ "idctl", "audit", "--id", "a", "--id", "b" }, .message = "repeated option" },
        .{ .args = &.{ "idctl", "audit", "--max-pages", "0" }, .message = "bad --max-pages" },
    };
    for (cases) |case| {
        var diag: Diagnostic = .{};
        try std.testing.expectError(error.Usage, parseArgs(case.args, &diag));
        try std.testing.expectEqualStrings(case.message, diag.message);
    }
}

const RefuseSecondCursorServer = struct {
    fd: std.posix.fd_t,
    err: ?anyerror = null,

    fn run(self: *RefuseSecondCursorServer) void {
        self.serve() catch |e| {
            self.err = e;
        };
        std.posix.close(self.fd);
    }

    fn serve(self: *RefuseSecondCursorServer) !void {
        const allocator = std.testing.allocator;
        var f1 = (try protocol.readFrameFd(allocator, self.fd)).?;
        defer f1.deinit(allocator);
        if (f1.tag != .audit_query) return error.UnexpectedRequestTag;
        const q1 = try protocol.decodeAuditQueryFields(f1.payload);
        if (q1.kind != .all or q1.cursor.phase != .start) return error.UnexpectedCursor;

        var payload_buf: [protocol.AUDIT_PAGE_BYTES_MAX]u8 = undefined;
        // Cursor position 5000 from the old log exceeds next_seq = 10 after a
        // restore between pages, which the server must refuse on page 2.
        var page: protocol.AuditPageResult = .{
            .more = true,
            .next_cursor = .{ .phase = .scan, .after_seq = 5000, .after_block = 1 },
        };
        const p1 = try protocol.encodeAuditPageResultFixed(&payload_buf, .all, &page);
        try protocol.writeFrameFd(self.fd, f1.request_id, .audit_page_result, p1);

        var f2 = (try protocol.readFrameFd(allocator, self.fd)).?;
        defer f2.deinit(allocator);
        if (f2.tag != .audit_query) return error.UnexpectedRequestTag;
        const q2 = try protocol.decodeAuditQueryFields(f2.payload);
        if (q2.cursor.phase != .scan or q2.cursor.after_seq != 5000) {
            return error.UnexpectedCursor;
        }
        const msg = "AuditCursorSequence";
        var err_payload: [3 + msg.len]u8 = undefined;
        err_payload[0] = @intFromEnum(protocol.ErrorCode.invalid_request);
        std.mem.writeInt(u16, err_payload[1..3], msg.len, .little);
        @memcpy(err_payload[3..], msg);
        try protocol.writeFrameFd(self.fd, f2.request_id, .err, &err_payload);
    }
};

test "idctl audit export exits non-zero when server refuses a cursor halfway" {
    var fds: [2]std.posix.fd_t = undefined;
    if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) {
        return error.SocketpairFailed;
    }

    var server = RefuseSecondCursorServer{ .fd = fds[1] };
    const thread = try std.Thread.spawn(.{}, RefuseSecondCursorServer.run, .{&server});
    var client: Client = .{ .fd = fds[0], .allocator = std.testing.allocator };
    defer client.close();

    var out_buf: [8192]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_buf);
    var ctx: Ctx = .{ .allocator = std.testing.allocator, .client = &client, .out = &w };
    const export_cmd = (try parseTestInvocation(&.{ "idctl", "audit", "export" })).command;

    const rc = runCommandExit(&ctx, export_cmd);
    thread.join();
    if (server.err) |e| return e;
    try std.testing.expectEqual(@as(u8, 1), rc);
    const last = client.lastError() orelse return error.MissingServerError;
    try std.testing.expectEqual(protocol.ErrorCode.invalid_request, last.code);
    try std.testing.expectEqualStrings("AuditCursorSequence", last.message);
}

const FakeAuditPages = struct {
    values: [3][]const u8,
    mode: enum { two_pages, always_more, stall, fail_second } = .two_pages,
    calls: usize = 0,

    fn fill(out: *protocol.AuditPageResult, idx: usize, seq: u64, value: []const u8) void {
        out.items[idx] = .{ .sequence = seq, .part = 0, .value = value };
    }

    fn run(
        self: *FakeAuditPages,
        req: *const protocol.AuditQuery,
        out: *protocol.AuditPageResult,
    ) anyerror!void {
        const call = self.calls;
        self.calls += 1;
        if (self.mode == .fail_second and call == 1) {
            return error.SimulatedServerFailure;
        }
        out.* = .{ .next_cursor = .{ .phase = .end } };
        switch (self.mode) {
            .two_pages => {
                if (call == 0) {
                    fill(out, 0, 1, self.values[0]);
                    fill(out, 1, 2, self.values[1]);
                    out.item_count = 2;
                    out.more = true;
                    out.next_cursor = .{ .phase = .scan, .after_seq = 3, .after_part = 0 };
                } else {
                    fill(out, 0, 3, self.values[2]);
                    out.item_count = 1;
                    out.more = false;
                    out.next_cursor = .{ .phase = .end };
                }
            },
            .always_more => {
                fill(out, 0, @intCast(call * 2 + 1), self.values[0]);
                out.item_count = 1;
                out.more = true;
                out.next_cursor = .{
                    .phase = .scan,
                    .after_seq = @intCast((call + 1) * 2 + 1),
                    .after_part = 0,
                };
            },
            .stall => {
                fill(out, 0, 1, self.values[0]);
                out.item_count = 1;
                out.more = true;
                out.next_cursor = req.cursor;
            },
            .fail_second => {
                fill(out, 0, 1, self.values[0]);
                out.item_count = 1;
                out.more = true;
                out.next_cursor = .{ .phase = .scan, .after_seq = 3, .after_part = 0 };
            },
        }
    }
};

fn fakeAuditPage(
    raw_ctx: *anyopaque,
    req: *const protocol.AuditQuery,
    out: *protocol.AuditPageResult,
    scratch: []u8,
) anyerror!void {
    _ = scratch;
    const fake: *FakeAuditPages = @ptrCast(@alignCast(raw_ctx));
    return fake.run(req, out);
}

test "audit pager filters client, emits safe JSON and detects incomplete pages" {
    const bad_id = "svc:a\n\x1b\x7f\xc2\x9b\"\\";
    var raw_buf: [3][audit_store.RECORD_MAX_BYTES]u8 = undefined;
    var values: [3][]const u8 = undefined;
    const ids = [_][]const u8{ bad_id, "svc:b", "svc:c" };
    const clients = [_][]const u8{ "alice", "bob", "alice" };
    for (&raw_buf, &values, 0..) |*buf, *slot, i| {
        const fields = audit_store.RecordFields{
            .op = .set_password,
            .wall_sec = 100 + @as(u64, @intCast(i)),
            .guard_sec = 100,
            .log_id = [_]u8{0x22} ** 16,
            .client = clients[i],
            .transport = 1,
            .peer_uid = 1001,
            .id = ids[i],
        };
        slot.* = try audit_store.encodeRecord(buf, &fields);
    }

    var fake = FakeAuditPages{ .values = values };
    const io = AuditPageIo{
        .ctx = &fake,
        .query_fn = fakeAuditPage,
        .allocator = std.testing.allocator,
    };
    var out_buf: [32768]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_buf);
    const summary = try runAuditPager(io, .{
        .mode = .by_client,
        .value = "alice",
        .limit = 16,
    }, &w);
    try std.testing.expectEqual(@as(u64, 2), summary.pages);
    try std.testing.expectEqual(@as(u64, 2), summary.emitted);
    const text = w.buffered();
    for (text) |b| {
        try std.testing.expect(b == '\n' or (b >= 0x20 and b <= 0x7e));
    }

    var lines = std.mem.splitScalar(u8, text, '\n');
    var seen: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, line, .{});
        defer parsed.deinit();
        try std.testing.expectEqualStrings("alice", parsed.value.object.get("client").?.string);
        if (seen == 0) {
            try std.testing.expectEqualStrings(bad_id, parsed.value.object.get("id").?.string);
        }
        seen += 1;
    }
    try std.testing.expectEqual(@as(usize, 2), seen);

    var fake_loop = FakeAuditPages{ .values = values, .mode = .always_more };
    const loop_io = AuditPageIo{
        .ctx = &fake_loop,
        .query_fn = fakeAuditPage,
        .allocator = std.testing.allocator,
    };
    w = std.Io.Writer.fixed(&out_buf);
    try std.testing.expectError(error.AuditExportIncomplete, runAuditPager(loop_io, .{
        .mode = .all,
        .max_pages = 2,
    }, &w));
    try std.testing.expectEqual(@as(usize, 2), fake_loop.calls);

    var fake_stall = FakeAuditPages{ .values = values, .mode = .stall };
    const stall_io = AuditPageIo{
        .ctx = &fake_stall,
        .query_fn = fakeAuditPage,
        .allocator = std.testing.allocator,
    };
    w = std.Io.Writer.fixed(&out_buf);
    try std.testing.expectError(error.AuditExportIncomplete, runAuditPager(stall_io, .{
        .mode = .all,
    }, &w));

    var fake_fail = FakeAuditPages{ .values = values, .mode = .fail_second };
    const fail_io = AuditPageIo{
        .ctx = &fake_fail,
        .query_fn = fakeAuditPage,
        .allocator = std.testing.allocator,
    };
    w = std.Io.Writer.fixed(&out_buf);
    try std.testing.expectError(error.SimulatedServerFailure, runAuditPager(fail_io, .{
        .mode = .all,
    }, &w));

    // Status JSON explicitly renders step-three fields as not_available.
    w = std.Io.Writer.fixed(&out_buf);
    const st = protocol.AuditStatus{ .has_records = false, .record_count = 0 };
    try writeAuditStatusJson(&w, &st);
    var parsed_status = try std.json.parseFromSlice(
        std.json.Value,
        std.testing.allocator,
        w.buffered(),
        .{},
    );
    defer parsed_status.deinit();
    try std.testing.expectEqualStrings(
        "not_available",
        parsed_status.value.object.get("retention").?.string,
    );
    try std.testing.expectEqualStrings(
        "not_available",
        parsed_status.value.object.get("file_size_bytes").?.string,
    );
    try std.testing.expectEqualStrings(
        "not_available",
        parsed_status.value.object.get("fs_free_bytes").?.string,
    );
}

fn exitCode(run_code: u8, leaked: bool) u8 {
    return if (leaked) 1 else run_code;
}

pub fn main() u8 {
    if (!stack_guard.seeded()) {
        std.debug.print("idctl: stack protector guard is not randomized\n", .{});
        return 1;
    }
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

fn parseTestInvocation(args: []const []const u8) !Invocation {
    var diag: Diagnostic = .{};
    return parseArgs(args, &diag);
}

test "parseArgs accepts every command's valid forms" {
    const edge_value: Edge = .{ .from = "a", .edge_type = "e", .to = "b" };
    const Case = struct { args: []const []const u8, command: Command };
    const cases = [_]Case{
        .{
            .args = &.{ "idctl", "adduser", "alice", "Alice", "--email", "a@x" },
            .command = .{ .adduser = .{
                .handle = "alice",
                .display_name = "Alice",
                .email = "a@x",
            } },
        },
        .{ .args = &.{ "idctl", "deluser", "u" }, .command = .{ .deluser = "u" } },
        .{
            .args = &.{ "idctl", "getuser", "u" },
            .command = .{ .getuser = .{ .id = "u" } },
        },
        .{
            .args = &.{ "idctl", "getuser", "--handle", "h" },
            .command = .{ .getuser = .{ .handle = "h" } },
        },
        .{
            .args = &.{ "idctl", "getuser", "--email", "e" },
            .command = .{ .getuser = .{ .email = "e" } },
        },
        .{
            .args = &.{ "idctl", "sethandle", "u", "h" },
            .command = .{ .sethandle = .{ .id = "u", .handle = "h" } },
        },
        .{
            .args = &.{ "idctl", "sethandle", "u", "--clear" },
            .command = .{ .sethandle = .{ .id = "u", .handle = null } },
        },
        .{
            .args = &.{ "idctl", "addgroup", "g", "--description", "d", "--type", "role" },
            .command = .{ .addgroup = .{
                .name = "g",
                .description = "d",
                .group_type = 1,
            } },
        },
        .{ .args = &.{ "idctl", "delgroup", "g" }, .command = .{ .delgroup = "g" } },
        .{
            .args = &.{ "idctl", "getgroup", "g" },
            .command = .{ .getgroup = .{ .id = "g" } },
        },
        .{
            .args = &.{ "idctl", "getgroup", "--name", "g" },
            .command = .{ .getgroup = .{ .name = "g" } },
        },
        .{
            .args = &.{ "idctl", "addedge", "a", "e", "b", "--data", "d" },
            .command = .{ .addedge = .{ .edge = edge_value, .data = "d" } },
        },
        .{
            .args = &.{ "idctl", "deledge", "a", "e", "b" },
            .command = .{ .deledge = edge_value },
        },
        .{
            .args = &.{ "idctl", "hasedge", "a", "e", "b" },
            .command = .{ .hasedge = edge_value },
        },
        .{
            .args = &.{ "idctl", "getedge", "a", "e", "b" },
            .command = .{ .getedge = edge_value },
        },
        .{
            .args = &.{ "idctl", "haspath", "a", "b", "e", "--depth", "3" },
            .command = .{ .haspath = .{
                .start = "a",
                .target = "b",
                .edge_type = "e",
                .max_depth = 3,
            } },
        },
        .{
            .args = &.{ "idctl", "reachable", "a", "e" },
            .command = .{ .reachable = .{
                .start = "a",
                .edge_type = "e",
                .max_depth = 8,
            } },
        },
        .{ .args = &.{ "idctl", "passwd", "u" }, .command = .{ .passwd = "u" } },
        .{ .args = &.{ "idctl", "verify", "u" }, .command = .{ .verify = "u" } },
        .{
            .args = &.{ "idctl", "totp", "u" },
            .command = .{ .totp = .{ .id = "u", .code = null } },
        },
        .{
            .args = &.{ "idctl", "totp", "u", "--verify", "123456" },
            .command = .{ .totp = .{ .id = "u", .code = "123456" } },
        },
        .{
            .args = &.{ "idctl", "rmcred", "u", "password" },
            .command = .{ .rmcred = .{ .id = "u", .kind = .password } },
        },
        .{
            .args = &.{ "idctl", "rmcred", "u", "totp" },
            .command = .{ .rmcred = .{ .id = "u", .kind = .totp } },
        },
        .{
            .args = &.{ "idctl", "rmcred", "u", "webauthn" },
            .command = .{ .rmcred = .{ .id = "u", .kind = .webauthn } },
        },
        .{
            .args = &.{ "idctl", "rmcred", "u", "all" },
            .command = .{ .rmcred = .{ .id = "u", .kind = .all } },
        },
        .{
            .args = &.{ "idctl", "keygen", "--out", "/tmp/identityd.key" },
            .command = .{ .keygen = .{ .out = "/tmp/identityd.key" } },
        },
        .{ .args = &.{ "idctl", "backup" }, .command = .backup },
        .{
            .args = &.{ "idctl", "restore", "--check", "--config", "/etc/identityd.conf", "--backup", "/var/backups/identityd/backup-20261223T010203Z-1" },
            .command = .{ .restore = .{
                .check = true,
                .config_path = "/etc/identityd.conf",
                .backup_path = "/var/backups/identityd/backup-20261223T010203Z-1",
            } },
        },
        .{
            .args = &.{ "idctl", "restore", "--backup", "/b", "--config", "/c", "--check" },
            .command = .{ .restore = .{
                .check = true,
                .config_path = "/c",
                .backup_path = "/b",
            } },
        },
        .{
            .args = &.{ "idctl", "restore", "--config", "/c", "--backup", "/b" },
            .command = .{ .restore = .{
                .check = false,
                .replace = false,
                .config_path = "/c",
                .backup_path = "/b",
            } },
        },
        .{
            .args = &.{ "idctl", "restore", "--replace", "--config", "/c", "--backup", "/b" },
            .command = .{ .restore = .{
                .check = false,
                .replace = true,
                .config_path = "/c",
                .backup_path = "/b",
            } },
        },
    };
    for (cases) |case| {
        const got = try parseTestInvocation(case.args);
        try std.testing.expectEqualDeep(case.command, got.command);
    }
    const sock = try parseTestInvocation(&.{
        "idctl", "hasedge", "a", "e", "b", "--socket", "/s",
    });
    try std.testing.expectEqualStrings("/s", sock.socket_path);
    const help = try parseTestInvocation(&.{ "idctl", "--help" });
    try std.testing.expect(help.command == .help);
}

test "parseArgs reports usage errors" {
    const Case = struct { args: []const []const u8, message: []const u8 };
    const cases = [_]Case{
        .{ .args = &.{ "idctl", "nope" }, .message = "unknown command" },
        .{
            .args = &.{ "idctl", "deluser", "x", "--oops" },
            .message = "unknown option",
        },
        .{
            .args = &.{ "idctl", "adduser", "h", "n", "--email" },
            .message = "missing option value",
        },
        .{
            .args = &.{ "idctl", "deluser", "x", "y" },
            .message = "wrong number of arguments",
        },
        .{
            .args = &.{ "idctl", "haspath", "a", "b", "e", "--depth", "0" },
            .message = "bad --depth",
        },
        .{
            .args = &.{ "idctl", "haspath", "a", "b", "e", "--depth", "x" },
            .message = "bad --depth",
        },
        .{
            .args = &.{ "idctl", "addgroup", "g", "--type", "nope" },
            .message = "bad --type",
        },
        .{ .args = &.{ "idctl", "--socket" }, .message = "missing option value" },
        .{
            .args = &.{ "idctl", "addgroup", "g", "--type", "role", "--type", "ou" },
            .message = "repeated option",
        },
        .{
            .args = &.{ "idctl", "rmcred", "u" },
            .message = "wrong number of arguments",
        },
        .{ .args = &.{ "idctl", "keygen" }, .message = "missing option" },
        .{
            .args = &.{ "idctl", "keygen", "--out" },
            .message = "missing option value",
        },
        .{
            .args = &.{ "idctl", "keygen", "--out", "a", "b" },
            .message = "wrong number of arguments",
        },
        .{
            .args = &.{ "idctl", "rmcred", "u", "bogus" },
            .message = "unknown credential kind",
        },
        .{
            .args = &.{ "idctl", "totp", "u", "--verify" },
            .message = "missing option value",
        },
        .{
            .args = &.{ "idctl", "totp", "u", "--verify", "123456", "extra" },
            .message = "wrong number of arguments",
        },
        .{
            .args = &.{ "idctl", "passwd", "u", "extra" },
            .message = "wrong number of arguments",
        },
        .{
            .args = &.{ "idctl", "restore", "--check", "--replace", "--config", "/c", "--backup", "/b" },
            .message = "--replace cannot be combined with --check",
        },
        .{
            .args = &.{ "idctl", "restore", "--check", "--config", "/c" },
            .message = "missing option",
        },
        .{
            .args = &.{ "idctl", "restore", "--check", "--backup", "/b" },
            .message = "missing option",
        },
        .{
            .args = &.{ "idctl", "restore", "--check", "--config", "/c", "--config", "/d", "--backup", "/b" },
            .message = "repeated option",
        },
        .{
            .args = &.{ "idctl", "backup", "extra" },
            .message = "wrong number of arguments",
        },
    };
    for (cases) |case| {
        var diag: Diagnostic = .{};
        try std.testing.expectError(error.Usage, parseArgs(case.args, &diag));
        try std.testing.expectEqualStrings(case.message, diag.message);
    }
}

test "parseArgs accepts mutual TLS settings and deadlines" {
    const invocation = try parseTestInvocation(&.{
        "idctl",
        "--tls",
        "identityd.example:9443",
        "--tls-cert",
        "client.pem",
        "--tls-key",
        "client.key",
        "--tls-ca",
        "issuing.pem",
        "--tls-server-uri",
        "identityd:server/main",
        "--tls-crl",
        "server.crl",
        "--connect-timeout-ms",
        "1200",
        "--handshake-timeout-ms",
        "2300",
        "--reply-timeout-ms",
        "3400",
        "getuser",
        "user:a",
    });
    const opts = invocation.tls.?;
    try std.testing.expectEqualStrings("identityd.example", opts.host);
    try std.testing.expectEqual(@as(u16, 9443), opts.port);
    try std.testing.expectEqualStrings("client.pem", opts.cert_file);
    try std.testing.expectEqualStrings("client.key", opts.key_file);
    try std.testing.expectEqualStrings("issuing.pem", opts.ca_file);
    try std.testing.expectEqualStrings("identityd:server/main", opts.server_uri);
    try std.testing.expectEqualStrings("server.crl", opts.crl_file.?);
    try std.testing.expectEqual(@as(u32, 1200), opts.connect_timeout_ms);
    try std.testing.expectEqual(@as(u32, 2300), opts.handshake_timeout_ms);
    try std.testing.expectEqual(@as(u32, 3400), opts.reply_timeout_ms);

    const ipv6 = try parseTestInvocation(&.{
        "idctl",            "--tls",                 "[::1]:9443",
        "--tls-cert",       "c",                     "--tls-key",
        "k",                "--tls-ca",              "ca",
        "--tls-server-uri", "identityd:server/main", "backup",
    });
    try std.testing.expectEqualStrings("::1", ipv6.tls.?.host);
    try std.testing.expectEqual(@as(u16, 9443), ipv6.tls.?.port);
}

test "parseArgs rejects incomplete or conflicting TLS settings" {
    const cases = [_]struct { args: []const []const u8, message: []const u8, arg: []const u8 }{
        .{
            .args = &.{ "idctl", "--tls-cert", "c", "backup" },
            .message = "missing option",
            .arg = "--tls",
        },
        .{
            .args = &.{ "idctl", "--tls", "localhost:9443", "backup" },
            .message = "missing option",
            .arg = "--tls-cert",
        },
        .{
            .args = &.{
                "idctl",            "--tls",                 "localhost:9443",
                "--tls-cert",       "",                      "--tls-key",
                "k",                "--tls-ca",              "ca",
                "--tls-server-uri", "identityd:server/main", "backup",
            },
            .message = "empty option value",
            .arg = "--tls-cert",
        },
        .{
            .args = &.{
                "idctl",            "--tls",                 "localhost:9443",
                "--tls-cert",       "c",                     "--tls-key",
                "k",                "--tls-ca",              "ca",
                "--tls-server-uri", "identityd:server/main", "--tls-crl",
                "",                 "backup",
            },
            .message = "empty option value",
            .arg = "--tls-crl",
        },
        .{
            .args = &.{ "idctl", "--socket", "/s", "--tls-cert", "c", "backup" },
            .message = "--socket cannot be combined with TLS options",
            .arg = "--socket",
        },
        .{
            .args = &.{ "idctl", "--tls", "localhost", "backup" },
            .message = "bad --tls",
            .arg = "localhost",
        },
        .{
            .args = &.{
                "idctl",            "--tls",                 "localhost:9443",
                "--tls-cert",       "c",                     "--tls-key",
                "k",                "--tls-ca",              "ca",
                "--tls-server-uri", "identityd:server/main", "--reply-timeout-ms",
                "0",                "backup",
            },
            .message = "bad timeout",
            .arg = "0",
        },
        .{
            .args = &.{
                "idctl",                 "--tls",     "localhost:9443",
                "--tls-cert",            "c",         "--tls-cert",
                "d",                     "--tls-key", "k",
                "--tls-ca",              "ca",        "--tls-server-uri",
                "identityd:server/main", "backup",
            },
            .message = "repeated option",
            .arg = "--tls-cert",
        },
    };
    for (cases) |case| {
        var diag: Diagnostic = .{};
        try std.testing.expectError(error.Usage, parseArgs(case.args, &diag));
        try std.testing.expectEqualStrings(case.message, diag.message);
        try std.testing.expectEqualStrings(case.arg, diag.arg);
    }
}

test "restore usage keeps exit codes and refers to the design for failure names" {
    var buf: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try printUsage(&w);
    const text = w.buffered();
    try std.testing.expect(std.mem.indexOf(u8, text, "restore --check exits 0 only when fully verified") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "doc/design/backup-restore.md section 10") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "BackupDirectoryOpenFailed") == null);
    try std.testing.expect(std.mem.indexOf(u8, text, "CredentialChecksNotRun") == null);
}

test "restore output escapes control bytes and invalid UTF-8" {
    const bad = "a\n\x1b\x7f\xff\\b";
    const escaped = "a\\n\\x1b\\x7f\\xff\\\\b";
    var failure: backup_validate.Failure = .{};
    failure.set(bad, bad, bad, bad, "{s}", .{bad});

    var buf: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeRestoreFailureLine(&w, bad, &failure);
    const line = w.buffered();
    try std.testing.expect(std.mem.startsWith(u8, line, "idctl: restore --check: " ++ escaped ++ ": " ++ escaped ++ ": file=" ++ escaped ++ " namespace=" ++ escaped ++ " record=" ++ escaped ++ ": " ++ escaped ++ "\n"));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, line, "\n"));
    try std.testing.expect(std.mem.indexOfScalar(u8, line, 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, line, 0x7f) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, line, 0xff) == null);

    const result: backup_validate.CheckResult = .{};
    w = std.Io.Writer.fixed(&buf);
    try printRestoreReport(&w, bad, &result);
    const report = w.buffered();
    try std.testing.expect(std.mem.startsWith(u8, report, "path: " ++ escaped ++ "\n"));
    try std.testing.expect(std.mem.indexOfScalar(u8, report, 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, report, 0x7f) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, report, 0xff) == null);

    w = std.Io.Writer.fixed(&buf);
    try writeUsageError(&w, .{ .message = "unknown option", .arg = bad });
    const usage = w.buffered();
    try std.testing.expect(std.mem.indexOf(u8, usage, "idctl: unknown option: " ++ escaped ++ "\n") != null);
    try std.testing.expect(std.mem.indexOfScalar(u8, usage, 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, usage, 0x7f) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, usage, 0xff) == null);
}

test "restore success output reports backup, records, preserved file and operator warnings" {
    var result: backup_validate.CheckResult = .{};
    result.status = .verified;
    result.data_size = 4096;
    result.digest = [_]u8{0xab} ** 32;
    result.namespace_counts = .{ 2, 2, 1, 1, 4, 3, 3, 0, 0 };
    result.credential_count = 3;
    result.check_record_count = 1;
    result.key_ids_len = 1;
    result.key_ids[0] = 0x01020304;
    var buf: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try printRestoreSuccess(
        &w,
        .{
            .check = false,
            .replace = true,
            .config_path = "/etc/identityd.conf",
            .backup_path = "/var/backups/identityd/backup-20261223T010203Z-1",
        },
        "/var/db/identityd",
        &result,
        "data.mdb.replaced-20261223T010204Z",
    );
    const text = w.buffered();
    try std.testing.expect(std.mem.startsWith(
        u8,
        text,
        "restored: /var/backups/identityd/backup-20261223T010203Z-1\n" ++
            "creation time: 2026-12-23T01:02:03Z\n" ++
            "target: /var/db/identityd\n" ++
            "size: 4096 bytes\n" ++
            "digest: abababababababababababababababababababababababababababababababab\n" ++
            "records: identities=2 identity_idx=2 groups=1 group_idx=1 edges=3 edges_rev=3 credentials=4\n" ++
            "credentials: 3 user records, 1 check records\n" ++
            "key ids: 01020304\n" ++
            "preserved: /var/db/identityd/data.mdb.replaced-20261223T010204Z\n",
    ));
    try std.testing.expect(std.mem.indexOf(u8, text, "changes made after the backup are gone") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "old passwords and TOTP codes are valid again") != null);
}

test "restore output failure reports completion and preserved database" {
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeRestoreOutputFailure(&w, "/var/db/identityd", "data.mdb.replaced-20261223T010204Z", error.BrokenPipe);
    try std.testing.expectEqualStrings(
        "idctl: restore: output failed (BrokenPipe); restore completed; new data.mdb is active; " ++
            "preserved old database: /var/db/identityd/data.mdb.replaced-20261223T010204Z\n",
        w.buffered(),
    );
    w = std.Io.Writer.fixed(&buf);
    try writeRestoreOutputFailure(&w, "/var/db/identityd", "", error.AccessDenied);
    try std.testing.expectEqualStrings(
        "idctl: restore: output failed (AccessDenied); restore completed; new data.mdb is active; " ++
            "no old database was preserved\n",
        w.buffered(),
    );
}

test "restore failure target sentence states whether the target changed" {
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeRestoreTargetSentence(&w, false, "/var/db/identityd", "");
    try std.testing.expectEqualStrings("target: unchanged: no database file was replaced\n", w.buffered());
    w = std.Io.Writer.fixed(&buf);
    try writeRestoreTargetSentence(&w, true, "/var/db/identityd/", "data.mdb.replaced-20261223T010204Z");
    try std.testing.expectEqualStrings(
        "target: changed: new data.mdb is active; preserved old database: /var/db/identityd/data.mdb.replaced-20261223T010204Z\n",
        w.buffered(),
    );
    w = std.Io.Writer.fixed(&buf);
    try writeRestoreTargetSentence(&w, true, "/var/db/identityd", "");
    try std.testing.expectEqualStrings(
        "target: changed: new data.mdb is active; no old database was preserved\n",
        w.buffered(),
    );
}

test "keygen invalid file messages name path and owner and mode" {
    const path = "/var/db/identityd/key";
    var buf: [512]u8 = undefined;

    const owner_diag: credential_key.Diagnostic = .{
        .expected_uid = 1001,
        .actual_uid = 0,
        .expected_mode = "0400 or 0600",
        .actual_mode = 0o600,
    };
    var w: std.Io.Writer = .fixed(&buf);
    try writeKeygenInvalidFile(&w, path, error.OwnerMismatch, &owner_diag);
    try std.testing.expectEqualStrings(
        "idctl: keygen: /var/db/identityd/key: created file is invalid (OwnerMismatch): " ++
            "expected owner 1001 mode 0400 or 0600, actual owner 0 mode 0600\n",
        w.buffered(),
    );

    const mode_diag: credential_key.Diagnostic = .{
        .expected_uid = 1001,
        .actual_uid = 1001,
        .expected_mode = "0400 or 0600",
        .actual_mode = 0o644,
    };
    w = std.Io.Writer.fixed(&buf);
    try writeKeygenInvalidFile(&w, path, error.InvalidMode, &mode_diag);
    try std.testing.expectEqualStrings(
        "idctl: keygen: /var/db/identityd/key: created file is invalid (InvalidMode): " ++
            "expected owner 1001 mode 0400 or 0600, actual owner 1001 mode 0644\n",
        w.buffered(),
    );
}

fn expectReadLine(input: []const u8, want: []const u8) !void {
    var reader = std.Io.Reader.fixed(input);
    var out: [protocol.MAX_PASSWORD_LEN + 2]u8 = undefined;
    const line = try readLine(&reader, &out);
    try std.testing.expectEqualStrings(want, line);
}

test "readLine accepts newline, CRLF, and unterminated lines" {
    try expectReadLine("secret\n", "secret");
    try expectReadLine("secret\r\n", "secret");
    try expectReadLine("secret", "secret");
}

test "readLine accepts full-length passwords" {
    var password: [protocol.MAX_PASSWORD_LEN]u8 = undefined;
    @memset(&password, 'a');
    var input: [protocol.MAX_PASSWORD_LEN + 2]u8 = undefined;
    @memcpy(input[0..protocol.MAX_PASSWORD_LEN], &password);
    input[protocol.MAX_PASSWORD_LEN] = '\r';
    input[protocol.MAX_PASSWORD_LEN + 1] = '\n';
    var out: [protocol.MAX_PASSWORD_LEN + 2]u8 = undefined;

    var reader = std.Io.Reader.fixed(&input);
    const crlf = try readLine(&reader, &out);
    try std.testing.expectEqualSlices(u8, &password, crlf);

    input[protocol.MAX_PASSWORD_LEN] = '\n';
    reader = std.Io.Reader.fixed(input[0 .. protocol.MAX_PASSWORD_LEN + 1]);
    const lf = try readLine(&reader, &out);
    try std.testing.expectEqualSlices(u8, &password, lf);
}

test "readLine rejects full-length-plus-one lines" {
    var input: [protocol.MAX_PASSWORD_LEN + 2]u8 = undefined;
    @memset(&input, 'a');
    input[protocol.MAX_PASSWORD_LEN + 1] = '\n';
    var out: [protocol.MAX_PASSWORD_LEN + 2]u8 = undefined;
    var reader = std.Io.Reader.fixed(&input);
    try std.testing.expectError(error.TooLong, readLine(&reader, &out));

    input[protocol.MAX_PASSWORD_LEN] = '\r';
    reader = std.Io.Reader.fixed(input[0 .. protocol.MAX_PASSWORD_LEN + 1]);
    try std.testing.expectError(error.TooLong, readLine(&reader, &out));
}

test "readLine rejects empty and over-long lines" {
    var reader = std.Io.Reader.fixed("\n");
    var out: [protocol.MAX_PASSWORD_LEN + 2]u8 = undefined;
    try std.testing.expectError(error.Empty, readLine(&reader, &out));

    var long: [protocol.MAX_PASSWORD_LEN + 1]u8 = undefined;
    @memset(&long, 'a');
    reader = std.Io.Reader.fixed(&long);
    try std.testing.expectError(error.TooLong, readLine(&reader, &out));
}

test "streaming file writer uses the current file offset" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const prefix = "HEADER LINE\n";

    {
        var file = try tmp.dir.createFile("streaming", .{ .read = true });
        defer file.close();
        try file.writeAll(prefix);
        var buf: [64]u8 = undefined;
        var writer = file.writerStreaming(&buf);
        try writer.interface.writeAll("streamed\n");
        try writer.interface.flush();
        try file.seekTo(0);
        const contents = try file.readToEndAlloc(std.testing.allocator, 1024);
        defer std.testing.allocator.free(contents);
        try std.testing.expectEqualStrings("HEADER LINE\nstreamed\n", contents);
    }

    {
        var file = try tmp.dir.createFile("positional", .{ .read = true });
        defer file.close();
        try file.writeAll(prefix);
        var buf: [64]u8 = undefined;
        var writer = file.writer(&buf);
        const replacement = "positional output is longer\n";
        try writer.interface.writeAll(replacement);
        try writer.interface.flush();
        try file.seekTo(0);
        const contents = try file.readToEndAlloc(std.testing.allocator, 1024);
        defer std.testing.allocator.free(contents);
        try std.testing.expectEqualStrings(replacement, contents);
    }
}

test "exitCode makes a leak fatal and preserves the run code" {
    try std.testing.expectEqual(@as(u8, 0), exitCode(0, false));
    try std.testing.expectEqual(@as(u8, 2), exitCode(2, false));
    try std.testing.expectEqual(@as(u8, 1), exitCode(0, true));
    try std.testing.expectEqual(@as(u8, 1), exitCode(2, true));
}
