//! Real-daemon SIGKILL crash test for the audit write path.
//!
//! The test forks a daemon process, performs concurrent recorded and
//! rejected operations over client connections, kills the daemon while
//! writes are in flight, restarts it, and then checks both directions:
//!
//! - every acknowledged recorded operation has an audit record;
//! - every stored audit record replays to the final database state,
//!   including a record committed before its reply was sent.

const std = @import("std");
const posix = std.posix;
const testing = std.testing;
const born = @import("born");
const config_mod = @import("config");
const client_mod = @import("client");
const daemon_mod = @import("daemon");
const lmdb_mod = @import("lmdb_backend");
const audit_store = @import("audit_store");
const credential_crypto = @import("credential_crypto");
const server_mod = @import("server");
const protocol = @import("protocol");
const audit_retention = @import("audit_retention");
const backup_validate = @import("backup_validate");
const restore_mod = @import("restore");
const restore_trace = @import("restore_trace");

const page_alloc = std.heap.page_allocator;
const TEST_KEY_ID: u32 = 0x12345678;
const TEST_KEY = [_]u8{0x5a} ** credential_crypto.KEY_BYTES;

fn sigpipeNoop(_: i32) callconv(.c) void {}

fn writeKeyFile(path: []const u8) !void {
    var b64_buf: [std.base64.url_safe_no_pad.Encoder.calcSize(credential_crypto.KEY_BYTES)]u8 =
        undefined;
    const b64 = std.base64.url_safe_no_pad.Encoder.encode(&b64_buf, &TEST_KEY);
    var text_buf: [256]u8 = undefined;
    const text = try std.fmt.bufPrint(
        &text_buf,
        "identityd-key-v1\nactive {x:0>8}\nkey {x:0>8} raw {s}\n",
        .{ TEST_KEY_ID, TEST_KEY_ID, b64 },
    );
    const fd = try posix.open(path, .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .TRUNC = true,
        .CLOEXEC = true,
    }, 0o600);
    defer posix.close(fd);
    var off: usize = 0;
    while (off < text.len) {
        const n = try posix.write(fd, text[off..]);
        if (n == 0) return error.WriteZero;
        off += n;
    }
}

const SpawnOpts = struct {
    retention_days: ?u64 = 365,
    backup_dir: ?[]const u8 = null,
    map_size: usize = 16 << 20,
    audit_expunge: bool = true,
};

fn spawnDaemon(
    socket_path: []const u8,
    db_path: []const u8,
    key_path: []const u8,
    opts: SpawnOpts,
) !posix.pid_t {
    posix.unlink(socket_path) catch {};
    const pid = try posix.fork();
    if (pid == 0) {
        var arena_state = std.heap.ArenaAllocator.init(page_alloc);
        defer arena_state.deinit();
        const clients = [_]config_mod.Config.Client{.{
            .name = "crash-test",
            .uid = @intCast(posix.geteuid()),
            .audit_read = true,
            .audit_expunge = opts.audit_expunge,
            .backup = true,
        }};
        var config = config_mod.Config{};
        config.server.socket = socket_path;
        config.server.workers = 1;
        config.server.crypto_threads = 1;
        config.server.max_connections = 16;
        config.database.path = db_path;
        config.database.map_size = opts.map_size;
        config.credentials.key_file = key_path;
        config.backup.directory = opts.backup_dir;
        config.audit.retention_days = opts.retention_days;
        config.argon2.memory_kib = 8;
        config.argon2.iterations = 1;
        config.argon2.parallelism = 1;
        config.scram.iterations = 4096;
        config.clients = &clients;
        var early_ep: ?born.EvPort = null;
        daemon_mod.run(
            page_alloc,
            arena_state.allocator(),
            .{ .config = config },
            &early_ep,
        ) catch |err| {
            std.debug.print("audit crash daemon failed: {s}\n", .{@errorName(err)});
            posix.exit(1);
        };
        posix.exit(0);
    }
    return pid;
}

fn connectReady(
    pid: posix.pid_t,
    socket_path: []const u8,
    running: *bool,
) !client_mod.Client {
    var attempts: usize = 0;
    while (attempts < 500) : (attempts += 1) {
        const waited = posix.waitpid(pid, posix.W.NOHANG);
        if (waited.pid != 0) {
            running.* = false;
            return error.DaemonExited;
        }
        if (client_mod.Client.connect(page_alloc, socket_path)) |client| {
            return client;
        } else |_| {}
        std.Thread.sleep(10 * std.time.ns_per_ms);
    }
    return error.DaemonNotReady;
}

fn stopDaemonGracefully(pid: posix.pid_t, running: *bool) !void {
    posix.kill(pid, posix.SIG.TERM) catch {};
    const waited = posix.waitpid(pid, 0);
    if (waited.pid == pid) running.* = false;
    if (waited.pid != pid or posix.W.IFSIGNALED(waited.status) or
        !posix.W.IFEXITED(waited.status) or
        posix.W.EXITSTATUS(waited.status) != 0)
    {
        return error.DaemonExitFailed;
    }
}

fn killDaemon(pid: posix.pid_t, running: *bool) !void {
    const before = posix.waitpid(pid, posix.W.NOHANG);
    if (before.pid != 0) {
        running.* = false;
        return error.DaemonExitedBeforeKill;
    }
    posix.kill(pid, posix.SIG.KILL) catch return error.KillFailed;
    const waited = posix.waitpid(pid, 0);
    if (waited.pid == pid) running.* = false;
    if (waited.pid != pid) return error.WaitFailed;
    if (!posix.W.IFSIGNALED(waited.status)) return error.NotSignaled;
}

const Shared = struct {
    mutex: std.Thread.Mutex = .{},
    acked: std.ArrayListUnmanaged([]u8) = .empty,
    rejected: std.ArrayListUnmanaged([]u8) = .empty,
    stop: std.atomic.Value(bool) = .init(false),

    fn add(self: *Shared, list: *std.ArrayListUnmanaged([]u8), text: []const u8) !void {
        const copy = try page_alloc.dupe(u8, text);
        errdefer page_alloc.free(copy);
        self.mutex.lock();
        defer self.mutex.unlock();
        try list.append(page_alloc, copy);
    }

    fn ack(self: *Shared, comptime fmt: []const u8, args: anytype) !void {
        const text = try std.fmt.allocPrint(page_alloc, fmt, args);
        defer page_alloc.free(text);
        try self.add(&self.acked, text);
    }

    fn reject(self: *Shared, comptime fmt: []const u8, args: anytype) !void {
        const text = try std.fmt.allocPrint(page_alloc, fmt, args);
        defer page_alloc.free(text);
        try self.add(&self.rejected, text);
    }

    fn ackedCount(self: *Shared) usize {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.acked.items.len;
    }

    fn deinit(self: *Shared) void {
        for (self.acked.items) |s| page_alloc.free(s);
        self.acked.deinit(page_alloc);
        for (self.rejected.items) |s| page_alloc.free(s);
        self.rejected.deinit(page_alloc);
    }
};

fn workerRun(shared: *Shared, index: u32, socket_path: []const u8) void {
    var client = client_mod.Client.connect(page_alloc, socket_path) catch return;
    defer client.close();
    var counter: u64 = 0;
    while (!shared.stop.load(.acquire)) {
        const n = counter;
        counter += 1;
        switch (index % 4) {
            0 => {
                const id = client.createIdentity(
                    "",
                    "Crash User",
                    null,
                    0,
                    0,
                    1,
                    1,
                    null,
                ) catch {
                    shared.stop.store(true, .release);
                    return;
                };
                defer page_alloc.free(id);
                shared.ack("ci:{s}", .{id}) catch return;
                client.setPassword(id, "crash-password") catch {
                    shared.stop.store(true, .release);
                    return;
                };
                shared.ack("sp:{s}", .{id}) catch return;
                _ = client.setTotp(id, null) catch {
                    shared.stop.store(true, .release);
                    return;
                };
                shared.ack("st:{s}", .{id}) catch return;
                client.deleteIdentity(id) catch {
                    shared.stop.store(true, .release);
                    return;
                };
                shared.ack("di:{s}", .{id}) catch return;
            },
            1 => {
                var name_buf: [64]u8 = undefined;
                const name = std.fmt.bufPrint(
                    &name_buf,
                    "crash name {d} {d}",
                    .{ index, n },
                ) catch return;
                const made = client.createGroup(
                    "",
                    name,
                    null,
                    0,
                    1,
                    1,
                ) catch {
                    shared.stop.store(true, .release);
                    return;
                };
                defer page_alloc.free(made);
                shared.ack("cg:{s}", .{made}) catch return;
                client.deleteGroup(made) catch {
                    shared.stop.store(true, .release);
                    return;
                };
                shared.ack("dg:{s}", .{made}) catch return;
            },
            2 => {
                var from_buf: [64]u8 = undefined;
                const from = std.fmt.bufPrint(
                    &from_buf,
                    "e:from-{d}-{d}",
                    .{ index, n },
                ) catch return;
                var to_buf: [64]u8 = undefined;
                const to = std.fmt.bufPrint(
                    &to_buf,
                    "e:to-{d}-{d}",
                    .{ index, n },
                ) catch return;
                client.addEdge(from, "crash_rel", to, "secret-edge-data") catch {
                    shared.stop.store(true, .release);
                    return;
                };
                shared.ack("ae:{s}\x00crash_rel\x00{s}", .{ from, to }) catch return;
                if (n % 2 == 0) {
                    client.removeEdge(from, "crash_rel", to) catch {
                        shared.stop.store(true, .release);
                        return;
                    };
                    shared.ack("re:{s}\x00crash_rel\x00{s}", .{ from, to }) catch return;
                }
                var noop_buf: [64]u8 = undefined;
                const noop = std.fmt.bufPrint(
                    &noop_buf,
                    "e:noop-{d}-{d}",
                    .{ index, n },
                ) catch return;
                client.removeEdge(noop, "crash_rel", "e:missing") catch {
                    shared.stop.store(true, .release);
                    return;
                };
                shared.reject("re:{s}\x00crash_rel\x00e:missing", .{noop}) catch return;
                var missing_buf: [64]u8 = undefined;
                const missing = std.fmt.bufPrint(
                    &missing_buf,
                    "pc:missing-{d}-{d}",
                    .{ index, n },
                ) catch return;
                client.deleteIdentity(missing) catch |err| switch (err) {
                    error.NotFound, error.ServerError => {},
                    else => {
                        shared.stop.store(true, .release);
                        return;
                    },
                };
                shared.reject("di:{s}", .{missing}) catch return;
            },
            else => {
                const id = client.createIdentity(
                    "",
                    "Crash User B",
                    null,
                    0,
                    0,
                    1,
                    1,
                    null,
                ) catch {
                    shared.stop.store(true, .release);
                    return;
                };
                defer page_alloc.free(id);
                shared.ack("ci:{s}", .{id}) catch return;
                _ = client.setTotp(id, null) catch {
                    shared.stop.store(true, .release);
                    return;
                };
                shared.ack("st:{s}", .{id}) catch return;
                client.setPassword(id, "crash-password-b") catch {
                    shared.stop.store(true, .release);
                    return;
                };
                shared.ack("sp:{s}", .{id}) catch return;
                client.removeCredential(id, .totp) catch {
                    shared.stop.store(true, .release);
                    return;
                };
                shared.ack("rc:{s}:2", .{id}) catch return;
                // A duplicate fixed id must keep failing and add no record.
                if (client.createIdentity(
                    "svc:dup",
                    "Duplicate",
                    null,
                    1,
                    0,
                    1,
                    1,
                    null,
                )) |bad| {
                    page_alloc.free(bad);
                } else |_| {}
            },
        }
    }
}

fn decodeCredParts(key: []const u8) ?struct { id: []const u8, type_byte: u8 } {
    const sep = std.mem.lastIndexOfScalar(u8, key, 0) orelse return null;
    if (sep == 0 or key.len != sep + 2) return null;
    return .{ .id = key[0..sep], .type_byte = key[sep + 1] };
}

fn credBit(type_byte: u8) u8 {
    if (type_byte == 0 or type_byte > 4) return 0;
    return @as(u8, 1) << @intCast(type_byte - 1);
}

fn auditSignature(alloc: std.mem.Allocator, d: *const audit_store.DecodedRecord) ![]u8 {
    return switch (d.op) {
        .create_identity => try std.fmt.allocPrint(alloc, "ci:{s}", .{d.id.?}),
        .create_group => try std.fmt.allocPrint(alloc, "cg:{s}", .{d.id.?}),
        .delete_identity => try std.fmt.allocPrint(alloc, "di:{s}", .{d.id.?}),
        .delete_group => try std.fmt.allocPrint(alloc, "dg:{s}", .{d.id.?}),
        .add_edge => try std.fmt.allocPrint(
            alloc,
            "ae:{s}\x00{s}\x00{s}",
            .{ d.from.?, d.edge_type.?, d.to.? },
        ),
        .remove_edge => try std.fmt.allocPrint(
            alloc,
            "re:{s}\x00{s}\x00{s}",
            .{ d.from.?, d.edge_type.?, d.to.? },
        ),
        .set_password => try std.fmt.allocPrint(alloc, "sp:{s}", .{d.id.?}),
        .set_totp => try std.fmt.allocPrint(alloc, "st:{s}", .{d.id.?}),
        .remove_credential => try std.fmt.allocPrint(
            alloc,
            "rc:{s}:{d}",
            .{ d.id.?, d.credential_kind.? },
        ),
        else => return error.UnsupportedAuditOp,
    };
}

fn replayRecord(
    alloc: std.mem.Allocator,
    d: *const audit_store.DecodedRecord,
    identities: *std.StringHashMapUnmanaged(void),
    groups: *std.StringHashMapUnmanaged(void),
    edges: *std.StringHashMapUnmanaged(void),
    cred_bits: *std.StringHashMapUnmanaged(u8),
) !void {
    switch (d.op) {
        .create_identity => try identities.put(alloc, try alloc.dupe(u8, d.id.?), {}),
        .create_group => try groups.put(alloc, try alloc.dupe(u8, d.id.?), {}),
        .delete_identity => {
            const id = d.id.?;
            _ = identities.remove(id);
            _ = cred_bits.remove(id);
        },
        .delete_group => _ = groups.remove(d.id.?),
        .add_edge => {
            const key = try std.fmt.allocPrint(
                alloc,
                "{s}\x00{s}\x00{s}",
                .{ d.from.?, d.edge_type.?, d.to.? },
            );
            try edges.put(alloc, key, {});
        },
        .remove_edge => {
            const key = try std.fmt.allocPrint(
                alloc,
                "{s}\x00{s}\x00{s}",
                .{ d.from.?, d.edge_type.?, d.to.? },
            );
            _ = edges.remove(key);
        },
        .set_password => {
            const gop = try cred_bits.getOrPut(alloc, try alloc.dupe(u8, d.id.?));
            if (!gop.found_existing) gop.value_ptr.* = 0;
            gop.value_ptr.* |= 1 | 8;
        },
        .set_totp => {
            const gop = try cred_bits.getOrPut(alloc, try alloc.dupe(u8, d.id.?));
            if (!gop.found_existing) gop.value_ptr.* = 0;
            gop.value_ptr.* |= 2;
        },
        .remove_credential => {
            const gop = try cred_bits.getOrPut(alloc, try alloc.dupe(u8, d.id.?));
            if (!gop.found_existing) gop.value_ptr.* = 0;
            gop.value_ptr.* &= switch (d.credential_kind.?) {
                0 => 0,
                1 => ~@as(u8, 1 | 8),
                2 => ~@as(u8, 2),
                3 => ~@as(u8, 4),
                else => 0xff,
            };
        },
        else => return error.UnsupportedAuditOp,
    }
}

fn compareKeys(
    txn: anytype,
    ns: []const u8,
    expected: *const std.StringHashMapUnmanaged(void),
    arena: std.mem.Allocator,
    skip_reserved: bool,
) !void {
    var actual: std.StringHashMapUnmanaged(void) = .empty;
    var it = try txn.iterator(ns, "");
    defer it.deinit();
    while (try it.next()) |entry| {
        if (skip_reserved and entry.key.len > 0 and entry.key[0] == 0) continue;
        try actual.put(arena, try arena.dupe(u8, entry.key), {});
    }
    try testing.expectEqual(expected.count(), actual.count());
    var eit = expected.iterator();
    while (eit.next()) |entry| {
        try testing.expect(actual.contains(entry.key_ptr.*));
    }
}

test "real daemon SIGKILL crash keeps audit records and changes consistent" {
    const pipe_sig = posix.Sigaction{
        .handler = .{ .handler = sigpipeNoop },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(posix.SIG.PIPE, &pipe_sig, null);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [256]u8 = undefined;
    const root = try tmp.dir.realpath(".", &root_buf);
    var socket_buf: [256]u8 = undefined;
    const socket_path = try std.fmt.bufPrint(&socket_buf, "{s}/s", .{root});
    var db_buf: [256]u8 = undefined;
    const db_path = try std.fmt.bufPrint(&db_buf, "{s}/db", .{root});
    var key_buf: [256]u8 = undefined;
    const key_path = try std.fmt.bufPrint(&key_buf, "{s}/key", .{root});
    try writeKeyFile(key_path);

    const pid = try spawnDaemon(socket_path, db_path, key_path, .{});
    var first_running = true;
    defer if (first_running) {
        posix.kill(pid, posix.SIG.KILL) catch {};
    };
    var setup_client = try connectReady(pid, socket_path, &first_running);

    // Fixed duplicate target and pre-created entities for deletes.
    const fixed_id = try setup_client.createIdentity(
        "svc:dup",
        "Duplicate",
        null,
        1,
        0,
        1,
        1,
        null,
    );
    defer page_alloc.free(fixed_id);
    var shared = Shared{};
    defer shared.deinit();
    try shared.ack("ci:{s}", .{fixed_id});
    for (0..6) |i| {
        var id_buf: [48]u8 = undefined;
        const id = try std.fmt.bufPrint(&id_buf, "svc:del-{d}", .{i});
        const made = try setup_client.createIdentity(
            id,
            "Delete Me",
            null,
            1,
            0,
            1,
            1,
            null,
        );
        page_alloc.free(made);
        try shared.ack("ci:{s}", .{id});
        var name_buf: [48]u8 = undefined;
        const group_name = try std.fmt.bufPrint(&name_buf, "delete me {d}", .{i});
        const made_group = try setup_client.createGroup(
            "",
            group_name,
            null,
            0,
            1,
            1,
        );
        try shared.ack("cg:{s}", .{made_group});
        page_alloc.free(made_group);
    }
    setup_client.close();

    const threads = try page_alloc.alloc(std.Thread, 4);
    defer page_alloc.free(threads);
    for (0..4) |i| {
        threads[i] = try std.Thread.spawn(
            .{},
            workerRun,
            .{ &shared, @as(u32, @intCast(i)), socket_path },
        );
    }
    var start: usize = 0;
    while (shared.ackedCount() < 60 and start < 2000) : (start += 1) {
        std.Thread.sleep(2 * std.time.ns_per_ms);
    }
    try testing.expect(shared.ackedCount() >= 60);
    try killDaemon(pid, &first_running);
    shared.stop.store(true, .release);
    for (threads) |t| t.join();

    // Restart: startup checks must pass on the killed database.
    const pid2 = try spawnDaemon(socket_path, db_path, key_path, .{});
    var second_running = true;
    defer if (second_running) {
        posix.kill(pid2, posix.SIG.KILL) catch {};
    };
    var client2 = try connectReady(pid2, socket_path, &second_running);
    const made_after = try client2.createGroup(
        "",
        "after crash",
        null,
        0,
        1,
        1,
    );
    try shared.ack("cg:{s}", .{made_after});
    page_alloc.free(made_after);
    client2.close();
    try stopDaemonGracefully(pid2, &second_running);

    var db = try lmdb_mod.LmdbBackend.open(db_path, .{
        .map_size = 16 << 20,
        .create = false,
        .read_only = true,
        .no_lock = true,
        .namespaces = &server_mod.NAMESPACES,
        .max_readers = 4,
    });
    defer db.close();
    var txn = try db.readTxn();
    defer txn.abort();

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var identities: std.StringHashMapUnmanaged(void) = .empty;
    var groups: std.StringHashMapUnmanaged(void) = .empty;
    var edges: std.StringHashMapUnmanaged(void) = .empty;
    var cred_bits: std.StringHashMapUnmanaged(u8) = .empty;
    var audit_sigs: std.StringHashMapUnmanaged(u32) = .empty;

    var it = try txn.iterator(audit_store.NS_AUDIT, "");
    defer it.deinit();
    var expected_seq: u64 = 1;
    var next_part: u16 = 0;
    var highest_seq: u64 = 0;
    while (try it.next()) |entry| {
        const seq = audit_store.keySeq(entry.key) orelse return error.BadAuditKey;
        const part = audit_store.keyPart(entry.key) orelse return error.BadAuditKey;
        try testing.expectEqual(expected_seq, seq);
        try testing.expectEqual(next_part, part);
        const decoded = try audit_store.decodeRecord(entry.value);
        try replayRecord(
            arena,
            &decoded,
            &identities,
            &groups,
            &edges,
            &cred_bits,
        );
        const sig = try auditSignature(arena, &decoded);
        if (audit_sigs.getPtr(sig)) |count| {
            count.* += 1;
        } else {
            try audit_sigs.put(arena, sig, 1);
        }
        if (decoded.more) |more| {
            if (more) {
                next_part += 1;
            } else {
                next_part = 0;
                expected_seq += 1;
                highest_seq = seq;
            }
        } else {
            next_part = 0;
            expected_seq += 1;
            highest_seq = seq;
        }
    }
    try testing.expectEqual(@as(u16, 0), next_part);
    try testing.expect(highest_seq >= 60);
    const state_raw = (try txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_STATE)).?;
    const state = try audit_store.decodeState(state_raw);
    try testing.expectEqual(highest_seq + 1, state.next_seq);
    try testing.expectEqual(expected_seq, state.next_seq);

    for (shared.acked.items) |sig| {
        try testing.expect((audit_sigs.get(sig) orelse 0) >= 1);
    }
    for (shared.rejected.items) |sig| {
        try testing.expect(audit_sigs.get(sig) == null);
    }
    try testing.expectEqual(@as(u32, 1), audit_sigs.get("ci:svc:dup").?);

    try compareKeys(&txn, "identities", &identities, arena, false);
    try compareKeys(&txn, "groups", &groups, arena, false);
    try compareKeys(&txn, "edges", &edges, arena, false);

    var actual_bits: std.StringHashMapUnmanaged(u8) = .empty;
    var cred_it = try txn.iterator("credentials", "");
    defer cred_it.deinit();
    while (try cred_it.next()) |entry| {
        if (entry.key.len > 0 and entry.key[0] == 0) continue;
        const parsed = decodeCredParts(entry.key) orelse return error.BadCredentialKey;
        const bit = credBit(parsed.type_byte);
        try testing.expect(bit != 0);
        const gop = try actual_bits.getOrPut(arena, try arena.dupe(u8, parsed.id));
        if (!gop.found_existing) gop.value_ptr.* = 0;
        gop.value_ptr.* |= bit;
    }
    var bit_it = cred_bits.iterator();
    while (bit_it.next()) |entry| {
        const actual = actual_bits.get(entry.key_ptr.*) orelse 0;
        try testing.expectEqual(entry.value_ptr.*, actual);
    }
    var actual_it = actual_bits.iterator();
    while (actual_it.next()) |entry| {
        const model = cred_bits.get(entry.key_ptr.*) orelse 0;
        try testing.expectEqual(entry.value_ptr.*, model);
    }
}

const BACKLOG_RECORDS: u64 = 30_000;

fn seedAgedAuditBacklog(db_path: []const u8) !void {
    const now = std.time.timestamp();
    try testing.expect(now > 10 * 365 * 86_400);
    const now_u: u64 = @intCast(now);
    const aged_wall: u64 = now_u - 2 * 365 * 86_400;

    var db = try lmdb_mod.LmdbBackend.open(db_path, .{
        .map_size = 16 << 20,
        .create = false,
        .namespaces = &server_mod.NAMESPACES,
        .max_readers = 8,
    });
    defer db.close();

    var filters: [16][audit_store.BLOOM_BYTES]u8 = undefined;
    for (&filters) |*f| audit_store.bloomClear(f);

    const Store = audit_store.AuditStore(lmdb_mod.LmdbBackend);
    {
        var rtxn = try db.readTxn();
        defer rtxn.abort();
        const st = (try Store.loadStateIn(&rtxn)).?;
        // Seeded into a freshly provisioned database (no existing records).
        try testing.expectEqual(@as(u64, 1), st.next_seq);
    }

    const per_txn: u64 = 2000;
    var base: u64 = 0;
    var state_log_id: [16]u8 = undefined;
    {
        var rtxn = try db.readTxn();
        defer rtxn.abort();
        const st = (try Store.loadStateIn(&rtxn)).?;
        state_log_id = st.log_id;
    }

    base = 0;
    while (base < BACKLOG_RECORDS) : (base += per_txn) {
        const n = @min(per_txn, BACKLOG_RECORDS - base);
        var batch = try db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        for (0..n) |j| {
            const seq = base + j + 1;
            var id_buf: [32]u8 = undefined;
            const id = try std.fmt.bufPrint(&id_buf, "svc:aged-{d}", .{seq});
            var vbuf: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
            const val = try audit_store.encodeRecord(&vbuf, &.{
                .op = .create_identity,
                .wall_sec = aged_wall,
                .wall_nsec = 0,
                .guard_sec = aged_wall,
                .guard_nsec = 0,
                .log_id = state_log_id,
                .client = "seeder",
                .transport = @intFromEnum(audit_store.Transport.unix),
                .peer_uid = 1000,
                .id = id,
                .kind_type = 0,
            });
            var kbuf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kbuf, seq, 0), val);
            const b = audit_store.blockNumberOfSeq(seq);
            if (b < filters.len) audit_store.bloomAdd(&filters[b], id);
        }
        done = true;
        try batch.commit();
    }

    var batch = try db.writeBatch();
    var done = false;
    defer if (!done) batch.abort();
    var st = (try Store.loadStateIn(&batch)).?;
    st.next_seq = BACKLOG_RECORDS + 1;
    var st_buf: [audit_store.MAX_STATE_BYTES]u8 = undefined;
    try batch.put(
        audit_store.NS_AUDIT_META,
        audit_store.KEY_STATE,
        try audit_store.encodeState(&st_buf, &st),
    );
    var prune = (try Store.loadPruneIn(&batch)).?;
    prune.guard_sec = now_u;
    prune.guard_nsec = 0;
    try Store.putPrune(&batch, &prune);

    var b: u64 = 0;
    while (audit_store.blockLastSeq(b) < st.next_seq and b < filters.len) : (b += 1) {
        var fkb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        try batch.put(
            audit_store.NS_AUDIT_META,
            audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, b),
            &filters[b],
        );
        var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        const bs = audit_store.BlockState{
            .min_wall_sec = aged_wall,
            .min_wall_nsec = 0,
            .max_wall_sec = aged_wall,
            .max_wall_nsec = 0,
            .last_rebuild_sec = now_u,
            .last_rebuild_nsec = 0,
            .dirty = false,
        };
        var bs_buf: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
        try batch.put(
            audit_store.NS_AUDIT_META,
            audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, b),
            try audit_store.encodeBlockState(&bs_buf, &bs),
        );
    }
    done = true;
    try batch.commit();
}

/// Verifies prune totals, listed ranges and closed-block filter/state presence
/// all agree with present audit records on a direct database handle.
fn checkCrashedCleanupDb(db: *lmdb_mod.LmdbBackend) !u64 {
    const Store = audit_store.AuditStore(lmdb_mod.LmdbBackend);
    var txn = try db.readTxn();
    defer txn.abort();
    const st = (try Store.loadStateIn(&txn)).?;
    const prune = (try Store.loadPruneIn(&txn)).?;
    try testing.expect(prune.removed_records > 0 and prune.removed_records < BACKLOG_RECORDS);

    // Range structure and listed coverage total.
    var listed_total: u64 = 0;
    for (prune.ranges[0..prune.ranges_len], 0..) |r, i| {
        try testing.expect(r.first_seq >= 1 and r.last_seq >= r.first_seq and r.last_seq < st.next_seq);
        if (i > 0) try testing.expect(r.first_seq > prune.ranges[i - 1].last_seq + 1);
        listed_total += (r.last_seq - r.first_seq + 1);
    }

    var present_logical: u64 = 0;
    var prev_seq: ?u64 = null;
    var it = try txn.iterator(audit_store.NS_AUDIT, "");
    defer it.deinit();
    while (try it.next()) |entry| {
        const seq = audit_store.keySeq(entry.key) orelse return error.BadAuditKey;
        if (prev_seq == null or prev_seq.? != seq) {
            present_logical += 1;
            prev_seq = seq;
            // No present record sequence is inside a listed removed range.
            try testing.expect(!audit_retention.seqInListedRange(&prune, seq));
        }
    }
    const assigned = st.next_seq - 1;
    try testing.expectEqual(present_logical, assigned - prune.removed_records);
    if (prune.ranges_evicted == 0) {
        // Disjoint listed ranges with total count equal to missing count cover all missing.
        try testing.expectEqual(prune.removed_records, listed_total);
    }

    // Closed blocks with filter or state must have present records and both keys.
    var meta_it = try txn.iterator(audit_store.NS_AUDIT_META, "");
    defer meta_it.deinit();
    const open_block = (st.next_seq - 1) / audit_store.BLOOM_BLOCK_RECORDS;
    while (try meta_it.next()) |me| {
        if (me.key.len != audit_store.BLOCK_KEY_LEN) continue;
        const is_filter = me.key[0] == audit_store.FILTER_PREFIX;
        const is_state = me.key[0] == audit_store.BLOCK_STATE_PREFIX;
        if (!is_filter and !is_state) continue;
        const b = std.mem.readInt(u64, me.key[1..9], .big);
        if (b >= open_block) continue;
        // Look up filter and state and present record existence in block.
        var fkb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        const fkey = audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, b);
        const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, b);
        try testing.expect((try txn.get(audit_store.NS_AUDIT_META, fkey)) != null);
        try testing.expect((try txn.get(audit_store.NS_AUDIT_META, skey)) != null);

        var rkb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
        const sk = audit_store.recordKey(&rkb, audit_store.blockFirstSeq(b), 0);
        var bit = try txn.iteratorFrom(audit_store.NS_AUDIT, &[_]u8{audit_store.RECORD_PREFIX}, sk);
        defer bit.deinit();
        const first_e = (try bit.next()).?;
        const fseq = audit_store.keySeq(first_e.key).?;
        try testing.expectEqual(b, audit_store.blockNumberOfSeq(fseq));
    }
    return prune.removed_records;
}

test "real daemon SIGKILL during cleanup keeps totals ranges filters and backup consistent" {
    const pipe_sig = posix.Sigaction{
        .handler = .{ .handler = sigpipeNoop },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(posix.SIG.PIPE, &pipe_sig, null);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [256]u8 = undefined;
    const root = try tmp.dir.realpath(".", &root_buf);
    var socket_buf: [256]u8 = undefined;
    const socket_path = try std.fmt.bufPrint(&socket_buf, "{s}/s", .{root});
    var db_buf: [256]u8 = undefined;
    const db_path = try std.fmt.bufPrint(&db_buf, "{s}/db", .{root});
    var key_buf: [256]u8 = undefined;
    const key_path = try std.fmt.bufPrint(&key_buf, "{s}/key", .{root});
    var backup_root_buf: [256]u8 = undefined;
    const backup_root = try std.fmt.bufPrint(&backup_root_buf, "{s}/backups", .{root});
    try writeKeyFile(key_path);
    try posix.mkdir(backup_root, 0o700);
    {
        const fd = try posix.open(backup_root, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
        defer posix.close(fd);
        try posix.fchmod(fd, 0o700);
    }

    // Provision database once cleanly.
    const pid0 = try spawnDaemon(socket_path, db_path, key_path, .{});
    var running0 = true;
    defer if (running0) posix.kill(pid0, posix.SIG.KILL) catch {};
    var c0 = try connectReady(pid0, socket_path, &running0);
    c0.close();
    try stopDaemonGracefully(pid0, &running0);

    try seedAgedAuditBacklog(db_path);

    // Start with retention_days = 1 so the 2-year-old backlog is immediately
    // eligible and startup cleanup works in 4096-record passes (1s between).
    const pid1 = try spawnDaemon(socket_path, db_path, key_path, .{
        .retention_days = 1,
        .backup_dir = backup_root,
    });
    var running1 = true;
    defer if (running1) posix.kill(pid1, posix.SIG.KILL) catch {};
    var client1 = try connectReady(pid1, socket_path, &running1);

    // Wait until cleanup has removed some but not all aged records, then SIGKILL mid-pass.
    var removed_at_kill: u64 = 0;
    {
        const status_req = protocol.AuditQuery{ .kind = .status };
        var polls: usize = 0;
        while (polls < 5000) : (polls += 1) {
            var frame = try client1.auditQueryFrame(&status_req);
            var page: protocol.AuditPageResult = undefined;
            try protocol.decodeAuditPageResult(frame.payload, .status, &page);
            frame.deinit(page_alloc);
            const rem = page.status.removed_records;
            if (rem > 0 and rem < BACKLOG_RECORDS) {
                removed_at_kill = rem;
                break;
            }
            if (rem >= BACKLOG_RECORDS) return error.CleanupFinishedBeforeKill;
            std.Thread.sleep(2 * std.time.ns_per_ms);
        }
    }
    try testing.expect(removed_at_kill > 0);
    try killDaemon(pid1, &running1);
    client1.close();

    // Direct on-disk consistency check of the crashed database before restart.
    var crashed_removed: u64 = 0;
    {
        var db = try lmdb_mod.LmdbBackend.open(db_path, .{
            .map_size = 16 << 20,
            .create = false,
            .read_only = true,
            .no_lock = true,
            .namespaces = &server_mod.NAMESPACES,
            .max_readers = 4,
        });
        defer db.close();
        crashed_removed = try checkCrashedCleanupDb(&db);
    }
    try testing.expect(crashed_removed >= removed_at_kill);

    // Restart with retention `forever` so cleanup does not race the verification;
    // daemon startup checks must pass and new writes and hot backup must work.
    const pid2 = try spawnDaemon(socket_path, db_path, key_path, .{
        .retention_days = null,
        .backup_dir = backup_root,
    });
    var running2 = true;
    defer if (running2) posix.kill(pid2, posix.SIG.KILL) catch {};
    var client2 = try connectReady(pid2, socket_path, &running2);

    const edge_from = "e:post-crash-from";
    try client2.addEdge(edge_from, "audit_crash_rel", "e:post-crash-to", "");
    const status_req2 = protocol.AuditQuery{ .kind = .status };
    var sframe = try client2.auditQueryFrame(&status_req2);
    var spage: protocol.AuditPageResult = undefined;
    try protocol.decodeAuditPageResult(sframe.payload, .status, &spage);
    sframe.deinit(page_alloc);
    // Status step-3 retention and disk fields are populated on the live daemon.
    try testing.expect(std.meta.eql(protocol.AuditRetention.forever, spage.status.retention));
    try testing.expect(spage.status.file_size_bytes != null and spage.status.file_size_bytes.? > 0);
    try testing.expectEqual(protocol.AuditWarningState.ok, spage.status.warning_state);

    const backup_path = try client2.backup();
    defer page_alloc.free(backup_path);
    try stopDaemonGracefully(pid2, &running2);

    var failure: backup_validate.Failure = .{};
    const dir = backup_validate.openDirectory(
        backup_path,
        @intCast(posix.geteuid()),
        &failure,
    ) orelse {
        std.debug.print("backup openDirectory failed: {s}: {s}\n", .{ failure.name(), failure.detail() });
        return error.BackupOpenFailed;
    };
    defer posix.close(dir.fd);

    switch (backup_validate.validateBackupDirectory(dir, .{
        .map_size = 16 << 20,
        .key_file = key_path,
        .expected_uid = @intCast(posix.geteuid()),
    })) {
        .ok => |res| {
            try testing.expectEqual(@as(u64, 0), res.unverified_gaps_total);
        },
        .failed => |fail| {
            std.debug.print("backup validation failed after cleanup crash: {s}: {s}\n", .{
                fail.name(),
                fail.detail(),
            });
            return error.BackupValidationFailed;
        },
    }
}

// ============================================================================
// Expunge crash and backup-restore tests (step 4)
// ============================================================================

const EXP_MAP_SIZE: usize = 256 << 20;

fn queryStatus(c: *client_mod.Client) !protocol.AuditStatus {
    const req = protocol.AuditQuery{ .kind = .status };
    var frame = try c.auditQueryFrame(&req);
    defer frame.deinit(page_alloc);
    var page: protocol.AuditPageResult = undefined;
    try protocol.decodeAuditPageResult(frame.payload, .status, &page);
    return page.status;
}

const ExpSeedLayout = struct {
    total_blocks: u64,
    pos_mod: u64, // block b has target iff b % pos_mod == 0
};

/// Seeds full contiguous closed blocks (4,096 records each, no sequence gaps)
/// with exact filters and block states before daemon startup, plus one
/// open-block filler record. Uses `target` in blocks where b % pos_mod == 0.
fn seedExpungeAuditLayout(
    db_path: []const u8,
    target: []const u8,
    layout: ExpSeedLayout,
) !void {
    var db = try lmdb_mod.LmdbBackend.open(db_path, .{
        .map_size = EXP_MAP_SIZE,
        .create = false,
        .namespaces = &server_mod.NAMESPACES,
        .max_readers = 8,
    });
    defer db.close();
    const Store = audit_store.AuditStore(lmdb_mod.LmdbBackend);
    const now_u: u64 = @intCast(@max(std.time.timestamp(), 0));
    const aged = now_u - 1000;

    var st: audit_store.State = undefined;
    {
        var rtxn = try db.readTxn();
        defer rtxn.abort();
        st = (try Store.loadStateIn(&rtxn)).?;
        try testing.expectEqual(@as(u64, 1), st.next_seq);
    }

    for (0..layout.total_blocks) |b_usize| {
        const b: u64 = @intCast(b_usize);
        const start_seq = audit_store.blockFirstSeq(b);
        var filter: [audit_store.BLOOM_BYTES]u8 = undefined;
        audit_store.bloomClear(&filter);
        var batch = try db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        for (0..audit_store.BLOOM_BLOCK_RECORDS) |j| {
            const seq = start_seq + j;
            const has_target = (b % layout.pos_mod == 0);
            var idb: [40]u8 = undefined;
            const id: []const u8 = if (has_target)
                target
            else
                try std.fmt.bufPrint(&idb, "u:exp-fill-{d}-{d}", .{ b, j });
            const fields = audit_store.RecordFields{
                .op = .set_password,
                .wall_sec = aged,
                .wall_nsec = 0,
                .guard_sec = aged,
                .guard_nsec = 0,
                .log_id = st.log_id,
                .client = "seed-tool",
                .transport = @intFromEnum(audit_store.Transport.unix),
                .peer_uid = 1000,
                .id = id,
            };
            var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
            const val = try audit_store.encodeRecord(&vb, &fields);
            var kb: [11]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, seq, 0), val);
            audit_store.bloomAdd(&filter, id);
        }
        var fkb: [9]u8 = undefined;
        try batch.put(audit_store.NS_AUDIT_META, audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, b), &filter);
        const bs = audit_store.BlockState{
            .min_wall_sec = aged,
            .max_wall_sec = aged,
            .last_rebuild_sec = now_u,
            .dirty = false,
        };
        var bb: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
        var skb: [9]u8 = undefined;
        try batch.put(audit_store.NS_AUDIT_META, audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, b), try audit_store.encodeBlockState(&bb, &bs));
        done = true;
        try batch.commit();
    }

    var batch = try db.writeBatch();
    var done = false;
    defer if (!done) batch.abort();
    st = (try Store.loadStateIn(&batch)).?;
    const open_seq = audit_store.blockFirstSeq(layout.total_blocks);
    {
        const fields = audit_store.RecordFields{
            .op = .set_password,
            .wall_sec = now_u,
            .wall_nsec = 0,
            .guard_sec = now_u,
            .guard_nsec = 0,
            .log_id = st.log_id,
            .client = "seed-tool",
            .transport = @intFromEnum(audit_store.Transport.unix),
            .peer_uid = 1000,
            .id = "u:exp-open-filler",
        };
        var vb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
        const val = try audit_store.encodeRecord(&vb, &fields);
        var kb: [11]u8 = undefined;
        try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, open_seq, 0), val);
    }
    st.next_seq = open_seq + 1;
    try Store.putState(&batch, &st);
    done = true;
    try batch.commit();
}

fn openDirectReadDb(db_path: []const u8) !lmdb_mod.LmdbBackend {
    return lmdb_mod.LmdbBackend.open(db_path, .{
        .map_size = EXP_MAP_SIZE,
        .create = false,
        .read_only = true,
        .no_lock = true,
        .namespaces = &server_mod.NAMESPACES,
        .max_readers = 4,
    });
}

/// On a running (or crashed) job DB: every committed marker's proofs that name
/// a present record match its current body digest; job key if present decodes.
fn checkMarkerDigestsOnDb(db: *lmdb_mod.LmdbBackend) !void {
    var txn = try db.readTxn();
    defer txn.abort();
    var it = try txn.iterator(audit_store.NS_AUDIT, "");
    defer it.deinit();
    var checked_proofs: u64 = 0;
    while (try it.next()) |entry| {
        const d = try audit_store.decodeRecord(entry.value);
        if (d.op != .expunge_marker) continue;
        for (d.proofs[0..d.proof_count]) |p| {
            var kb: [11]u8 = undefined;
            const v = (try txn.get(audit_store.NS_AUDIT, audit_store.recordKey(&kb, p.seq, p.part))) orelse
                continue;
            const pd = try audit_store.decodeRecord(v);
            try testing.expect(pd.redaction_count != null);
            var dg: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(v, &dg, .{});
            try testing.expectEqualSlices(u8, &dg, &p.digest);
            checked_proofs += 1;
        }
    }
    try testing.expect(checked_proofs > 0);
    if (try txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE)) |jraw| {
        const job = try audit_store.decodeExpungeJob(jraw);
        const st = (try audit_store.AuditStore(lmdb_mod.LmdbBackend).loadStateIn(&txn)).?;
        try testing.expect(job.pos_seq >= 1 and job.pos_seq <= st.next_seq);
    }
}

fn checkFinishedExpungeOnDb(db: *lmdb_mod.LmdbBackend, target: []const u8, want_receipt: [16]u8) !void {
    var txn = try db.readTxn();
    defer txn.abort();
    try testing.expect((try txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE)) == null);
    const last = try audit_store.decodeExpungeLast((try txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE_LAST)).?);
    try testing.expectEqual(want_receipt, last.receipt_id);
    try testing.expectEqual(last.records_changed, last.fields_redacted); // set_password redacts 1 field

    for ([_][]const u8{ audit_store.NS_AUDIT, audit_store.NS_AUDIT_META }) |ns| {
        var it = try txn.iterator(ns, "");
        defer it.deinit();
        while (try it.next()) |entry| {
            try testing.expect(std.mem.indexOf(u8, entry.key, target) == null);
            try testing.expect(std.mem.indexOf(u8, entry.value, target) == null);
        }
    }

    const st = (try audit_store.AuditStore(lmdb_mod.LmdbBackend).loadStateIn(&txn)).?;
    var b: u64 = 0;
    while (audit_store.blockLastSeq(b) < st.next_seq) : (b += 1) {
        var expected: [audit_store.BLOOM_BYTES]u8 = undefined;
        audit_store.bloomClear(&expected);
        var tfilter: [audit_store.BLOOM_BYTES]u8 = undefined;
        audit_store.bloomClear(&tfilter);
        audit_store.bloomAdd(&tfilter, target);
        var parts: u64 = 0;
        {
            var rkb: [11]u8 = undefined;
            const sk = audit_store.recordKey(&rkb, audit_store.blockFirstSeq(b), 0);
            var rit = try txn.iteratorFrom(audit_store.NS_AUDIT, &[_]u8{audit_store.RECORD_PREFIX}, sk);
            defer rit.deinit();
            while (try rit.next()) |re| {
                const seq = audit_store.keySeq(re.key) orelse return error.BadAuditKey;
                if (seq >= st.next_seq or seq > audit_store.blockLastSeq(b)) break;
                const rd = try audit_store.decodeRecord(re.value);
                try testing.expect(!audit_store.recordHasId(&rd, target));
                audit_store.addDecodedIdsToFilter(&rd, &expected);
                parts += 1;
            }
        }
        var fkb: [9]u8 = undefined;
        const fk = audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, b);
        var skb: [9]u8 = undefined;
        const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, b);
        if (parts == 0) {
            try testing.expect((try txn.get(audit_store.NS_AUDIT_META, fk)) == null);
            continue;
        }
        const stored = (try txn.get(audit_store.NS_AUDIT_META, fk)).?;
        const bs = try audit_store.decodeBlockState((try txn.get(audit_store.NS_AUDIT_META, skey)).?);
        if (!bs.dirty) try testing.expectEqualSlices(u8, &expected, stored);
        for (0..audit_store.BLOOM_BYTES) |i| {
            const leaked = stored[i] & tfilter[i];
            try testing.expectEqual(@as(u8, 0), leaked & ~expected[i]);
        }
    }
}

fn expectBackupVerified(backup_path: []const u8, key_path: []const u8) !void {
    var failure: backup_validate.Failure = .{};
    const dir = backup_validate.openDirectory(
        backup_path,
        @intCast(posix.geteuid()),
        &failure,
    ) orelse {
        std.debug.print("backup openDirectory failed: {s}: {s}\n", .{ failure.name(), failure.detail() });
        return error.BackupOpenFailed;
    };
    defer posix.close(dir.fd);
    switch (backup_validate.validateBackupDirectory(dir, .{
        .map_size = EXP_MAP_SIZE,
        .key_file = key_path,
        .expected_uid = @intCast(posix.geteuid()),
    })) {
        .ok => |res| {
            try testing.expectEqual(backup_validate.Status.verified, res.status);
            try testing.expectEqual(@as(u64, 0), res.unverified_gaps_total);
        },
        .failed => |fail| {
            std.debug.print("expunge backup validation failed: {s}: {s}\n", .{
                fail.name(),
                fail.detail(),
            });
            return error.BackupValidationFailed;
        },
    }
}

fn parseReceipt16(hex_str: []const u8) ![16]u8 {
    try testing.expectEqual(@as(usize, 32), hex_str.len);
    var out: [16]u8 = undefined;
    _ = try std.fmt.hexToBytes(&out, hex_str);
    return out;
}

test "real daemon SIGKILL expunge at step boundary resumes validates and keeps busy" {
    const pipe_sig = posix.Sigaction{
        .handler = .{ .handler = sigpipeNoop },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(posix.SIG.PIPE, &pipe_sig, null);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [256]u8 = undefined;
    const root = try tmp.dir.realpath(".", &root_buf);
    const socket_path = try std.fmt.allocPrint(page_alloc, "{s}/s", .{root});
    defer page_alloc.free(socket_path);
    const db_path = try std.fmt.allocPrint(page_alloc, "{s}/db", .{root});
    defer page_alloc.free(db_path);
    const key_path = try std.fmt.allocPrint(page_alloc, "{s}/key", .{root});
    defer page_alloc.free(key_path);
    const backup_root = try std.fmt.allocPrint(page_alloc, "{s}/backups", .{root});
    defer page_alloc.free(backup_root);
    try writeKeyFile(key_path);
    try posix.mkdir(backup_root, 0o700);
    {
        const fd = try posix.open(backup_root, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
        defer posix.close(fd);
        try posix.fchmod(fd, 0o700);
    }

    const target = "u:exp-crash-boundary-person-unique-001";
    const pid0 = try spawnDaemon(socket_path, db_path, key_path, .{ .map_size = EXP_MAP_SIZE });
    var running0 = true;
    defer if (running0) posix.kill(pid0, posix.SIG.KILL) catch {};
    var c0 = try connectReady(pid0, socket_path, &running0);
    c0.close();
    try stopDaemonGracefully(pid0, &running0);

    try seedExpungeAuditLayout(db_path, target, .{
        .total_blocks = 12,
        .pos_mod = 4, // target in 3 of 12 closed blocks; most filters negative
    });

    const pid1 = try spawnDaemon(socket_path, db_path, key_path, .{
        .retention_days = null,
        .backup_dir = backup_root,
        .map_size = EXP_MAP_SIZE,
    });
    var running1 = true;
    defer if (running1) posix.kill(pid1, posix.SIG.KILL) catch {};
    var client1 = try connectReady(pid1, socket_path, &running1);
    const receipt_hex = try client1.auditExpunge(target);
    defer page_alloc.free(receipt_hex);
    const want_receipt = try parseReceipt16(receipt_hex);

    var killed_steps: u64 = 0;
    {
        var polls: usize = 0;
        var found = false;
        while (polls < 10_000) : (polls += 1) {
            const s1 = try queryStatus(&client1);
            if (s1.expunge_running and s1.expunge_write_txns >= 16 and
                s1.expunge_write_txns % 16 == 0)
            {
                // Expunge pauses 1 s after every 16 write txns: sleep 20 ms
                // and verify steps unchanged -> provably idle between steps.
                std.Thread.sleep(20 * std.time.ns_per_ms);
                const s2 = try queryStatus(&client1);
                if (s2.expunge_running and s2.expunge_steps == s1.expunge_steps) {
                    killed_steps = s1.expunge_steps;
                    found = true;
                    break;
                }
            }
            std.Thread.sleep(1 * std.time.ns_per_ms);
        }
        try testing.expect(found and killed_steps >= 1);
    }
    try killDaemon(pid1, &running1);
    client1.close();

    {
        var crashed = try openDirectReadDb(db_path);
        defer crashed.close();
        try checkMarkerDigestsOnDb(&crashed);
    }

    // Restart: job resumed and target-naming write gets busy before finish.
    const pid2 = try spawnDaemon(socket_path, db_path, key_path, .{
        .retention_days = null,
        .backup_dir = backup_root,
        .map_size = EXP_MAP_SIZE,
    });
    var running2 = true;
    defer if (running2) posix.kill(pid2, posix.SIG.KILL) catch {};
    var client2 = try connectReady(pid2, socket_path, &running2);
    try testing.expectError(error.Busy, client2.addEdge(target, "rel", "u:other-peer-edge", ""));

    // Hot backup while restarted job is still running: validator must accept.
    const s_before_backup = try queryStatus(&client2);
    try testing.expect(s_before_backup.expunge_running);
    const backup_mid = try client2.backup();
    defer page_alloc.free(backup_mid);
    const s_after_backup = try queryStatus(&client2);
    try testing.expect(s_after_backup.expunge_running);
    try expectBackupVerified(backup_mid, key_path);

    // Wait for completion and verify summary receipt matches accepted reply.
    {
        var polls: usize = 0;
        var done_status: ?protocol.AuditStatus = null;
        while (polls < 30_000) : (polls += 1) {
            const s = try queryStatus(&client2);
            if (!s.expunge_running) {
                done_status = s;
                break;
            }
            std.Thread.sleep(2 * std.time.ns_per_ms);
        }
        const ds = done_status orelse return error.ExpungeResumeTimeout;
        try testing.expectEqual(@as(u64, 0), ds.expunge_failures);
        try testing.expect(ds.expunge_last_receipt_id != null);
        try testing.expectEqual(want_receipt, ds.expunge_last_receipt_id.?);
    }

    const backup_done = try client2.backup();
    defer page_alloc.free(backup_done);
    try stopDaemonGracefully(pid2, &running2);
    try expectBackupVerified(backup_done, key_path);

    var fin = try openDirectReadDb(db_path);
    defer fin.close();
    try checkFinishedExpungeOnDb(&fin, target, want_receipt);
}

test "real daemon SIGKILL expunge inside multi-step block resumes with exact filters" {
    const pipe_sig = posix.Sigaction{
        .handler = .{ .handler = sigpipeNoop },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(posix.SIG.PIPE, &pipe_sig, null);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [256]u8 = undefined;
    const root = try tmp.dir.realpath(".", &root_buf);
    const socket_path = try std.fmt.allocPrint(page_alloc, "{s}/s", .{root});
    defer page_alloc.free(socket_path);
    const db_path = try std.fmt.allocPrint(page_alloc, "{s}/db", .{root});
    defer page_alloc.free(db_path);
    const key_path = try std.fmt.allocPrint(page_alloc, "{s}/key", .{root});
    defer page_alloc.free(key_path);
    const backup_root = try std.fmt.allocPrint(page_alloc, "{s}/backups", .{root});
    defer page_alloc.free(backup_root);
    try writeKeyFile(key_path);
    try posix.mkdir(backup_root, 0o700);
    {
        const fd = try posix.open(backup_root, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
        defer posix.close(fd);
        try posix.fchmod(fd, 0o700);
    }

    const target = "u:exp-crash-midblock-person-unique-002";
    const pid0 = try spawnDaemon(socket_path, db_path, key_path, .{ .map_size = EXP_MAP_SIZE });
    var running0 = true;
    defer if (running0) posix.kill(pid0, posix.SIG.KILL) catch {};
    var c0 = try connectReady(pid0, socket_path, &running0);
    c0.close();
    try stopDaemonGracefully(pid0, &running0);

    // Block 0 holds 4,096 target records (16 write steps for block 0 alone).
    try seedExpungeAuditLayout(db_path, target, .{
        .total_blocks = 4,
        .pos_mod = 10, // only block 0 names target; blocks 1..3 negative
    });

    const pid1 = try spawnDaemon(socket_path, db_path, key_path, .{
        .retention_days = null,
        .backup_dir = backup_root,
        .map_size = EXP_MAP_SIZE,
    });
    var running1 = true;
    defer if (running1) posix.kill(pid1, posix.SIG.KILL) catch {};
    var client1 = try connectReady(pid1, socket_path, &running1);
    const receipt_hex = try client1.auditExpunge(target);
    defer page_alloc.free(receipt_hex);
    const want_receipt = try parseReceipt16(receipt_hex);

    {
        var polls: usize = 0;
        var found = false;
        while (polls < 20_000) : (polls += 1) {
            const s = try queryStatus(&client1);
            if (s.expunge_running and s.expunge_records_changed > 0 and
                s.expunge_cursor_seq > 300 and
                s.expunge_cursor_seq < audit_store.blockLastSeq(0) - 100)
            {
                found = true;
                break;
            }
            if (!s.expunge_running and s.expunge_last_receipt_id != null) break;
            std.Thread.sleep(1 * std.time.ns_per_ms);
        }
        try testing.expect(found);
    }
    try killDaemon(pid1, &running1);
    client1.close();

    {
        var crashed = try openDirectReadDb(db_path);
        defer crashed.close();
        try checkMarkerDigestsOnDb(&crashed);
        // Persisted job record holds block_changed = true inside block 0.
        var txn = try crashed.readTxn();
        defer txn.abort();
        const pj_raw = (try txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE)).?;
        const pj = try audit_store.decodeExpungeJob(pj_raw);
        try testing.expect(pj.block_changed);
        try testing.expect(audit_store.blockNumberOfSeq(pj.pos_seq) == 0);
    }

    const pid2 = try spawnDaemon(socket_path, db_path, key_path, .{
        .retention_days = null,
        .backup_dir = backup_root,
        .map_size = EXP_MAP_SIZE,
    });
    var running2 = true;
    defer if (running2) posix.kill(pid2, posix.SIG.KILL) catch {};
    var client2 = try connectReady(pid2, socket_path, &running2);
    try testing.expectError(error.Busy, client2.addEdge(target, "rel", "u:other-peer-2", ""));

    {
        var polls: usize = 0;
        var done_status: ?protocol.AuditStatus = null;
        while (polls < 30_000) : (polls += 1) {
            const s = try queryStatus(&client2);
            if (!s.expunge_running) {
                done_status = s;
                break;
            }
            std.Thread.sleep(2 * std.time.ns_per_ms);
        }
        const ds = done_status orelse return error.ExpungeResumeTimeout;
        try testing.expect(ds.expunge_last_receipt_id != null);
        try testing.expectEqual(want_receipt, ds.expunge_last_receipt_id.?);
    }

    const backup_done = try client2.backup();
    defer page_alloc.free(backup_done);
    try stopDaemonGracefully(pid2, &running2);
    try expectBackupVerified(backup_done, key_path);

    var fin = try openDirectReadDb(db_path);
    defer fin.close();
    try checkFinishedExpungeOnDb(&fin, target, want_receipt);
}

test "backup taken while expunge runs restored resumes and finishes" {
    const pipe_sig = posix.Sigaction{
        .handler = .{ .handler = sigpipeNoop },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(posix.SIG.PIPE, &pipe_sig, null);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [256]u8 = undefined;
    const root = try tmp.dir.realpath(".", &root_buf);
    const socket_path = try std.fmt.allocPrint(page_alloc, "{s}/s", .{root});
    defer page_alloc.free(socket_path);
    const db_path = try std.fmt.allocPrint(page_alloc, "{s}/db", .{root});
    defer page_alloc.free(db_path);
    const key_path = try std.fmt.allocPrint(page_alloc, "{s}/key", .{root});
    defer page_alloc.free(key_path);
    const backup_root = try std.fmt.allocPrint(page_alloc, "{s}/backups", .{root});
    defer page_alloc.free(backup_root);
    const restored_db = try std.fmt.allocPrint(page_alloc, "{s}/restored-db", .{root});
    defer page_alloc.free(restored_db);
    try writeKeyFile(key_path);
    try posix.mkdir(backup_root, 0o700);
    {
        const fd = try posix.open(backup_root, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
        defer posix.close(fd);
        try posix.fchmod(fd, 0o700);
    }

    const target = "u:exp-backup-restore-person-unique-003";
    const pid0 = try spawnDaemon(socket_path, db_path, key_path, .{ .map_size = EXP_MAP_SIZE });
    var running0 = true;
    defer if (running0) posix.kill(pid0, posix.SIG.KILL) catch {};
    var c0 = try connectReady(pid0, socket_path, &running0);
    c0.close();
    try stopDaemonGracefully(pid0, &running0);

    try seedExpungeAuditLayout(db_path, target, .{
        .total_blocks = 12,
        .pos_mod = 4,
    });

    const pid1 = try spawnDaemon(socket_path, db_path, key_path, .{
        .retention_days = null,
        .backup_dir = backup_root,
        .map_size = EXP_MAP_SIZE,
    });
    var running1 = true;
    defer if (running1) posix.kill(pid1, posix.SIG.KILL) catch {};
    var client1 = try connectReady(pid1, socket_path, &running1);
    const receipt_hex = try client1.auditExpunge(target);
    defer page_alloc.free(receipt_hex);
    const want_receipt = try parseReceipt16(receipt_hex);

    {
        var polls: usize = 0;
        var active = false;
        while (polls < 10_000) : (polls += 1) {
            const s = try queryStatus(&client1);
            if (s.expunge_running and s.expunge_records_changed >= 256) {
                active = true;
                break;
            }
            std.Thread.sleep(1 * std.time.ns_per_ms);
        }
        try testing.expect(active);
    }

    // Hot backup during active job; snapshot must still contain the job key.
    const backup_mid = try client1.backup();
    defer page_alloc.free(backup_mid);
    try expectBackupVerified(backup_mid, key_path);
    {
        var bdb = try openDirectReadDb(backup_mid);
        defer bdb.close();
        var txn = try bdb.readTxn();
        defer txn.abort();
        try testing.expect((try txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE)) != null);
    }

    try stopDaemonGracefully(pid1, &running1);
    client1.close();

    // Restore compacted backup data.mdb into a fresh database directory.
    try posix.mkdir(restored_db, 0o700);
    const src_data = try std.fmt.allocPrint(page_alloc, "{s}/data.mdb", .{backup_mid});
    defer page_alloc.free(src_data);
    const dst_data = try std.fmt.allocPrint(page_alloc, "{s}/data.mdb", .{restored_db});
    defer page_alloc.free(dst_data);
    {
        const bytes = try std.fs.cwd().readFileAlloc(page_alloc, src_data, 1 << 30);
        defer page_alloc.free(bytes);
        const fd = try posix.open(dst_data, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600);
        defer posix.close(fd);
        var off: usize = 0;
        while (off < bytes.len) {
            const n = try posix.write(fd, bytes[off..]);
            if (n == 0) return error.WriteZero;
            off += n;
        }
    }

    const pid2 = try spawnDaemon(socket_path, restored_db, key_path, .{
        .retention_days = null,
        .backup_dir = backup_root,
        .map_size = EXP_MAP_SIZE,
    });
    var running2 = true;
    defer if (running2) posix.kill(pid2, posix.SIG.KILL) catch {};
    var client2 = try connectReady(pid2, socket_path, &running2);

    {
        var polls: usize = 0;
        var done_status: ?protocol.AuditStatus = null;
        while (polls < 30_000) : (polls += 1) {
            const s = try queryStatus(&client2);
            if (!s.expunge_running) {
                done_status = s;
                break;
            }
            std.Thread.sleep(2 * std.time.ns_per_ms);
        }
        const ds = done_status orelse return error.ExpungeResumeTimeout;
        try testing.expectEqual(@as(u64, 0), ds.expunge_failures);
        try testing.expect(ds.expunge_last_receipt_id != null);
        try testing.expectEqual(want_receipt, ds.expunge_last_receipt_id.?);
        try testing.expect(ds.expunge_last_records_changed > 0);
    }

    const backup_done = try client2.backup();
    defer page_alloc.free(backup_done);
    try stopDaemonGracefully(pid2, &running2);
    try expectBackupVerified(backup_done, key_path);

    var fin = try openDirectReadDb(restored_db);
    defer fin.close();
    try checkFinishedExpungeOnDb(&fin, target, want_receipt);
}

// ============================================================================
// Step 5: restore trace sidecar and restore record (op 11) crash/restart tests
// ============================================================================

const SMALL_MAP: usize = 16 << 20;
const AuditStoreLmdb = audit_store.AuditStore(lmdb_mod.LmdbBackend);

fn connectReadyFast(pid: posix.pid_t, socket_path: []const u8, running: *bool) !client_mod.Client {
    const start_ns = monotonicNowNs();
    while (monotonicNowNs() - start_ns < 30 * std.time.ns_per_s) {
        const w = posix.waitpid(pid, posix.W.NOHANG);
        if (w.pid == pid) {
            running.* = false;
            std.debug.print("daemon exited early status={d}\n", .{w.status});
            return error.DaemonExited;
        }
        if (client_mod.Client.connect(page_alloc, socket_path)) |c| return c else |_| {}
        std.Thread.yield() catch {};
    }
    return error.DaemonNotReady;
}

fn monotonicNowNs() u64 {
    const ts = posix.clock_gettime(.MONOTONIC) catch return 0;
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

fn openReadDbSized(db_path: []const u8, map_size: usize) !lmdb_mod.LmdbBackend {
    return lmdb_mod.LmdbBackend.open(db_path, .{
        .map_size = map_size,
        .create = false,
        .read_only = true,
        .no_lock = true,
        .namespaces = &server_mod.NAMESPACES,
        .max_readers = 4,
    });
}

fn loadDbStateSized(db_path: []const u8, map_size: usize) !audit_store.State {
    var db = try openReadDbSized(db_path, map_size);
    defer db.close();
    var txn = try db.readTxn();
    defer txn.abort();
    return (try AuditStoreLmdb.loadStateIn(&txn)).?;
}

fn expectBackupVerifiedSized(backup_path: []const u8, key_path: []const u8, map_size: u64) !void {
    var failure: backup_validate.Failure = .{};
    const dir = backup_validate.openDirectory(backup_path, @intCast(posix.geteuid()), &failure) orelse {
        std.debug.print("openDirectory failed: {s} {s}\n", .{ failure.name(), failure.detail() });
        return error.BackupOpenFailed;
    };
    defer posix.close(dir.fd);
    switch (backup_validate.validateBackupDirectory(dir, .{
        .map_size = map_size,
        .key_file = key_path,
        .expected_uid = @intCast(posix.geteuid()),
    })) {
        .ok => |res| try testing.expectEqual(backup_validate.Status.verified, res.status),
        .failed => |fail| {
            std.debug.print("validator failed on {s}: {s}: {s}\n", .{ backup_path, fail.name(), fail.detail() });
            return error.ValidatorRejectedRestore;
        },
    }
}

const WireRestoreRec = struct {
    seq: u64,
    rid: [16]u8,
    md: [32]u8,
    log_id: [16]u8,
    client_empty: bool,
    id_null: bool,
};

/// Queries audit pages over the client protocol (the same `audit_query` API
/// `idctl audit` uses) and collects all restore records. Returns total record
/// count as well to check sequence accounting.
fn queryRestoreRecordsWire(c: *client_mod.Client, out: []WireRestoreRec) !usize {
    var count: usize = 0;
    var req = protocol.AuditQuery{ .kind = .all, .limit = 16 };
    var pages: usize = 0;
    while (true) {
        pages += 1;
        if (pages > 10_000) return error.AuditPagesTooMany;
        var frame = try c.auditQueryFrame(&req);
        defer frame.deinit(page_alloc);
        var page: protocol.AuditPageResult = undefined;
        try protocol.decodeAuditPageResult(frame.payload, .all, &page);
        for (page.items[0..page.item_count]) |item| {
            const d = try audit_store.decodeRecord(item.value);
            if (d.op == .restore) {
                if (count >= out.len) return error.TooManyRestoreRecords;
                out[count] = .{
                    .seq = item.sequence,
                    .rid = d.restore.?.restore_id,
                    .md = d.restore.?.manifest_digest,
                    .log_id = d.log_id,
                    .client_empty = d.client.len == 0,
                    .id_null = d.id == null,
                };
                count += 1;
            }
        }
        if (!page.more) break;
        req.cursor = page.next_cursor;
    }
    return count;
}

fn readSidecarFromDir(db_dir: []const u8) !restore_trace.Trace {
    var path_buf: [512]u8 = undefined;
    const p = try std.fmt.bufPrint(&path_buf, "{s}/restore.trace", .{db_dir});
    const bytes = try std.fs.cwd().readFileAlloc(page_alloc, p, restore_trace.MAX_TRACE_BYTES);
    defer page_alloc.free(bytes);
    return restore_trace.decodeTrace(bytes);
}

fn sidecarsPresentInDir(db_dir: []const u8) !usize {
    var d = try std.fs.openDirAbsolute(db_dir, .{ .iterate = true });
    defer d.close();
    var n: usize = 0;
    var it = d.iterate();
    while (try it.next()) |entry| {
        if (restore_trace.isSidecarName(entry.name) or restore_trace.isTempSidecarName(entry.name)) n += 1;
    }
    return n;
}

fn dataInode(path: []const u8) !u64 {
    const st = try posix.fstatat(posix.AT.FDCWD, path, 0);
    return @intCast(st.ino);
}

fn restoreCrashHook(ctx: ?*anyopaque, stage: restore_mod.Stage) void {
    _ = ctx;
    if (restore_crash_stage) |cs| {
        if (stage == cs) {
            posix.kill(std.c.getpid(), posix.SIG.KILL) catch {};
            unreachable;
        }
    }
}
var restore_crash_stage: ?restore_mod.Stage = null;

fn runRestoreExpectCrashKill(
    backup: []const u8,
    target: []const u8,
    key_path: []const u8,
    map_size: u64,
    replace: bool,
    stage: restore_mod.Stage,
) !void {
    const pid = try posix.fork();
    if (pid == 0) {
        restore_crash_stage = stage;
        var control: restore_mod.TestControl = .{};
        control.reset();
        control.hook = restoreCrashHook;
        _ = restore_mod.run(.{
            .backup_path = backup,
            .target_path = target,
            .map_size = map_size,
            .key_file = key_path,
            .expected_uid = @intCast(posix.geteuid()),
            .replace = replace,
            .test_control = &control,
        });
        posix.exit(3);
    }
    restore_crash_stage = null;
    const w = posix.waitpid(pid, 0);
    if (!posix.W.IFSIGNALED(w.status) or posix.W.TERMSIG(w.status) != posix.SIG.KILL) {
        std.debug.print("restore at stage {s} status={d} did not die by SIGKILL\n", .{ @tagName(stage), w.status });
        return error.RestoreDidNotDieBySigkill;
    }
}

fn seedTargetDbWithIdentity(socket_path: []const u8, db_path: []const u8, key_path: []const u8, backup_dir: ?[]const u8, id_text: []const u8, display: []const u8) ![]u8 {
    const pid = try spawnDaemon(socket_path, db_path, key_path, .{ .backup_dir = backup_dir, .map_size = SMALL_MAP });
    var running = true;
    var c = try connectReadyFast(pid, socket_path, &running);
    defer if (running) posix.kill(pid, posix.SIG.KILL) catch {};
    const assigned = try c.createIdentity(id_text, display, null, 1, 0, 1, 1, null);
    c.close();
    try stopDaemonGracefully(pid, &running);
    return assigned;
}

test "restore crash before sidecar durable and after sidecar before rename leaves no restore record" {
    const pipe_sig = posix.Sigaction{ .handler = .{ .handler = sigpipeNoop }, .mask = posix.sigemptyset(), .flags = 0 };
    posix.sigaction(posix.SIG.PIPE, &pipe_sig, null);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [256]u8 = undefined;
    const root = try tmp.dir.realpath(".", &root_buf);
    const socket_path = try std.fmt.allocPrint(page_alloc, "{s}/s", .{root});
    defer page_alloc.free(socket_path);
    const key_path = try std.fmt.allocPrint(page_alloc, "{s}/key", .{root});
    defer page_alloc.free(key_path);
    try writeKeyFile(key_path);

    // Source DB and backup to restore from.
    const src_db = try std.fmt.allocPrint(page_alloc, "{s}/src-db", .{root});
    defer page_alloc.free(src_db);
    const backup_root = try std.fmt.allocPrint(page_alloc, "{s}/backups", .{root});
    defer page_alloc.free(backup_root);
    try posix.mkdir(backup_root, 0o700);
    try setDirMode(backup_root, 0o700);
    const src_id = try seedTargetDbWithIdentity(socket_path, src_db, key_path, backup_root, "svc:src-one", "Src One");
    defer page_alloc.free(src_id);

    const pid_s = try spawnDaemon(socket_path, src_db, key_path, .{ .backup_dir = backup_root, .map_size = SMALL_MAP });
    var running_s = true;
    var cs = try connectReadyFast(pid_s, socket_path, &running_s);
    const backup1 = try cs.backup();
    defer page_alloc.free(backup1);
    cs.close();
    try stopDaemonGracefully(pid_s, &running_s);

    // 1. Crash before sidecar durable (before sidecar write and after temp write pre-fsync)
    //    into an EMPTY fresh target: database at startup is new/empty or unchanged, no record.
    const pre_durable_stages = [_]restore_mod.Stage{ .before_sidecar_write, .after_sidecar_write, .after_sidecar_temp_fsync };
    for (pre_durable_stages, 0..) |st, idx| {
        const target = try std.fmt.allocPrint(page_alloc, "{s}/fresh-target-{d}", .{ root, idx });
        defer page_alloc.free(target);
        try runRestoreExpectCrashKill(backup1, target, key_path, SMALL_MAP, false, st);

        const pid = try spawnDaemon(socket_path, target, key_path, .{ .map_size = SMALL_MAP });
        var running = true;
        var c = try connectReadyFast(pid, socket_path, &running);
        var rbuf: [16]WireRestoreRec = undefined;
        try testing.expectEqual(@as(usize, 0), try queryRestoreRecordsWire(&c, &rbuf));
        const s = try queryStatus(&c);
        try testing.expect(s.next_seq >= 1);
        c.close();
        try stopDaemonGracefully(pid, &running);
        try testing.expectEqual(@as(usize, 0), try sidecarsPresentInDir(target));
    }

    // 2. Crash after sidecar durable before data rename over an EXISTING target DB:
    //    old DB inode still active, sidecar staged inode mismatches -> discard, old log id kept.
    {
        const target = try std.fmt.allocPrint(page_alloc, "{s}/existing-target", .{root});
        defer page_alloc.free(target);
        const assigned_old = try seedTargetDbWithIdentity(socket_path, target, key_path, null, "svc:old-active", "Old Active");
        defer page_alloc.free(assigned_old);
        const st_before = try loadDbStateSized(target, SMALL_MAP);
        const ino_before = try dataInode(try std.fmt.allocPrint(page_alloc, "{s}/data.mdb", .{target}));

        try runRestoreExpectCrashKill(backup1, target, key_path, SMALL_MAP, true, .after_sidecar_publish);
        try testing.expectEqual(ino_before, try dataInode(try std.fmt.allocPrint(page_alloc, "{s}/data.mdb", .{target})));
        try testing.expect(try sidecarsPresentInDir(target) > 0); // sidecar survived crash

        const pid = try spawnDaemon(socket_path, target, key_path, .{ .map_size = SMALL_MAP });
        var running = true;
        var c = try connectReadyFast(pid, socket_path, &running);
        var rbuf: [16]WireRestoreRec = undefined;
        try testing.expectEqual(@as(usize, 0), try queryRestoreRecordsWire(&c, &rbuf));
        const st_s = try queryStatus(&c);
        try testing.expectEqual(st_before.log_id, st_s.log_id);
        try testing.expectEqual(st_before.next_seq, st_s.next_seq);
        const old_view = (try c.getIdentity(assigned_old)).?;
        defer old_view.deinit(page_alloc);
        c.close();
        try stopDaemonGracefully(pid, &running);
        try testing.expectEqual(@as(usize, 0), try sidecarsPresentInDir(target));
    }
}

test "restore SIGKILL after data rename writes restore record once and validator accepts" {
    const pipe_sig = posix.Sigaction{ .handler = .{ .handler = sigpipeNoop }, .mask = posix.sigemptyset(), .flags = 0 };
    posix.sigaction(posix.SIG.PIPE, &pipe_sig, null);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [256]u8 = undefined;
    const root = try tmp.dir.realpath(".", &root_buf);
    const socket_path = try std.fmt.allocPrint(page_alloc, "{s}/s", .{root});
    defer page_alloc.free(socket_path);
    const key_path = try std.fmt.allocPrint(page_alloc, "{s}/key", .{root});
    defer page_alloc.free(key_path);
    try writeKeyFile(key_path);
    const backup_root = try std.fmt.allocPrint(page_alloc, "{s}/backups", .{root});
    defer page_alloc.free(backup_root);
    try posix.mkdir(backup_root, 0o700);
    try setDirMode(backup_root, 0o700);

    const src_db = try std.fmt.allocPrint(page_alloc, "{s}/src-db", .{root});
    defer page_alloc.free(src_db);
    const target = try std.fmt.allocPrint(page_alloc, "{s}/target-db", .{root});
    defer page_alloc.free(target);
    try posix.mkdir(target, 0o700);

    const src_assigned = try seedTargetDbWithIdentity(socket_path, src_db, key_path, backup_root, "svc:restored-user", "Restored User");
    defer page_alloc.free(src_assigned);
    const pid_s = try spawnDaemon(socket_path, src_db, key_path, .{ .backup_dir = backup_root, .map_size = SMALL_MAP });
    var running_s = true;
    var cs = try connectReadyFast(pid_s, socket_path, &running_s);
    const backup1 = try cs.backup();
    defer page_alloc.free(backup1);
    cs.close();
    try stopDaemonGracefully(pid_s, &running_s);

    // Put an older database into target first so rename replaces it.
    const target_old_id = try seedTargetDbWithIdentity(socket_path, target, key_path, null, "svc:replaced-old", "Old Target User");
    defer page_alloc.free(target_old_id);
    const ino_before = try dataInode(try std.fmt.allocPrint(page_alloc, "{s}/data.mdb", .{target}));

    // SIGKILL immediately after data.mdb rename (before startup).
    try runRestoreExpectCrashKill(backup1, target, key_path, SMALL_MAP, true, .after_rename);
    const ino_after = try dataInode(try std.fmt.allocPrint(page_alloc, "{s}/data.mdb", .{target}));
    try testing.expect(ino_before != ino_after); // staged inode preserved by rename
    const sidecar = try readSidecarFromDir(target);
    try testing.expectEqual(ino_after, sidecar.staged_ino); // inode check matches staged inode

    const backup_root_after = try std.fmt.allocPrint(page_alloc, "{s}/backups-after", .{root});
    defer page_alloc.free(backup_root_after);
    try posix.mkdir(backup_root_after, 0o700);
    try setDirMode(backup_root_after, 0o700);
    const pid1 = try spawnDaemon(socket_path, target, key_path, .{ .backup_dir = backup_root_after, .map_size = SMALL_MAP });
    var running1 = true;
    var c1 = try connectReadyFast(pid1, socket_path, &running1);
    var rbuf: [16]WireRestoreRec = undefined;
    const rcount = try queryRestoreRecordsWire(&c1, &rbuf);
    try testing.expectEqual(@as(usize, 1), rcount);
    try testing.expectEqual(sidecar.restore_id, rbuf[0].rid);
    try testing.expectEqual(sidecar.manifest_digest, rbuf[0].md);
    try testing.expect(rbuf[0].client_empty and rbuf[0].id_null);
    const st_s = try queryStatus(&c1);
    try testing.expectEqual(rbuf[0].log_id, st_s.log_id); // field 18 == new state log id
    try testing.expect(!std.mem.eql(u8, &st_s.log_id, &([_]u8{0} ** 16)));
    // Restored identity is present and served.
    const found = (try c1.getIdentity(src_assigned)).?;
    defer found.deinit(page_alloc);
    // Post-start backup of restored DB passes validator with restore record.
    const after_backup = try c1.backup();
    defer page_alloc.free(after_backup);
    c1.close();
    try stopDaemonGracefully(pid1, &running1);
    try expectBackupVerifiedSized(after_backup, key_path, SMALL_MAP);
    try testing.expectEqual(@as(usize, 0), try sidecarsPresentInDir(target));

    // Restart again: consumed restore id prevents second record or log id change.
    const st_disk1 = try loadDbStateSized(target, SMALL_MAP);
    try testing.expect(st_disk1.consumed_restore_id != null);
    try testing.expectEqual(sidecar.restore_id, st_disk1.consumed_restore_id.?);
    const pid2 = try spawnDaemon(socket_path, target, key_path, .{ .map_size = SMALL_MAP });
    var running2 = true;
    var c2 = try connectReadyFast(pid2, socket_path, &running2);
    var rbuf2: [16]WireRestoreRec = undefined;
    try testing.expectEqual(@as(usize, 1), try queryRestoreRecordsWire(&c2, &rbuf2));
    try testing.expectEqual(st_disk1.log_id, (try queryStatus(&c2)).log_id);
    c2.close();
    try stopDaemonGracefully(pid2, &running2);
}

fn killOnRestoreCommitHook() void {
    posix.kill(std.c.getpid(), posix.SIG.KILL) catch {};
}

test "real daemon SIGKILL after startup commit before sidecar unlink writes no second record on restart" {
    const pipe_sig = posix.Sigaction{ .handler = .{ .handler = sigpipeNoop }, .mask = posix.sigemptyset(), .flags = 0 };
    posix.sigaction(posix.SIG.PIPE, &pipe_sig, null);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [256]u8 = undefined;
    const root = try tmp.dir.realpath(".", &root_buf);
    const socket_path = try std.fmt.allocPrint(page_alloc, "{s}/s", .{root});
    defer page_alloc.free(socket_path);
    const key_path = try std.fmt.allocPrint(page_alloc, "{s}/key", .{root});
    defer page_alloc.free(key_path);
    try writeKeyFile(key_path);
    const backup_root = try std.fmt.allocPrint(page_alloc, "{s}/backups", .{root});
    defer page_alloc.free(backup_root);
    try posix.mkdir(backup_root, 0o700);
    try setDirMode(backup_root, 0o700);

    const src_db = try std.fmt.allocPrint(page_alloc, "{s}/src-db", .{root});
    defer page_alloc.free(src_db);
    const target = try std.fmt.allocPrint(page_alloc, "{s}/target-db", .{root});
    defer page_alloc.free(target);

    _ = try seedTargetDbWithIdentity(socket_path, src_db, key_path, backup_root, "svc:commit-user", "Commit User");
    const pid_s = try spawnDaemon(socket_path, src_db, key_path, .{ .backup_dir = backup_root, .map_size = SMALL_MAP });
    var running_s = true;
    var cs = try connectReadyFast(pid_s, socket_path, &running_s);
    const backup1 = try cs.backup();
    defer page_alloc.free(backup1);
    cs.close();
    try stopDaemonGracefully(pid_s, &running_s);

    // Complete offline restore so sidecar is durable.
    switch (restore_mod.run(.{
        .backup_path = backup1,
        .target_path = target,
        .map_size = SMALL_MAP,
        .key_file = key_path,
        .replace = false,
    })) {
        .ok => {},
        .failed => |f| {
            std.debug.print("restore failed: {s}: {s}\n", .{ f.failure.name(), f.failure.detail() });
            return error.RestoreFailed;
        },
    }
    const sidecar = try readSidecarFromDir(target);

    // Arm crash hook after commit before sidecar unlink in real daemon child.
    restore_trace.after_commit_hook = killOnRestoreCommitHook;
    const pid_crash = try spawnDaemon(socket_path, target, key_path, .{ .map_size = SMALL_MAP });
    const w = posix.waitpid(pid_crash, 0);
    restore_trace.after_commit_hook = null;
    try testing.expect(posix.W.IFSIGNALED(w.status));
    try testing.expectEqual(@as(u32, @intCast(posix.SIG.KILL)), @as(u32, @intCast(posix.W.TERMSIG(w.status))));
    // Sidecar still present on disk after SIGKILL (unlink never ran).
    try testing.expect(try sidecarsPresentInDir(target) > 0);
    // State committed in DB before crash: consumed id set, restore record present.
    const st_committed = try loadDbStateSized(target, SMALL_MAP);
    try testing.expectEqual(sidecar.restore_id, st_committed.consumed_restore_id.?);
    const log_id_committed = st_committed.log_id;
    const next_seq_committed = st_committed.next_seq;

    // Restart daemon without hook: must start, serve, keep log id and next_seq,
    // write NO second record and unlink leftover sidecar.
    const pid2 = try spawnDaemon(socket_path, target, key_path, .{ .map_size = SMALL_MAP });
    var running2 = true;
    defer if (running2) posix.kill(pid2, posix.SIG.KILL) catch {};
    var c2 = try connectReadyFast(pid2, socket_path, &running2);
    var rbuf: [16]WireRestoreRec = undefined;
    try testing.expectEqual(@as(usize, 1), try queryRestoreRecordsWire(&c2, &rbuf));
    const s2 = try queryStatus(&c2);
    try testing.expectEqual(log_id_committed, s2.log_id);
    try testing.expectEqual(next_seq_committed, s2.next_seq);
    try testing.expectEqual(@as(u64, next_seq_committed), rbuf[0].seq + 1); // record seq == consumed seq
    c2.close();
    try stopDaemonGracefully(pid2, &running2);
    try testing.expectEqual(@as(usize, 0), try sidecarsPresentInDir(target));
}

fn setDirMode(path: []const u8, mode: posix.mode_t) !void {
    const fd = try posix.open(path, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    defer posix.close(fd);
    try posix.fchmod(fd, mode);
}

test "daemon starts through symlinked database directory without sidecar" {
    const pipe_sig = posix.Sigaction{ .handler = .{ .handler = sigpipeNoop }, .mask = posix.sigemptyset(), .flags = 0 };
    posix.sigaction(posix.SIG.PIPE, &pipe_sig, null);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [256]u8 = undefined;
    const root = try tmp.dir.realpath(".", &root_buf);
    const socket_path = try std.fmt.allocPrint(page_alloc, "{s}/s", .{root});
    defer page_alloc.free(socket_path);
    const key_path = try std.fmt.allocPrint(page_alloc, "{s}/key", .{root});
    defer page_alloc.free(key_path);
    try writeKeyFile(key_path);

    const real_db = try std.fmt.allocPrint(page_alloc, "{s}/real-db", .{root});
    defer page_alloc.free(real_db);
    const link_db = try std.fmt.allocPrint(page_alloc, "{s}/db-link", .{root});
    defer page_alloc.free(link_db);

    const assigned = try seedTargetDbWithIdentity(socket_path, real_db, key_path, null, "svc:link-dir-user", "Link Dir User");
    defer page_alloc.free(assigned);
    try posix.symlink(real_db, link_db);

    const pid = try spawnDaemon(socket_path, link_db, key_path, .{ .map_size = SMALL_MAP });
    var running = true;
    defer if (running) posix.kill(pid, posix.SIG.KILL) catch {};
    var c = try connectReadyFast(pid, socket_path, &running);
    {
        const v = (try c.getIdentity("svc:link-dir-user")).?;
        defer v.deinit(page_alloc);
        try testing.expectEqualStrings("Link Dir User", v.display_name);
    }
    _ = try queryStatus(&c);
    c.close();
    try stopDaemonGracefully(pid, &running);
    try testing.expectEqual(@as(usize, 0), try sidecarsPresentInDir(real_db));

    // Database files live in the real directory reached through the symlink.
    var dbp: [512]u8 = undefined;
    const real_data = try std.fmt.bufPrint(&dbp, "{s}/data.mdb", .{real_db});
    _ = try posix.fstatat(posix.AT.FDCWD, real_data, 0);
}

test "daemon starts through symlinked database directory with pending restore sidecar" {
    const pipe_sig = posix.Sigaction{ .handler = .{ .handler = sigpipeNoop }, .mask = posix.sigemptyset(), .flags = 0 };
    posix.sigaction(posix.SIG.PIPE, &pipe_sig, null);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [256]u8 = undefined;
    const root = try tmp.dir.realpath(".", &root_buf);
    const socket_path = try std.fmt.allocPrint(page_alloc, "{s}/s", .{root});
    defer page_alloc.free(socket_path);
    const key_path = try std.fmt.allocPrint(page_alloc, "{s}/key", .{root});
    defer page_alloc.free(key_path);
    const backup_root = try std.fmt.allocPrint(page_alloc, "{s}/backups", .{root});
    defer page_alloc.free(backup_root);
    try writeKeyFile(key_path);
    try posix.mkdir(backup_root, 0o700);
    try setDirMode(backup_root, 0o700);

    const src_db = try std.fmt.allocPrint(page_alloc, "{s}/src-db", .{root});
    defer page_alloc.free(src_db);
    const target_real = try std.fmt.allocPrint(page_alloc, "{s}/target-real", .{root});
    defer page_alloc.free(target_real);
    const link_target = try std.fmt.allocPrint(page_alloc, "{s}/target-link", .{root});
    defer page_alloc.free(link_target);

    const src_id = try seedTargetDbWithIdentity(socket_path, src_db, key_path, backup_root, "svc:link-restore-user", "Link Restore User");
    defer page_alloc.free(src_id);
    const pid_s = try spawnDaemon(socket_path, src_db, key_path, .{ .backup_dir = backup_root, .map_size = SMALL_MAP });
    var running_s = true;
    var cs = try connectReadyFast(pid_s, socket_path, &running_s);
    const backup1 = try cs.backup();
    defer page_alloc.free(backup1);
    cs.close();
    try stopDaemonGracefully(pid_s, &running_s);

    _ = try seedTargetDbWithIdentity(socket_path, target_real, key_path, null, "svc:old-before-link", "Old Before Link");
    // Restore through the real path so sidecar lands in the real directory.
    try runRestoreOk(backup1, target_real, key_path, SMALL_MAP, true);
    const sidecar = try readSidecarFromDir(target_real);
    try posix.symlink(target_real, link_target);

    const pid = try spawnDaemon(socket_path, link_target, key_path, .{ .map_size = SMALL_MAP });
    var running = true;
    defer if (running) posix.kill(pid, posix.SIG.KILL) catch {};
    var c = try connectReadyFast(pid, socket_path, &running);
    var rbuf: [8]WireRestoreRec = undefined;
    try testing.expectEqual(@as(usize, 1), try queryRestoreRecordsWire(&c, &rbuf));
    try testing.expectEqual(sidecar.restore_id, rbuf[0].rid);
    try expectIdentityExists(&c, "svc:link-restore-user", true);
    try expectIdentityExists(&c, "svc:old-before-link", false);
    c.close();
    try stopDaemonGracefully(pid, &running);
    try testing.expectEqual(@as(usize, 0), try sidecarsPresentInDir(target_real));
}

test "daemon starts with symlinked data.mdb without sidecar" {
    const pipe_sig = posix.Sigaction{ .handler = .{ .handler = sigpipeNoop }, .mask = posix.sigemptyset(), .flags = 0 };
    posix.sigaction(posix.SIG.PIPE, &pipe_sig, null);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [256]u8 = undefined;
    const root = try tmp.dir.realpath(".", &root_buf);
    const socket_path = try std.fmt.allocPrint(page_alloc, "{s}/s", .{root});
    defer page_alloc.free(socket_path);
    const key_path = try std.fmt.allocPrint(page_alloc, "{s}/key", .{root});
    defer page_alloc.free(key_path);
    try writeKeyFile(key_path);

    const real_db = try std.fmt.allocPrint(page_alloc, "{s}/real-data", .{root});
    defer page_alloc.free(real_db);
    const sym_dir = try std.fmt.allocPrint(page_alloc, "{s}/sym-dir", .{root});
    defer page_alloc.free(sym_dir);

    const assigned = try seedTargetDbWithIdentity(socket_path, real_db, key_path, null, "svc:link-file-user", "Link File User");
    defer page_alloc.free(assigned);
    const st_before = try loadDbStateSized(real_db, SMALL_MAP);

    try posix.mkdir(sym_dir, 0o700);
    try setDirMode(sym_dir, 0o700);
    var real_data_buf: [512]u8 = undefined;
    var sym_data_buf: [512]u8 = undefined;
    const real_data = try std.fmt.bufPrint(&real_data_buf, "{s}/data.mdb", .{real_db});
    const sym_data = try std.fmt.bufPrint(&sym_data_buf, "{s}/data.mdb", .{sym_dir});
    try posix.symlink(real_data, sym_data);

    const pid = try spawnDaemon(socket_path, sym_dir, key_path, .{ .map_size = SMALL_MAP });
    var running = true;
    defer if (running) posix.kill(pid, posix.SIG.KILL) catch {};
    var c = try connectReadyFast(pid, socket_path, &running);
    try expectIdentityExists(&c, "svc:link-file-user", true);
    const s = try queryStatus(&c);
    try testing.expectEqual(st_before.log_id, s.log_id);
    c.close();
    try stopDaemonGracefully(pid, &running);

    // Symlink left in place and still a symlink; no sidecars created.
    const lst = try posix.fstatat(posix.AT.FDCWD, sym_data, posix.AT.SYMLINK_NOFOLLOW);
    try testing.expectEqual(posix.S.IFLNK, @as(u32, @intCast(lst.mode)) & posix.S.IFMT);
    try testing.expectEqual(@as(usize, 0), try sidecarsPresentInDir(sym_dir));
}

fn expectIdentityExists(c: *client_mod.Client, id: []const u8, want: bool) !void {
    const v = try c.getIdentity(id);
    if (v) |val| val.deinit(page_alloc);
    try testing.expectEqual(want, v != null);
}

fn runRestoreOk(backup: []const u8, target: []const u8, key_path: []const u8, map_size: u64, replace: bool) !void {
    switch (restore_mod.run(.{
        .backup_path = backup,
        .target_path = target,
        .map_size = map_size,
        .key_file = key_path,
        .expected_uid = @intCast(posix.geteuid()),
        .replace = replace,
    })) {
        .ok => {},
        .failed => |f| {
            std.debug.print("restore_mod.run failed: {s}: {s}\n", .{ f.failure.name(), f.failure.detail() });
            return error.RestoreFailed;
        },
    }
}

fn sidecarRidForPerFiles(target: []const u8, out: *[8][16]u8) !usize {
    var d = try std.fs.openDirAbsolute(target, .{ .iterate = true });
    defer d.close();
    var n: usize = 0;
    var it = d.iterate();
    while (try it.next()) |entry| {
        if (!restore_trace.isPerRestoreSidecarName(entry.name)) continue;
        if (n >= out.len) return error.TooManySidecars;
        var pbuf: [512]u8 = undefined;
        const p = try std.fmt.bufPrint(&pbuf, "{s}/{s}", .{ target, entry.name });
        const bytes = try std.fs.cwd().readFileAlloc(page_alloc, p, restore_trace.MAX_TRACE_BYTES);
        defer page_alloc.free(bytes);
        const tr = try restore_trace.decodeTrace(bytes);
        out[n] = tr.restore_id;
        n += 1;
    }
    return n;
}

test "two restores before daemon start: active database gets its restore record whatever order fails" {
    const pipe_sig = posix.Sigaction{ .handler = .{ .handler = sigpipeNoop }, .mask = posix.sigemptyset(), .flags = 0 };
    posix.sigaction(posix.SIG.PIPE, &pipe_sig, null);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [256]u8 = undefined;
    const root = try tmp.dir.realpath(".", &root_buf);
    const socket_path = try std.fmt.allocPrint(page_alloc, "{s}/s", .{root});
    defer page_alloc.free(socket_path);
    const key_path = try std.fmt.allocPrint(page_alloc, "{s}/key", .{root});
    defer page_alloc.free(key_path);
    try writeKeyFile(key_path);
    const backup_root = try std.fmt.allocPrint(page_alloc, "{s}/backups", .{root});
    defer page_alloc.free(backup_root);
    try posix.mkdir(backup_root, 0o700);
    try setDirMode(backup_root, 0o700);

    // Two distinct source backups with distinct identities A and B.
    const db_a = try std.fmt.allocPrint(page_alloc, "{s}/db-a", .{root});
    defer page_alloc.free(db_a);
    const db_b = try std.fmt.allocPrint(page_alloc, "{s}/db-b", .{root});
    defer page_alloc.free(db_b);
    _ = try seedTargetDbWithIdentity(socket_path, db_a, key_path, backup_root, "svc:restore-a", "Restore A");
    _ = try seedTargetDbWithIdentity(socket_path, db_b, key_path, backup_root, "svc:restore-b", "Restore B");
    const backup_root_b = try std.fmt.allocPrint(page_alloc, "{s}/backups-b", .{root});
    defer page_alloc.free(backup_root_b);
    try posix.mkdir(backup_root_b, 0o700);
    try setDirMode(backup_root_b, 0o700);
    const pid_a = try spawnDaemon(socket_path, db_a, key_path, .{ .backup_dir = backup_root, .map_size = SMALL_MAP });
    var run_a = true;
    var ca = try connectReadyFast(pid_a, socket_path, &run_a);
    const bak_a = try ca.backup();
    defer page_alloc.free(bak_a);
    ca.close();
    try stopDaemonGracefully(pid_a, &run_a);

    const pid_b = try spawnDaemon(socket_path, db_b, key_path, .{ .backup_dir = backup_root_b, .map_size = SMALL_MAP });
    var run_b = true;
    var cb = try connectReadyFast(pid_b, socket_path, &run_b);
    const bak_b = try cb.backup();
    defer page_alloc.free(bak_b);
    cb.close();
    try stopDaemonGracefully(pid_b, &run_b);

    // ORDER 1: R1(A) renames and leaves pending trace; R2(B) writes sidecar and
    // is SIGKILLed before data.mdb rename. Active DB is still R1(A) inode.
    {
        const target = try std.fmt.allocPrint(page_alloc, "{s}/target-order1", .{root});
        defer page_alloc.free(target);
        try runRestoreOk(bak_a, target, key_path, SMALL_MAP, false);
        var per_rids: [8][16]u8 = undefined;
        try testing.expectEqual(@as(usize, 1), try sidecarRidForPerFiles(target, &per_rids));
        const r1_rid = per_rids[0];
        const st_after_r1 = try loadDbStateSized(target, SMALL_MAP);

        try runRestoreExpectCrashKill(bak_b, target, key_path, SMALL_MAP, true, .after_sidecar_publish);
        // Fixed restore.trace now names R2's staged inode, which does NOT match active inode.
        const fixed_trace = try readSidecarFromDir(target);
        const active_ino = try dataInode(try std.fmt.allocPrint(page_alloc, "{s}/data.mdb", .{target}));
        try testing.expect(fixed_trace.staged_ino != active_ino);

        const pid = try spawnDaemon(socket_path, target, key_path, .{ .map_size = SMALL_MAP });
        var running = true;
        defer if (running) posix.kill(pid, posix.SIG.KILL) catch {};
        var c = try connectReadyFast(pid, socket_path, &running);
        var rbuf: [8]WireRestoreRec = undefined;
        try testing.expectEqual(@as(usize, 1), try queryRestoreRecordsWire(&c, &rbuf));
        try testing.expectEqual(r1_rid, rbuf[0].rid); // R1's record, NOT R2's
        try testing.expect(!std.mem.eql(u8, &rbuf[0].log_id, &st_after_r1.log_id)); // new log id assigned once
        // Active database content is R1's (identity A present, identity B absent).
        const va = (try c.getIdentity("svc:restore-a")).?;
        defer va.deinit(page_alloc);
        try testing.expect((try c.getIdentity("svc:restore-b")) == null);
        c.close();
        try stopDaemonGracefully(pid, &running);
        try testing.expectEqual(@as(usize, 0), try sidecarsPresentInDir(target));
    }

    // ORDER 2: R1(A) renames; R2(B) fails non-crash at data.mdb rename -> R2 cleans
    // only its own sidecars, startup writes R1's record.
    {
        const target = try std.fmt.allocPrint(page_alloc, "{s}/target-order2", .{root});
        defer page_alloc.free(target);
        try runRestoreOk(bak_a, target, key_path, SMALL_MAP, false);
        var per_rids: [8][16]u8 = undefined;
        try testing.expectEqual(@as(usize, 1), try sidecarRidForPerFiles(target, &per_rids));
        const r1_rid = per_rids[0];

        var control: restore_mod.TestControl = .{};
        control.reset();
        control.fail_rename = error.AccessDenied;
        switch (restore_mod.run(.{
            .backup_path = bak_b,
            .target_path = target,
            .map_size = SMALL_MAP,
            .key_file = key_path,
            .expected_uid = @intCast(posix.geteuid()),
            .replace = true,
            .test_control = &control,
        })) {
            .ok => return error.ExpectedRenameFailure,
            .failed => |f| {
                try testing.expectEqualStrings("RenameFailed", f.failure.name());
                try testing.expect(!f.target_changed);
            },
        }
        try testing.expectEqual(@as(usize, 2), try sidecarsPresentInDir(target)); // R1 per-id + fixed link

        const pid = try spawnDaemon(socket_path, target, key_path, .{ .map_size = SMALL_MAP });
        var running = true;
        defer if (running) posix.kill(pid, posix.SIG.KILL) catch {};
        var c = try connectReadyFast(pid, socket_path, &running);
        var rbuf: [8]WireRestoreRec = undefined;
        try testing.expectEqual(@as(usize, 1), try queryRestoreRecordsWire(&c, &rbuf));
        try testing.expectEqual(r1_rid, rbuf[0].rid);
        try expectIdentityExists(&c, "svc:restore-a", true);
        try expectIdentityExists(&c, "svc:restore-b", false);
        c.close();
        try stopDaemonGracefully(pid, &running);
        try testing.expectEqual(@as(usize, 0), try sidecarsPresentInDir(target));
    }

    // ORDER 3: Both R1 and R2 renamed data.mdb before startup (R2 crashed right
    // after rename). Active DB is R2(B), so ONLY R2 gets a restore record.
    {
        const target = try std.fmt.allocPrint(page_alloc, "{s}/target-order3", .{root});
        defer page_alloc.free(target);
        try runRestoreOk(bak_a, target, key_path, SMALL_MAP, false);
        var per_rids3: [8][16]u8 = undefined;
        try testing.expectEqual(@as(usize, 1), try sidecarRidForPerFiles(target, &per_rids3));
        const order3_r1_rid = per_rids3[0];
        try runRestoreExpectCrashKill(bak_b, target, key_path, SMALL_MAP, true, .after_rename);

        const pid = try spawnDaemon(socket_path, target, key_path, .{ .map_size = SMALL_MAP });
        var running = true;
        defer if (running) posix.kill(pid, posix.SIG.KILL) catch {};
        var c = try connectReadyFast(pid, socket_path, &running);
        var rbuf: [8]WireRestoreRec = undefined;
        try testing.expectEqual(@as(usize, 1), try queryRestoreRecordsWire(&c, &rbuf));
        try testing.expect(!std.mem.eql(u8, &rbuf[0].rid, &order3_r1_rid));
        try testing.expectEqual(rbuf[0].log_id, (try queryStatus(&c)).log_id);
        try expectIdentityExists(&c, "svc:restore-a", false);
        try expectIdentityExists(&c, "svc:restore-b", true);
        c.close();
        try stopDaemonGracefully(pid, &running);
        try testing.expectEqual(@as(usize, 0), try sidecarsPresentInDir(target));
    }

    // ORDER 4: R2 fails BEFORE sidecar publish (e.g. hard-link failure) -> R1 sidecar untouched.
    {
        const target = try std.fmt.allocPrint(page_alloc, "{s}/target-order4", .{root});
        defer page_alloc.free(target);
        try runRestoreOk(bak_a, target, key_path, SMALL_MAP, false);
        var per_rids: [8][16]u8 = undefined;
        try testing.expectEqual(@as(usize, 1), try sidecarRidForPerFiles(target, &per_rids));
        const r1_rid = per_rids[0];
        const fixed_before = try readSidecarFromDir(target);

        var control: restore_mod.TestControl = .{};
        control.reset();
        control.fail_link = error.InputOutput;
        switch (restore_mod.run(.{
            .backup_path = bak_b,
            .target_path = target,
            .map_size = SMALL_MAP,
            .key_file = key_path,
            .expected_uid = @intCast(posix.geteuid()),
            .replace = true,
            .test_control = &control,
        })) {
            .ok => return error.ExpectedLinkFailure,
            .failed => |f| {
                try testing.expectEqualStrings("PreservedLinkFailed", f.failure.name());
                try testing.expect(!f.target_changed);
            },
        }
        const fixed_after = try readSidecarFromDir(target);
        try testing.expectEqual(fixed_before.restore_id, fixed_after.restore_id);

        const pid = try spawnDaemon(socket_path, target, key_path, .{ .map_size = SMALL_MAP });
        var running = true;
        defer if (running) posix.kill(pid, posix.SIG.KILL) catch {};
        var c = try connectReadyFast(pid, socket_path, &running);
        var rbuf: [8]WireRestoreRec = undefined;
        try testing.expectEqual(@as(usize, 1), try queryRestoreRecordsWire(&c, &rbuf));
        try testing.expectEqual(r1_rid, rbuf[0].rid);
        c.close();
        try stopDaemonGracefully(pid, &running);
    }
}

test "restored mid-expunge backup via idctl restore records restore and resumes job to completion" {
    const pipe_sig = posix.Sigaction{ .handler = .{ .handler = sigpipeNoop }, .mask = posix.sigemptyset(), .flags = 0 };
    posix.sigaction(posix.SIG.PIPE, &pipe_sig, null);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [256]u8 = undefined;
    const root = try tmp.dir.realpath(".", &root_buf);
    const socket_path = try std.fmt.allocPrint(page_alloc, "{s}/s", .{root});
    defer page_alloc.free(socket_path);
    const key_path = try std.fmt.allocPrint(page_alloc, "{s}/key", .{root});
    defer page_alloc.free(key_path);
    const db_path = try std.fmt.allocPrint(page_alloc, "{s}/db", .{root});
    defer page_alloc.free(db_path);
    const backup_root = try std.fmt.allocPrint(page_alloc, "{s}/backups", .{root});
    defer page_alloc.free(backup_root);
    const restored_db = try std.fmt.allocPrint(page_alloc, "{s}/restored-db", .{root});
    defer page_alloc.free(restored_db);
    try writeKeyFile(key_path);
    try posix.mkdir(backup_root, 0o700);
    try setDirMode(backup_root, 0o700);

    const target = "u:exp-restore-trace-target-004";
    const pid0 = try spawnDaemon(socket_path, db_path, key_path, .{ .map_size = EXP_MAP_SIZE });
    var running0 = true;
    var c0 = try connectReadyFast(pid0, socket_path, &running0);
    c0.close();
    try stopDaemonGracefully(pid0, &running0);

    try seedExpungeAuditLayout(db_path, target, .{ .total_blocks = 12, .pos_mod = 4 });

    const pid1 = try spawnDaemon(socket_path, db_path, key_path, .{
        .retention_days = null,
        .backup_dir = backup_root,
        .map_size = EXP_MAP_SIZE,
    });
    var running1 = true;
    var client1 = try connectReadyFast(pid1, socket_path, &running1);
    const receipt_hex = try client1.auditExpunge(target);
    defer page_alloc.free(receipt_hex);
    const want_receipt = try parseReceipt16(receipt_hex);

    // Poll status without sleeps until expunge is actively rewriting.
    const dl0 = monotonicNowNs() + 30 * std.time.ns_per_s;
    var active = false;
    while (monotonicNowNs() < dl0) {
        const s = try queryStatus(&client1);
        if (s.expunge_running and s.expunge_records_changed >= 256) {
            active = true;
            break;
        }
    }
    try testing.expect(active);
    const backup_mid = try client1.backup();
    defer page_alloc.free(backup_mid);
    try expectBackupVerified(backup_mid, key_path);
    try stopDaemonGracefully(pid1, &running1);
    client1.close();

    // Offline restore via idctl restore code path writes sidecar before rename.
    try runRestoreOk(backup_mid, restored_db, key_path, EXP_MAP_SIZE, false);
    const sidecar = try readSidecarFromDir(restored_db);

    const backup_root_after = try std.fmt.allocPrint(page_alloc, "{s}/backups-exp-after", .{root});
    defer page_alloc.free(backup_root_after);
    try posix.mkdir(backup_root_after, 0o700);
    try setDirMode(backup_root_after, 0o700);
    const pid2 = try spawnDaemon(socket_path, restored_db, key_path, .{
        .retention_days = null,
        .backup_dir = backup_root_after,
        .map_size = EXP_MAP_SIZE,
    });
    var running2 = true;
    defer if (running2) posix.kill(pid2, posix.SIG.KILL) catch {};
    var client2 = try connectReadyFast(pid2, socket_path, &running2);

    // Restore record present while job resumes.
    var rbuf: [8]WireRestoreRec = undefined;
    try testing.expectEqual(@as(usize, 1), try queryRestoreRecordsWire(&client2, &rbuf));
    try testing.expectEqual(sidecar.restore_id, rbuf[0].rid);

    // Poll without sleeps until expunge finishes.
    const dl1 = monotonicNowNs() + 30 * std.time.ns_per_s;
    var done_s: ?protocol.AuditStatus = null;
    while (monotonicNowNs() < dl1) {
        const s = try queryStatus(&client2);
        if (!s.expunge_running) {
            done_s = s;
            break;
        }
    }
    const ds = done_s orelse return error.ExpungeResumeTimeout;
    try testing.expectEqual(@as(u64, 0), ds.expunge_failures);
    try testing.expect(ds.expunge_last_receipt_id != null);
    try testing.expectEqual(want_receipt, ds.expunge_last_receipt_id.?);
    try testing.expectEqual(rbuf[0].log_id, ds.log_id);

    const backup_done = try client2.backup();
    defer page_alloc.free(backup_done);
    try expectBackupVerified(backup_done, key_path);
    client2.close();
    try stopDaemonGracefully(pid2, &running2);
    try testing.expectEqual(@as(usize, 0), try sidecarsPresentInDir(restored_db));

    var fin = try openDirectReadDb(restored_db);
    defer fin.close();
    try checkFinishedExpungeOnDb(&fin, target, want_receipt);
}

test "restored backup with retention cleanup due at once keeps restore record and validates" {
    const pipe_sig = posix.Sigaction{ .handler = .{ .handler = sigpipeNoop }, .mask = posix.sigemptyset(), .flags = 0 };
    posix.sigaction(posix.SIG.PIPE, &pipe_sig, null);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [256]u8 = undefined;
    const root = try tmp.dir.realpath(".", &root_buf);
    const socket_path = try std.fmt.allocPrint(page_alloc, "{s}/s", .{root});
    defer page_alloc.free(socket_path);
    const key_path = try std.fmt.allocPrint(page_alloc, "{s}/key", .{root});
    defer page_alloc.free(key_path);
    const aged_db = try std.fmt.allocPrint(page_alloc, "{s}/aged-db", .{root});
    defer page_alloc.free(aged_db);
    const backup_root = try std.fmt.allocPrint(page_alloc, "{s}/backups", .{root});
    defer page_alloc.free(backup_root);
    const restored_db = try std.fmt.allocPrint(page_alloc, "{s}/restored-aged", .{root});
    defer page_alloc.free(restored_db);
    try writeKeyFile(key_path);
    try posix.mkdir(backup_root, 0o700);
    try setDirMode(backup_root, 0o700);

    // Provision a real database first so credential checks exist, then seed
    // 100 aged records with old guard/wall and 0x00prune guard 10 days newer.
    const pid_prov = try spawnDaemon(socket_path, aged_db, key_path, .{ .retention_days = null, .map_size = SMALL_MAP });
    var running_prov = true;
    var c_prov = try connectReadyFast(pid_prov, socket_path, &running_prov);
    c_prov.close();
    try stopDaemonGracefully(pid_prov, &running_prov);

    const aged_base: u64 = 1_600_000_000;
    {
        var db = try lmdb_mod.LmdbBackend.open(aged_db, .{
            .map_size = SMALL_MAP,
            .map_reserve_size = 0,
            .create = false,
            .namespaces = &server_mod.NAMESPACES,
            .max_readers = 8,
        });
        defer db.close();
        var batch = try db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        const cur_state = (try AuditStoreLmdb.loadStateIn(&batch)).?;
        const aged_log_id = cur_state.log_id;
        const state = audit_store.State{ .log_id = aged_log_id, .next_seq = 101 };
        var sbuf: [audit_store.MAX_STATE_BYTES]u8 = undefined;
        try batch.put(audit_store.NS_AUDIT_META, audit_store.KEY_STATE, try audit_store.encodeState(&sbuf, &state));
        var prune = (try AuditStoreLmdb.loadPruneIn(&batch)).?;
        prune.guard_sec = aged_base + 10 * 86_400;
        prune.guard_nsec = 0;
        var pbuf: [audit_store.MAX_PRUNE_BYTES]u8 = undefined;
        try batch.put(audit_store.NS_AUDIT_META, audit_store.KEY_PRUNE, try audit_store.encodePrune(&pbuf, &prune));
        var seq: u64 = 1;
        var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
        while (seq <= 100) : (seq += 1) {
            const rf = audit_store.RecordFields{
                .op = .set_password,
                .wall_sec = aged_base,
                .guard_sec = aged_base,
                .log_id = aged_log_id,
                .client = "c",
                .transport = 1,
                .peer_uid = 1,
                .id = "u:aged-target-record",
            };
            var rb: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kb, seq, 0), try audit_store.encodeRecord(&rb, &rf));
        }
        done = true;
        try batch.commit();
    }

    // Take verified backup with retention disabled on the source daemon.
    const pid1 = try spawnDaemon(socket_path, aged_db, key_path, .{ .retention_days = null, .backup_dir = backup_root, .map_size = SMALL_MAP });
    var running1 = true;
    var c1 = try connectReadyFast(pid1, socket_path, &running1);
    const backup_path = try c1.backup();
    defer page_alloc.free(backup_path);
    c1.close();
    try stopDaemonGracefully(pid1, &running1);

    try runRestoreOk(backup_path, restored_db, key_path, SMALL_MAP, false);
    const sidecar = try readSidecarFromDir(restored_db);

    // Start restored daemon with retention_days = 5: aged records are due at once.
    const backup_root_after = try std.fmt.allocPrint(page_alloc, "{s}/backups-aged-after", .{root});
    defer page_alloc.free(backup_root_after);
    try posix.mkdir(backup_root_after, 0o700);
    try setDirMode(backup_root_after, 0o700);
    const pid2 = try spawnDaemon(socket_path, restored_db, key_path, .{ .retention_days = 5, .backup_dir = backup_root_after, .map_size = SMALL_MAP });
    var running2 = true;
    defer if (running2) posix.kill(pid2, posix.SIG.KILL) catch {};
    var c2 = try connectReadyFast(pid2, socket_path, &running2);

    // Confirm restore record committed before maintenance; poll until aged
    // records have been removed by retention cleanup (no sleeps).
    const dl = monotonicNowNs() + 30 * std.time.ns_per_s;
    var cleaned = false;
    while (monotonicNowNs() < dl) {
        const s = try queryStatus(&c2);
        if (s.removed_records >= 100) {
            cleaned = true;
            break;
        }
    }
    try testing.expect(cleaned);
    var rbuf: [8]WireRestoreRec = undefined;
    try testing.expectEqual(@as(usize, 1), try queryRestoreRecordsWire(&c2, &rbuf));
    try testing.expectEqual(sidecar.restore_id, rbuf[0].rid);
    const after_backup = try c2.backup();
    defer page_alloc.free(after_backup);
    c2.close();
    try stopDaemonGracefully(pid2, &running2);

    // Validator accepts prune ranges from cleanup plus restore record state.
    try expectBackupVerifiedSized(after_backup, key_path, SMALL_MAP);
}

test "direct data.mdb copy without idctl restore leaves no sidecar and no restore record" {
    const pipe_sig = posix.Sigaction{ .handler = .{ .handler = sigpipeNoop }, .mask = posix.sigemptyset(), .flags = 0 };
    posix.sigaction(posix.SIG.PIPE, &pipe_sig, null);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [256]u8 = undefined;
    const root = try tmp.dir.realpath(".", &root_buf);
    const socket_path = try std.fmt.allocPrint(page_alloc, "{s}/s", .{root});
    defer page_alloc.free(socket_path);
    const key_path = try std.fmt.allocPrint(page_alloc, "{s}/key", .{root});
    defer page_alloc.free(key_path);
    const src_db = try std.fmt.allocPrint(page_alloc, "{s}/src-db", .{root});
    defer page_alloc.free(src_db);
    const direct_db = try std.fmt.allocPrint(page_alloc, "{s}/direct-db", .{root});
    defer page_alloc.free(direct_db);
    const backup_root = try std.fmt.allocPrint(page_alloc, "{s}/backups", .{root});
    defer page_alloc.free(backup_root);
    try writeKeyFile(key_path);
    try posix.mkdir(backup_root, 0o700);
    try setDirMode(backup_root, 0o700);

    _ = try seedTargetDbWithIdentity(socket_path, src_db, key_path, backup_root, "svc:direct-copy-id", "Direct Copy");
    const pid1 = try spawnDaemon(socket_path, src_db, key_path, .{ .backup_dir = backup_root, .map_size = SMALL_MAP });
    var running1 = true;
    var c1 = try connectReadyFast(pid1, socket_path, &running1);
    const backup_path = try c1.backup();
    defer page_alloc.free(backup_path);
    c1.close();
    try stopDaemonGracefully(pid1, &running1);

    const src_state = try loadDbStateSized(backup_path, SMALL_MAP);

    // Manual file copy into fresh directory: no restore sidecar.
    try posix.mkdir(direct_db, 0o700);
    {
        var pbuf: [512]u8 = undefined;
        const src_data = try std.fmt.bufPrint(&pbuf, "{s}/data.mdb", .{backup_path});
        const bytes = try std.fs.cwd().readFileAlloc(page_alloc, src_data, 1 << 30);
        defer page_alloc.free(bytes);
        var dbuf: [512]u8 = undefined;
        const dst_data = try std.fmt.bufPrint(&dbuf, "{s}/data.mdb", .{direct_db});
        const fd = try posix.open(dst_data, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600);
        defer posix.close(fd);
        var off: usize = 0;
        while (off < bytes.len) {
            const n = try posix.write(fd, bytes[off..]);
            if (n == 0) return error.WriteZero;
            off += n;
        }
    }

    const pid2 = try spawnDaemon(socket_path, direct_db, key_path, .{ .map_size = SMALL_MAP });
    var running2 = true;
    defer if (running2) posix.kill(pid2, posix.SIG.KILL) catch {};
    var c2 = try connectReadyFast(pid2, socket_path, &running2);
    var rbuf: [8]WireRestoreRec = undefined;
    try testing.expectEqual(@as(usize, 0), try queryRestoreRecordsWire(&c2, &rbuf));
    const st_s = try queryStatus(&c2);
    try testing.expectEqual(src_state.log_id, st_s.log_id); // log id unchanged on manual copy
    c2.close();
    try stopDaemonGracefully(pid2, &running2);
    try testing.expectEqual(@as(usize, 0), try sidecarsPresentInDir(direct_db));
}
