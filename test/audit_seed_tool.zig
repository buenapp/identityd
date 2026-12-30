//! Offline audit retention and benchmark database seeder for tests and
//! measurements. Inserts into an already provisioned LMDB database (daemon
//! booted once so schema marker, credential check records and audit state
//! exist) while the daemon is stopped. Writes exact closed-block Bloom
//! filters and block states from the resulting audit records.

const std = @import("std");
const lmdb_mod = @import("lmdb_backend");
const audit_store = @import("audit_store");
const identity_store = @import("identity_store");
const server_mod = @import("server");

const Lmdb = lmdb_mod.LmdbBackend;
const Store = audit_store.AuditStore(Lmdb);
const page_alloc = std.heap.page_allocator;

const BlockAcc = struct {
    filter: [audit_store.BLOOM_BYTES]u8 = undefined,
    min_s: u64 = 0,
    min_n: u32 = 0,
    max_s: u64 = 0,
    max_n: u32 = 0,
    count: u64 = 0,
};

const Args = struct {
    db_path: ?[]const u8 = null,
    map_size: usize = 16 << 20,
    bench_identities: u64 = 0,
    aged_count: u64 = 0,
    aged_wall_sec: u64 = 0,
    aged_guard_sec: u64 = 0,
    fresh_count: u64 = 0,
    fresh_wall_sec: u64 = 0,
    fresh_guard_sec: u64 = 0,
    prune_guard_sec: ?u64 = null,
    block_last_rebuild_sec: ?u64 = null,
    tail_txns: u64 = 0,
    dirty_blocks: u64 = 0,
    dirty_last_rebuild_sec: u64 = 0,
    prune_cursor_seq: ?u64 = null,
    target_id: ?[]const u8 = null,
    target_count: u64 = 0,
    target_wall_sec: u64 = 0,
    target_guard_sec: u64 = 0,
    interleave_groups: u64 = 0,
    interleave_blocks: u64 = 0,
    target_in_block_mod: u64 = 4,
};

fn usageExit() noreturn {
    std.debug.print(
        "usage: audit-seed-tool --db PATH [--map-size BYTES] [--bench-identities K] " ++
            "[--aged-count N --aged-wall-sec W --aged-guard-sec G] " ++
            "[--fresh-count M --fresh-wall-sec FW --fresh-guard-sec FG] " ++
            "[--prune-guard-sec S] [--block-last-rebuild-sec S] " ++
            "[--target-id S --target-count N] " ++
            "[--interleave-groups G --interleave-blocks B --target-in-block-mod M]\n",
        .{},
    );
    std.process.exit(2);
}

fn parseArgs(alloc: std.mem.Allocator) Args {
    const argv = std.process.argsAlloc(alloc) catch usageExit();
    defer std.process.argsFree(alloc, argv);
    var out: Args = .{};
    var i: usize = 1;
    while (i < argv.len) : (i += 1) {
        const flag = argv[i];
        if (std.mem.eql(u8, flag, "--help")) usageExit();
        if (i + 1 >= argv.len) usageExit();
        const val = argv[i + 1];
        i += 1;
        if (std.mem.eql(u8, flag, "--db")) {
            out.db_path = alloc.dupe(u8, val) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--map-size")) {
            out.map_size = std.fmt.parseInt(usize, val, 10) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--bench-identities")) {
            out.bench_identities = std.fmt.parseInt(u64, val, 10) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--aged-count")) {
            out.aged_count = std.fmt.parseInt(u64, val, 10) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--aged-wall-sec")) {
            out.aged_wall_sec = std.fmt.parseInt(u64, val, 10) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--aged-guard-sec")) {
            out.aged_guard_sec = std.fmt.parseInt(u64, val, 10) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--fresh-count")) {
            out.fresh_count = std.fmt.parseInt(u64, val, 10) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--fresh-wall-sec")) {
            out.fresh_wall_sec = std.fmt.parseInt(u64, val, 10) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--fresh-guard-sec")) {
            out.fresh_guard_sec = std.fmt.parseInt(u64, val, 10) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--prune-guard-sec")) {
            out.prune_guard_sec = std.fmt.parseInt(u64, val, 10) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--block-last-rebuild-sec")) {
            out.block_last_rebuild_sec = std.fmt.parseInt(u64, val, 10) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--tail-txns")) {
            out.tail_txns = std.fmt.parseInt(u64, val, 10) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--dirty-blocks")) {
            out.dirty_blocks = std.fmt.parseInt(u64, val, 10) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--dirty-last-rebuild-sec")) {
            out.dirty_last_rebuild_sec = std.fmt.parseInt(u64, val, 10) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--prune-cursor-seq")) {
            out.prune_cursor_seq = std.fmt.parseInt(u64, val, 10) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--target-id")) {
            out.target_id = alloc.dupe(u8, val) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--target-count")) {
            out.target_count = std.fmt.parseInt(u64, val, 10) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--target-wall-sec")) {
            out.target_wall_sec = std.fmt.parseInt(u64, val, 10) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--target-guard-sec")) {
            out.target_guard_sec = std.fmt.parseInt(u64, val, 10) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--interleave-groups")) {
            out.interleave_groups = std.fmt.parseInt(u64, val, 10) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--interleave-blocks")) {
            out.interleave_blocks = std.fmt.parseInt(u64, val, 10) catch usageExit();
        } else if (std.mem.eql(u8, flag, "--target-in-block-mod")) {
            out.target_in_block_mod = std.fmt.parseInt(u64, val, 10) catch usageExit();
        } else {
            usageExit();
        }
    }
    if (out.db_path == null) usageExit();
    return out;
}

fn seedBenchIdentities(db: *Lmdb, count: u64, now_sec: u64) !void {
    const IS = identity_store.IdentityStore(Lmdb);
    var scratch_state = std.heap.ArenaAllocator.init(page_alloc);
    defer scratch_state.deinit();
    const scratch = scratch_state.allocator();

    const batch_size: u64 = 5000;
    var done_count: u64 = 0;
    while (done_count < count) : (done_count += batch_size) {
        const n = @min(batch_size, count - done_count);
        var batch = try db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        for (0..n) |j| {
            _ = scratch_state.reset(.retain_capacity);
            var id_buf: [40]u8 = undefined;
            const id = try std.fmt.bufPrint(&id_buf, "svc:bench-pre-{d:0>8}", .{done_count + j});
            const ident = identity_store.Identity{
                .id = id,
                .display_name = "Bench Preload",
                .email = null,
                .handle = null,
                .identity_type = .service_account,
                .status = .active,
                .created_at = now_sec,
                .updated_at = now_sec,
                .attributes = &.{},
            };
            try IS.createIn(&batch, scratch, &ident);
        }
        done = true;
        try batch.commit();
    }
}

fn writeAuditRecord(
    batch: *Lmdb.WriteBatch,
    log_id: [16]u8,
    seq: u64,
    wall_sec: u64,
    guard_sec: u64,
) !void {
    var id_buf: [40]u8 = undefined;
    const id = try std.fmt.bufPrint(&id_buf, "u:seed-{d}", .{seq});
    var vbuf: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
    const val = try audit_store.encodeRecord(&vbuf, &.{
        .op = .create_identity,
        .wall_sec = wall_sec,
        .wall_nsec = 0,
        .guard_sec = guard_sec,
        .guard_nsec = 0,
        .log_id = log_id,
        .client = "seed-tool",
        .transport = @intFromEnum(audit_store.Transport.unix),
        .peer_uid = 1000,
        .id = id,
        .kind_type = 1,
    });
    var kbuf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
    try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kbuf, seq, 0), val);
}

fn seedAuditBatch(
    db: *Lmdb,
    start_seq: u64,
    count: u64,
    wall_sec: u64,
    guard_sec: u64,
) !void {
    const per_txn: u64 = 10_000;
    var done_count: u64 = 0;
    while (done_count < count) : (done_count += per_txn) {
        const n = @min(per_txn, count - done_count);
        var batch = try db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        const st = (try Store.loadStateIn(&batch)).?;
        var next_st = st;
        next_st.next_seq = start_seq + done_count + n;
        for (0..n) |j| {
            try writeAuditRecord(&batch, st.log_id, start_seq + done_count + j, wall_sec, guard_sec);
        }
        var st_buf: [audit_store.MAX_STATE_BYTES]u8 = undefined;
        try batch.put(
            audit_store.NS_AUDIT_META,
            audit_store.KEY_STATE,
            try audit_store.encodeState(&st_buf, &next_st),
        );
        done = true;
        try batch.commit();
    }
}

fn seedTargetBatch(
    db: *Lmdb,
    start_seq: u64,
    count: u64,
    wall_sec: u64,
    guard_sec: u64,
    target_id: []const u8,
) !void {
    const per_txn: u64 = 10_000;
    var done_count: u64 = 0;
    while (done_count < count) : (done_count += per_txn) {
        const n = @min(per_txn, count - done_count);
        var batch = try db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        const st = (try Store.loadStateIn(&batch)).?;
        var next_st = st;
        next_st.next_seq = start_seq + done_count + n;
        for (0..n) |j| {
            const fields = audit_store.RecordFields{
                .op = .set_password,
                .wall_sec = wall_sec,
                .wall_nsec = 0,
                .guard_sec = guard_sec,
                .guard_nsec = 0,
                .log_id = st.log_id,
                .client = "seed-tool",
                .transport = @intFromEnum(audit_store.Transport.unix),
                .peer_uid = 1000,
                .id = target_id,
            };
            var vbuf: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
            const val = try audit_store.encodeRecord(&vbuf, &fields);
            var kbuf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            try batch.put(
                audit_store.NS_AUDIT,
                audit_store.recordKey(&kbuf, start_seq + done_count + j, 0),
                val,
            );
        }
        var st_buf: [audit_store.MAX_STATE_BYTES]u8 = undefined;
        try batch.put(
            audit_store.NS_AUDIT_META,
            audit_store.KEY_STATE,
            try audit_store.encodeState(&st_buf, &next_st),
        );
        done = true;
        try batch.commit();
    }
}

/// Deterministic interleaved layout for expunge-under-load measurement:
/// `total_blocks` full closed blocks (4096 contiguous records each) plus one
/// open filler record. Block `b` with `b % (2*groups)` even and `k = (b % (2*groups))/2`
/// holds target id `u:exp-bench-target-group-<k>-person-data` at every
/// `j % mod_in_block == 0` position; all other positions hold aged non-target
/// records. Target records carry old guard but future wall so cleanup skips
/// them while still sweeping aged records behind them. Target ids per group
/// thus appear in 1/(2*groups) of blocks while aged sweep work is interleaved.
fn seedInterleaveLayout(
    db: *Lmdb,
    groups: u64,
    total_blocks: u64,
    mod_in_block: u64,
    aged_wall: u64,
    aged_guard: u64,
    target_wall: u64,
    log_id: [16]u8,
    start_seq: u64,
) !void {
    if (groups == 0 or total_blocks == 0 or mod_in_block == 0) return error.BadArgs;
    const total_records = total_blocks * audit_store.BLOOM_BLOCK_RECORDS;
    const per_txn: u64 = 10_000;
    var done_count: u64 = 0;
    while (done_count < total_records) : (done_count += per_txn) {
        const n = @min(per_txn, total_records - done_count);
        var batch = try db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        for (0..n) |off| {
            const seq = start_seq + done_count + off;
            const block: u64 = (seq - 1) / audit_store.BLOOM_BLOCK_RECORDS;
            const j: u64 = (seq - 1) % audit_store.BLOOM_BLOCK_RECORDS;
            const r = block % (2 * groups);
            var id_buf: [48]u8 = undefined;
            var is_target = false;
            const id: []const u8 = if (r % 2 == 0 and j % mod_in_block == 0) blk: {
                is_target = true;
                break :blk try std.fmt.bufPrint(&id_buf, "u:exp-bench-target-group-{d}-person-data", .{r / 2});
            } else try std.fmt.bufPrint(&id_buf, "u:seed-{d}", .{seq});
            const fields = audit_store.RecordFields{
                .op = if (is_target) .set_password else .create_identity,
                .wall_sec = if (is_target) target_wall else aged_wall,
                .wall_nsec = 0,
                .guard_sec = aged_guard,
                .guard_nsec = 0,
                .log_id = log_id,
                .client = "seed-tool",
                .transport = @intFromEnum(audit_store.Transport.unix),
                .peer_uid = 1000,
                .id = id,
                .kind_type = if (is_target) null else 1,
            };
            var vbuf: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
            const val = try audit_store.encodeRecord(&vbuf, &fields);
            var kbuf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kbuf, seq, 0), val);
        }
        var batch_st = (try Store.loadStateIn(&batch)).?;
        batch_st.next_seq = start_seq + done_count + n;
        try Store.putState(&batch, &batch_st);
        done = true;
        try batch.commit();
    }

    // One open-block filler record after all closed blocks.
    var batch = try db.writeBatch();
    var done = false;
    defer if (!done) batch.abort();
    var st = (try Store.loadStateIn(&batch)).?;
    const open_seq = start_seq + total_records;
    const fields = audit_store.RecordFields{
        .op = .create_identity,
        .wall_sec = target_wall,
        .wall_nsec = 0,
        .guard_sec = target_wall,
        .guard_nsec = 0,
        .log_id = log_id,
        .client = "seed-tool",
        .transport = @intFromEnum(audit_store.Transport.unix),
        .peer_uid = 1000,
        .id = "u:seed-open-filler",
        .kind_type = 1,
    };
    var vbuf: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
    const val = try audit_store.encodeRecord(&vbuf, &fields);
    var kbuf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
    try batch.put(audit_store.NS_AUDIT, audit_store.recordKey(&kbuf, open_seq, 0), val);
    st.next_seq = open_seq + 1;
    try Store.putState(&batch, &st);
    done = true;
    try batch.commit();
}

fn rebuildClosedMeta(
    db: *Lmdb,
    next_seq: u64,
    prune_guard_sec: u64,
    last_rebuild_sec: u64,
) !u64 {
    const num_closed: usize = @intCast((next_seq - 1) / audit_store.BLOOM_BLOCK_RECORDS);
    const accs = try page_alloc.alloc(BlockAcc, num_closed);
    defer page_alloc.free(accs);
    for (accs) |*a| {
        a.* = .{};
        audit_store.bloomClear(&a.filter);
    }

    {
        var txn = try db.readTxn();
        defer txn.abort();
        var it = try txn.iterator(audit_store.NS_AUDIT, &[_]u8{audit_store.RECORD_PREFIX});
        defer it.deinit();
        while (try it.next()) |entry| {
            const seq = audit_store.keySeq(entry.key) orelse return error.BadKey;
            if (seq == 0 or seq >= next_seq) return error.BadSeq;
            const b: usize = @intCast(audit_store.blockNumberOfSeq(seq));
            if (b >= num_closed) continue;
            const d = try audit_store.decodeRecord(entry.value);
            const a = &accs[b];
            audit_store.addDecodedIdsToFilter(&d, &a.filter);
            if (a.count == 0) {
                a.min_s = d.wall_sec;
                a.min_n = d.wall_nsec;
                a.max_s = d.wall_sec;
                a.max_n = d.wall_nsec;
            } else {
                const mn = audit_store.timeMin(a.min_s, a.min_n, d.wall_sec, d.wall_nsec);
                a.min_s = mn.sec;
                a.min_n = mn.nsec;
                const mx = audit_store.timeMax(a.max_s, a.max_n, d.wall_sec, d.wall_nsec);
                a.max_s = mx.sec;
                a.max_n = mx.nsec;
            }
            a.count += 1;
        }
    }

    var b_start: usize = 0;
    while (b_start < num_closed) : (b_start += 128) {
        const b_end = @min(num_closed, b_start + 128);
        var batch = try db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        for (b_start..b_end) |bi| {
            const b: u64 = @intCast(bi);
            const a = &accs[bi];
            if (a.count == 0) continue;
            var fkb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            try batch.put(
                audit_store.NS_AUDIT_META,
                audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, b),
                &a.filter,
            );
            var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const bs = audit_store.BlockState{
                .min_wall_sec = a.min_s,
                .min_wall_nsec = a.min_n,
                .max_wall_sec = a.max_s,
                .max_wall_nsec = a.max_n,
                .last_rebuild_sec = last_rebuild_sec,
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

    var batch = try db.writeBatch();
    var done = false;
    defer if (!done) batch.abort();
    var prune = (try Store.loadPruneIn(&batch)).?;
    prune.guard_sec = prune_guard_sec;
    prune.guard_nsec = 0;
    try Store.putPrune(&batch, &prune);
    done = true;
    try batch.commit();
    return num_closed;
}

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const alloc = gpa.allocator();
    const args = parseArgs(alloc);
    defer if (args.db_path) |p| alloc.free(p);
    defer if (args.target_id) |p| alloc.free(p);
    const now_ts = std.time.timestamp();
    const now_sec: u64 = @intCast(@max(now_ts, 0));

    var db = try Lmdb.open(args.db_path.?, .{
        .map_size = args.map_size,
        .create = false,
        .namespaces = &server_mod.NAMESPACES,
        .max_readers = 8,
    });
    defer db.close();

    const prune_guard_sec = args.prune_guard_sec orelse now_sec;
    const last_rebuild_sec = args.block_last_rebuild_sec orelse prune_guard_sec;

    if (args.bench_identities > 0) try seedBenchIdentities(&db, args.bench_identities, now_sec);

    var next_seq: u64 = 0;
    {
        var txn = try db.readTxn();
        defer txn.abort();
        const st = (try Store.loadStateIn(&txn)).?;
        next_seq = st.next_seq;
    }
    const initial_next_seq = next_seq;

    if (args.aged_count > 0) {
        try seedAuditBatch(&db, next_seq, args.aged_count, args.aged_wall_sec, args.aged_guard_sec);
        next_seq += args.aged_count;
    }
    if (args.interleave_groups > 0 or args.interleave_blocks > 0) {
        if (args.interleave_groups == 0 or args.interleave_blocks == 0) usageExit();
        if (next_seq != 1) return error.LayoutRequiresEmptyAudit;
        const tw = if (args.target_wall_sec != 0) args.target_wall_sec else now_sec + 86_400;
        const ag_w = args.aged_wall_sec;
        const ag_g = args.aged_guard_sec;
        var st_log: [16]u8 = undefined;
        {
            var rtxn = try db.readTxn();
            defer rtxn.abort();
            st_log = (try Store.loadStateIn(&rtxn)).?.log_id;
        }
        try seedInterleaveLayout(
            &db,
            args.interleave_groups,
            args.interleave_blocks,
            args.target_in_block_mod,
            ag_w,
            ag_g,
            tw,
            st_log,
            next_seq,
        );
        next_seq += args.interleave_blocks * audit_store.BLOOM_BLOCK_RECORDS + 1;
    }
    if (args.fresh_count > 0) {
        try seedAuditBatch(&db, next_seq, args.fresh_count, args.fresh_wall_sec, args.fresh_guard_sec);
        next_seq += args.fresh_count;
    }
    if (args.target_count > 0) {
        const tid = args.target_id orelse usageExit();
        const tw = if (args.target_wall_sec != 0) args.target_wall_sec else now_sec;
        const tg = if (args.target_guard_sec != 0) args.target_guard_sec else now_sec;
        try seedTargetBatch(&db, next_seq, args.target_count, tw, tg, tid);
        next_seq += args.target_count;
    }

    // Tiny one-record transactions consume residual LMDB freelist pages so a
    // full-filesystem test cannot rely on page recycling for small writes.
    var t: u64 = 0;
    while (t < args.tail_txns) : (t += 1) {
        var batch = try db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        const st = (try Store.loadStateIn(&batch)).?;
        try writeAuditRecord(&batch, st.log_id, next_seq, args.fresh_wall_sec, args.fresh_guard_sec);
        next_seq += 1;
        var next_st = st;
        next_st.next_seq = next_seq;
        var st_buf: [audit_store.MAX_STATE_BYTES]u8 = undefined;
        try batch.put(
            audit_store.NS_AUDIT_META,
            audit_store.KEY_STATE,
            try audit_store.encodeState(&st_buf, &next_st),
        );
        done = true;
        try batch.commit();
    }

    var closed_blocks: u64 = 0;
    if (args.aged_count > 0 or args.fresh_count > 0 or args.target_count > 0 or args.interleave_blocks > 0) {
        closed_blocks = try rebuildClosedMeta(&db, next_seq, prune_guard_sec, last_rebuild_sec);
    }

    if (args.dirty_blocks > 0) {
        const mark = @min(args.dirty_blocks, closed_blocks);
        var b: u64 = 0;
        while (b < mark) : (b += 1) {
            var batch = try db.writeBatch();
            var done = false;
            defer if (!done) batch.abort();
            var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, b);
            var bs = try audit_store.decodeBlockState((try batch.get(audit_store.NS_AUDIT_META, skey)).?);
            bs.dirty = true;
            bs.last_rebuild_sec = args.dirty_last_rebuild_sec;
            bs.last_rebuild_nsec = 0;
            var bs_buf: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
            try batch.put(
                audit_store.NS_AUDIT_META,
                skey,
                try audit_store.encodeBlockState(&bs_buf, &bs),
            );
            done = true;
            try batch.commit();
        }
    }

    if (args.prune_cursor_seq != null or
        (args.prune_guard_sec != null and args.aged_count == 0 and args.fresh_count == 0 and args.target_count == 0 and args.interleave_blocks == 0))
    {
        var batch = try db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        var prune = (try Store.loadPruneIn(&batch)).?;
        if (args.prune_cursor_seq) |cs| {
            prune.cursor_seq = cs;
            prune.cursor_part = 0;
        }
        if (args.prune_guard_sec) |pg| {
            prune.guard_sec = pg;
            prune.guard_nsec = 0;
        }
        try Store.putPrune(&batch, &prune);
        done = true;
        try batch.commit();
    }

    var line_buf: [256]u8 = undefined;
    const line = try std.fmt.bufPrint(&line_buf, "seeded bench_identities={d} audit_added={d} next_seq={d} closed_blocks={d}\n", .{
        args.bench_identities,
        next_seq - initial_next_seq,
        next_seq,
        closed_blocks,
    });
    _ = try std.posix.write(std.posix.STDOUT_FILENO, line);
}
