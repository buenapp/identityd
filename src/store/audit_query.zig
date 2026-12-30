//! Audit log read queries: request validation, bounded pages, cursors and status.
//!
//! Each `runIn` call runs inside the caller's single read transaction and
//! allocates nothing. Stored CBOR values are decoded from mapped bytes into a
//! stack `DecodedRecord` and emitted parts are encoded straight into the
//! caller's output buffer. All cursor positions identify the next position to
//! visit, never a position to repeat.

const std = @import("std");
const protocol = @import("protocol");
const audit_store = @import("audit_store");
const config = @import("config");
const validate = @import("validate");
const audit_retention = @import("audit_retention");

pub const PAGE_RECORDS_MAX = protocol.AUDIT_PAGE_RECORDS_MAX;
pub const PAGE_BYTES_MAX = protocol.AUDIT_PAGE_BYTES_MAX;
pub const SCAN_DECODED_MAX = protocol.AUDIT_SCAN_DECODED_MAX;
pub const FILTER_PROBES_MAX = protocol.AUDIT_FILTER_PROBES_MAX;
pub const BLOCK_STATES_MAX = protocol.AUDIT_BLOCK_STATES_MAX;
pub const BLOCK_SKIPS_MAX = protocol.AUDIT_BLOCK_SKIPS_MAX;
const BLOCK_SEQS: u64 = audit_store.BLOOM_BLOCK_RECORDS;
const RECORD_PREFIX = [_]u8{audit_store.RECORD_PREFIX};
const HEADER_BYTES = protocol.AUDIT_PAGE_HEADER_BYTES;
const ITEM_FIXED_BYTES: usize = 8 + 2 + 2;
const ITEMS_BUDGET_BYTES: usize = PAGE_BYTES_MAX - HEADER_BYTES;
const MAX_BINARY_SEARCH_STEPS: usize = 65;
const MAX_PHASE_STEPS: usize = 2 * (BLOCK_STATES_MAX + FILTER_PROBES_MAX + BLOCK_SKIPS_MAX) + 32;

comptime {
    std.debug.assert(PAGE_RECORDS_MAX == SCAN_DECODED_MAX);
    std.debug.assert(ITEM_FIXED_BYTES + audit_store.RECORD_MAX_BYTES <= ITEMS_BUDGET_BYTES);
}

pub const RequestError = validate.Error || error{
    AuditValueNotAllowed,
    AuditInvalidClientName,
    AuditRangeInvalid,
    AuditLimitInvalid,
    AuditCursorInvalid,
    AuditCursorPhase,
    AuditCursorBlock,
    AuditCursorSequence,
};

pub const DamageError = error{
    AuditStateMissing,
    AuditStateInvalid,
    AuditPruneMissing,
    AuditPruneInvalid,
    AuditFilterMissing,
    AuditFilterInvalid,
    AuditBlockStateMissing,
    AuditBlockStateInvalid,
    AuditRecordKeyInvalid,
    AuditRecordDecode,
    AuditRecordPartMismatch,
    AuditSequenceAboveState,
    AuditRecordMissing,
};

pub const RuntimeError = DamageError || error{
    AuditPageNoSpace,
    AuditPhaseStepLimit,
    Resizing,
};

pub fn Error(comptime Backend: type) type {
    return Backend.Error || RequestError || RuntimeError;
}

pub const FailureSubject = enum { none, record, block, meta };

/// Context for a stored-data failure so the caller can report the sequence,
/// part, block or control key in the error without ever reading bad bytes.
pub const Failure = struct {
    subject: FailureSubject = .none,
    sequence: u64 = 0,
    part: u16 = 0,
    block: u64 = 0,
    meta_key: []const u8 = "",

    fn record(self: *Failure, seq: u64, part: u16) void {
        self.* = .{ .subject = .record, .sequence = seq, .part = part };
    }

    fn atBlock(self: *Failure, block: u64) void {
        self.* = .{ .subject = .block, .block = block };
    }

    fn atMeta(self: *Failure, key: []const u8) void {
        const label = if (std.mem.eql(u8, key, audit_store.KEY_STATE))
            "0x00state"
        else if (std.mem.eql(u8, key, audit_store.KEY_PRUNE))
            "0x00prune"
        else
            "meta";
        self.* = .{ .subject = .meta, .meta_key = label };
    }
};

pub const Options = struct {
    /// Configured retention reported by status; startup only.
    retention: protocol.AuditRetention = .{ .days = config.AUDIT_RETENTION_DAYS_DEFAULT },
    /// Writer-published disk/file snapshot; workers only read atomics.
    disk_stats: ?*const audit_retention.PublishedDiskStats = null,
    /// Writer-published live expunge progress counters.
    expunge_stats: ?*const audit_store.PublishedExpunge = null,
};

fn blockIndexOfSeq(seq: u64) u64 {
    std.debug.assert(seq >= 1);
    return (seq - 1) / BLOCK_SEQS;
}

fn firstSeqOfBlock(block: u64) u64 {
    // Callers only pass blocks derived from or bounded by next_seq, whose
    // u64 value keeps block * 4096 + 1 within u64.
    return block * BLOCK_SEQS + 1;
}

const KeyPos = struct { seq: u64, part: u16 };

fn nextKeyPos(seq: u64, part: u16) ?KeyPos {
    if (part < std.math.maxInt(u16)) {
        return .{ .seq = seq, .part = part + 1 };
    }
    if (seq == std.math.maxInt(u64)) return null;
    return .{ .seq = seq + 1, .part = 0 };
}

fn recordKeyBuf(buf: *[audit_store.RECORD_KEY_LEN]u8, seq: u64, part: u16) []const u8 {
    return audit_store.recordKey(buf, seq, part);
}

fn hasTimeRangeAll(req: *const protocol.AuditQuery) bool {
    return req.start_sec != 0 or req.end_sec != 0;
}

fn kindAllowsMetaPhase(req: *const protocol.AuditQuery) bool {
    return switch (req.kind) {
        .by_id, .time_range => true,
        .all => hasTimeRangeAll(req),
        else => false,
    };
}

fn kindAllowsBlockRecordPhase(req: *const protocol.AuditQuery, phase: protocol.AuditCursorPhase) bool {
    return switch (phase) {
        .block_records, .open_records => switch (req.kind) {
            .by_id, .time_range => true,
            .all => hasTimeRangeAll(req),
            else => false,
        },
        else => false,
    };
}

/// Validate all fields that do not depend on a database snapshot. Called by
/// the worker before it opens a read transaction and again by `runIn`.
pub fn validateRequest(req: *const protocol.AuditQuery) RequestError!void {
    const limit = req.limit;
    switch (req.kind) {
        .status => {
            if (req.value.len != 0) return error.AuditValueNotAllowed;
            if (req.start_sec != 0 or req.end_sec != 0) return error.AuditRangeInvalid;
            if (limit > PAGE_RECORDS_MAX) return error.AuditLimitInvalid;
        },
        .all => {
            if (req.value.len != 0) return error.AuditValueNotAllowed;
            if (hasTimeRangeAll(req) and req.start_sec > req.end_sec) {
                return error.AuditRangeInvalid;
            }
            if (limit == 0 or limit > PAGE_RECORDS_MAX) return error.AuditLimitInvalid;
        },
        .by_id => {
            try validate.id(req.value);
            if (req.start_sec != 0 or req.end_sec != 0) return error.AuditRangeInvalid;
            if (limit == 0 or limit > PAGE_RECORDS_MAX) return error.AuditLimitInvalid;
        },
        .by_client => {
            if (!config.validClientName(req.value)) return error.AuditInvalidClientName;
            if (req.start_sec != 0 or req.end_sec != 0) return error.AuditRangeInvalid;
            if (limit == 0 or limit > PAGE_RECORDS_MAX) return error.AuditLimitInvalid;
        },
        .time_range => {
            if (req.value.len != 0) return error.AuditValueNotAllowed;
            if (req.start_sec > req.end_sec) return error.AuditRangeInvalid;
            if (limit == 0 or limit > PAGE_RECORDS_MAX) return error.AuditLimitInvalid;
        },
    }

    const c = req.cursor;
    switch (c.phase) {
        .start, .end => {
            if (c.after_block != 0 or c.after_seq != 0 or c.after_part != 0) {
                return error.AuditCursorInvalid;
            }
        },
        .block_meta => {
            if (!kindAllowsMetaPhase(req)) return error.AuditCursorPhase;
            if (c.after_seq != 0 or c.after_part != 0) return error.AuditCursorInvalid;
        },
        .block_records, .open_records, .scan => {
            if (c.phase == .scan) {
                if (req.kind != .all and req.kind != .by_client) return error.AuditCursorPhase;
                if (req.kind == .all and hasTimeRangeAll(req)) return error.AuditCursorPhase;
            } else if (!kindAllowsBlockRecordPhase(req, c.phase)) {
                return error.AuditCursorPhase;
            }
            if (c.after_seq == 0) return error.AuditCursorInvalid;
            if (c.after_block != blockIndexOfSeq(c.after_seq)) {
                return error.AuditCursorInvalid;
            }
        },
    }
}

const Mode = enum { by_id, global_all, client_direct, time_range, all_bounded };

fn modeOf(req: *const protocol.AuditQuery) Mode {
    return switch (req.kind) {
        .by_id => .by_id,
        .by_client => .client_direct,
        .time_range => .time_range,
        .all => if (hasTimeRangeAll(req)) .all_bounded else .global_all,
        .status => unreachable, // status handled before Runner is created
    };
}

fn endCursor() protocol.AuditCursor {
    return .{ .phase = .end };
}

fn blockMetaCursor(block: u64) protocol.AuditCursor {
    return .{ .after_block = block, .phase = .block_meta };
}

fn recordCursor(phase: protocol.AuditCursorPhase, block: u64, pos: KeyPos) protocol.AuditCursor {
    return .{
        .after_block = block,
        .after_seq = pos.seq,
        .after_part = pos.part,
        .phase = phase,
    };
}

fn globalCursor(pos: KeyPos) protocol.AuditCursor {
    const block = if (pos.seq == 0) 0 else blockIndexOfSeq(pos.seq);
    return .{
        .after_block = block,
        .after_seq = pos.seq,
        .after_part = pos.part,
        .phase = if (pos.seq == 0) .start else .scan,
    };
}

fn loadState(
    comptime Backend: type,
    txn: *Backend.ReadTxn,
    failure: *Failure,
) Error(Backend)!audit_store.State {
    const raw = (try txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_STATE)) orelse {
        failure.atMeta(audit_store.KEY_STATE);
        return error.AuditStateMissing;
    };
    return audit_store.decodeState(raw) catch {
        failure.atMeta(audit_store.KEY_STATE);
        return error.AuditStateInvalid;
    };
}

fn loadPrune(
    comptime Backend: type,
    txn: *Backend.ReadTxn,
    failure: *Failure,
) Error(Backend)!audit_store.PruneState {
    const raw = (try txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_PRUNE)) orelse {
        failure.atMeta(audit_store.KEY_PRUNE);
        return error.AuditPruneMissing;
    };
    const prune = audit_store.decodePrune(raw) catch {
        failure.atMeta(audit_store.KEY_PRUNE);
        return error.AuditPruneInvalid;
    };
    for (prune.ranges[0..prune.ranges_len]) |range| {
        if (range.first_seq == 0) {
            failure.atMeta(audit_store.KEY_PRUNE);
            return error.AuditPruneInvalid;
        }
    }
    return prune;
}

fn idMatches(d: *const audit_store.DecodedRecord, target: []const u8) bool {
    if (d.id) |id| if (std.mem.eql(u8, id, target)) return true;
    if (d.from) |from| if (std.mem.eql(u8, from, target)) return true;
    if (d.to) |to| if (std.mem.eql(u8, to, target)) return true;
    for (d.edges[0..d.edge_count]) |edge| {
        if (std.mem.eql(u8, edge.from, target) or std.mem.eql(u8, edge.to, target)) {
            return true;
        }
    }
    return false;
}

const StepOutcome = union(enum) {
    budget: protocol.AuditCursor,
    block_done,
    log_done,
};

const BlockProbe = union(enum) {
    match_block,
    skip_block,
    /// Block has no present records (removed by retention). Value is the next
    /// block with a present record, or the open block when none remains closed.
    removed_to: u64,
};

fn Runner(comptime Backend: type) type {
    const ErrorSet = Error(Backend);

    return struct {
        const Self = @This();

        const Summary = struct {
            more: bool,
            cursor: protocol.AuditCursor,
        };

        txn: *Backend.ReadTxn,
        req: *const protocol.AuditQuery,
        mode: Mode,
        open_block: u64,
        next_seq: u64,
        failure: *Failure,
        items: protocol.FixedEncoder,
        item_count: u64 = 0,
        scanned: u64 = 0,
        filters_probed: u64 = 0,
        block_states_read: u64 = 0,
        blocks_skipped: u64 = 0,

        /// Block index of the first present record at or after `block`'s first
        /// sequence, or null when no record exists there or later. One
        /// `iteratorFrom` seek jumps over an arbitrarily long removed area so
        /// skipping a removed area costs one seek per hole, not per block.
        fn nextPresentBlockFrom(self: *Self, block: u64) ErrorSet!?u64 {
            var key_buf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            const start_key = recordKeyBuf(
                &key_buf,
                audit_store.blockFirstSeq(block),
                0,
            );
            var it = try self.txn.iteratorFrom(
                audit_store.NS_AUDIT,
                &RECORD_PREFIX,
                start_key,
            );
            defer it.deinit();
            const entry = (try it.next()) orelse return null;
            const seq = audit_store.keySeq(entry.key) orelse {
                self.failure.record(0, 0);
                return error.AuditRecordKeyInvalid;
            };
            if (seq >= self.next_seq) {
                self.failure.record(seq, 0);
                return error.AuditSequenceAboveState;
            }
            return blockIndexOfSeq(seq);
        }

        /// Resolves a missing filter or block state key: removed block (no
        /// present records in this block) yields `.removed_to` jump target,
        /// while a block with present records is damage and fails.
        fn missingBlockProbe(self: *Self, block: u64, is_filter: bool) ErrorSet!BlockProbe {
            const next_b = (try self.nextPresentBlockFrom(block)) orelse
                return .{ .removed_to = self.open_block };
            if (next_b == block) {
                self.failure.atBlock(block);
                return if (is_filter) error.AuditFilterMissing else error.AuditBlockStateMissing;
            }
            return .{ .removed_to = next_b };
        }

        fn matches(self: *const Self, d: *const audit_store.DecodedRecord) bool {
            return switch (self.mode) {
                .by_id => idMatches(d, self.req.value),
                .client_direct => std.mem.eql(u8, d.client, self.req.value),
                .time_range, .all_bounded => d.wall_sec >= self.req.start_sec and d.wall_sec <= self.req.end_sec,
                .global_all => true,
            };
        }

        fn appendItem(self: *Self, seq: u64, part: u16, value: []const u8) ErrorSet!void {
            self.items.writeU64(seq) catch return error.AuditPageNoSpace;
            self.items.writeU16(part) catch return error.AuditPageNoSpace;
            self.items.writeStr(value) catch return error.AuditPageNoSpace;
            self.item_count += 1;
        }

        fn budgetCursor(
            self: *const Self,
            phase: protocol.AuditCursorPhase,
            block: ?u64,
            pos: KeyPos,
        ) protocol.AuditCursor {
            _ = self;
            return switch (phase) {
                .scan => globalCursor(pos),
                .block_records, .open_records => recordCursor(phase, block.?, pos),
                else => endCursor(),
            };
        }

        fn scanRecords(
            self: *Self,
            block: ?u64,
            start: KeyPos,
            cursor_phase: protocol.AuditCursorPhase,
        ) ErrorSet!StepOutcome {
            var key_buf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            const start_key = recordKeyBuf(&key_buf, start.seq, start.part);
            var it = try self.txn.iteratorFrom(
                audit_store.NS_AUDIT,
                &RECORD_PREFIX,
                start_key,
            );
            defer it.deinit();
            var pos = start;

            while (true) {
                if (self.scanned >= PAGE_RECORDS_MAX or
                    self.item_count >= self.req.limit)
                {
                    return .{ .budget = self.budgetCursor(cursor_phase, block, pos) };
                }
                const entry = (try it.next()) orelse {
                    return if (block == null) .log_done else .block_done;
                };
                const seq = audit_store.keySeq(entry.key) orelse {
                    self.failure.record(0, 0);
                    return error.AuditRecordKeyInvalid;
                };
                const part = audit_store.keyPart(entry.key) orelse {
                    self.failure.record(seq, 0);
                    return error.AuditRecordKeyInvalid;
                };
                if (seq == 0) {
                    self.failure.record(seq, part);
                    return error.AuditRecordKeyInvalid;
                }
                if (block) |b| {
                    if (blockIndexOfSeq(seq) != b) return .block_done;
                }
                if (seq >= self.next_seq) {
                    self.failure.record(seq, part);
                    return error.AuditSequenceAboveState;
                }

                if (self.item_count > 0 and
                    entry.value.len <= audit_store.RECORD_MAX_BYTES and
                    self.items.len + ITEM_FIXED_BYTES + entry.value.len > ITEMS_BUDGET_BYTES)
                {
                    pos = .{ .seq = seq, .part = part };
                    return .{ .budget = self.budgetCursor(cursor_phase, block, pos) };
                }

                const d = audit_store.decodeRecord(entry.value) catch {
                    self.failure.record(seq, part);
                    return error.AuditRecordDecode;
                };
                self.scanned += 1;
                if (part != (d.part orelse 0)) {
                    self.failure.record(seq, part);
                    return error.AuditRecordPartMismatch;
                }
                if (self.matches(&d)) {
                    try self.appendItem(seq, part, entry.value);
                }

                const np = nextKeyPos(seq, part) orelse {
                    return if (block == null) .log_done else .block_done;
                };
                if (block) |b| {
                    if (blockIndexOfSeq(np.seq) != b) return .block_done;
                }
                pos = np;
            }
        }

        fn probeFilter(self: *Self, block: u64) ErrorSet!BlockProbe {
            var key_buf: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const key = audit_store.blockKey(
                &key_buf,
                audit_store.FILTER_PREFIX,
                block,
            );
            const raw = (try self.txn.get(audit_store.NS_AUDIT_META, key)) orelse
                return self.missingBlockProbe(block, true);
            if (raw.len != audit_store.BLOOM_BYTES) {
                self.failure.atBlock(block);
                return error.AuditFilterInvalid;
            }
            const filter: *const [audit_store.BLOOM_BYTES]u8 = @ptrCast(raw.ptr);
            const hit = audit_store.bloomHas(filter, self.req.value);
            self.filters_probed += 1;
            return if (hit) .match_block else .skip_block;
        }

        fn blockStateIntersects(self: *Self, block: u64) ErrorSet!BlockProbe {
            var key_buf: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const key = audit_store.blockKey(
                &key_buf,
                audit_store.BLOCK_STATE_PREFIX,
                block,
            );
            const raw = (try self.txn.get(audit_store.NS_AUDIT_META, key)) orelse
                return self.missingBlockProbe(block, false);
            const bs = audit_store.decodeBlockState(raw) catch {
                self.failure.atBlock(block);
                return error.AuditBlockStateInvalid;
            };
            self.block_states_read += 1;
            const hit = bs.max_wall_sec >= self.req.start_sec and
                bs.min_wall_sec <= self.req.end_sec;
            return if (hit) .match_block else .skip_block;
        }

        fn paged(self: *Self) ErrorSet!Summary {
            const req = self.req;
            if (req.cursor.phase == .end) {
                return .{ .more = false, .cursor = endCursor() };
            }

            var phase = req.cursor.phase;
            var block = req.cursor.after_block;
            var start = KeyPos{ .seq = req.cursor.after_seq, .part = req.cursor.after_part };
            if (phase == .start) {
                switch (self.mode) {
                    .global_all, .client_direct => {
                        phase = .scan;
                        block = 0;
                        start = .{ .seq = 0, .part = 0 };
                    },
                    else => {
                        phase = .block_meta;
                        block = 0;
                        start = .{ .seq = 0, .part = 0 };
                    },
                }
            }

            var steps: usize = 0;
            while (true) {
                steps += 1;
                if (steps > MAX_PHASE_STEPS) return error.AuditPhaseStepLimit;
                switch (phase) {
                    .block_meta => {
                        if (block > self.open_block) return error.AuditCursorBlock;
                        if (self.item_count >= self.req.limit) {
                            return .{ .more = true, .cursor = blockMetaCursor(block) };
                        }
                        if (block == self.open_block) {
                            phase = .open_records;
                            start = .{ .seq = firstSeqOfBlock(block), .part = 0 };
                            continue;
                        }
                        if (self.blocks_skipped >= BLOCK_SKIPS_MAX) {
                            return .{ .more = true, .cursor = blockMetaCursor(block) };
                        }
                        if (self.mode == .by_id) {
                            if (self.filters_probed >= FILTER_PROBES_MAX) {
                                return .{ .more = true, .cursor = blockMetaCursor(block) };
                            }
                            switch (try self.probeFilter(block)) {
                                .match_block => {},
                                .skip_block => {
                                    block += 1;
                                    continue;
                                },
                                .removed_to => |next_b| {
                                    self.blocks_skipped += 1;
                                    block = next_b;
                                    continue;
                                },
                            }
                        } else {
                            if (self.block_states_read >= BLOCK_STATES_MAX) {
                                return .{ .more = true, .cursor = blockMetaCursor(block) };
                            }
                            switch (try self.blockStateIntersects(block)) {
                                .match_block => {},
                                .skip_block => {
                                    block += 1;
                                    continue;
                                },
                                .removed_to => |next_b| {
                                    self.blocks_skipped += 1;
                                    block = next_b;
                                    continue;
                                },
                            }
                        }
                        phase = .block_records;
                        start = .{ .seq = firstSeqOfBlock(block), .part = 0 };
                    },
                    .block_records, .open_records => {
                        const outcome = try self.scanRecords(
                            block,
                            start,
                            phase,
                        );
                        switch (outcome) {
                            .budget => |cursor| {
                                return .{ .more = true, .cursor = cursor };
                            },
                            .log_done => {
                                return .{ .more = false, .cursor = endCursor() };
                            },
                            .block_done => {
                                const next_block = block + 1;
                                if (next_block > self.open_block) {
                                    return .{ .more = false, .cursor = endCursor() };
                                }
                                block = next_block;
                                if (block < self.open_block) {
                                    phase = .block_meta;
                                    start = .{ .seq = 0, .part = 0 };
                                } else {
                                    phase = .open_records;
                                    start = .{
                                        .seq = firstSeqOfBlock(block),
                                        .part = 0,
                                    };
                                }
                            },
                        }
                    },
                    .scan => {
                        const outcome = try self.scanRecords(null, start, .scan);
                        switch (outcome) {
                            .budget => |cursor| {
                                return .{ .more = true, .cursor = cursor };
                            },
                            .block_done, .log_done => {
                                return .{ .more = false, .cursor = endCursor() };
                            },
                        }
                    },
                    .start, .end => return error.AuditCursorPhase,
                }
            }
        }
    };
}

fn validateCursorSnapshot(
    cursor: protocol.AuditCursor,
    open_block: u64,
    next_seq: u64,
) RequestError!void {
    switch (cursor.phase) {
        .start, .end => {},
        .block_meta => {
            if (cursor.after_block > open_block) return error.AuditCursorBlock;
        },
        .block_records => {
            if (cursor.after_block >= open_block) return error.AuditCursorBlock;
            if (cursor.after_seq >= next_seq) return error.AuditCursorSequence;
        },
        .open_records => {
            if (cursor.after_block > open_block) return error.AuditCursorBlock;
            if (cursor.after_seq > next_seq) return error.AuditCursorSequence;
        },
        .scan => {
            if (cursor.after_seq > next_seq) return error.AuditCursorSequence;
        },
    }
}

const FoundWall = struct {
    seq: u64,
    part: u16,
    sec: u64,
    nsec: u32,
};

/// Decode the first stored part at or after `start_seq`, or null at end of log.
fn readFirstAtOrAfter(
    comptime Backend: type,
    txn: *Backend.ReadTxn,
    start_seq: u64,
    next_seq: u64,
    failure: *Failure,
) Error(Backend)!?FoundWall {
    var key_buf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
    const start_key = recordKeyBuf(&key_buf, start_seq, 0);
    var it = try txn.iteratorFrom(audit_store.NS_AUDIT, &RECORD_PREFIX, start_key);
    defer it.deinit();
    const entry = (try it.next()) orelse return null;
    const seq = audit_store.keySeq(entry.key) orelse {
        failure.record(0, 0);
        return error.AuditRecordKeyInvalid;
    };
    const part = audit_store.keyPart(entry.key) orelse {
        failure.record(seq, 0);
        return error.AuditRecordKeyInvalid;
    };
    if (seq == 0) {
        failure.record(seq, part);
        return error.AuditRecordKeyInvalid;
    }
    if (seq >= next_seq) {
        failure.record(seq, part);
        return error.AuditSequenceAboveState;
    }
    const d = audit_store.decodeRecord(entry.value) catch {
        failure.record(seq, part);
        return error.AuditRecordDecode;
    };
    if (part != (d.part orelse 0)) {
        failure.record(seq, part);
        return error.AuditRecordPartMismatch;
    }
    return .{ .seq = seq, .part = part, .sec = d.wall_sec, .nsec = d.wall_nsec };
}

/// True iff any record key is >= `(seq, 0)`. Monotonic in `seq`.
fn existsKeyAtOrAfter(
    comptime Backend: type,
    txn: *Backend.ReadTxn,
    seq: u64,
) Error(Backend)!bool {
    var key_buf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
    const start_key = recordKeyBuf(&key_buf, seq, 0);
    var it = try txn.iteratorFrom(audit_store.NS_AUDIT, &RECORD_PREFIX, start_key);
    defer it.deinit();
    return (try it.next()) != null;
}

/// Highest present sequence via monotonic seek-existence binary search.
fn findNewestSeq(
    comptime Backend: type,
    txn: *Backend.ReadTxn,
    next_seq: u64,
) Error(Backend)!?u64 {
    if (next_seq <= 1) {
        if (try existsKeyAtOrAfter(Backend, txn, 1)) return error.AuditSequenceAboveState;
        return null;
    }
    // next_seq itself is known to be above every stored sequence (or a
    // corruption reported by the check below).
    if (try existsKeyAtOrAfter(Backend, txn, next_seq)) return error.AuditSequenceAboveState;
    var lo: u64 = 1;
    var hi: u64 = next_seq; // invariant: existsKeyAtOrAfter(lo) may be true, hi is false
    var steps: usize = 0;
    while (lo < hi) {
        steps += 1;
        if (steps > MAX_BINARY_SEARCH_STEPS) return error.AuditStateInvalid;
        const mid = lo + (hi - lo) / 2;
        if (try existsKeyAtOrAfter(Backend, txn, mid)) lo = mid + 1 else hi = mid;
    }
    // lo is the smallest sequence with no key at or after it. All keys below
    // that boundary belong to sequence lo - 1 (or sequences below 1 if lo == 1).
    if (lo <= 1) return null;
    return lo - 1;
}

/// First sequence above the contiguous removed prefix from sequence 1.
/// Sequence 1 not listed removed gives floor 0; ranges [1..L] give floor L.
fn pruneFloorFromState(prune: *const audit_store.PruneState) u64 {
    var floor: u64 = 0;
    var expected_first: u64 = 1;
    for (prune.ranges[0..prune.ranges_len]) |range| {
        if (range.first_seq != expected_first) break;
        floor = range.last_seq;
        if (range.last_seq == std.math.maxInt(u64)) break;
        expected_first = range.last_seq + 1;
    }
    return floor;
}

fn runStatus(
    comptime Backend: type,
    txn: *Backend.ReadTxn,
    state: *const audit_store.State,
    out: []u8,
    failure: *Failure,
    options: Options,
) Error(Backend)!usize {
    const prune = try loadPrune(Backend, txn, failure);
    var s: protocol.AuditStatus = .{
        .prune_floor = pruneFloorFromState(&prune),
        .ranges_evicted = prune.ranges_evicted,
        .log_id = state.log_id,
        .next_seq = state.next_seq,
        .prune_guard_sec = prune.guard_sec,
        .prune_guard_nsec = prune.guard_nsec,
        .prune_cursor_seq = prune.cursor_seq,
        .prune_cursor_part = prune.cursor_part,
        .removed_records = prune.removed_records,
        .removed_bytes = prune.removed_bytes,
        .retention = options.retention,
        .warning_state = .not_available,
    };
    if (options.disk_stats) |ds| {
        const snap = ds.load();
        if (snap.valid) {
            s.file_size_bytes = snap.file_size_bytes;
            s.fs_total_bytes = snap.fs_total_bytes;
            s.fs_free_bytes = snap.fs_free_bytes;
            s.fs_available_bytes = snap.fs_available_bytes;
            s.fs_free_percent = audit_retention.percentOf(
                snap.fs_free_bytes,
                snap.fs_total_bytes,
            );
            s.fs_available_percent = audit_retention.percentOf(
                snap.fs_available_bytes,
                snap.fs_total_bytes,
            );
            s.warning_threshold_bytes = snap.warning_threshold_bytes;
            s.warning_state = if (snap.warning_below) .warning else .ok;
        }
    }
    // Allocated pages of the audit namespace from mdb_stat in this snapshot,
    // never a scan of the log.
    const page_stats = try txn.namespacePageStats(audit_store.NS_AUDIT);
    s.audit_bytes = page_stats.allocatedBytes();

    const assigned = state.next_seq - 1;
    if (prune.removed_records > assigned) {
        failure.atMeta(audit_store.KEY_PRUNE);
        return error.AuditPruneInvalid;
    }
    const oldest = try readFirstAtOrAfter(Backend, txn, 1, state.next_seq, failure);
    const newest_seq_opt = try findNewestSeq(Backend, txn, state.next_seq);
    if ((oldest == null) != (newest_seq_opt == null)) {
        failure.atMeta(audit_store.KEY_STATE);
        return error.AuditStateInvalid;
    }
    if (oldest) |ofound| {
        const nseq = newest_seq_opt.?;
        const nfound = (try readFirstAtOrAfter(
            Backend,
            txn,
            nseq,
            state.next_seq,
            failure,
        )) orelse {
            failure.atMeta(audit_store.KEY_STATE);
            return error.AuditStateInvalid;
        };
        if (nfound.seq != nseq) {
            failure.record(nfound.seq, nfound.part);
            return error.AuditRecordMissing;
        }
        s.has_records = true;
        s.oldest_seq = ofound.seq;
        s.oldest_wall_sec = ofound.sec;
        s.oldest_wall_nsec = ofound.nsec;
        s.newest_seq = nseq;
        s.newest_wall_sec = nfound.sec;
        s.newest_wall_nsec = nfound.nsec;
        s.record_count = assigned - prune.removed_records;
    } else {
        s.record_count = 0;
    }
    s.ranges_len = prune.ranges_len;
    for (prune.ranges[0..prune.ranges_len], 0..) |range, i| {
        s.ranges[i] = .{ .first_seq = range.first_seq, .last_seq = range.last_seq };
    }
    const job_raw = txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE) catch |err| {
        failure.atMeta(audit_store.KEY_EXPUNGE);
        return err;
    };
    const job_opt = if (job_raw) |raw|
        audit_store.decodeExpungeJob(raw) catch {
            failure.atMeta(audit_store.KEY_EXPUNGE);
            return error.AuditStateInvalid;
        }
    else
        null;
    if (job_opt) |job| {
        s.expunge_running = true;
        s.expunge_blocked = job.blocked;
        s.expunge_blocked_seq = job.blocked_seq;
        s.expunge_cursor_seq = job.pos_seq;
        s.expunge_filters_probed = job.filters_probed;
        s.expunge_examined = job.examined;
        s.expunge_records_changed = job.records_changed;
        s.expunge_fields_redacted = job.fields_redacted;
        s.expunge_steps = job.steps;
        s.expunge_write_txns = job.write_txns;
        s.expunge_failures = job.failures;
        s.expunge_last_error = @intFromEnum(job.last_error);
        s.expunge_blocks_skipped = job.blocks_skipped;
    }
    if (options.expunge_stats) |es| {
        if (es.running.load(.acquire) == 1) {
            s.expunge_running = true;
            s.expunge_blocked = es.blocked.load(.acquire) == 1;
            s.expunge_blocked_seq = es.blocked_seq.load(.acquire);
            s.expunge_cursor_seq = es.cursor_seq.load(.acquire);
            s.expunge_filters_probed = es.filters_probed.load(.acquire);
            s.expunge_examined = es.examined.load(.acquire);
            s.expunge_records_changed = es.records_changed.load(.acquire);
            s.expunge_fields_redacted = es.fields_redacted.load(.acquire);
            s.expunge_steps = es.steps.load(.acquire);
            s.expunge_write_txns = es.write_txns.load(.acquire);
            s.expunge_failures = es.failures.load(.acquire);
            s.expunge_last_error = @intCast(es.last_error.load(.acquire));
            s.expunge_blocks_skipped = es.blocks_skipped.load(.acquire);
        }
    }
    const last_raw = txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE_LAST) catch |err| {
        failure.atMeta(audit_store.KEY_EXPUNGE_LAST);
        return err;
    };
    const last_opt = if (last_raw) |raw|
        audit_store.decodeExpungeLast(raw) catch {
            failure.atMeta(audit_store.KEY_EXPUNGE_LAST);
            return error.AuditStateInvalid;
        }
    else
        null;
    if (last_opt) |last| {
        s.expunge_last_receipt_id = last.receipt_id;
        s.expunge_last_records_changed = last.records_changed;
        s.expunge_last_fields_redacted = last.fields_redacted;
        s.expunge_last_wall_sec = last.wall_sec;
        s.expunge_last_wall_nsec = last.wall_nsec;
        s.expunge_last_filters_probed = last.filters_probed;
        s.expunge_last_steps = last.steps;
        s.expunge_last_blocks_skipped = last.blocks_skipped;
    }
    var result = protocol.AuditPageResult{ .status = s };
    result.item_count = 0;
    result.next_cursor = endCursor();
    const encoded = protocol.encodeAuditPageResultFixed(out, .status, &result) catch
        return error.AuditPageNoSpace;
    if (encoded.len > PAGE_BYTES_MAX) return error.AuditPageNoSpace;
    return encoded.len;
}

/// Run one audit query inside `txn`, encoding `audit_page_result` into `out`.
/// Does not open, reset or commit any transaction; the caller owns `txn` and
/// must end its snapshot when the request ends. `out` must hold at least
/// `protocol.AUDIT_PAGE_BYTES_MAX` bytes.
pub fn runIn(
    comptime Backend: type,
    txn: *Backend.ReadTxn,
    req: *const protocol.AuditQuery,
    out: []u8,
    failure: *Failure,
    options: Options,
) Error(Backend)!usize {
    failure.* = .{};
    try validateRequest(req);
    if (out.len < PAGE_BYTES_MAX) return error.AuditPageNoSpace;
    const state = try loadState(Backend, txn, failure);
    if (state.next_seq == 0) {
        failure.atMeta(audit_store.KEY_STATE);
        return error.AuditStateInvalid;
    }
    if (req.kind == .status) {
        return runStatus(Backend, txn, &state, out, failure, options);
    }
    _ = try loadPrune(Backend, txn, failure);
    const open_block = (state.next_seq - 1) / BLOCK_SEQS;
    try validateCursorSnapshot(req.cursor, open_block, state.next_seq);

    var r = Runner(Backend){
        .txn = txn,
        .req = req,
        .mode = modeOf(req),
        .open_block = open_block,
        .next_seq = state.next_seq,
        .failure = failure,
        .items = protocol.FixedEncoder.init(out[HEADER_BYTES..]),
    };
    const summary = try r.paged();
    var header_res = protocol.AuditPageResult{
        .item_count = std.math.cast(u16, r.item_count) orelse
            return error.AuditPageNoSpace,
        .next_cursor = summary.cursor,
        .more = summary.more,
        .scanned = r.scanned,
        .matched = r.item_count,
        .filters_probed = r.filters_probed,
        .block_states_read = r.block_states_read,
    };
    protocol.encodeAuditPageHeaderFixed(out[0..HEADER_BYTES], &header_res) catch
        return error.AuditPageNoSpace;
    const total = HEADER_BYTES + r.items.len;
    if (total > PAGE_BYTES_MAX) return error.AuditPageNoSpace;
    return total;
}

const backend_mod = @import("backend");
const LmdbBackend = @import("lmdb_backend").LmdbBackend;
const TestBatch = LmdbBackend.WriteBatch;

const test_namespaces = [_][]const u8{
    "credentials",
    audit_store.NS_AUDIT,
    audit_store.NS_AUDIT_META,
};

const TestDb = struct {
    tmp: std.testing.TmpDir,
    path_buf: [std.fs.max_path_bytes]u8 = undefined,
    db: LmdbBackend,

    fn init(self: *TestDb) !void {
        self.tmp = std.testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        const path = try backend_mod.testTmpPath(&self.tmp, &self.path_buf, "db");
        self.db = try LmdbBackend.open(path, .{
            .map_size = 256 << 20,
            .map_reserve_size = 0,
            .namespaces = &test_namespaces,
            .max_readers = 16,
        });
        errdefer self.db.close();
        var batch = try self.db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        _ = try audit_store.AuditStore(LmdbBackend).startupIn(&batch, 1000, 0);
        done = true;
        try batch.commit();
    }

    fn deinit(self: *TestDb) void {
        self.db.close();
        self.tmp.cleanup();
    }
};

const RecSpec = struct {
    seq: u64,
    part: u16 = 0,
    fields: audit_store.RecordFields,
};

fn baseFields(id: ?[]const u8, wall_sec: u64) audit_store.RecordFields {
    return .{
        .op = .set_password,
        .wall_sec = wall_sec,
        .wall_nsec = 0,
        .guard_sec = wall_sec,
        .guard_nsec = 0,
        .log_id = [_]u8{0x11} ** 16,
        .client = "client-a",
        .transport = @intFromEnum(audit_store.Transport.unix),
        .peer_uid = 1001,
        .id = id,
    };
}

fn putRecIn(batch: *TestBatch, spec: *const RecSpec) !void {
    var buf: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
    const raw = try audit_store.encodeRecord(&buf, &spec.fields);
    var key_buf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
    const key = audit_store.recordKey(&key_buf, spec.seq, spec.part);
    try batch.put(audit_store.NS_AUDIT, key, raw);
}

fn putRecs(batch: *TestBatch, specs: []const RecSpec) !void {
    for (specs) |*spec| try putRecIn(batch, spec);
}

fn setNextSeqIn(batch: *TestBatch, next_seq: u64) !void {
    const Store = audit_store.AuditStore(LmdbBackend);
    var state = (try Store.loadStateIn(batch)).?;
    state.next_seq = next_seq;
    try Store.putState(batch, &state);
}

fn filterForSpecs(specs: []const RecSpec, block: ?u64) [audit_store.BLOOM_BYTES]u8 {
    var filter: [audit_store.BLOOM_BYTES]u8 = undefined;
    audit_store.bloomClear(&filter);
    for (specs) |spec| {
        if (block) |b| {
            if (blockIndexOfSeq(spec.seq) != b) continue;
        }
        var buf: [audit_store.RECORD_MAX_BYTES]u8 = undefined;
        const raw = audit_store.encodeRecord(&buf, &spec.fields) catch unreachable;
        audit_store.addRecordIdsToFilter(raw, &filter) catch unreachable;
    }
    return filter;
}

fn putFilterIn(batch: *TestBatch, block: u64, filter: *const [audit_store.BLOOM_BYTES]u8) !void {
    var key_buf: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
    const key = audit_store.blockKey(&key_buf, audit_store.FILTER_PREFIX, block);
    try batch.put(audit_store.NS_AUDIT_META, key, filter);
}

fn putBlockStateIn(
    batch: *TestBatch,
    block: u64,
    specs: []const RecSpec,
) !void {
    var bs = audit_store.BlockState{
        .min_wall_sec = 0,
        .min_wall_nsec = 0,
        .max_wall_sec = 0,
        .max_wall_nsec = 0,
        .last_rebuild_sec = 900,
        .last_rebuild_nsec = 0,
    };
    var any = false;
    for (specs) |spec| {
        if (blockIndexOfSeq(spec.seq) != block) continue;
        if (!any) {
            bs.min_wall_sec = spec.fields.wall_sec;
            bs.min_wall_nsec = spec.fields.wall_nsec;
            bs.max_wall_sec = spec.fields.wall_sec;
            bs.max_wall_nsec = spec.fields.wall_nsec;
            any = true;
        } else {
            const mn = audit_store.timeMin(
                bs.min_wall_sec,
                bs.min_wall_nsec,
                spec.fields.wall_sec,
                spec.fields.wall_nsec,
            );
            const mx = audit_store.timeMax(
                bs.max_wall_sec,
                bs.max_wall_nsec,
                spec.fields.wall_sec,
                spec.fields.wall_nsec,
            );
            bs.min_wall_sec = mn.sec;
            bs.min_wall_nsec = mn.nsec;
            bs.max_wall_sec = mx.sec;
            bs.max_wall_nsec = mx.nsec;
        }
    }
    var buf: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
    const raw = try audit_store.encodeBlockState(&buf, &bs);
    var key_buf: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
    const key = audit_store.blockKey(&key_buf, audit_store.BLOCK_STATE_PREFIX, block);
    try batch.put(audit_store.NS_AUDIT_META, key, raw);
}

const KeyPosList = struct {
    items: [16384]KeyPos = undefined,
    len: usize = 0,

    fn append(self: *KeyPosList, pos: KeyPos) !void {
        if (self.len >= self.items.len) return error.ListOverflow;
        if (self.len > 0) {
            const prev = self.items[self.len - 1];
            const greater = pos.seq > prev.seq or
                (pos.seq == prev.seq and pos.part > prev.part);
            if (!greater) return error.NotStrictlyIncreasing;
        }
        self.items[self.len] = pos;
        self.len += 1;
    }
};

const CollectStats = struct {
    pages: usize = 0,
    filters: u64 = 0,
    states: u64 = 0,
};

fn collectPages(
    db: *LmdbBackend,
    template: protocol.AuditQuery,
    list: *KeyPosList,
    max_pages: usize,
) !CollectStats {
    var req = template;
    var more = true;
    var stats: CollectStats = .{};
    while (more) {
        var txn = try db.readTxn();
        var failure: Failure = .{};
        var buf: [PAGE_BYTES_MAX]u8 = undefined;
        const len = runIn(LmdbBackend, &txn, &req, &buf, &failure, .{}) catch |err| {
            txn.abort();
            std.debug.print("query failed: {s} failure={any}\n", .{ @errorName(err), failure });
            return err;
        };
        txn.abort();
        var res: protocol.AuditPageResult = undefined;
        try protocol.decodeAuditPageResult(buf[0..len], req.kind, &res);
        try std.testing.expect(len <= PAGE_BYTES_MAX);
        try std.testing.expect(res.item_count <= PAGE_RECORDS_MAX);
        try std.testing.expect(res.filters_probed <= FILTER_PROBES_MAX);
        try std.testing.expect(res.block_states_read <= BLOCK_STATES_MAX);
        try std.testing.expect(res.scanned <= PAGE_RECORDS_MAX);
        for (res.items[0..res.item_count]) |item| {
            try list.append(.{ .seq = item.sequence, .part = item.part });
        }
        stats.pages += 1;
        stats.filters += res.filters_probed;
        stats.states += res.block_states_read;
        req.cursor = res.next_cursor;
        more = res.more;
        if (stats.pages > max_pages) return error.PageLoopDidNotFinish;
    }
    return stats;
}

test "audit query request validation rejects every invalid field class" {
    const valid = protocol.AuditQuery{ .kind = .by_id, .value = "svc:a", .limit = 10 };
    try validateRequest(&valid);

    var r = valid;
    r.value = "";
    try std.testing.expectError(error.Empty, validateRequest(&r));
    r = valid;
    r.value = "a\x00b";
    try std.testing.expectError(error.ContainsNul, validateRequest(&r));
    r = valid;
    r.value = "a\xff";
    try std.testing.expectError(error.InvalidUtf8, validateRequest(&r));
    r = valid;
    r.limit = 0;
    try std.testing.expectError(error.AuditLimitInvalid, validateRequest(&r));
    r = valid;
    r.limit = 16;
    try validateRequest(&r);
    r.limit = 17;
    try std.testing.expectError(error.AuditLimitInvalid, validateRequest(&r));
    r = valid;
    r.start_sec = 5;
    try std.testing.expectError(error.AuditRangeInvalid, validateRequest(&r));
    r = valid;
    r.cursor = .{ .phase = .scan, .after_seq = 1, .after_block = 0 };
    try std.testing.expectError(error.AuditCursorPhase, validateRequest(&r));
    r = valid;
    r.cursor = .{ .phase = .block_records, .after_seq = 0, .after_block = 0 };
    try std.testing.expectError(error.AuditCursorInvalid, validateRequest(&r));
    r = valid;
    r.cursor = .{ .phase = .block_records, .after_seq = 4097, .after_block = 0 };
    try std.testing.expectError(error.AuditCursorInvalid, validateRequest(&r));
    r = valid;
    r.cursor = .{ .phase = .block_meta, .after_seq = 3, .after_part = 0 };
    try std.testing.expectError(error.AuditCursorInvalid, validateRequest(&r));
    r = valid;
    r.cursor = .{ .phase = .start, .after_seq = 1 };
    try std.testing.expectError(error.AuditCursorInvalid, validateRequest(&r));

    try std.testing.expectError(error.AuditValueNotAllowed, validateRequest(&.{
        .kind = .all,
        .value = "x",
    }));
    try std.testing.expectError(error.AuditInvalidClientName, validateRequest(&.{
        .kind = .by_client,
        .value = "bad name",
    }));
    try std.testing.expectError(error.AuditInvalidClientName, validateRequest(&.{
        .kind = .by_client,
        .value = "",
    }));
    try std.testing.expectError(error.AuditRangeInvalid, validateRequest(&.{
        .kind = .time_range,
        .start_sec = 10,
        .end_sec = 9,
    }));
    try std.testing.expectError(error.AuditRangeInvalid, validateRequest(&.{
        .kind = .all,
        .start_sec = 20,
        .end_sec = 10,
    }));
    try validateRequest(&.{
        .kind = .time_range,
        .start_sec = 0,
        .end_sec = 0,
    });
}

test "by id pages probe each filter once, cap probes and scan the open block" {
    var td: TestDb = undefined;
    try td.init();
    defer td.deinit();

    var specs = std.ArrayList(RecSpec).empty;
    defer specs.deinit(std.testing.allocator);
    var expected = std.ArrayList(KeyPos).empty;
    defer expected.deinit(std.testing.allocator);

    // 20 closed blocks and 3 open-block sequences. Blocks 0, 3, 16, 17, 19
    // name the target; block 0 also has a second matching part at another seq.
    for (0..20) |b| {
        const first = firstSeqOfBlock(@intCast(b));
        const is_target = b == 0 or b == 3 or b == 16 or b == 17 or b == 19;
        const id: []const u8 = if (is_target) "svc:target" else "svc:other";
        try specs.append(std.testing.allocator, .{
            .seq = first,
            .fields = baseFields(id, 1000 + @as(u64, @intCast(b))),
        });
        if (is_target) try expected.append(std.testing.allocator, .{ .seq = first, .part = 0 });
        if (b == 0) {
            try specs.append(std.testing.allocator, .{
                .seq = first + 5,
                .fields = baseFields("svc:target", 1001),
            });
            try expected.append(std.testing.allocator, .{ .seq = first + 5, .part = 0 });
        }
    }
    const open_first = firstSeqOfBlock(20);
    for (0..3) |i| {
        const seq = open_first + @as(u64, @intCast(i));
        try specs.append(std.testing.allocator, .{
            .seq = seq,
            .fields = baseFields("svc:target", 2000 + @as(u64, @intCast(i))),
        });
        try expected.append(std.testing.allocator, .{ .seq = seq, .part = 0 });
    }

    var batch = try td.db.writeBatch();
    var done = false;
    defer if (!done) batch.abort();
    try putRecs(&batch, specs.items);
    for (0..20) |b| {
        const filter = filterForSpecs(specs.items, @intCast(b));
        try putFilterIn(&batch, @intCast(b), &filter);
        try putBlockStateIn(&batch, @intCast(b), specs.items);
    }
    try setNextSeqIn(&batch, firstSeqOfBlock(20) + 3);
    done = true;
    try batch.commit();

    var list: KeyPosList = .{};
    const stats = try collectPages(&td.db, .{
        .kind = .by_id,
        .value = "svc:target",
        .limit = 16,
    }, &list, 100);
    try std.testing.expectEqual(expected.items.len, list.len);
    for (expected.items[0..expected.items.len], list.items[0..list.len]) |want, got| {
        try std.testing.expectEqual(want.seq, got.seq);
        try std.testing.expectEqual(want.part, got.part);
    }
    try std.testing.expectEqual(@as(u64, 20), stats.filters);
    try std.testing.expect(stats.pages >= 2);
    try std.testing.expect(stats.states == 0);

    // Absent id probes 16 filters on page one and 4 on page two, then scans
    // the open block without probing another filter.
    const absent_filter0 = filterForSpecs(specs.items, 0);
    try std.testing.expect(!audit_store.bloomHas(&absent_filter0, "svc:absent-id"));
    var paged_req = protocol.AuditQuery{ .kind = .by_id, .value = "svc:absent-id", .limit = 16 };
    var txn1 = try td.db.readTxn();
    var failure: Failure = .{};
    var buf: [PAGE_BYTES_MAX]u8 = undefined;
    const len1 = try runIn(LmdbBackend, &txn1, &paged_req, &buf, &failure, .{});
    txn1.abort();
    var res: protocol.AuditPageResult = undefined;
    try protocol.decodeAuditPageResult(buf[0..len1], .by_id, &res);
    try std.testing.expect(res.more);
    try std.testing.expectEqual(@as(u64, 16), res.filters_probed);
    try std.testing.expectEqual(@as(u16, 0), res.item_count);
    try std.testing.expectEqual(protocol.AuditCursorPhase.block_meta, res.next_cursor.phase);
    try std.testing.expectEqual(@as(u64, 16), res.next_cursor.after_block);

    paged_req.cursor = res.next_cursor;
    var txn2 = try td.db.readTxn();
    const len2 = try runIn(LmdbBackend, &txn2, &paged_req, &buf, &failure, .{});
    txn2.abort();
    try protocol.decodeAuditPageResult(buf[0..len2], .by_id, &res);
    try std.testing.expect(!res.more);
    try std.testing.expectEqual(@as(u64, 4), res.filters_probed);
}

fn partDeleteFields(
    id: []const u8,
    edges: []const audit_store.EdgeTriple,
    part: u16,
    more: bool,
) audit_store.RecordFields {
    var f = baseFields(id, 1000);
    f.op = .delete_identity;
    f.credential_types = 1;
    f.edges = edges;
    f.part = part;
    f.more = more;
    return f;
}

test "all export cursor never skips or repeats parts or blocks and enforces byte cap" {
    var td: TestDb = undefined;
    try td.init();
    defer td.deinit();

    var specs = std.ArrayList(RecSpec).empty;
    defer specs.deinit(std.testing.allocator);
    var expected = std.ArrayList(KeyPos).empty;
    defer expected.deinit(std.testing.allocator);

    const edge = [_]audit_store.EdgeTriple{.{
        .from = "svc:e1",
        .edge_type = "member_of",
        .to = "grp:g1",
    }};
    // Sequence ranges cross from closed block 0 into open block 1 and have
    // multiple parts at several sequence numbers.
    const seqs = [_]u64{ 4093, 4094, 4095, 4096, 4097, 4098 };
    const part_counts = [_]usize{ 3, 1, 4, 2, 5, 1 };
    for (seqs, part_counts) |seq, pc| {
        for (0..pc) |p| {
            try specs.append(std.testing.allocator, .{
                .seq = seq,
                .part = @intCast(p),
                .fields = partDeleteFields("svc:del", &edge, @intCast(p), p + 1 < pc),
            });
            try expected.append(std.testing.allocator, .{ .seq = seq, .part = @intCast(p) });
        }
    }

    var batch = try td.db.writeBatch();
    var done = false;
    defer if (!done) batch.abort();
    try putRecs(&batch, specs.items);
    try setNextSeqIn(&batch, 4100);
    done = true;
    try batch.commit();

    var list: KeyPosList = .{};
    const stats = try collectPages(&td.db, .{
        .kind = .all,
        .limit = 2,
    }, &list, 100);
    try std.testing.expectEqual(expected.items.len, list.len);
    for (expected.items, 0..) |want, i| {
        try std.testing.expectEqual(want.seq, list.items[i].seq);
        try std.testing.expectEqual(want.part, list.items[i].part);
    }
    try std.testing.expect(stats.pages > 5);

    // Byte cap: twelve near-maximum delete parts cannot fit in one 32 KiB page.
    const large_id: [200]u8 = @splat('i');
    const edge_type: [64]u8 = @splat('t');
    var edges: [7]audit_store.EdgeTriple = undefined;
    for (&edges) |*e| e.* = .{ .from = &large_id, .edge_type = &edge_type, .to = &large_id };
    var big_specs: [12]RecSpec = undefined;
    for (&big_specs, 0..) |*spec, i| {
        spec.* = .{
            .seq = 100,
            .part = @intCast(i),
            .fields = partDeleteFields(&large_id, &edges, @intCast(i), i < 11),
        };
    }
    var b2 = try td.db.writeBatch();
    var done2 = false;
    defer if (!done2) b2.abort();
    // Remove the earlier test rows so only the twelve large parts are scanned.
    {
        var it = try b2.iterator(audit_store.NS_AUDIT, "");
        defer it.deinit();
        var keys: [32][audit_store.RECORD_KEY_LEN]u8 = undefined;
        var n: usize = 0;
        while (try it.next()) |entry| {
            @memcpy(&keys[n], entry.key);
            n += 1;
        }
        for (keys[0..n]) |key| try b2.delete(audit_store.NS_AUDIT, &key);
    }
    try putRecs(&b2, &big_specs);
    try setNextSeqIn(&b2, 120);
    done2 = true;
    try b2.commit();

    var big_list: KeyPosList = .{};
    const big_stats = try collectPages(&td.db, .{ .kind = .all, .limit = 16 }, &big_list, 50);
    try std.testing.expect(big_stats.pages > 1);
    try std.testing.expectEqual(@as(usize, 12), big_list.len);
    for (big_list.items[0..12], 0..) |got, i| {
        try std.testing.expectEqual(@as(u64, 100), got.seq);
        try std.testing.expectEqual(@as(u16, @intCast(i)), got.part);
    }
}

test "by id byte-budget cursor inside accepted block does not re-probe filter" {
    var td: TestDb = undefined;
    try td.init();
    defer td.deinit();

    const long_id: [200]u8 = @splat('i');
    const edge_type: [64]u8 = @splat('t');
    var edges: [7]audit_store.EdgeTriple = undefined;
    for (&edges) |*e| e.* = .{ .from = &long_id, .edge_type = &edge_type, .to = &long_id };
    // 20 large parts share one sequence and all name target in cascade edges;
    // filter 0 is positive once and pages split inside block_records.
    const target_part_count: usize = 20;
    var specs: [20]RecSpec = undefined;
    for (&specs, 0..) |*spec, p| {
        spec.* = .{
            .seq = 10,
            .part = @intCast(p),
            .fields = partDeleteFields("svc:other", &edges, @intCast(p), p < target_part_count - 1),
        };
        specs[p].fields.id = "svc:target"; // target field id in every part too
    }

    var batch = try td.db.writeBatch();
    var done = false;
    defer if (!done) batch.abort();
    try putRecs(&batch, &specs);
    const filter = filterForSpecs(&specs, 0);
    try putFilterIn(&batch, 0, &filter);
    try putBlockStateIn(&batch, 0, &specs);
    try setNextSeqIn(&batch, 4097);
    done = true;
    try batch.commit();

    var list: KeyPosList = .{};
    const stats = try collectPages(&td.db, .{
        .kind = .by_id,
        .value = "svc:target",
        .limit = 16,
    }, &list, 50);
    try std.testing.expectEqual(@as(usize, target_part_count), list.len);
    for (list.items[0..target_part_count], 0..) |got, i| {
        try std.testing.expectEqual(@as(u64, 10), got.seq);
        try std.testing.expectEqual(@as(u16, @intCast(i)), got.part);
    }
    try std.testing.expectEqual(@as(u64, 1), stats.filters);
    try std.testing.expect(stats.pages >= 2);

    // Direct by_client pages interleave nonmatching and matching records and
    // resume from exact part cursors without repeats.
    var c_specs = std.ArrayList(RecSpec).empty;
    defer c_specs.deinit(std.testing.allocator);
    for (0..30) |i| {
        var f = baseFields("svc:id", 100);
        f.client = if (i % 3 == 0) "wanted" else "other-client";
        try c_specs.append(std.testing.allocator, .{ .seq = @intCast(1000 + i), .fields = f });
    }
    var cb = try td.db.writeBatch();
    var done_c = false;
    defer if (!done_c) cb.abort();
    try putRecs(&cb, c_specs.items);
    try setNextSeqIn(&cb, 1031);
    done_c = true;
    try cb.commit();

    var req = protocol.AuditQuery{ .kind = .by_client, .value = "wanted", .limit = 3 };
    var c_list: KeyPosList = .{};
    var more = true;
    var pages: usize = 0;
    while (more) {
        var txn = try td.db.readTxn();
        var failure: Failure = .{};
        var buf: [PAGE_BYTES_MAX]u8 = undefined;
        const len = try runIn(LmdbBackend, &txn, &req, &buf, &failure, .{});
        txn.abort();
        var res: protocol.AuditPageResult = undefined;
        try protocol.decodeAuditPageResult(buf[0..len], .by_client, &res);
        try std.testing.expect(res.scanned <= SCAN_DECODED_MAX);
        for (res.items[0..res.item_count]) |item| {
            const d = try audit_store.decodeRecord(item.value);
            try std.testing.expectEqualStrings("wanted", d.client);
            try c_list.append(.{ .seq = item.sequence, .part = item.part });
        }
        req.cursor = res.next_cursor;
        more = res.more;
        pages += 1;
        try std.testing.expect(pages < 50);
    }
    // Sequence 10 parts from the first fixture stay in the log, but by_client
    // never matches their "client-a" context.
    try std.testing.expectEqual(@as(usize, 10), c_list.len);
    for (c_list.items[0..10], 0..) |got, i| {
        try std.testing.expectEqual(@as(u64, @intCast(1000 + i * 3)), got.seq);
    }
}

test "time range uses block state caps and exact min max after wall steps" {
    var td: TestDb = undefined;
    try td.init();
    defer td.deinit();

    var specs = std.ArrayList(RecSpec).empty;
    defer specs.deinit(std.testing.allocator);
    for (0..300) |b| {
        const first = firstSeqOfBlock(@intCast(b));
        try specs.append(std.testing.allocator, .{
            .seq = first,
            .fields = baseFields("svc:x", 5000 + @as(u64, @intCast(b)) * 10),
        });
        if (b == 0) {
            try specs.append(std.testing.allocator, .{
                .seq = first + 1,
                .fields = baseFields("svc:x", 50),
            });
        }
    }
    const open_first = firstSeqOfBlock(300);
    try specs.append(std.testing.allocator, .{
        .seq = open_first,
        .fields = baseFields("svc:x", 99999),
    });

    var batch = try td.db.writeBatch();
    var done = false;
    defer if (!done) batch.abort();
    try putRecs(&batch, specs.items);
    for (0..300) |b| try putBlockStateIn(&batch, @intCast(b), specs.items);
    try setNextSeqIn(&batch, open_first + 1);
    done = true;
    try batch.commit();

    var req = protocol.AuditQuery{
        .kind = .time_range,
        .start_sec = 50,
        .end_sec = 50,
        .limit = 16,
    };
    var list: KeyPosList = .{};
    const stats = try collectPages(&td.db, req, &list, 20);
    try std.testing.expectEqual(@as(usize, 1), list.len);
    try std.testing.expectEqual(firstSeqOfBlock(0) + 1, list.items[0].seq);
    try std.testing.expectEqual(@as(u64, 300), stats.states);
    try std.testing.expectEqual(@as(usize, 2), stats.pages);

    // Verify the 256-state page cursor explicitly.
    req.cursor = .{};
    var txn = try td.db.readTxn();
    var failure: Failure = .{};
    var buf: [PAGE_BYTES_MAX]u8 = undefined;
    const len = try runIn(LmdbBackend, &txn, &req, &buf, &failure, .{});
    txn.abort();
    var res: protocol.AuditPageResult = undefined;
    try protocol.decodeAuditPageResult(buf[0..len], .time_range, &res);
    try std.testing.expect(res.more);
    try std.testing.expectEqual(@as(u64, 256), res.block_states_read);
    try std.testing.expectEqual(@as(u64, 0), res.filters_probed);
    try std.testing.expectEqual(protocol.AuditCursorPhase.block_meta, res.next_cursor.phase);
    try std.testing.expectEqual(@as(u64, 256), res.next_cursor.after_block);
    try std.testing.expectEqual(@as(u64, 0), res.next_cursor.after_seq);

    // Range at the block maximum matches the earlier-time-spanned record.
    var wall_txn = try td.db.readTxn();
    var wall_req = protocol.AuditQuery{
        .kind = .time_range,
        .start_sec = 5000,
        .end_sec = 5000,
        .limit = 16,
    };
    const wall_len = try runIn(LmdbBackend, &wall_txn, &wall_req, &buf, &failure, .{});
    wall_txn.abort();
    try protocol.decodeAuditPageResult(buf[0..wall_len], .time_range, &res);
    try std.testing.expectEqual(@as(u16, 1), res.item_count);
    try std.testing.expectEqual(firstSeqOfBlock(0), res.items[0].sequence);
}

test "cursor taken in open block stays correct after several blocks close at once" {
    var td: TestDb = undefined;
    try td.init();
    defer td.deinit();

    var batch = try td.db.writeBatch();
    var done = false;
    defer if (!done) batch.abort();
    for (1..6) |seq| {
        try putRecIn(&batch, &.{
            .seq = seq,
            .fields = baseFields("svc:t", 1000),
        });
    }
    try setNextSeqIn(&batch, 6);
    done = true;
    try batch.commit();

    // Page one takes a cursor in the still-open block 0.
    var first_txn = try td.db.readTxn();
    var failure: Failure = .{};
    var buf: [PAGE_BYTES_MAX]u8 = undefined;
    var req = protocol.AuditQuery{ .kind = .by_id, .value = "svc:t", .limit = 2 };
    const first_len = try runIn(LmdbBackend, &first_txn, &req, &buf, &failure, .{});
    first_txn.abort();
    var res: protocol.AuditPageResult = undefined;
    try protocol.decodeAuditPageResult(buf[0..first_len], .by_id, &res);
    try std.testing.expect(res.more);
    try std.testing.expectEqual(@as(u16, 2), res.item_count);
    try std.testing.expectEqual(protocol.AuditCursorPhase.open_records, res.next_cursor.phase);
    try std.testing.expectEqual(@as(u64, 0), res.next_cursor.after_block);
    try std.testing.expectEqual(@as(u64, 0), res.filters_probed);

    // Close block 0 and block 1 together, writing their closed-block meta.
    // Block 0's stored filter is deliberately all-zero: a cursor continuation
    // that wrongly re-probes it would lose the rest of block 0.
    var filter1: [audit_store.BLOOM_BYTES]u8 = undefined;
    audit_store.bloomClear(&filter1);
    audit_store.bloomAdd(&filter1, "svc:t");

    batch = try td.db.writeBatch();
    done = false;
    defer if (!done) batch.abort();
    var seq: u64 = 6;
    while (seq <= 8192) : (seq += 1) {
        try putRecIn(&batch, &.{
            .seq = seq,
            .fields = baseFields("svc:t", 1000),
        });
    }
    var zero_filter: [audit_store.BLOOM_BYTES]u8 = undefined;
    audit_store.bloomClear(&zero_filter);
    try putFilterIn(&batch, 0, &zero_filter);
    try putFilterIn(&batch, 1, &filter1);
    const bs0_spec = [_]RecSpec{.{ .seq = 1, .fields = baseFields("svc:t", 1000) }};
    try putBlockStateIn(&batch, 0, &bs0_spec);
    try putBlockStateIn(&batch, 1, &bs0_spec);
    // Open block 2 records.
    for (8193..8195) |s| {
        try putRecIn(&batch, &.{
            .seq = s,
            .fields = baseFields("svc:t", 1000),
        });
    }
    try setNextSeqIn(&batch, 8195);
    done = true;
    try batch.commit();

    // Collect from the saved cursor with fresh read transactions per page.
    req.cursor = res.next_cursor;
    req.limit = 15;
    var rest: KeyPosList = .{};
    var more = true;
    var total_filters: u64 = 0;
    var pages: usize = 0;
    while (more) {
        var txn = try td.db.readTxn();
        const len = try runIn(LmdbBackend, &txn, &req, &buf, &failure, .{});
        txn.abort();
        try protocol.decodeAuditPageResult(buf[0..len], .by_id, &res);
        for (res.items[0..res.item_count]) |item| try rest.append(.{
            .seq = item.sequence,
            .part = item.part,
        });
        total_filters += res.filters_probed;
        req.cursor = res.next_cursor;
        more = res.more;
        pages += 1;
        try std.testing.expect(pages < 2000);
    }
    try std.testing.expectEqual(@as(usize, 8192), rest.len);
    for (rest.items[0..rest.len], 0..) |item, i| {
        try std.testing.expectEqual(@as(u64, @intCast(i + 3)), item.seq);
        try std.testing.expectEqual(@as(u16, 0), item.part);
    }
    // Only block 1's filter was probed after the cursor resumed; block 0's
    // stored filter was not consulted and open block 2 has no stored filter.
    try std.testing.expectEqual(@as(u64, 1), total_filters);
}

fn putRawAuditValue(db: *LmdbBackend, seq: u64, part: u16, value: []const u8) !void {
    var batch = try db.writeBatch();
    var done = false;
    defer if (!done) batch.abort();
    var key_buf: [audit_store.RECORD_KEY_LEN]u8 = undefined;
    try batch.put(audit_store.NS_AUDIT, recordKeyBuf(&key_buf, seq, part), value);
    done = true;
    try batch.commit();
}

test "corrupt records and missing closed-block meta name sequence or block" {
    // Corrupt and oversized stored values fail decoding instead of looping on byte budget.
    {
        var td: TestDb = undefined;
        try td.init();
        defer td.deinit();
        try putRawAuditValue(&td.db, 7, 0, &[_]u8{ 0xff, 0x00, 0x01 });
        {
            var b = try td.db.writeBatch();
            var ok = false;
            defer if (!ok) b.abort();
            try setNextSeqIn(&b, 10);
            ok = true;
            try b.commit();
        }
        var txn = try td.db.readTxn();
        var failure: Failure = .{};
        var buf: [PAGE_BYTES_MAX]u8 = undefined;
        const err = runIn(LmdbBackend, &txn, &.{ .kind = .all, .limit = 16 }, &buf, &failure, .{});
        txn.abort();
        try std.testing.expectError(error.AuditRecordDecode, err);
        try std.testing.expectEqual(FailureSubject.record, failure.subject);
        try std.testing.expectEqual(@as(u64, 7), failure.sequence);
        try std.testing.expectEqual(@as(u16, 0), failure.part);
    }
    {
        var td: TestDb = undefined;
        try td.init();
        defer td.deinit();
        const big = try std.testing.allocator.alloc(u8, audit_store.RECORD_MAX_BYTES + 500);
        defer std.testing.allocator.free(big);
        @memset(big, 0xff);
        try putRawAuditValue(&td.db, 9, 0, big);
        {
            var b = try td.db.writeBatch();
            var ok = false;
            defer if (!ok) b.abort();
            try setNextSeqIn(&b, 10);
            ok = true;
            try b.commit();
        }
        var txn = try td.db.readTxn();
        var failure: Failure = .{};
        var buf: [PAGE_BYTES_MAX]u8 = undefined;
        const err = runIn(LmdbBackend, &txn, &.{ .kind = .all, .limit = 16 }, &buf, &failure, .{});
        txn.abort();
        try std.testing.expectError(error.AuditRecordDecode, err);
        try std.testing.expectEqual(@as(u64, 9), failure.sequence);
    }

    // Missing filter and block state of closed block 0 are explicit errors and
    // succeed once repaired.
    var td: TestDb = undefined;
    try td.init();
    defer td.deinit();
    const spec = RecSpec{ .seq = 1, .fields = baseFields("svc:t", 100) };
    {
        var batch = try td.db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        try putRecIn(&batch, &spec);
        try setNextSeqIn(&batch, 4097); // block 0 closed, block 1 open and empty
        done = true;
        try batch.commit();
    }
    {
        var txn = try td.db.readTxn();
        var failure: Failure = .{};
        var buf: [PAGE_BYTES_MAX]u8 = undefined;
        const by_id = protocol.AuditQuery{ .kind = .by_id, .value = "svc:t", .limit = 16 };
        const err = runIn(LmdbBackend, &txn, &by_id, &buf, &failure, .{});
        txn.abort();
        try std.testing.expectError(error.AuditFilterMissing, err);
        try std.testing.expectEqual(FailureSubject.block, failure.subject);
        try std.testing.expectEqual(@as(u64, 0), failure.block);
    }
    {
        var batch = try td.db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        const filter = filterForSpecs(&.{spec}, 0);
        try putFilterIn(&batch, 0, &filter);
        done = true;
        try batch.commit();
    }
    {
        var txn = try td.db.readTxn();
        var failure: Failure = .{};
        var buf: [PAGE_BYTES_MAX]u8 = undefined;
        const req = protocol.AuditQuery{ .kind = .time_range, .start_sec = 0, .end_sec = 500, .limit = 16 };
        const err = runIn(LmdbBackend, &txn, &req, &buf, &failure, .{});
        txn.abort();
        try std.testing.expectError(error.AuditBlockStateMissing, err);
        try std.testing.expectEqual(@as(u64, 0), failure.block);
    }
    {
        var batch = try td.db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        try putBlockStateIn(&batch, 0, &.{spec});
        done = true;
        try batch.commit();
    }
    {
        var txn = try td.db.readTxn();
        var failure: Failure = .{};
        var buf: [PAGE_BYTES_MAX]u8 = undefined;
        const req = protocol.AuditQuery{ .kind = .time_range, .start_sec = 0, .end_sec = 500, .limit = 16 };
        const len = try runIn(LmdbBackend, &txn, &req, &buf, &failure, .{});
        txn.abort();
        var res: protocol.AuditPageResult = undefined;
        try protocol.decodeAuditPageResult(buf[0..len], .time_range, &res);
        try std.testing.expectEqual(@as(u16, 1), res.item_count);
    }

    // Snapshot-bound cursor ranges are errors, never assertions.
    {
        var txn = try td.db.readTxn();
        var failure: Failure = .{};
        var buf: [PAGE_BYTES_MAX]u8 = undefined;
        const too_far_block = protocol.AuditQuery{
            .kind = .by_id,
            .value = "svc:t",
            .cursor = .{ .phase = .block_meta, .after_block = 99 },
        };
        const e1 = runIn(LmdbBackend, &txn, &too_far_block, &buf, &failure, .{});
        try std.testing.expectError(error.AuditCursorBlock, e1);

        const open_as_closed = protocol.AuditQuery{
            .kind = .by_id,
            .value = "svc:t",
            .cursor = .{ .phase = .block_records, .after_block = 1, .after_seq = 4097 },
        };
        try std.testing.expectError(
            error.AuditCursorBlock,
            runIn(LmdbBackend, &txn, &open_as_closed, &buf, &failure, .{}),
        );

        const future_seq = protocol.AuditQuery{
            .kind = .by_id,
            .value = "svc:t",
            .cursor = .{ .phase = .open_records, .after_block = 1, .after_seq = 4098 },
        };
        try std.testing.expectError(
            error.AuditCursorSequence,
            runIn(LmdbBackend, &txn, &future_seq, &buf, &failure, .{}),
        );

        const raw_state = (try txn.get(audit_store.NS_AUDIT_META, audit_store.KEY_STATE)).?;
        const state = try audit_store.decodeState(raw_state);
        const next_seq = state.next_seq;
        const at_log_end = protocol.AuditQuery{
            .kind = .all,
            .limit = 16,
            .cursor = .{
                .phase = .scan,
                .after_seq = next_seq,
                .after_block = (next_seq - 1) / BLOCK_SEQS,
            },
        };
        const end_len = try runIn(LmdbBackend, &txn, &at_log_end, &buf, &failure, .{});
        var end_res: protocol.AuditPageResult = undefined;
        try protocol.decodeAuditPageResult(buf[0..end_len], .all, &end_res);
        try std.testing.expect(!end_res.more);
        try std.testing.expectEqual(@as(u16, 0), end_res.item_count);
        try std.testing.expectEqual(protocol.AuditCursorPhase.end, end_res.next_cursor.phase);

        const past_log_end = protocol.AuditQuery{
            .kind = .all,
            .limit = 16,
            .cursor = .{
                .phase = .scan,
                .after_seq = next_seq + 1,
                .after_block = next_seq / BLOCK_SEQS,
            },
        };
        try std.testing.expectError(
            error.AuditCursorSequence,
            runIn(LmdbBackend, &txn, &past_log_end, &buf, &failure, .{}),
        );
        txn.abort();
    }
}

test "status returns stored prune state, records, page bytes and step three fields" {
    var td: TestDb = undefined;
    try td.init();
    defer td.deinit();

    // Removed logical sequences 1..2 and 4; present logical sequences 3, 5
    // (two parts) and 6. Prune floor is 2 and record count is 3.
    var batch = try td.db.writeBatch();
    var done = false;
    defer if (!done) batch.abort();
    const specs = [_]RecSpec{
        .{ .seq = 3, .fields = baseFields("svc:a", 100) },
        .{ .seq = 5, .part = 0, .fields = partDeleteFields("svc:b", &.{}, 0, true) },
        .{ .seq = 5, .part = 1, .fields = partDeleteFields("svc:b", &.{}, 1, false) },
        .{ .seq = 6, .fields = baseFields("svc:c", 300) },
    };
    for (&specs) |*spec| {
        try putRecIn(&batch, spec);
    }
    try setNextSeqIn(&batch, 7);
    const Store = audit_store.AuditStore(LmdbBackend);
    var prune = (try Store.loadPruneIn(&batch)).?;
    prune.ranges[0] = .{ .first_seq = 1, .last_seq = 2 };
    prune.ranges[1] = .{ .first_seq = 4, .last_seq = 4 };
    prune.ranges_len = 2;
    prune.removed_records = 3;
    prune.removed_bytes = 321;
    prune.ranges_evicted = 5;
    prune.cursor_seq = 5;
    prune.cursor_part = 1;
    try Store.putPrune(&batch, &prune);
    done = true;
    try batch.commit();

    var before_txn = try td.db.readTxn();
    const before_stats = try before_txn.namespacePageStats(audit_store.NS_AUDIT);
    before_txn.abort();
    try std.testing.expect(before_stats.leaf_pages > 0);
    try std.testing.expect(before_stats.pageCount() >= before_stats.leaf_pages);

    var txn = try td.db.readTxn();
    var failure: Failure = .{};
    var buf: [PAGE_BYTES_MAX]u8 = undefined;
    var ds: audit_retention.PublishedDiskStats = .{};
    ds.store(1_000_000, 10_000_000, 5_000_000, 4_500_000, 100_000, true);
    const status_opts = Options{ .retention = .{ .days = 30 }, .disk_stats = &ds };
    const req = protocol.AuditQuery{ .kind = .status };
    const len1 = try runIn(LmdbBackend, &txn, &req, &buf, &failure, status_opts);
    txn.abort();
    var res: protocol.AuditPageResult = undefined;
    try protocol.decodeAuditPageResult(buf[0..len1], .status, &res);
    const s = res.status;
    try std.testing.expect(s.has_records);
    try std.testing.expectEqual(@as(u64, 3), s.oldest_seq);
    try std.testing.expectEqual(@as(u64, 100), s.oldest_wall_sec);
    try std.testing.expectEqual(@as(u64, 6), s.newest_seq);
    try std.testing.expectEqual(@as(u64, 300), s.newest_wall_sec);
    try std.testing.expectEqual(@as(u64, 3), s.record_count);
    try std.testing.expectEqual(before_stats.allocatedBytes(), s.audit_bytes);
    try std.testing.expectEqual(@as(u64, 2), s.prune_floor);
    try std.testing.expectEqual(@as(u64, 5), s.ranges_evicted);
    try std.testing.expectEqual(@as(u16, 2), s.ranges_len);
    try std.testing.expectEqual(@as(u64, 4), s.ranges[1].first_seq);
    try std.testing.expectEqual(@as(u64, 7), s.next_seq);
    try std.testing.expectEqual(@as(u64, 321), s.removed_bytes);
    try std.testing.expectEqual(@as(u64, 5), s.prune_cursor_seq);
    try std.testing.expect(std.meta.eql(protocol.AuditRetention{ .days = 30 }, s.retention));
    try std.testing.expectEqual(@as(u64, 1_000_000), s.file_size_bytes.?);
    try std.testing.expectEqual(@as(u64, 10_000_000), s.fs_total_bytes.?);
    try std.testing.expectEqual(@as(u64, 5_000_000), s.fs_free_bytes.?);
    try std.testing.expectEqual(@as(u64, 4_500_000), s.fs_available_bytes.?);
    try std.testing.expectEqual(@as(u64, 50), s.fs_free_percent.?);
    try std.testing.expectEqual(@as(u64, 45), s.fs_available_percent.?);
    try std.testing.expectEqual(@as(u64, 100_000), s.warning_threshold_bytes.?);
    try std.testing.expectEqual(protocol.AuditWarningState.warning, s.warning_state);

    // Normal state when published below flag clears, and default no-stats
    // options keep filesystem fields explicitly not available.
    ds.store(1_000_000, 10_000_000, 5_000_000, 4_500_000, 100_000, false);
    var ds_txn = try td.db.readTxn();
    const ds_len = try runIn(LmdbBackend, &ds_txn, &req, &buf, &failure, status_opts);
    ds_txn.abort();
    try protocol.decodeAuditPageResult(buf[0..ds_len], .status, &res);
    try std.testing.expectEqual(protocol.AuditWarningState.ok, res.status.warning_state);

    var plain_txn = try td.db.readTxn();
    const plain_len = try runIn(LmdbBackend, &plain_txn, &req, &buf, &failure, .{});
    plain_txn.abort();
    try protocol.decodeAuditPageResult(buf[0..plain_len], .status, &res);
    try std.testing.expect(std.meta.eql(protocol.AuditRetention{ .days = 365 }, res.status.retention));
    try std.testing.expect(res.status.file_size_bytes == null);
    try std.testing.expectEqual(protocol.AuditWarningState.not_available, res.status.warning_state);

    // Adding stored records grows the namespace's allocated pages and the
    // next status reports the new page total from its own transaction.
    {
        var grow_batch = try td.db.writeBatch();
        var grow_done = false;
        defer if (!grow_done) grow_batch.abort();
        var i: u64 = 0;
        while (i < 200) : (i += 1) {
            const item = RecSpec{ .seq = 7 + i, .fields = baseFields("svc:grow", 400) };
            try putRecIn(&grow_batch, &item);
        }
        try setNextSeqIn(&grow_batch, 207);
        grow_done = true;
        try grow_batch.commit();
    }
    var after_txn = try td.db.readTxn();
    const after_stats = try after_txn.namespacePageStats(audit_store.NS_AUDIT);
    after_txn.abort();
    try std.testing.expect(after_stats.pageCount() > before_stats.pageCount());
    var txn2 = try td.db.readTxn();
    const len2 = try runIn(LmdbBackend, &txn2, &req, &buf, &failure, status_opts);
    txn2.abort();
    try protocol.decodeAuditPageResult(buf[0..len2], .status, &res);
    try std.testing.expectEqual(after_stats.allocatedBytes(), res.status.audit_bytes);
}

// Helpers and tests for retention cleanup interaction with the read path.

fn buildBlockSeriesDb(
    td: *TestDb,
    closed_blocks: u64,
    per_block: usize,
) !void {
    std.debug.assert(per_block >= 2 and per_block <= 16);
    for (0..closed_blocks + 1) |bi| {
        const b: u64 = @intCast(bi);
        var id_bufs: [16][24]u8 = undefined;
        var specs: [16]RecSpec = undefined;
        for (0..per_block) |j| {
            var id: []const u8 = "svc:shared";
            if (j != 0) {
                id = try std.fmt.bufPrint(&id_bufs[j], "svc:ob-{d}-{d}", .{ b, j });
            }
            var fields = baseFields(id, 1000 + b * 1000 + @as(u64, @intCast(j)));
            fields.client = if (j % 2 == 0) "client-a" else "client-b";
            specs[j] = .{
                .seq = b * audit_store.BLOOM_BLOCK_RECORDS + 1 + @as(u64, @intCast(j)),
                .fields = fields,
            };
        }
        var batch = try td.db.writeBatch();
        var done = false;
        defer if (!done) batch.abort();
        try putRecs(&batch, specs[0..per_block]);
        if (b < closed_blocks) {
            const filter = filterForSpecs(specs[0..per_block], b);
            try putFilterIn(&batch, b, &filter);
            try putBlockStateIn(&batch, b, specs[0..per_block]);
        }
        const last_seq = b * audit_store.BLOOM_BLOCK_RECORDS + @as(u64, @intCast(per_block));
        try setNextSeqIn(&batch, last_seq + 1);
        done = true;
        try batch.commit();
    }
}

/// Applies whole-sequence retention removal with real filter/state deletion
/// and `0x00prune` range merge and totals, matching writer cleanup output.
fn cleanupRemoveSeqs(td: *TestDb, seqs: []const u64) !void {
    if (seqs.len == 0) return;
    const alloc = std.testing.allocator;
    var touched: std.ArrayList(u64) = .empty;
    defer touched.deinit(alloc);

    var batch = try td.db.writeBatch();
    var done = false;
    defer if (!done) batch.abort();
    const Store = audit_store.AuditStore(LmdbBackend);
    var prune = (try Store.loadPruneIn(&batch)).?;
    var removed_records: u64 = 0;
    var removed_bytes: u64 = 0;

    for (seqs) |seq| {
        var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
        const key = audit_store.recordKey(&kb, seq, 0);
        const existing = try batch.get(audit_store.NS_AUDIT, key);
        if (existing) |val| {
            removed_records += 1;
            removed_bytes += @as(u64, @intCast(key.len)) + @as(u64, @intCast(val.len));
            audit_retention.addRemovedRange(&prune, seq, seq);
        }
        var part: u16 = 0;
        while (part < 8) : (part += 1) {
            var pkb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            try batch.delete(
                audit_store.NS_AUDIT,
                audit_store.recordKey(&pkb, seq, part),
            );
        }
        const b = blockIndexOfSeq(seq);
        var seen = false;
        for (touched.items) |tb| {
            if (tb == b) {
                seen = true;
                break;
            }
        }
        if (!seen) try touched.append(alloc, b);
    }

    const next_seq = blk: {
        const st = (try Store.loadStateIn(&batch)).?;
        break :blk st.next_seq;
    };
    for (touched.items) |b| {
        var has = false;
        {
            var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
            const sk = audit_store.recordKey(
                &kb,
                audit_store.blockFirstSeq(b),
                0,
            );
            var it = try batch.iteratorFrom(audit_store.NS_AUDIT, &RECORD_PREFIX, sk);
            defer it.deinit();
            if (try it.next()) |entry| {
                if (audit_store.keySeq(entry.key)) |s| {
                    has = s < next_seq and blockIndexOfSeq(s) == b;
                }
            }
        }
        if (!has) {
            var fkb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            try batch.delete(
                audit_store.NS_AUDIT_META,
                audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, b),
            );
            try batch.delete(
                audit_store.NS_AUDIT_META,
                audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, b),
            );
        } else if (b * audit_store.BLOOM_BLOCK_RECORDS + audit_store.BLOOM_BLOCK_RECORDS < next_seq) {
            var skb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
            const skey = audit_store.blockKey(&skb, audit_store.BLOCK_STATE_PREFIX, b);
            if (try batch.get(audit_store.NS_AUDIT_META, skey)) |raw_s| {
                var bs = try audit_store.decodeBlockState(raw_s);
                bs.dirty = true;
                var bs_buf: [audit_store.MAX_BLOCK_STATE_BYTES]u8 = undefined;
                try batch.put(
                    audit_store.NS_AUDIT_META,
                    skey,
                    try audit_store.encodeBlockState(&bs_buf, &bs),
                );
            }
        }
    }

    prune.removed_records += removed_records;
    prune.removed_bytes += removed_bytes;
    try Store.putPrune(&batch, &prune);
    done = true;
    try batch.commit();
}

fn seqsOfBlock(b: u64, count: usize) [16]u64 {
    var out: [16]u64 = undefined;
    for (0..count) |i| {
        out[i] = b * audit_store.BLOOM_BLOCK_RECORDS + 1 + @as(u64, @intCast(i));
    }
    return out;
}

fn blockListSeqs(alloc: std.mem.Allocator, blocks: []const u64, count: usize) ![]u64 {
    var list: std.ArrayList(u64) = .empty;
    errdefer list.deinit(alloc);
    for (blocks) |b| {
        for (0..count) |j| {
            try list.append(alloc, b * audit_store.BLOOM_BLOCK_RECORDS + 1 + @as(u64, @intCast(j)));
        }
    }
    return list.toOwnedSlice(alloc);
}

test "removed blocks skipped across scenarios and ranges_evicted; damage beside each still errors" {
    const alloc = std.testing.allocator;

    // Scenario A: first two closed blocks removed (blocks 0, 1 gone; 2, 3, 4 and open 5 remain).
    // Scenario B: hole in middle (block 2 gone). Scenario C: all closed blocks 0..4 gone.
    // Scenario D: more than 64 holes and ranges_evicted > 0.
    {
        var td: TestDb = undefined;
        try td.init();
        defer td.deinit();
        try buildBlockSeriesDb(&td, 5, 8);
        const rm = [_]u64{ 0, 1 };
        const rm_seqs = try blockListSeqs(alloc, &rm, 8);
        defer alloc.free(rm_seqs);
        try cleanupRemoveSeqs(&td, rm_seqs);

        var list: KeyPosList = .{};
        _ = try collectPages(&td.db, .{ .kind = .by_id, .value = "svc:shared", .limit = 2 }, &list, 200);
        try std.testing.expectEqual(@as(usize, 4), list.len); // blocks 2, 3, 4 and open 5
        var list_tr: KeyPosList = .{};
        _ = try collectPages(&td.db, .{
            .kind = .time_range,
            .start_sec = 0,
            .end_sec = 4_000_000_000,
            .limit = 7,
        }, &list_tr, 200);
        try std.testing.expectEqual(@as(usize, 32), list_tr.len);
        var list_all: KeyPosList = .{};
        _ = try collectPages(&td.db, .{ .kind = .all, .limit = 5 }, &list_all, 200);
        try std.testing.expectEqual(@as(usize, 32), list_all.len);

        // Real damage beside removed blocks: kept block 3 missing filter.
        var fb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        try td.db.delete(
            audit_store.NS_AUDIT_META,
            audit_store.blockKey(&fb, audit_store.FILTER_PREFIX, 3),
        );
        {
            var txn = try td.db.readTxn();
            defer txn.abort();
            var failure: Failure = .{};
            var buf: [PAGE_BYTES_MAX]u8 = undefined;
            const q = protocol.AuditQuery{ .kind = .by_id, .value = "svc:shared", .limit = 16 };
            try std.testing.expectError(
                error.AuditFilterMissing,
                runIn(LmdbBackend, &txn, &q, &buf, &failure, .{}),
            );
            try std.testing.expectEqual(@as(u64, 3), failure.block);
        }
        // Real damage beside removed blocks: kept block 4 missing block state.
        var sb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        try td.db.delete(
            audit_store.NS_AUDIT_META,
            audit_store.blockKey(&sb, audit_store.BLOCK_STATE_PREFIX, 4),
        );
        {
            var txn = try td.db.readTxn();
            defer txn.abort();
            var failure: Failure = .{};
            var buf: [PAGE_BYTES_MAX]u8 = undefined;
            const q = protocol.AuditQuery{
                .kind = .time_range,
                .start_sec = 5000, // block 4 min wall time; blocks 2 and 3 out of range
                .end_sec = 5007,
                .limit = 16,
            };
            try std.testing.expectError(
                error.AuditBlockStateMissing,
                runIn(LmdbBackend, &txn, &q, &buf, &failure, .{}),
            );
            try std.testing.expectEqual(@as(u64, 4), failure.block);
        }
    }

    // Hole in middle and all closed blocks removed plus all records removed.
    {
        var td: TestDb = undefined;
        try td.init();
        defer td.deinit();
        try buildBlockSeriesDb(&td, 5, 8);
        const hole: [16]u64 = seqsOfBlock(2, 8);
        try cleanupRemoveSeqs(&td, hole[0..8]);
        var list: KeyPosList = .{};
        _ = try collectPages(&td.db, .{ .kind = .by_id, .value = "svc:shared", .limit = 2 }, &list, 200);
        try std.testing.expectEqual(@as(usize, 5), list.len);

        // Remove every closed block 0..4 as well, then every record including open block.
        const closed_blocks = [_]u64{ 0, 1, 2, 3, 4 };
        const all_closed = try blockListSeqs(alloc, &closed_blocks, 8);
        defer alloc.free(all_closed);
        try cleanupRemoveSeqs(&td, all_closed);
        var list2: KeyPosList = .{};
        _ = try collectPages(&td.db, .{ .kind = .by_id, .value = "svc:shared", .limit = 2 }, &list2, 200);
        try std.testing.expectEqual(@as(usize, 1), list2.len); // only open block 5 remains

        const last8: [16]u64 = seqsOfBlock(5, 8);
        // Open block 5 starts at 5*4096 + 1; seqsOfBlock(5, 8) matches those exact sequences.
        try cleanupRemoveSeqs(&td, last8[0..8]);
        var empty_list: KeyPosList = .{};
        _ = try collectPages(&td.db, .{ .kind = .by_id, .value = "svc:shared", .limit = 2 }, &empty_list, 200);
        try std.testing.expectEqual(@as(usize, 0), empty_list.len);
        var empty_all: KeyPosList = .{};
        _ = try collectPages(&td.db, .{ .kind = .all, .limit = 16 }, &empty_all, 200);
        try std.testing.expectEqual(@as(usize, 0), empty_all.len);
    }

    // More than 64 removed ranges with ranges_evicted > 0, plus damage beside it.
    {
        var td: TestDb = undefined;
        try td.init();
        defer td.deinit();
        try buildBlockSeriesDb(&td, 145, 2);
        // Remove 72 non-adjacent blocks (even blocks 0, 2, ..., 142) -> 72 ranges > 64 -> evicted > 0.
        var rm_blocks: std.ArrayList(u64) = .empty;
        defer rm_blocks.deinit(alloc);
        for (0..72) |i| try rm_blocks.append(alloc, @intCast(i * 2));
        const seqs = try blockListSeqs(alloc, rm_blocks.items, 2);
        defer alloc.free(seqs);
        try cleanupRemoveSeqs(&td, seqs);

        var txn0 = try td.db.readTxn();
        const st_prune = (try audit_store.AuditStore(LmdbBackend).loadPruneIn(&txn0)).?;
        txn0.abort();
        try std.testing.expect(st_prune.ranges_evicted > 0);
        try std.testing.expectEqual(@as(u8, 64), st_prune.ranges_len);

        // Kept blocks: odd blocks 1..143 (72), unremoved even block 144 and open block 145 = 74.
        var byid: KeyPosList = .{};
        _ = try collectPages(&td.db, .{ .kind = .by_id, .value = "svc:shared", .limit = 3 }, &byid, 5000);
        try std.testing.expectEqual(@as(usize, 74), byid.len);
        var tr: KeyPosList = .{};
        _ = try collectPages(&td.db, .{
            .kind = .time_range,
            .start_sec = 0,
            .end_sec = 4_000_000_000,
            .limit = 7,
        }, &tr, 5000);
        try std.testing.expectEqual(@as(usize, 74 * 2), tr.len);

        // Damage beside >64 evicted holes: kept odd block 5 has records but missing filter.
        var fkb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
        try td.db.delete(
            audit_store.NS_AUDIT_META,
            audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, 5),
        );
        var txn = try td.db.readTxn();
        defer txn.abort();
        var failure: Failure = .{};
        var buf: [PAGE_BYTES_MAX]u8 = undefined;
        const q = protocol.AuditQuery{ .kind = .by_id, .value = "svc:shared", .limit = 16 };
        try std.testing.expectError(
            error.AuditFilterMissing,
            runIn(LmdbBackend, &txn, &q, &buf, &failure, .{}),
        );
        try std.testing.expectEqual(@as(u64, 5), failure.block);
    }
}

test "first present block above 1,000,000 is reached in one request for by_id and time_range" {
    const first_b: u64 = 1_000_005;
    const open_b: u64 = 1_000_010;
    var td: TestDb = undefined;
    try td.init();
    defer td.deinit();

    var specs_b: [8]RecSpec = undefined;
    for (0..8) |j| {
        specs_b[j] = .{
            .seq = audit_store.blockFirstSeq(first_b) + @as(u64, @intCast(j)),
            .fields = baseFields("svc:shared", 1_000 + @as(u64, @intCast(j))),
        };
    }
    var batch = try td.db.writeBatch();
    var done = false;
    defer if (!done) batch.abort();
    try putRecs(&batch, &specs_b);
    const filter = filterForSpecs(&specs_b, first_b);
    try putFilterIn(&batch, first_b, &filter);
    try putBlockStateIn(&batch, first_b, &specs_b);
    try setNextSeqIn(&batch, audit_store.blockFirstSeq(open_b)); // open block empty
    done = true;
    try batch.commit();

    for (0..2) |listed| {
        {
            var b = try td.db.writeBatch();
            const Store = audit_store.AuditStore(LmdbBackend);
            var prune = (try Store.loadPruneIn(&b)).?;
            prune.ranges_len = 0;
            prune.ranges_evicted = 42;
            if (listed == 1) {
                prune.ranges[0] = .{ .first_seq = 1, .last_seq = audit_store.blockLastSeq(first_b - 1) };
                prune.ranges_len = 1;
            }
            try Store.putPrune(&b, &prune);
            try b.commit();
        }

        // One single page request skips all 1,000,005 removed blocks before first_b.
        {
            var txn = try td.db.readTxn();
            defer txn.abort();
            var failure: Failure = .{};
            var buf: [PAGE_BYTES_MAX]u8 = undefined;
            const q = protocol.AuditQuery{ .kind = .by_id, .value = "svc:shared", .limit = 16 };
            const len = try runIn(LmdbBackend, &txn, &q, &buf, &failure, .{});
            var res: protocol.AuditPageResult = undefined;
            try protocol.decodeAuditPageResult(buf[0..len], .by_id, &res);
            try std.testing.expect(!res.more);
            try std.testing.expectEqual(@as(u16, 8), res.item_count);
            try std.testing.expectEqual(@as(u64, 1), res.filters_probed);
            for (res.items[0..res.item_count]) |item| {
                try std.testing.expect(item.sequence >= audit_store.blockFirstSeq(first_b));
                try std.testing.expect(item.sequence <= audit_store.blockLastSeq(first_b));
            }
        }

        // Time range likewise completes in one page and one request.
        {
            var txn = try td.db.readTxn();
            defer txn.abort();
            var failure: Failure = .{};
            var buf: [PAGE_BYTES_MAX]u8 = undefined;
            const q = protocol.AuditQuery{
                .kind = .time_range,
                .start_sec = 0,
                .end_sec = 5_000,
                .limit = 16,
            };
            const len = try runIn(LmdbBackend, &txn, &q, &buf, &failure, .{});
            var res: protocol.AuditPageResult = undefined;
            try protocol.decodeAuditPageResult(buf[0..len], .time_range, &res);
            try std.testing.expect(!res.more);
            try std.testing.expectEqual(@as(u16, 8), res.item_count);
        }
    }

    // Damage beside removed blocks: removing filter of block first_b (which has
    // records) still fails AuditFilterMissing after the jump.
    var fkb: [audit_store.BLOCK_KEY_LEN]u8 = undefined;
    try td.db.delete(
        audit_store.NS_AUDIT_META,
        audit_store.blockKey(&fkb, audit_store.FILTER_PREFIX, first_b),
    );
    {
        var txn = try td.db.readTxn();
        defer txn.abort();
        var failure: Failure = .{};
        var buf: [PAGE_BYTES_MAX]u8 = undefined;
        const q = protocol.AuditQuery{ .kind = .by_id, .value = "svc:shared", .limit = 16 };
        try std.testing.expectError(
            error.AuditFilterMissing,
            runIn(LmdbBackend, &txn, &q, &buf, &failure, .{}),
        );
        try std.testing.expectEqual(first_b, failure.block);
    }
}

test "many separate removed holes still respect BLOCK_SKIPS_MAX page budget" {
    var td: TestDb = undefined;
    try td.init();
    defer td.deinit();
    try buildBlockSeriesDb(&td, 620, 2);
    const alloc = std.testing.allocator;
    var rm_blocks: [280]u64 = undefined;
    for (0..280) |i| rm_blocks[i] = @as(u64, @intCast(i)) * 2;
    const seqs = try blockListSeqs(alloc, &rm_blocks, 2);
    defer alloc.free(seqs);
    try cleanupRemoveSeqs(&td, seqs);

    // First page stops on the separate-hole budget with more=true and advancing cursor.
    {
        var txn = try td.db.readTxn();
        defer txn.abort();
        var failure: Failure = .{};
        var buf: [PAGE_BYTES_MAX]u8 = undefined;
        const q = protocol.AuditQuery{ .kind = .by_id, .value = "svc:shared", .limit = 16 };
        const len = try runIn(LmdbBackend, &txn, &q, &buf, &failure, .{});
        var res: protocol.AuditPageResult = undefined;
        try protocol.decodeAuditPageResult(buf[0..len], .by_id, &res);
        try std.testing.expect(res.more);
        try std.testing.expect(res.next_cursor.after_block > 0);
        try std.testing.expect(res.next_cursor.after_block < 1_200);
    }

    // Kept closed blocks: 620 - 280 = 340, plus open block 620 = 341.
    var list: KeyPosList = .{};
    _ = try collectPages(&td.db, .{ .kind = .by_id, .value = "svc:shared", .limit = 4 }, &list, 10_000);
    try std.testing.expectEqual(@as(usize, 341), list.len);
}

fn listContainsPos(list: *const KeyPosList, pos: KeyPos) bool {
    for (list.items[0..list.len]) |p| {
        if (p.seq == pos.seq and p.part == pos.part) return true;
    }
    return false;
}

test "cleanup between pages for every query kind never fails repeats or skips surviving records" {
    const templates = [_]protocol.AuditQuery{
        .{ .kind = .all, .limit = 5 },
        .{ .kind = .all, .start_sec = 0, .end_sec = 4_000_000_000, .limit = 5 },
        .{ .kind = .by_id, .value = "svc:shared", .limit = 1 },
        .{ .kind = .by_id, .value = "svc:shared", .limit = 16 },
        .{ .kind = .by_client, .value = "client-a", .limit = 5 },
        .{ .kind = .time_range, .start_sec = 0, .end_sec = 4_000_000_000, .limit = 4 },
    };

    for (templates) |tmpl| {
        var td: TestDb = undefined;
        try td.init();
        defer td.deinit();
        try buildBlockSeriesDb(&td, 4, 8);

        var before: KeyPosList = .{};
        _ = try collectPages(&td.db, tmpl, &before, 500);
        try std.testing.expect(before.len >= 5);
        const protected_seq = before.items[before.len - 1].seq;

        var emitted: KeyPosList = .{};
        var cursor = protocol.AuditCursor{};
        var more = true;
        var page_idx: usize = 0;
        while (more) {
            page_idx += 1;
            var txn = try td.db.readTxn();
            var failure: Failure = .{};
            var buf: [PAGE_BYTES_MAX]u8 = undefined;
            var req = tmpl;
            req.cursor = cursor;
            const len = try runIn(LmdbBackend, &txn, &req, &buf, &failure, .{});
            txn.abort();
            var res: protocol.AuditPageResult = undefined;
            try protocol.decodeAuditPageResult(buf[0..len], req.kind, &res);
            for (res.items[0..res.item_count]) |item| {
                const pos = KeyPos{ .seq = item.sequence, .part = item.part };
                // Never emits anything outside the pre-cleanup present set.
                var in_before = false;
                for (before.items[0..before.len]) |bp| {
                    if (bp.seq == pos.seq and bp.part == pos.part) {
                        in_before = true;
                        break;
                    }
                }
                try std.testing.expect(in_before);
                try emitted.append(pos); // asserts strictly increasing (no repeats)
            }
            more = res.more;
            if (!more) break;
            cursor = res.next_cursor;

            // Cleanup between pages: target sequences in and around the cursor
            // plus scattered sequences, capped so many records survive.
            var to_rm: [12]u64 = undefined;
            var rm_n: usize = 0;
            const ref_seq = if (cursor.after_seq > 0)
                cursor.after_seq
            else
                cursor.after_block * audit_store.BLOOM_BLOCK_RECORDS + 1;
            if (rm_n < to_rm.len) {
                to_rm[rm_n] = ref_seq;
                rm_n += 1;
            }
            // Sequences in the cursor's next block (removed before visited).
            const cb = if (cursor.after_block != 0 or cursor.phase != .scan)
                cursor.after_block
            else
                blockIndexOfSeq(ref_seq);
            for (1..5) |j| {
                if (rm_n >= to_rm.len) break;
                const s = cb * audit_store.BLOOM_BLOCK_RECORDS + j;
                var dup = false;
                for (to_rm[0..rm_n]) |existing| {
                    if (existing == s) dup = true;
                }
                if (!dup) {
                    to_rm[rm_n] = s;
                    rm_n += 1;
                }
            }
            // Scattered sequences behind cursor as well.
            for (before.items) |bp| {
                if (rm_n >= 8) break;
                if (bp.seq < ref_seq and bp.seq % 5 == page_idx % 5) {
                    to_rm[rm_n] = bp.seq;
                    rm_n += 1;
                }
            }
            var clean_rm: [12]u64 = undefined;
            var clean_n: usize = 0;
            for (to_rm[0..rm_n]) |s| {
                if (s == 0 or s >= 5 * audit_store.BLOOM_BLOCK_RECORDS) continue;
                if (s == protected_seq) continue;
                clean_rm[clean_n] = s;
                clean_n += 1;
            }
            try cleanupRemoveSeqs(&td, clean_rm[0..clean_n]);
            try std.testing.expect(page_idx < 5000);
        }

        // Every record still present at end was emitted; nothing fabricated.
        var present_survivors: usize = 0;
        {
            var txn = try td.db.readTxn();
            defer txn.abort();
            for (before.items[0..before.len]) |bp| {
                var kb: [audit_store.RECORD_KEY_LEN]u8 = undefined;
                const k = audit_store.recordKey(&kb, bp.seq, bp.part);
                if (try txn.get(audit_store.NS_AUDIT, k)) |_| {
                    present_survivors += 1;
                    try std.testing.expect(listContainsPos(&emitted, bp));
                }
            }
        }
        try std.testing.expect(present_survivors >= 1);
        try std.testing.expect(emitted.len >= present_survivors);
        try std.testing.expect(listContainsPos(&emitted, before.items[before.len - 1]));
    }
}

test "cursor pointing at removed record continues at next present record" {
    var td: TestDb = undefined;
    try td.init();
    defer td.deinit();
    try buildBlockSeriesDb(&td, 3, 8);

    // Remove sequence 2 and sequence 4097 (first of block 1) and next whole block 1.
    const rm1 = [_]u64{2};
    try cleanupRemoveSeqs(&td, &rm1);
    const b1_seqs = try blockListSeqs(std.testing.allocator, &[_]u64{1}, 8);
    defer std.testing.allocator.free(b1_seqs);
    try cleanupRemoveSeqs(&td, b1_seqs);

    // Scan cursor pointing right at removed seq 2 continues at seq 3.
    {
        var txn = try td.db.readTxn();
        defer txn.abort();
        var failure: Failure = .{};
        var buf: [PAGE_BYTES_MAX]u8 = undefined;
        const q = protocol.AuditQuery{
            .kind = .all,
            .limit = 4,
            .cursor = .{ .phase = .scan, .after_seq = 2, .after_block = 0, .after_part = 0 },
        };
        const len = try runIn(LmdbBackend, &txn, &q, &buf, &failure, .{});
        var res: protocol.AuditPageResult = undefined;
        try protocol.decodeAuditPageResult(buf[0..len], .all, &res);
        try std.testing.expect(res.item_count > 0);
        try std.testing.expectEqual(@as(u64, 3), res.items[0].sequence);
    }
}

test "one read snapshot stays consistent when cleanup removes inside block" {
    var td: TestDb = undefined;
    try td.init();
    defer td.deinit();
    try buildBlockSeriesDb(&td, 2, 16);

    var before: KeyPosList = .{};
    const export_tmpl = protocol.AuditQuery{ .kind = .all, .limit = 10 };
    _ = try collectPages(&td.db, export_tmpl, &before, 200);
    try std.testing.expectEqual(@as(usize, 48), before.len);

    // Pin snapshot before cleanup commits on another write transaction.
    var snap_txn = try td.db.readTxn();
    var snap_open = true;
    defer if (snap_open) snap_txn.abort();

    var buf: [PAGE_BYTES_MAX]u8 = undefined;
    var failure: Failure = .{};
    var page1 = export_tmpl;
    const len1 = try runIn(LmdbBackend, &snap_txn, &page1, &buf, &failure, .{});
    var res1: protocol.AuditPageResult = undefined;
    try protocol.decodeAuditPageResult(buf[0..len1], .all, &res1);
    try std.testing.expectEqual(@as(u16, 10), res1.item_count);
    try std.testing.expect(res1.more);

    // Cleanup commits inside blocks while snapshot stays open: block 0 loses seqs 3..16
    // (partial dirty block) and block 1 loses all its records (filter+state deleted).
    const alloc = std.testing.allocator;
    var rm_all: std.ArrayList(u64) = .empty;
    defer rm_all.deinit(alloc);
    for (3..17) |s| try rm_all.append(alloc, @intCast(s));
    for (0..16) |j| try rm_all.append(alloc, audit_store.blockFirstSeq(1) + @as(u64, @intCast(j)));
    try cleanupRemoveSeqs(&td, rm_all.items);

    // Remaining pages on the SAME snapshot still see the exact pre-cleanup sequence.
    var from_snap: KeyPosList = .{};
    for (res1.items[0..res1.item_count]) |item| {
        try from_snap.append(.{ .seq = item.sequence, .part = item.part });
    }
    var cursor = res1.next_cursor;
    var more = res1.more;
    while (more) {
        var req = export_tmpl;
        req.cursor = cursor;
        const len = try runIn(LmdbBackend, &snap_txn, &req, &buf, &failure, .{});
        var res: protocol.AuditPageResult = undefined;
        try protocol.decodeAuditPageResult(buf[0..len], .all, &res);
        for (res.items[0..res.item_count]) |item| {
            try from_snap.append(.{ .seq = item.sequence, .part = item.part });
        }
        cursor = res.next_cursor;
        more = res.more;
    }
    try std.testing.expectEqual(before.len, from_snap.len);
    for (before.items[0..before.len], 0..) |want, i| {
        try std.testing.expectEqual(want.seq, from_snap.items[i].seq);
        try std.testing.expectEqual(want.part, from_snap.items[i].part);
    }
    snap_txn.abort();
    snap_open = false;

    // Fresh snapshot sees post-cleanup present records (seqs 1, 2 and open block 16).
    var after: KeyPosList = .{};
    _ = try collectPages(&td.db, export_tmpl, &after, 200);
    try std.testing.expectEqual(@as(usize, 18), after.len);
    try std.testing.expectEqual(@as(u64, 1), after.items[0].seq);
    try std.testing.expectEqual(@as(u64, 2), after.items[1].seq);
}

test "status reports running job live atomics and last finished receipt without target id" {
    var td: TestDb = undefined;
    try td.init();
    defer td.deinit();

    var job = audit_store.ExpungeJob{};
    try std.testing.expect(job.setTarget("u:secret-target-person"));
    try std.testing.expect(job.setClient("ops"));
    job.peer_uid = 77;
    job.receipt_id = [_]u8{0x33} ** 16;
    job.pos_seq = 42;
    job.filters_probed = 12;
    job.examined = 500;
    job.records_changed = 20;
    job.fields_redacted = 25;
    job.steps = 7;
    job.write_txns = 5;
    job.failures = 1;
    job.blocked = true;
    job.blocked_seq = 42;
    job.last_error = .decode;

    const last = audit_store.ExpungeLast{
        .receipt_id = [_]u8{0x77} ** 16,
        .records_changed = 300,
        .fields_redacted = 350,
        .wall_sec = 1000,
        .wall_nsec = 50,
        .summary_seq = 40,
        .filters_probed = 90,
        .examined = 2000,
        .steps = 30,
        .write_txns = 20,
    };
    {
        var b = try td.db.writeBatch();
        var done = false;
        defer if (!done) b.abort();
        try audit_store.AuditStore(LmdbBackend).putExpungeJob(&b, &job);
        try audit_store.AuditStore(LmdbBackend).putExpungeLast(&b, &last);
        done = true;
        try b.commit();
    }

    var failure: Failure = .{};
    var buf: [PAGE_BYTES_MAX]u8 = undefined;
    const req = protocol.AuditQuery{ .kind = .status };
    {
        var txn = try td.db.readTxn();
        defer txn.abort();
        const len = try runIn(LmdbBackend, &txn, &req, &buf, &failure, .{});
        try std.testing.expect(std.mem.indexOf(u8, buf[0..len], "u:secret-target-person") == null);
        var page: protocol.AuditPageResult = undefined;
        try protocol.decodeAuditPageResult(buf[0..len], .status, &page);
        try std.testing.expect(page.status.expunge_running and page.status.expunge_blocked);
        try std.testing.expectEqual(@as(u64, 42), page.status.expunge_blocked_seq);
        try std.testing.expectEqual(@as(u64, 12), page.status.expunge_filters_probed);
        try std.testing.expectEqual(@as(u64, 1), page.status.expunge_failures);
        try std.testing.expectEqual(last.receipt_id, page.status.expunge_last_receipt_id.?);
        try std.testing.expectEqual(last.fields_redacted, page.status.expunge_last_fields_redacted);
    }

    var live = audit_store.PublishedExpunge{};
    var live_job = job;
    live_job.blocked = false;
    live_job.blocked_seq = 0;
    live_job.pos_seq = 100;
    live_job.filters_probed = 99;
    live.storeJob(&live_job);
    {
        var txn = try td.db.readTxn();
        defer txn.abort();
        const len2 = try runIn(LmdbBackend, &txn, &req, &buf, &failure, .{ .expunge_stats = &live });
        var page: protocol.AuditPageResult = undefined;
        try protocol.decodeAuditPageResult(buf[0..len2], .status, &page);
        try std.testing.expect(page.status.expunge_running);
        try std.testing.expect(!page.status.expunge_blocked);
        try std.testing.expectEqual(@as(u64, 100), page.status.expunge_cursor_seq);
        try std.testing.expectEqual(@as(u64, 99), page.status.expunge_filters_probed);
    }

    {
        var b = try td.db.writeBatch();
        var done = false;
        defer if (!done) b.abort();
        try b.delete(audit_store.NS_AUDIT_META, audit_store.KEY_EXPUNGE);
        done = true;
        try b.commit();
    }
    {
        var txn = try td.db.readTxn();
        defer txn.abort();
        const len3 = try runIn(LmdbBackend, &txn, &req, &buf, &failure, .{});
        var page: protocol.AuditPageResult = undefined;
        try protocol.decodeAuditPageResult(buf[0..len3], .status, &page);
        try std.testing.expect(!page.status.expunge_running);
        try std.testing.expectEqual(last.receipt_id, page.status.expunge_last_receipt_id.?);
    }
}
