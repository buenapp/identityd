//! # Crypto worker pool
//!
//! Runs CPU-bound password work (Argon2id, PBKDF2 for SCRAM) off the event
//! loops. Each event loop registers its port once (`registerLoop`) and gets
//! a loop index; it calls `submit(loop, &job)`. A pool thread computes the
//! job, pushes the completion onto that loop's own completion ring and calls
//! the loop's `ep.wake()` (born, thread-safe, coalescing). On an
//! `Event{ .wake = true }` the loop calls `popCompletion(loop, &out)` until
//! it returns false. Secrets inside a job, result and completion ring slot
//! are zeroed as soon as the pool thread or the loop is done with them.
//!
//! ## Threads and ownership
//!
//! - Event loops: `submit` and `popCompletion` for their own index.
//! - Pool threads: take jobs from the shared queue, push completions.
//! - The owner (one thread): `registerLoop` before `start`, `start`, `stop`,
//!   `deinit`.
//! - Shared: the job queue (`mutex` + `cond`), each loop's ring (its own
//!   mutex, so loops never contend with each other), and `outstanding`.
//!   `submit` during or after `stop` is refused with `error.NotStarted`.
//!
//! ## Capacity
//!
//! `start` allocates the job queue and `registerLoop` one completion ring,
//! each `MAX_JOBS` slots; `submit` and `popCompletion` never allocate. A job
//! counts against `MAX_JOBS` from `submit` until its completion is popped,
//! across all loops, so the queue and every ring always have space and a
//! full pool answers `error.QueueFull`.

const std = @import("std");
const crypto = @import("crypto");
const born = @import("born");

const assert = std.debug.assert;

pub const MAX_JOBS: usize = 256;
pub const MAX_THREADS: usize = 64;
pub const MAX_PASSWORD_LEN: usize = 1024;
/// Event loops a pool can serve.
pub const LOOPS_MAX: usize = 256;

/// Fixed-size secret buffer so jobs cross threads without allocation.
pub const Secret = struct {
    buf: [MAX_PASSWORD_LEN]u8 = undefined,
    len: u16 = 0,

    pub fn init(bytes: []const u8) error{TooLong}!Secret {
        if (bytes.len > MAX_PASSWORD_LEN) return error.TooLong;
        var s = Secret{ .len = @intCast(bytes.len) };
        @memcpy(s.buf[0..bytes.len], bytes);
        return s;
    }

    pub fn slice(self: *const Secret) []const u8 {
        return self.buf[0..self.len];
    }
};

/// Fixed-size Argon2id PHC string.
pub const Phc = struct {
    buf: [crypto.ARGON2_PHC_MAX_LEN]u8 = undefined,
    len: u8 = 0,

    pub fn init(bytes: []const u8) error{TooLong}!Phc {
        if (bytes.len > crypto.ARGON2_PHC_MAX_LEN) return error.TooLong;
        var p = Phc{ .len = @intCast(bytes.len) };
        @memcpy(p.buf[0..bytes.len], bytes);
        return p;
    }

    pub fn slice(self: *const Phc) []const u8 {
        return self.buf[0..self.len];
    }
};

pub const Job = union(enum) {
    argon2_hash: struct { password: Secret, params: crypto.Argon2Params },
    argon2_verify: struct { password: Secret, phc: Phc },
    scram_derive: struct { password: Secret, salt: [crypto.SALT_LEN]u8, iterations: u32 },
    scram_verify: struct { password: Secret, credential: crypto.ScramCredential },
    password_set: struct {
        password: Secret,
        params: crypto.Argon2Params,
        scram_iterations: u32,
    },
    password_verify: struct { password: Secret, phc: Phc, scram_iterations: u32 },
};

pub const Result = union(enum) {
    /// argon2_verify, scram_verify
    verified: bool,
    /// argon2_hash
    argon2_phc: Phc,
    /// scram_derive
    scram: crypto.ScramCredential,
    /// password_set
    password_material: struct { phc: Phc, scram: ?crypto.ScramCredential },
    /// password_verify
    password_verified: struct { ok: bool, scram: ?crypto.ScramCredential },
    /// Any job whose primitive returned an error.
    failed: crypto.Error,
};

pub const Completion = struct {
    id: u64,
    result: Result,
};

pub const StartError = error{ AlreadyStarted, InvalidThreadCount, NoLoops } ||
    std.Thread.SpawnError || std.mem.Allocator.Error;

pub const SubmitError = error{ QueueFull, NotStarted };

/// A queued job, the id `submit` returned for it and the loop it returns to.
const Slot = struct {
    id: u64,
    loop: u16,
    job: Job,
};

/// One loop's completion ring.
const Ring = struct {
    ep: *born.EvPort,
    mutex: std.Thread.Mutex = .{},
    done: []Completion,
    head: usize = 0,
    len: usize = 0,
};

pub const CryptoPool = struct {
    /// Must be thread-safe; pool threads allocate Argon2 memory from it.
    allocator: std.mem.Allocator,
    thread_count: usize = 0,

    // Owner state: written only by registerLoop/start/stop/deinit.
    started: bool = false,
    threads: [MAX_THREADS]std.Thread = undefined,
    loops: [LOOPS_MAX]Ring = undefined,
    loop_count: u16 = 0,

    // Job queue, guarded by `mutex`. Pool threads wait on `cond`.
    mutex: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    shutdown: bool = false,
    queue: []Slot = &.{},
    queue_head: usize = 0,
    queue_len: usize = 0,
    next_id: u64 = 1,
    /// Jobs submitted and not yet popped as completions, across all loops.
    /// Incremented under `mutex`, decremented by loops without it:
    /// monotonic suffices because the queue and the rings carry the data
    /// under their own mutexes, and a stale value only makes `submit`
    /// stricter.
    outstanding: std.atomic.Value(u32) = .init(0),
    /// Completions pushed since `start`, collected or not (tests).
    completed_total: std.atomic.Value(u64) = .init(0),

    /// Register an event loop before `start`; returns its index for
    /// `submit` and `popCompletion`.
    pub fn registerLoop(
        self: *CryptoPool,
        ep: *born.EvPort,
    ) error{ TooManyLoops, OutOfMemory }!u16 {
        assert(!self.started);
        if (self.loop_count == LOOPS_MAX) return error.TooManyLoops;
        const done = try self.allocator.alloc(Completion, MAX_JOBS);
        const index = self.loop_count;
        self.loops[index] = .{ .ep = ep, .done = done };
        self.loop_count += 1;
        return index;
    }

    /// Free the completion rings. The pool is stopped.
    pub fn deinit(self: *CryptoPool) void {
        assert(!self.started);
        for (self.loops[0..self.loop_count]) |*ring| {
            crypto.secureZero(std.mem.sliceAsBytes(ring.done));
            self.allocator.free(ring.done);
        }
        self.loop_count = 0;
    }

    /// Spawn 1..MAX_THREADS pool threads. At least one loop is registered.
    pub fn start(self: *CryptoPool, thread_count: usize) StartError!void {
        if (self.started) return error.AlreadyStarted;
        if (thread_count == 0 or thread_count > MAX_THREADS) return error.InvalidThreadCount;
        if (self.loop_count == 0) return error.NoLoops;

        self.queue = try self.allocator.alloc(Slot, MAX_JOBS);
        self.queue_head = 0;
        self.queue_len = 0;
        self.shutdown = false;
        self.outstanding.store(0, .monotonic);
        self.completed_total.store(0, .monotonic);
        for (self.loops[0..self.loop_count]) |*ring| {
            ring.head = 0;
            ring.len = 0;
        }

        var spawned: usize = 0;
        while (spawned < thread_count) : (spawned += 1) {
            self.threads[spawned] = std.Thread.spawn(.{}, threadMain, .{self}) catch |err| {
                // Join the threads already running and release the queue.
                self.thread_count = spawned;
                self.started = true;
                self.stop();
                return err;
            };
        }
        self.thread_count = thread_count;
        self.started = true;
    }

    /// Wake and join every pool thread, discard queued jobs and uncollected
    /// completions (zeroing secrets). Safe to call when not started.
    pub fn stop(self: *CryptoPool) void {
        self.mutex.lock();
        if (!self.started) {
            self.mutex.unlock();
            return;
        }
        self.shutdown = true;
        self.started = false;
        self.cond.broadcast();
        self.mutex.unlock();

        for (self.threads[0..self.thread_count]) |t| t.join();

        crypto.secureZero(std.mem.sliceAsBytes(self.queue));
        self.allocator.free(self.queue);
        self.queue = &.{};
        self.queue_head = 0;
        self.queue_len = 0;
        for (self.loops[0..self.loop_count]) |*ring| {
            crypto.secureZero(std.mem.sliceAsBytes(ring.done));
            ring.head = 0;
            ring.len = 0;
        }
        self.outstanding.store(0, .monotonic);
        self.mutex.lock();
        self.shutdown = false;
        self.thread_count = 0;
        self.mutex.unlock();
    }

    /// Queue a job whose completion returns to `loop`; returns its id
    /// (monotonic across loops, starting at 1). The job is copied into the
    /// queue; the caller keeps and wipes its own copy.
    pub fn submit(self: *CryptoPool, loop: u16, job: *const Job) SubmitError!u64 {
        assert(loop < self.loop_count);
        self.mutex.lock();
        defer self.mutex.unlock();

        if (!self.started or self.shutdown) return error.NotStarted;
        if (self.outstanding.load(.monotonic) >= MAX_JOBS) return error.QueueFull;
        assert(self.queue_len < MAX_JOBS);

        const id = self.next_id;
        self.next_id += 1;
        const tail = (self.queue_head + self.queue_len) % MAX_JOBS;
        self.queue[tail] = .{ .id = id, .loop = loop, .job = job.* };
        self.queue_len += 1;
        _ = self.outstanding.fetchAdd(1, .monotonic);
        self.cond.signal();
        return id;
    }

    /// Write the next finished job of `loop` into `out`; returns false when
    /// none is ready. The caller owns and wipes `out`.
    pub fn popCompletion(self: *CryptoPool, loop: u16, out: *Completion) bool {
        assert(loop < self.loop_count);
        const ring = &self.loops[loop];
        var found = false;
        {
            ring.mutex.lock();
            defer ring.mutex.unlock();
            if (ring.len != 0) {
                const slot = &ring.done[ring.head];
                out.* = slot.*;
                crypto.secureZero(std.mem.asBytes(slot));
                ring.head = (ring.head + 1) % MAX_JOBS;
                ring.len -= 1;
                found = true;
            }
        }
        if (!found) return false;
        _ = self.outstanding.fetchSub(1, .monotonic);
        return true;
    }

    fn threadMain(self: *CryptoPool) void {
        while (true) {
            var slot: Slot = undefined;
            {
                self.mutex.lock();
                defer self.mutex.unlock();
                while (self.queue_len == 0 and !self.shutdown) self.cond.wait(&self.mutex);
                if (self.shutdown) return;

                const queued = &self.queue[self.queue_head];
                slot = queued.*;
                crypto.secureZero(std.mem.asBytes(queued));
                self.queue_head = (self.queue_head + 1) % MAX_JOBS;
                self.queue_len -= 1;
            }

            var result: Result = undefined;
            self.run(&slot.job, &result);
            defer crypto.secureZero(std.mem.asBytes(&result));
            crypto.secureZero(std.mem.asBytes(&slot.job));
            self.push(slot.loop, slot.id, &result);
        }
    }

    fn push(self: *CryptoPool, loop: u16, id: u64, result: *const Result) void {
        const ring = &self.loops[loop];
        {
            ring.mutex.lock();
            defer ring.mutex.unlock();
            // `outstanding` accounting in `submit` guarantees a free slot.
            assert(ring.len < MAX_JOBS);
            const dst = &ring.done[(ring.head + ring.len) % MAX_JOBS];
            dst.id = id;
            dst.result = result.*;
            ring.len += 1;
        }
        _ = self.completed_total.fetchAdd(1, .monotonic);
        ring.ep.wake();
    }

    fn run(self: *CryptoPool, job: *const Job, out: *Result) void {
        switch (job.*) {
            .argon2_hash => |*j| {
                var buf: [crypto.ARGON2_PHC_MAX_LEN]u8 = [_]u8{0} ** crypto.ARGON2_PHC_MAX_LEN;
                defer crypto.secureZero(&buf);
                const phc_text = crypto.argon2Hash(
                    self.allocator,
                    j.password.slice(),
                    j.params,
                    &buf,
                ) catch |err| {
                    out.* = .{ .failed = err };
                    return;
                };
                var phc = Phc.init(phc_text) catch {
                    out.* = .{ .failed = error.PhcTooLong };
                    return;
                };
                defer crypto.secureZero(std.mem.asBytes(&phc));
                out.* = .{ .argon2_phc = phc };
            },
            .argon2_verify => |*j| {
                const ok = crypto.argon2Verify(
                    self.allocator,
                    j.phc.slice(),
                    j.password.slice(),
                ) catch |err| {
                    out.* = .{ .failed = err };
                    return;
                };
                out.* = .{ .verified = ok };
            },
            .scram_derive => |*j| {
                var cred: crypto.ScramCredential = undefined;
                defer crypto.secureZero(std.mem.asBytes(&cred));
                crypto.generateCredentialWithSaltInto(
                    &cred,
                    j.password.slice(),
                    &j.salt,
                    j.iterations,
                ) catch |err| {
                    out.* = .{ .failed = err };
                    return;
                };
                out.* = .{ .scram = cred };
            },
            .scram_verify => |*j| {
                const ok = crypto.verifyPassword(j.password.slice(), &j.credential) catch |err| {
                    out.* = .{ .failed = err };
                    return;
                };
                out.* = .{ .verified = ok };
            },
            .password_set => |*j| self.runPasswordSet(j, out),
            .password_verify => |*j| self.runPasswordVerify(j, out),
        }
    }

    fn runPasswordSet(
        self: *CryptoPool,
        j: *const @FieldType(Job, "password_set"),
        out: *Result,
    ) void {
        var buf: [crypto.ARGON2_PHC_MAX_LEN]u8 = [_]u8{0} ** crypto.ARGON2_PHC_MAX_LEN;
        defer crypto.secureZero(&buf);
        const phc_text = crypto.argon2Hash(
            self.allocator,
            j.password.slice(),
            j.params,
            &buf,
        ) catch |err| {
            out.* = .{ .failed = err };
            return;
        };
        var phc = Phc.init(phc_text) catch {
            out.* = .{ .failed = error.PhcTooLong };
            return;
        };
        defer crypto.secureZero(std.mem.asBytes(&phc));
        var scram: crypto.ScramCredential = undefined;
        defer crypto.secureZero(std.mem.asBytes(&scram));
        const has_scram = j.scram_iterations != 0;
        if (has_scram) {
            crypto.generateCredentialInto(
                &scram,
                j.password.slice(),
                j.scram_iterations,
            ) catch |err| {
                out.* = .{ .failed = err };
                return;
            };
        }
        out.* = .{ .password_material = .{ .phc = phc, .scram = null } };
        if (has_scram) out.password_material.scram = scram;
    }

    fn runPasswordVerify(
        self: *CryptoPool,
        j: *const @FieldType(Job, "password_verify"),
        out: *Result,
    ) void {
        const ok = crypto.argon2Verify(
            self.allocator,
            j.phc.slice(),
            j.password.slice(),
        ) catch |err| {
            out.* = .{ .failed = err };
            return;
        };
        var scram: crypto.ScramCredential = undefined;
        defer crypto.secureZero(std.mem.asBytes(&scram));
        const has_scram = ok and j.scram_iterations != 0;
        if (has_scram) {
            crypto.generateCredentialInto(
                &scram,
                j.password.slice(),
                j.scram_iterations,
            ) catch |err| {
                out.* = .{ .failed = err };
                return;
            };
        }
        out.* = .{ .password_verified = .{ .ok = ok, .scram = null } };
        if (has_scram) out.password_verified.scram = scram;
    }

    fn completedTotal(self: *CryptoPool) u64 {
        // Monotonic: the waiting test re-reads after each wake.
        return self.completed_total.load(.monotonic);
    }
};

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;

const test_argon2: crypto.Argon2Params = .{ .memory_kib = 64, .iterations = 1, .parallelism = 1 };

/// A pool with one registered loop whose port the test thread waits on.
const TestPool = struct {
    ep: born.EvPort,
    pool: CryptoPool,
    loop: u16,

    fn init(self: *TestPool) !void {
        self.ep = try born.EvPort.init(testing.allocator);
        errdefer self.ep.deinit();
        self.pool = .{ .allocator = std.heap.page_allocator };
        self.loop = try self.pool.registerLoop(&self.ep);
    }

    fn deinit(self: *TestPool) void {
        self.pool.stop();
        self.pool.deinit();
        self.ep.deinit();
    }

    fn submit(self: *TestPool, job: Job) SubmitError!u64 {
        var staged = job;
        defer crypto.secureZero(std.mem.asBytes(&staged));
        return self.pool.submit(self.loop, &staged);
    }

    fn pop(self: *TestPool) ?Completion {
        var c: Completion = undefined;
        if (!self.pool.popCompletion(self.loop, &c)) return null;
        return c;
    }
};

/// Blocks until the pool wakes the port at least once.
fn waitWake(ep: *born.EvPort) !void {
    var events: [8]born.Event = undefined;
    while (true) {
        const n = try ep.wait(&events, null);
        for (events[0..n]) |ev| if (ev.wake) return;
    }
}

/// Collect exactly `out.len` completions, waiting on the port between drains.
fn collect(t: *TestPool, out: []Completion) !void {
    var got: usize = 0;
    while (got < out.len) {
        try waitWake(&t.ep);
        while (t.pop()) |c| {
            if (got == out.len) return error.TooManyCompletions;
            out[got] = c;
            got += 1;
        }
    }
}

fn collectOne(t: *TestPool) !Completion {
    var out: [1]Completion = undefined;
    try collect(t, &out);
    return out[0];
}

fn secret(bytes: []const u8) error{TooLong}!Secret {
    return Secret.init(bytes);
}

fn deriveJob(password: []const u8, salt: [crypto.SALT_LEN]u8, iterations: u32) error{TooLong}!Job {
    return .{ .scram_derive = .{
        .password = try secret(password),
        .salt = salt,
        .iterations = iterations,
    } };
}

fn scramVerifyJob(password: []const u8, credential: crypto.ScramCredential) error{TooLong}!Job {
    return .{ .scram_verify = .{ .password = try secret(password), .credential = credential } };
}

fn hashJob(password: []const u8) error{TooLong}!Job {
    return .{ .argon2_hash = .{ .password = try secret(password), .params = test_argon2 } };
}

fn argonVerifyJob(password: []const u8, phc: Phc) error{TooLong}!Job {
    return .{ .argon2_verify = .{ .password = try secret(password), .phc = phc } };
}

fn passwordSetJob(password: []const u8, scram_iterations: u32) error{TooLong}!Job {
    return .{ .password_set = .{
        .password = try secret(password),
        .params = test_argon2,
        .scram_iterations = scram_iterations,
    } };
}

fn passwordVerifyJob(password: []const u8, phc: Phc, scram_iterations: u32) error{TooLong}!Job {
    return .{ .password_verify = .{
        .password = try secret(password),
        .phc = phc,
        .scram_iterations = scram_iterations,
    } };
}

test "declarations compile" {
    testing.refAllDeclsRecursive(@This());
}

test "start(2) then stop() with no jobs" {
    var t: TestPool = undefined;
    try t.init();
    defer t.deinit();

    try t.pool.start(2);
    try testing.expectEqual(@as(usize, 2), t.pool.thread_count);
    t.pool.stop();
    try testing.expectEqual(@as(usize, 0), t.pool.thread_count);
    try testing.expectError(error.NotStarted, t.submit(.{ .scram_verify = .{
        .password = try secret("x"),
        .credential = try crypto.generateCredentialWithSalt("x", &([_]u8{0} ** crypto.SALT_LEN), 1),
    } }));
}

test "scram_derive matches generateCredentialWithSalt" {
    var t: TestPool = undefined;
    try t.init();
    defer t.deinit();
    try t.pool.start(2);

    const salt = [_]u8{0x11} ** crypto.SALT_LEN;
    const id = try t.submit(try deriveJob("pencil", salt, 4096));

    const c = try collectOne(&t);
    try testing.expectEqual(id, c.id);
    const expected = try crypto.generateCredentialWithSalt("pencil", &salt, 4096);
    try testing.expectEqualSlices(u8, &expected.toBytes(), &c.result.scram.toBytes());
}

test "scram_verify: right password true, wrong false" {
    var t: TestPool = undefined;
    try t.init();
    defer t.deinit();
    try t.pool.start(2);

    const salt = [_]u8{0x22} ** crypto.SALT_LEN;
    const cred = try crypto.generateCredentialWithSalt("pencil", &salt, 4096);
    const right = try t.submit(try scramVerifyJob("pencil", cred));
    const wrong = try t.submit(try scramVerifyJob("pen", cred));

    var out: [2]Completion = undefined;
    try collect(&t, &out);
    for (out) |c| {
        if (c.id == right) {
            try testing.expect(c.result.verified);
        } else if (c.id == wrong) {
            try testing.expect(!c.result.verified);
        } else return error.UnexpectedId;
    }
}

test "argon2_hash then argon2_verify: right true, wrong false" {
    var t: TestPool = undefined;
    try t.init();
    defer t.deinit();
    try t.pool.start(2);

    _ = try t.submit(try hashJob("correct horse"));
    const hashed = try collectOne(&t);
    const phc = hashed.result.argon2_phc;
    try testing.expect(std.mem.startsWith(u8, phc.slice(), "$argon2id$v=19$m=64,t=1,p=1$"));

    const right = try t.submit(try argonVerifyJob("correct horse", phc));
    const wrong = try t.submit(try argonVerifyJob("battery staple", phc));

    var out: [2]Completion = undefined;
    try collect(&t, &out);
    for (out) |c| {
        if (c.id == right) {
            try testing.expect(c.result.verified);
        } else if (c.id == wrong) {
            try testing.expect(!c.result.verified);
        } else return error.UnexpectedId;
    }
}

test "argon2_verify with a malformed PHC fails with InvalidPhc" {
    var t: TestPool = undefined;
    try t.init();
    defer t.deinit();
    try t.pool.start(1);

    const phc = try Phc.init("$argon2id$v=19$m=64,t=1$c2FsdA$aGFzaA");
    const id = try t.submit(.{ .argon2_verify = .{
        .password = try secret("pencil"),
        .phc = phc,
    } });

    const c = try collectOne(&t);
    try testing.expectEqual(id, c.id);
    try testing.expectEqual(@as(crypto.Argon2Error, error.InvalidPhc), c.result.failed);
}

test "password_set without SCRAM returns only the PHC" {
    var t: TestPool = undefined;
    try t.init();
    defer t.deinit();
    try t.pool.start(1);

    const id = try t.submit(try passwordSetJob("correct horse", 0));
    const c = try collectOne(&t);
    try testing.expectEqual(id, c.id);
    const material = c.result.password_material;
    try testing.expect(material.scram == null);
    try testing.expect(try crypto.argon2Verify(
        std.heap.page_allocator,
        material.phc.slice(),
        "correct horse",
    ));
}

test "password_set with SCRAM returns both credential forms" {
    var t: TestPool = undefined;
    try t.init();
    defer t.deinit();
    try t.pool.start(1);

    const id = try t.submit(try passwordSetJob("correct horse", 16));
    const c = try collectOne(&t);
    try testing.expectEqual(id, c.id);
    const material = c.result.password_material;
    try testing.expect(try crypto.argon2Verify(
        std.heap.page_allocator,
        material.phc.slice(),
        "correct horse",
    ));
    const scram = material.scram.?;
    try testing.expectEqual(@as(u32, 16), scram.iteration_count);
    try testing.expect(try crypto.verifyPassword("correct horse", &scram));
}

fn testPhc(password: []const u8) !Phc {
    var out: [crypto.ARGON2_PHC_MAX_LEN]u8 = undefined;
    return Phc.init(try crypto.argon2Hash(
        std.heap.page_allocator,
        password,
        test_argon2,
        &out,
    ));
}

test "password_verify derives SCRAM only for the right password" {
    var t: TestPool = undefined;
    try t.init();
    defer t.deinit();
    try t.pool.start(1);

    const phc = try testPhc("correct horse");
    const right = try t.submit(try passwordVerifyJob("correct horse", phc, 16));
    const wrong = try t.submit(try passwordVerifyJob("battery staple", phc, 16));

    var out: [2]Completion = undefined;
    try collect(&t, &out);
    for (out) |c| {
        const result = c.result.password_verified;
        if (c.id == right) {
            try testing.expect(result.ok);
            const scram = result.scram.?;
            try testing.expectEqual(@as(u32, 16), scram.iteration_count);
            try testing.expect(try crypto.verifyPassword("correct horse", &scram));
        } else if (c.id == wrong) {
            try testing.expect(!result.ok);
            try testing.expect(result.scram == null);
        } else return error.UnexpectedId;
    }
}

test "password_verify without SCRAM returns no credential" {
    var t: TestPool = undefined;
    try t.init();
    defer t.deinit();
    try t.pool.start(1);

    const phc = try testPhc("correct horse");
    const id = try t.submit(try passwordVerifyJob("correct horse", phc, 0));
    const c = try collectOne(&t);
    try testing.expectEqual(id, c.id);
    try testing.expect(c.result.password_verified.ok);
    try testing.expect(c.result.password_verified.scram == null);
}

test "100 mixed jobs on start(4): every id appears exactly once" {
    var t: TestPool = undefined;
    try t.init();
    defer t.deinit();
    try t.pool.start(4);

    const salt = [_]u8{0x33} ** crypto.SALT_LEN;
    const cred = try crypto.generateCredentialWithSalt("pw", &salt, 1);
    var phc_buf: [crypto.ARGON2_PHC_MAX_LEN]u8 = undefined;
    const phc = try Phc.init(try crypto.argon2Hash(
        std.heap.page_allocator,
        "pw",
        test_argon2,
        &phc_buf,
    ));

    const total = 100;
    var ids: [total]u64 = undefined;
    for (&ids, 0..) |*id, i| {
        const job: Job = switch (i % 4) {
            0 => .{ .argon2_hash = .{ .password = try secret("pw"), .params = test_argon2 } },
            1 => .{ .argon2_verify = .{ .password = try secret("pw"), .phc = phc } },
            2 => .{ .scram_derive = .{
                .password = try secret("pw"),
                .salt = salt,
                .iterations = 1,
            } },
            else => .{ .scram_verify = .{ .password = try secret("pw"), .credential = cred } },
        };
        id.* = try t.submit(job);
        try testing.expectEqual(@as(u64, i + 1), id.*);
    }

    var out: [total]Completion = undefined;
    try collect(&t, &out);

    var seen = [_]bool{false} ** (total + 1);
    for (out) |c| {
        try testing.expect(c.id >= 1 and c.id <= total);
        try testing.expect(!seen[c.id]);
        seen[c.id] = true;
        switch ((c.id - 1) % 4) {
            0 => try testing.expect(c.result == .argon2_phc),
            1, 3 => try testing.expect(c.result.verified),
            else => try testing.expect(c.result == .scram),
        }
    }
    try testing.expect(t.pop() == null);
}

test "submit before start, start twice, invalid thread counts, no loops" {
    var t: TestPool = undefined;
    try t.init();
    defer t.deinit();

    const salt = [_]u8{0x44} ** crypto.SALT_LEN;
    try testing.expectError(error.NotStarted, t.submit(try deriveJob("x", salt, 1)));
    try testing.expectError(error.InvalidThreadCount, t.pool.start(0));
    try testing.expectError(error.InvalidThreadCount, t.pool.start(MAX_THREADS + 1));

    try t.pool.start(1);
    try testing.expectError(error.AlreadyStarted, t.pool.start(1));

    var empty = CryptoPool{ .allocator = testing.allocator };
    try testing.expectError(error.NoLoops, empty.start(1));
}

test "QueueFull when queued jobs plus uncollected completions reach MAX_JOBS" {
    var t: TestPool = undefined;
    try t.init();
    defer t.deinit();
    try t.pool.start(1);

    const salt = [_]u8{0x55} ** crypto.SALT_LEN;
    const cred = try crypto.generateCredentialWithSalt("pw", &salt, 1);
    const job: Job = .{ .scram_verify = .{ .password = try secret("pw"), .credential = cred } };

    for (0..MAX_JOBS) |_| _ = try t.submit(job);
    while (t.pool.completedTotal() < MAX_JOBS) try waitWake(&t.ep);

    try testing.expectError(error.QueueFull, t.submit(job));

    // Collecting one completion frees one slot.
    try testing.expect(t.pop() != null);
    _ = try t.submit(job);
    try testing.expectError(error.QueueFull, t.submit(job));
}

test "stop() with 50 queued Argon2 jobs on start(1) returns" {
    var t: TestPool = undefined;
    try t.init();
    defer t.deinit();
    try t.pool.start(1);

    for (0..50) |_| _ = try t.submit(try hashJob("pw"));
    t.pool.stop();

    try testing.expect(t.pop() == null);
    try testing.expectEqual(@as(usize, 0), t.pool.queue.len);
    try testing.expectEqual(@as(u32, 0), t.pool.outstanding.load(.monotonic));
}

const SubmitSpam = struct {
    pool: *CryptoPool,
    loop: u16,
    job: Job,

    fn run(self: *SubmitSpam) void {
        while (true) {
            _ = self.pool.submit(self.loop, &self.job) catch |err| switch (err) {
                error.NotStarted => break,
                error.QueueFull => continue,
            };
        }
    }
};

test "submit after stop is refused and writes nothing" {
    var t: TestPool = undefined;
    try t.init();
    defer t.deinit();
    try t.pool.start(1);
    t.pool.stop();

    const salt = [_]u8{0x99} ** crypto.SALT_LEN;
    try testing.expectError(error.NotStarted, t.submit(try deriveJob("pw", salt, 1)));
    try testing.expectEqual(@as(usize, 0), t.pool.queue_len);
}

test "stop joins while two threads submit until NotStarted" {
    var t: TestPool = undefined;
    try t.init();
    defer t.deinit();
    try t.pool.start(2);

    const salt = [_]u8{0xaa} ** crypto.SALT_LEN;
    const job = try deriveJob("pw", salt, 1);
    var spammers = [_]SubmitSpam{
        .{ .pool = &t.pool, .loop = t.loop, .job = job },
        .{ .pool = &t.pool, .loop = t.loop, .job = job },
    };
    const t1 = try std.Thread.spawn(.{}, SubmitSpam.run, .{&spammers[0]});
    const t2 = try std.Thread.spawn(.{}, SubmitSpam.run, .{&spammers[1]});
    t.pool.stop();
    t1.join();
    t2.join();
    try testing.expectError(error.NotStarted, t.submit(job));
}

test "Secret.init and Phc.init reject oversize input" {
    const big = [_]u8{'a'} ** (MAX_PASSWORD_LEN + 1);
    try testing.expectError(error.TooLong, Secret.init(&big));
    const fits = try Secret.init(big[0..MAX_PASSWORD_LEN]);
    try testing.expectEqual(MAX_PASSWORD_LEN, fits.slice().len);

    const long_phc = [_]u8{'$'} ** (crypto.ARGON2_PHC_MAX_LEN + 1);
    try testing.expectError(error.TooLong, Phc.init(&long_phc));
}

test "completions are FIFO with one pool thread; popCompletion is null when empty" {
    var t: TestPool = undefined;
    try t.init();
    defer t.deinit();
    try t.pool.start(1);

    try testing.expect(t.pop() == null);

    const salt = [_]u8{0x66} ** crypto.SALT_LEN;
    for (0..3) |_| _ = try t.submit(try deriveJob("pw", salt, 1));

    var out: [3]Completion = undefined;
    try collect(&t, &out);
    for (out, 1..) |c, want| try testing.expectEqual(@as(u64, want), c.id);
    try testing.expect(t.pop() == null);
}

test "stop() then start() runs a fresh pool; ids keep increasing" {
    var t: TestPool = undefined;
    try t.init();
    defer t.deinit();

    t.pool.stop();

    const salt = [_]u8{0x77} ** crypto.SALT_LEN;
    const job: Job = .{ .scram_derive = .{
        .password = try secret("pw"),
        .salt = salt,
        .iterations = 1,
    } };

    try t.pool.start(2);
    try testing.expectEqual(@as(u64, 1), try t.submit(job));
    t.pool.stop();

    try t.pool.start(2);
    const id = try t.submit(job);
    try testing.expectEqual(@as(u64, 2), id);
    const c = try collectOne(&t);
    try testing.expectEqual(id, c.id);
}

test "pool thread zeroes the queue slot it takes" {
    var t: TestPool = undefined;
    try t.init();
    defer t.deinit();
    try t.pool.start(1);

    _ = try t.submit(try passwordSetJob("hunter2", 1));
    _ = try collectOne(&t);

    t.pool.mutex.lock();
    defer t.pool.mutex.unlock();
    for (std.mem.sliceAsBytes(t.pool.queue[0..1])) |b| try testing.expectEqual(@as(u8, 0), b);
}

// Three loops submit interleaved jobs; each completion lands on the ring
// of the loop that submitted it and wakes only that loop's port.
test "completions are routed to the submitting loop" {
    var ports: [3]born.EvPort = undefined;
    for (&ports, 0..) |*p, i| {
        p.* = born.EvPort.init(testing.allocator) catch |err| {
            for (ports[0..i]) |*q| q.deinit();
            return err;
        };
    }
    defer for (&ports) |*p| p.deinit();
    var pool = CryptoPool{ .allocator = std.heap.page_allocator };
    defer pool.deinit();
    var loops: [3]u16 = undefined;
    for (&loops, &ports) |*l, *p| l.* = try pool.registerLoop(p);
    try pool.start(3);
    defer pool.stop();

    const salt = [_]u8{0x99} ** crypto.SALT_LEN;
    var owner: [31]u16 = undefined;
    for (0..30) |i| {
        const loop = loops[i % 3];
        var job: Job = .{ .scram_derive = .{
            .password = try secret("pw"),
            .salt = salt,
            .iterations = 1,
        } };
        defer crypto.secureZero(std.mem.asBytes(&job));
        const id = try pool.submit(loop, &job);
        owner[id] = loop;
    }
    var got: [3]usize = @splat(0);
    while (got[0] + got[1] + got[2] < 30) {
        for (&ports, loops) |*p, loop| {
            if (got[loop] == 10) continue;
            try waitWake(p);
            var c: Completion = undefined;
            while (pool.popCompletion(loop, &c)) {
                defer crypto.secureZero(std.mem.asBytes(&c));
                try testing.expectEqual(loop, owner[c.id]);
                got[loop] += 1;
            }
        }
    }
    for (got) |n| try testing.expectEqual(@as(usize, 10), n);
}
