//! # Stack-protector guard seeding
//!
//! Zig's compiler_rt defines `__stack_chk_guard` as a fixed terminator
//! constant when the executable links it. This module's `.init_array`
//! constructor replaces that constant with a random value from
//! `arc4random_buf` before `main`, keeping exactly one zero byte at the
//! lowest address for string-overflow detection. When libc owns the symbol
//! its already-randomized guard is left untouched.
//!
//! The module is compiled with stack protection disabled: the constructor
//! runs before any protected frame checks a canary, and its return must not
//! compare a canary against a guard it just changed.

const std = @import("std");

extern var __stack_chk_guard: usize;
extern fn arc4random_buf(buf: *anyopaque, n: usize) void;

/// Value compiler_rt gives `__stack_chk_guard`: zero bytes with `\n` and
/// `0xff` in the top two bytes.
pub const compiler_rt_guard: usize = blk: {
    var buf = [1]u8{0} ** @sizeOf(usize);
    buf[@sizeOf(usize) - 1] = 255;
    buf[@sizeOf(usize) - 2] = '\n';
    break :blk @as(usize, @bitCast(buf));
};

/// Draws tried before forcing the remaining zero bytes nonzero.
const DRAW_ATTEMPTS_MAX: usize = 8;

/// Set by the constructor when it replaces compiler_rt's constant.
var module_seeded: bool = false;

fn hasOnlyLowZero(bytes: []const u8) bool {
    if (bytes[0] != 0) return false;
    for (bytes[1..]) |b| {
        if (b == 0) return false;
    }
    return true;
}

fn selectRandomGuard(bytes: []u8) void {
    var attempt: usize = 0;
    while (attempt < DRAW_ATTEMPTS_MAX) : (attempt += 1) {
        arc4random_buf(bytes.ptr, bytes.len);
        bytes[0] = 0;
        if (hasOnlyLowZero(bytes)) return;
    }
    for (bytes[1..]) |*b| {
        if (b.* == 0) b.* = 0xff;
    }
}

fn seedGuard() callconv(.c) void {
    if (__stack_chk_guard != compiler_rt_guard) return;
    const bytes = std.mem.asBytes(&__stack_chk_guard);
    selectRandomGuard(bytes);
    module_seeded = true;
}

export const stack_guard_init linksection(".init_array") = &seedGuard;

/// True when the guard no longer holds compiler_rt's fixed constant.
pub fn seeded() bool {
    return __stack_chk_guard != compiler_rt_guard;
}

/// True when this module replaced compiler_rt's constant; false when libc
/// already owned the guard and the constructor left it untouched.
pub fn ownsGuard() bool {
    return module_seeded;
}

/// Current guard value.
pub fn value() usize {
    return __stack_chk_guard;
}

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;

test "compiler_rt_guard is the terminator constant" {
    const bytes = std.mem.asBytes(&compiler_rt_guard);
    try testing.expectEqual(@as(u8, 0), bytes[0]);
    try testing.expectEqual(@as(u8, '\n'), bytes[@sizeOf(usize) - 2]);
    try testing.expectEqual(@as(u8, 0xff), bytes[@sizeOf(usize) - 1]);
}

test "selectRandomGuard keeps one low zero byte and no other zero" {
    var bytes: [@sizeOf(usize)]u8 = @splat(0x5a);
    selectRandomGuard(&bytes);
    try testing.expect(hasOnlyLowZero(&bytes));
    try testing.expectEqual(@as(u8, 0), bytes[0]);
}
