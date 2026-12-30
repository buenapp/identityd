//! Test-only helper for the stack-protector guard tests. Built by the test
//! step only and never installed.

const std = @import("std");
const stack_guard = @import("stack_guard");

extern var __stack_chk_guard: usize;

/// Carries one stack-protected frame so compiler_rt's guard definition is
/// part of the link in builds that use it.
noinline fn touchStack() void {
    var buf: [64]u8 = undefined;
    @memset(&buf, 1);
    std.mem.doNotOptimizeAway(&buf);
}

fn printGuard() u8 {
    touchStack();
    var buf: [64]u8 = undefined;
    var out = std.fs.File.stdout().writerStreaming(&buf);
    out.interface.print("{x}\n", .{__stack_chk_guard}) catch return 1;
    out.interface.flush() catch return 1;
    return 0;
}

fn readGuard(exe_path: []const u8, allocator: std.mem.Allocator) !usize {
    const child = try std.process.Child.run(.{
        .allocator = allocator,
        .argv = &.{ exe_path, "--print" },
    });
    defer allocator.free(child.stdout);
    defer allocator.free(child.stderr);
    switch (child.term) {
        .Exited => |code| if (code != 0) return error.ChildFailed,
        else => return error.ChildFailed,
    }
    const text = std.mem.trim(u8, child.stdout, " \t\r\n");
    return std.fmt.parseInt(usize, text, 16) catch error.InvalidGuard;
}

fn check() u8 {
    touchStack();
    if (!stack_guard.seeded()) {
        std.debug.print("stack-guard-probe: guard is still the compiler_rt constant\n", .{});
        return 1;
    }
    const allocator = std.heap.page_allocator;
    const exe_path = std.fs.selfExePathAlloc(allocator) catch return 1;
    defer allocator.free(exe_path);
    const first = readGuard(exe_path, allocator) catch {
        std.debug.print("stack-guard-probe: first child run failed\n", .{});
        return 1;
    };
    const second = readGuard(exe_path, allocator) catch {
        std.debug.print("stack-guard-probe: second child run failed\n", .{});
        return 1;
    };
    if (first == stack_guard.compiler_rt_guard or second == stack_guard.compiler_rt_guard) {
        std.debug.print("stack-guard-probe: a child kept the compiler_rt guard\n", .{});
        return 1;
    }
    if (first == second) {
        std.debug.print("stack-guard-probe: two processes share one guard\n", .{});
        return 1;
    }
    return 0;
}

pub fn main() u8 {
    const allocator = std.heap.page_allocator;
    const args = std.process.argsAlloc(allocator) catch return 1;
    defer std.process.argsFree(allocator, args);
    if (args.len != 2) {
        std.debug.print("usage: stack-guard-probe --print|--check\n", .{});
        return 2;
    }
    if (std.mem.eql(u8, args[1], "--print")) return printGuard();
    if (std.mem.eql(u8, args[1], "--check")) return check();
    std.debug.print("stack-guard-probe: unknown argument {s}\n", .{args[1]});
    return 2;
}
