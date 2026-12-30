const std = @import("std");

const ModuleSpec = struct {
    name: []const u8,
    path: []const u8,
    imports: []const []const u8 = &.{},
    exported: bool = false,
    link_libc: bool = false,
    stack_protector: ?bool = null,
    test_name: ?[]const u8 = null,
    test_build_options: bool = false,
};

const module_specs = [_]ModuleSpec{
    .{
        .name = "backend",
        .path = "src/engine/backend.zig",
        .test_name = "backend-tests",
    },
    .{
        .name = "cbor",
        .path = "src/engine/cbor.zig",
        .test_name = "cbor-tests",
    },
    .{
        .name = "lmdb_backend",
        .path = "src/engine/lmdb.zig",
        .imports = &.{ "lmdb", "backend" },
        .link_libc = true,
        .test_name = "lmdb-backend-tests",
        .test_build_options = true,
    },
    .{
        .name = "audit_store",
        .path = "src/store/audit_store.zig",
        .imports = &.{ "backend", "cbor", "validate" },
        .test_name = "audit-store-tests",
    },
    .{
        .name = "audit_retention",
        .path = "src/core/audit_retention.zig",
        .imports = &.{ "audit_store", "protocol", "config" },
        .test_name = "audit-retention-tests",
    },
    .{
        .name = "audit_query",
        .path = "src/store/audit_query.zig",
        .imports = &.{
            "audit_store",
            "protocol",
            "config",
            "validate",
            "backend",
            "lmdb_backend",
            "audit_retention",
        },
        .link_libc = true,
        .test_name = "audit-query-tests",
    },
    .{
        .name = "store_keys",
        .path = "src/store/keys.zig",
        .imports = &.{ "backend", "cbor", "validate" },
    },
    .{
        .name = "edge_store",
        .path = "src/store/edge_store.zig",
        .imports = &.{ "backend", "store_keys", "validate" },
        .test_name = "edge-store-tests",
    },
    .{
        .name = "identity_store",
        .path = "src/store/identity_store.zig",
        .imports = &.{ "backend", "cbor", "edge_store", "credential_store", "store_keys", "validate" },
        .test_name = "identity-store-tests",
    },
    .{
        .name = "group_store",
        .path = "src/store/group_store.zig",
        .imports = &.{ "backend", "cbor", "edge_store", "store_keys", "validate" },
        .test_name = "group-store-tests",
    },
    .{
        .name = "crypto",
        .path = "src/engine/crypto.zig",
        .exported = true,
        .test_name = "crypto-tests",
    },
    .{
        .name = "credential_crypto",
        .path = "src/engine/credential_crypto.zig",
        .imports = &.{"crypto"},
        .test_name = "credential-crypto-tests",
    },
    .{
        .name = "credential_key",
        .path = "src/core/credential_key.zig",
        .imports = &.{ "crypto", "credential_crypto" },
        .link_libc = true,
        .test_name = "credential-key-tests",
    },
    .{
        .name = "credential_store",
        .path = "src/store/credential_store.zig",
        .imports = &.{
            "backend",
            "crypto",
            "store_keys",
            "credential_crypto",
            "credential_key",
            "audit_store",
        },
        .test_name = "credential-store-tests",
    },
    .{
        .name = "crypto_pool",
        .path = "src/core/crypto_pool.zig",
        .imports = &.{ "crypto", "born" },
        .test_name = "crypto-pool-tests",
    },
    .{
        .name = "config",
        .path = "src/core/config.zig",
        .test_name = "config-tests",
    },
    .{
        .name = "openssl",
        .path = "src/core/openssl.zig",
        .link_libc = true,
        .test_name = "openssl-tests",
    },
    .{
        .name = "tls",
        .path = "src/core/tls.zig",
        .link_libc = true,
        .imports = &.{"openssl"},
        .test_name = "tls-tests",
    },
    .{
        .name = "tls_listener",
        .path = "src/core/tls_listener.zig",
        .link_libc = true,
        .imports = &.{ "born", "tls" },
        .test_name = "tls-listener-tests",
    },
    .{
        .name = "tls_reload",
        .path = "src/core/tls_reload.zig",
        .link_libc = true,
        .imports = &.{ "born", "tls" },
        .test_name = "tls-reload-tests",
    },
    .{
        .name = "stack_guard",
        .path = "src/core/stack_guard.zig",
        .link_libc = true,
        .stack_protector = false,
        .test_name = "stack-guard-tests",
    },
    .{
        .name = "buffer_pool",
        .path = "src/core/buffer_pool.zig",
        .imports = &.{"protocol"},
        .test_name = "buffer-pool-tests",
    },
    .{
        .name = "backup",
        .path = "src/core/backup.zig",
        .imports = &.{"lmdb_backend"},
        .link_libc = true,
        .test_name = "backup-tests",
    },
    .{
        .name = "backup_manifest",
        .path = "src/core/backup_manifest.zig",
        .test_name = "backup-manifest-tests",
    },
    .{
        .name = "backup_file",
        .path = "src/core/backup_file.zig",
        .imports = &.{ "backup", "backup_manifest", "openssl" },
        .link_libc = true,
        .test_name = "backup-file-tests",
    },
    .{
        .name = "backup_service",
        .path = "src/core/backup_service.zig",
        .imports = &.{ "backup", "backup_file", "born", "lmdb_backend" },
        .link_libc = true,
        .test_name = "backup-service-tests",
    },
    .{
        .name = "backup_validate",
        .path = "src/core/backup_validate.zig",
        .imports = &.{
            "born",
            "lmdb",
            "lmdb_backend",
            "backend",
            "identity_store",
            "group_store",
            "edge_store",
            "credential_store",
            "credential_key",
            "credential_crypto",
            "crypto",
            "validate",
            "audit_store",
            "backup_manifest",
            "openssl",
        },
        .link_libc = true,
        .test_name = "backup-validate-tests",
    },
    .{
        .name = "restore_trace",
        .path = "src/core/restore_trace.zig",
        .imports = &.{
            "audit_store",
            "cbor",
            "lmdb_backend",
            "backup_manifest",
        },
        .link_libc = true,
        .test_name = "restore-trace-tests",
    },
    .{
        .name = "restore_guard",
        .path = "src/core/restore_guard.zig",
        .link_libc = true,
        .test_name = "restore-guard-tests",
    },
    .{
        .name = "restore",
        .path = "src/core/restore.zig",
        .imports = &.{
            "backup_manifest",
            "backup_validate",
            "openssl",
            "restore_guard",
            "lmdb_backend",
            "backend",
            "identity_store",
            "group_store",
            "edge_store",
            "credential_store",
            "credential_crypto",
            "credential_key",
            "crypto",
            "audit_store",
            "restore_trace",
            "daemon",
            "config",
            "born",
            "client",
        },
        .link_libc = true,
        .test_name = "restore-tests",
    },
    .{
        .name = "writer",
        .path = "src/core/writer.zig",
        .imports = &.{
            "born",
            "backend",
            "identity_store",
            "group_store",
            "edge_store",
            "lmdb_backend",
            "config",
            "credential_store",
            "credential_crypto",
            "crypto",
            "store_keys",
            "audit_store",
            "audit_retention",
            "backup",
        },
        .test_name = "writer-tests",
    },
    .{
        .name = "validate",
        .path = "src/proto/validate.zig",
        .imports = &.{"cbor"},
        .test_name = "validate-tests",
    },
    .{
        .name = "protocol",
        .path = "src/proto/protocol.zig",
        .exported = true,
        .test_name = "protocol-tests",
    },
    .{
        .name = "client",
        .path = "src/proto/client.zig",
        .imports = &.{ "protocol", "born", "tls" },
        .link_libc = true,
        .exported = true,
        .test_name = "client-tests",
    },
    .{
        .name = "client_tls_test",
        .path = "src/proto/client_tls_test.zig",
        .imports = &.{ "client", "protocol", "born", "tls", "openssl" },
        .link_libc = true,
        .test_name = "client-tls-tests",
    },
    .{
        .name = "connection",
        .path = "src/core/connection.zig",
        .link_libc = true,
        .imports = &.{ "protocol", "buffer_pool", "tls" },
        .test_name = "connection-tests",
    },
    .{
        .name = "worker",
        .path = "src/proto/worker.zig",
        .link_libc = true,
        .imports = &.{
            "protocol",
            "identity_store",
            "group_store",
            "edge_store",
            "credential_store",
            "credential_crypto",
            "store_keys",
            "connection",
            "buffer_pool",
            "validate",
            "crypto",
            "crypto_pool",
            "writer",
            "born",
            "tls",
            "backup_service",
            "audit_query",
            "audit_retention",
        },
    },
    .{
        .name = "audit_crash_test",
        .path = "test/audit_crash_test.zig",
        .link_libc = true,
        .imports = &.{
            "born",
            "config",
            "client",
            "daemon",
            "lmdb_backend",
            "audit_store",
            "credential_crypto",
            "server",
            "protocol",
            "audit_retention",
            "backup_validate",
            "restore",
            "restore_trace",
        },
        .test_name = "audit-crash-tests",
    },
    .{
        .name = "reload_tests",
        .path = "src/proto/reload_tests.zig",
        .link_libc = true,
        .imports = &.{
            "server",
            "tls",
            "tls_reload",
            "born",
            "protocol",
            "backend",
            "crypto",
            "credential_crypto",
            "audit_store",
        },
        .test_name = "reload-tests",
    },
    .{
        .name = "server",
        .path = "src/proto/server.zig",
        .link_libc = true,
        .imports = &.{
            "worker",
            "crypto_pool",
            "writer",
            "identity_store",
            "credential_store",
            "credential_crypto",
            "credential_key",
            "born",
            "protocol",
            "backend",
            "edge_store",
            "store_keys",
            "validate",
            "crypto",
            "lmdb_backend",
            "client",
            "connection",
            "buffer_pool",
            "tls",
            "tls_listener",
            "tls_reload",
            "backup",
            "backup_service",
            "backup_file",
            "backup_validate",
            "audit_store",
            "audit_query",
            "audit_retention",
            "config",
        },
        .test_name = "server-tests",
    },
    .{
        .name = "daemon",
        .path = "src/daemon/main.zig",
        .imports = &.{
            "lmdb_backend",
            "server",
            "config",
            "backend",
            "born",
            "crypto",
            "credential_crypto",
            "credential_key",
            "credential_store",
            "audit_store",
            "stack_guard",
            "tls",
            "tls_reload",
            "restore_guard",
            "restore_trace",
        },
        .link_libc = true,
        .test_name = "daemon-tests",
    },
    .{
        .name = "ctl",
        .path = "src/ctl/main.zig",
        .imports = &.{
            "config",
            "backup_manifest",
            "backup_validate",
            "restore",
            "openssl",
            "protocol",
            "client",
            "crypto",
            "credential_crypto",
            "credential_key",
            "stack_guard",
            "audit_store",
        },
        .link_libc = true,
        .test_name = "ctl-tests",
    },
    .{
        .name = "bench",
        .path = "src/bench/main.zig",
        .imports = &.{ "protocol", "born", "crypto", "credential_crypto", "tls" },
        .link_libc = true,
        .test_name = "bench-tests",
    },
};

fn addImports(
    module: *std.Build.Module,
    imports: []const []const u8,
    modules: *const std.StringHashMap(*std.Build.Module),
    born_dep: *std.Build.Dependency,
    lmdb_dep: *std.Build.Dependency,
) void {
    for (imports) |import_name| {
        const imported = if (std.mem.eql(u8, import_name, "born"))
            born_dep.module("born")
        else if (std.mem.eql(u8, import_name, "lmdb"))
            lmdb_dep.module("lmdb")
        else
            modules.get(import_name) orelse @panic("missing module import");
        module.addImport(import_name, imported);
    }
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const slow_tests = b.option(bool, "slow-tests", "Run slow LMDB tests") orelse false;
    const build_options = b.addOptions();
    build_options.addOption(bool, "slow_tests", slow_tests);
    build_options.addOption([]const u8, "pki_gen_script", b.pathFromRoot("test/pki/gen.sh"));
    const shared_build_options = build_options.createModule();

    const lmdb_dep = b.dependency("lmdb", .{ .target = target, .optimize = optimize });
    // LMDB's compacting copy hands off double-buffered chunks of this size.
    // Cancellation is observed at a buffer boundary, so this bounds how much
    // source walking can happen after the copy socket is shut down.
    lmdb_dep.module("lmdb").addCMacro("MDB_WBUF", "65536");
    const born_dep = b.dependency("born", .{ .target = target, .optimize = optimize });

    var modules = std.StringHashMap(*std.Build.Module).init(b.allocator);
    defer modules.deinit();

    inline for (module_specs) |spec| {
        const options: std.Build.Module.CreateOptions = .{
            .root_source_file = b.path(spec.path),
            .target = target,
            .optimize = optimize,
            .link_libc = spec.link_libc,
            .stack_protector = spec.stack_protector,
        };
        const module = if (spec.exported)
            b.addModule(spec.name, options)
        else
            b.createModule(options);
        modules.put(spec.name, module) catch @panic("out of memory");
        if (std.mem.eql(u8, spec.name, "tls") or
            std.mem.eql(u8, spec.name, "tls_reload") or
            std.mem.eql(u8, spec.name, "reload_tests") or
            std.mem.eql(u8, spec.name, "client_tls_test") or
            std.mem.eql(u8, spec.name, "server") or
            std.mem.eql(u8, spec.name, "backup_validate") or
            std.mem.eql(u8, spec.name, "bench"))
        {
            module.addImport("build_options", shared_build_options);
        }
    }

    inline for (module_specs) |spec| {
        addImports(modules.get(spec.name).?, spec.imports, &modules, born_dep, lmdb_dep);
    }

    // The TLS modules link the base system OpenSSL in /usr (3.5,
    // libssl.so.35). /usr/lib holds libssl.so.35 and /lib holds
    // libcrypto.so.35; both are added as search paths so the linker finds
    // them before the /usr/local OpenSSL 3.0.22 tree (libssl.so.12).
    // pkg-config is off: its openssl.pc points at /usr/local and would
    // reintroduce 3.0.22.
    inline for (module_specs) |spec| {
        var uses_tls = std.mem.eql(u8, spec.name, "openssl") or
            std.mem.eql(u8, spec.name, "tls");
        for (spec.imports) |import_name| {
            if (std.mem.eql(u8, import_name, "openssl") or
                std.mem.eql(u8, import_name, "tls")) uses_tls = true;
        }
        if (uses_tls) {
            const m = modules.get(spec.name).?;
            m.addLibraryPath(.{ .cwd_relative = "/usr/lib" });
            m.addLibraryPath(.{ .cwd_relative = "/lib" });
            m.linkSystemLibrary("ssl", .{ .use_pkg_config = .no });
            m.linkSystemLibrary("crypto", .{ .use_pkg_config = .no });
        }
    }

    const daemon_exe = b.addExecutable(.{
        .name = "identityd",
        .root_module = modules.get("daemon").?,
    });
    const install_daemon = b.addInstallArtifact(daemon_exe, .{
        .dest_dir = .{ .override = .{ .custom = "sbin" } },
    });
    b.getInstallStep().dependOn(&install_daemon.step);

    const ctl_exe = b.addExecutable(.{
        .name = "idctl",
        .root_module = modules.get("ctl").?,
    });
    b.installArtifact(ctl_exe);

    b.installFile("config/identityd.conf.sample", "etc/identityd/identityd.conf.sample");

    const bench_exe = b.addExecutable(.{
        .name = "identityd-bench",
        .root_module = modules.get("bench").?,
    });
    const install_bench = b.addInstallArtifact(bench_exe, .{});
    const bench_step = b.step("bench", "Build and install the identityd-bench load generator");
    bench_step.dependOn(&install_bench.step);

    const seed_module = b.createModule(.{
        .root_source_file = b.path("test/audit_seed_tool.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    addImports(
        seed_module,
        &.{ "lmdb_backend", "audit_store", "identity_store", "server" },
        &modules,
        born_dep,
        lmdb_dep,
    );
    const seed_exe = b.addExecutable(.{
        .name = "audit-seed-tool",
        .root_module = seed_module,
    });
    const install_seed = b.addInstallArtifact(seed_exe, .{});
    const seed_step = b.step("audit-seed-tool", "Build the audit retention seed tool");
    seed_step.dependOn(&install_seed.step);

    const probe_module = b.createModule(.{
        .root_source_file = b.path("src/core/stack_guard_probe.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    probe_module.addImport("stack_guard", modules.get("stack_guard").?);
    const probe_exe = b.addExecutable(.{
        .name = "stack-guard-probe",
        .root_module = probe_module,
    });

    const test_step = b.step("test", "Run all unit tests");
    const crash_step = b.step("test-audit-crash", "Run the audit SIGKILL crash test");
    const run_probe = b.addRunArtifact(probe_exe);
    run_probe.addArg("--check");
    run_probe.stdio = .inherit;
    test_step.dependOn(&run_probe.step);
    inline for (module_specs) |spec| {
        if (spec.test_name) |test_name| {
            var root_module = modules.get(spec.name).?;
            if (spec.test_build_options) {
                root_module = b.createModule(.{
                    .root_source_file = b.path(spec.path),
                    .target = target,
                    .optimize = optimize,
                    .link_libc = spec.link_libc,
                });
                addImports(root_module, spec.imports, &modules, born_dep, lmdb_dep);
                root_module.addOptions("build_options", build_options);
            }
            const tests = b.addTest(.{
                .name = test_name,
                .root_module = root_module,
            });
            const run_tests = b.addRunArtifact(tests);
            test_step.dependOn(&run_tests.step);
            if (std.mem.eql(u8, spec.name, "audit_crash_test")) {
                crash_step.dependOn(&run_tests.step);
            }
        }
    }
}
