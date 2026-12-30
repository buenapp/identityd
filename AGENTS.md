# identityd agent notes

Maintainers: if `AGENTS.local.md` exists next to this file, read it before
changing anything. It is not tracked and holds environment-specific hosts and
workflow.

The source in this repository is published. Keep internal hosts, paths,
credentials and session details out of code, documents, commits and pull
requests.

## Toolchain and checks

- Zig **0.15.2**. The primary platform is FreeBSD.
- Run before every pull request:
  - `zig fmt --check build.zig src`
  - `zig build test --summary all`
  - `zig build test -Doptimize=ReleaseSafe -Dslow-tests=true --summary all`
  - `zig build -Doptimize=ReleaseSafe`
  - `zig build bench -Doptimize=ReleaseSafe`
  - `sh test/smoke-test.sh`
- For changes to the audit log also run `sh test/audit-crash-test.sh` and
  `sh test/audit-disk-full-test.sh`. The disk-full test needs permission to
  attach memory disks and mount file systems. If it was not run, say so in the
  pull request.
- For changes to startup, reload or TLS files also run
  `sh test/startup-reload-test.sh`.

## Rules

- `doc/OPERATIONS.md`, `doc/ARCHITECTURE.md`, `doc/PROTOCOL.md`,
  `doc/SCHEMA.md` and `doc/design/` describe current behavior. A change in
  behavior updates them in the same pull request.
- `README.md` stays short: overview, build, quick start, tests and links.
  Operator reference goes in `doc/OPERATIONS.md`.
- Comments and documents say what is true now, briefly, without history.
- Nothing blocks an event-loop thread: commits, disk syncs, file reads and
  password cryptography run on their own threads.
- Every fix has a test that fails without it.
- No private keys are committed. Test certificates come from `test/pki/gen.sh`.
- Performance claims name the version, the build mode and the hardware they were
  measured on (`doc/BENCHMARKS.md`).
