# identityd

`identityd` is an identity database server written in Zig on LMDB. It serves identity and group
documents, typed directed edges and graph queries, plus credentials: Argon2id passwords with
SCRAM-SHA-256 material for SASL servers, and TOTP secrets with single-use step tracking.
Credentials are always encrypted at rest.

Clients use a compact binary protocol over a Unix stream socket or TCP with mandatory TLS 1.3
client certificates. `idctl` is the management CLI. The server runs event-loop workers across the
available cores, a group-commit writer thread, and a separate pool for password cryptography.

Guides and an introduction are at <https://identityd.net>.

## Requirements

- FreeBSD 15 or newer (the daemon links the base system OpenSSL 3.5)
- Zig 0.15.2 to build

## Build and install

```sh
zig build -Doptimize=ReleaseSafe --prefix /usr/local
```

This installs `sbin/identityd`, `bin/idctl` and `etc/identityd/identityd.conf.sample`. Release
builds use ReleaseSafe, which keeps assertions and runtime safety checks enabled. The FreeBSD
service script is `etc/rc.d/identityd` in the source tree; a package installs it, `zig build` does
not.

## Quick start

Try the server as your own user, without installing it:

```sh
zig build -Doptimize=ReleaseSafe
export PATH="$PWD/zig-out/sbin:$PWD/zig-out/bin:$PATH"

TEST="$HOME/identityd-test"
mkdir -m 700 "$TEST" "$TEST/db"
idctl keygen --out "$TEST/credential.key"
cat > "$TEST/identityd.conf" <<EOF
[server]
socket = $TEST/identityd.sock

[database]
path = $TEST/db

[credentials]
key_file = $TEST/credential.key

[client.idctl]
uid = $(id -u)
EOF
identityd --config "$TEST/identityd.conf"
```

When it prints `identityd ready`, use a second terminal in the source directory:

```sh
SOCKET="$HOME/identityd-test/identityd.sock"
zig-out/bin/idctl --socket "$SOCKET" adduser alice "Alice Example" --email alice@example.com
zig-out/bin/idctl --socket "$SOCKET" getuser --email alice@example.com
```

In a FreeBSD jail the server needs `allow.mlock`. Keep a separate copy of the key file: without it
the stored credentials cannot be recovered.

## Tests

```sh
zig build test
zig build test -Doptimize=ReleaseSafe -Dslow-tests=true
sh test/install-test.sh        # the install step produces exactly the package files
sh test/smoke-test.sh          # needs the binaries from zig build
sh test/startup-reload-test.sh
sh test/audit-crash-test.sh    # kills real daemons with SIGKILL
sh test/audit-disk-full-test.sh
zig build bench                # builds identityd-bench
```

The disk-full test attaches a temporary FreeBSD memory disk and mounts UFS on it, so it needs
permission for both. It removes them on exit.

## Documentation

- [Operations](doc/OPERATIONS.md): configuration, TLS clients, key file, backup and restore, audit
  log, retention and expunge
- [Architecture](doc/ARCHITECTURE.md): process, execution and dataflow model
- [Protocol](doc/PROTOCOL.md): binary wire protocol
- [Schema](doc/SCHEMA.md): consumer data-modeling conventions
- [Benchmarks](doc/BENCHMARKS.md): benchmark method and measurements
- [Design documents](doc/design): credential encryption, TLS listener and client, backup and
  restore, audit log

## Status

Version 0.3.0. The server listens on Unix sockets with peer uid client matching and, when
`[server] listen` is set, on TCP with mandatory TLS 1.3 mutual authentication and kTLS offload
policy. Credentials are always encrypted at rest with a configured key file. The server supports
hot backup, offline restore and backup verification, and an append-only audit log with queries,
retention and expunge. 0.3.0 refuses a 0.2.6 database that contains data and leaves the stored
data unchanged; see [Upgrading from 0.2.6](doc/OPERATIONS.md#upgrading-from-026).

## License

BSD-2-Clause
