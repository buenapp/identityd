#!/bin/sh
# Startup SIGHUP and TLS reload checks against a real identityd binary.
# Usage: sh test/startup-reload-test.sh <path-to-identityd> <path-to-idctl>
set -eu
IDENTITYD="${1:?identityd path required}"
IDCTL="${2:?idctl path required}"
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
WORKDIR=$(mktemp -d "${TMPDIR:-/tmp}/identityd-startup.XXXXXX")
PID=
WRITER=
KEY_FILE="$WORKDIR/credential.key"
"$IDCTL" keygen --out "$KEY_FILE" >/dev/null
KEY_FILE_TLS="$WORKDIR/credential-tls.key"
"$IDCTL" keygen --out "$KEY_FILE_TLS" >/dev/null
cleanup() {
    set +e
    if [ -n "$PID" ]; then
        kill -TERM "$PID" 2>/dev/null
        wait "$PID" 2>/dev/null
    fi
    if [ -n "$WRITER" ]; then
        kill -KILL "$WRITER" 2>/dev/null
    fi
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

start_default_hup() {
    config=$1
    log=$2
    python3 -c 'import os, signal, sys
signal.signal(signal.SIGHUP, signal.SIG_DFL)
os.execv(sys.argv[1], sys.argv[1:])' "$IDENTITYD" --config "$config" >>"$log" 2>&1 &
    START_PID=$!
}

wait_log() {
    log=$1
    text=$2
    i=0
    while [ "$i" -lt 200 ]; do
        if grep -qF "$text" "$log" 2>/dev/null; then
            return 0
        fi
        if ! kill -0 "$PID" 2>/dev/null; then
            echo "FAIL: daemon died waiting for '$text'" >&2
            cat "$log" >&2 || true
            return 1
        fi
        i=$((i + 1))
        sleep 0.05
    done
    echo "FAIL: log did not contain '$text'" >&2
    cat "$log" >&2 || true
    return 1
}

wait_socket() {
    socket=$1
    log=$2
    i=0
    while [ "$i" -lt 200 ]; do
        if [ -S "$socket" ]; then
            return 0
        fi
        if ! kill -0 "$PID" 2>/dev/null; then
            echo "FAIL: daemon died waiting for socket $socket" >&2
            cat "$log" >&2 || true
            return 1
        fi
        i=$((i + 1))
        sleep 0.05
    done
    echo "FAIL: socket $socket did not appear" >&2
    cat "$log" >&2 || true
    return 1
}

# Unix-only startup: hold config reading in a FIFO, send SIGHUP before the
# daemon has parsed its configuration, then let startup finish.
UNIX_CONFIG="$WORKDIR/unix.conf"
cat > "$UNIX_CONFIG" <<EOF
[server]
socket = $WORKDIR/unix.sock
[credentials]
key_file = $KEY_FILE
[database]
path = $WORKDIR/unix-db
[client.smoke]
uid = $(id -u)
audit_read = false
EOF
mkfifo "$WORKDIR/unix-config.fifo" "$WORKDIR/unix-ready" "$WORKDIR/unix-release"
(
    exec 3>"$WORKDIR/unix-config.fifo"
    printf 'ready\n' > "$WORKDIR/unix-ready"
    read _ < "$WORKDIR/unix-release"
    cat "$UNIX_CONFIG" >&3
    exec 3>&-
) &
WRITER=$!
start_default_hup "$WORKDIR/unix-config.fifo" "$WORKDIR/unix.log"
PID=$START_PID
read _ < "$WORKDIR/unix-ready"
kill -HUP "$PID"
printf 'go\n' > "$WORKDIR/unix-release"
if ! wait "$WRITER"; then
    echo "FAIL: daemon exited on startup SIGHUP before config was released" >&2
    cat "$WORKDIR/unix.log" >&2 || true
    exit 1
fi
WRITER=
wait_socket "$WORKDIR/unix.sock" "$WORKDIR/unix.log"
wait_log "$WORKDIR/unix.log" "SIGHUP: no TLS listener configured; TLS not reloaded"
# A FIFO at the config path must be refused without blocking reload or shutdown.
kill -HUP "$PID"
wait_log "$WORKDIR/unix.log" "audit_read permission reload failed (ConfigNotRegularFile)"
if ! kill -0 "$PID" 2>/dev/null; then
    echo "FAIL: daemon died on FIFO config permission reload" >&2
    exit 1
fi
# Replace the now-unneeded FIFO path with a regular config file at the same path.
FIFO_CONFIG="$WORKDIR/unix-config.fifo"
rm "$FIFO_CONFIG"
cp "$UNIX_CONFIG" "$FIFO_CONFIG"
if [ ! -f "$FIFO_CONFIG" ] || [ -p "$FIFO_CONFIG" ]; then
    echo "FAIL: could not place regular config at daemon config path" >&2
    exit 1
fi
if "$IDCTL" --socket "$WORKDIR/unix.sock" audit status >"$WORKDIR/audit-denied.out" 2>&1; then
    echo "FAIL: audit status succeeded without audit_read before reload" >&2
    exit 1
fi
if ! grep -qF "AuditForbidden" "$WORKDIR/audit-denied.out"; then
    echo "FAIL: audit refusal did not name AuditForbidden" >&2
    cat "$WORKDIR/audit-denied.out" >&2
    exit 1
fi
python3 - "$FIFO_CONFIG" <<'PY'
import sys
path = sys.argv[1]
text = open(path, encoding="utf-8").read()
assert "audit_read = false" in text
open(path, "w", encoding="utf-8").write(text.replace("audit_read = false", "audit_read = true"))
PY
kill -HUP "$PID"
wait_log "$WORKDIR/unix.log" "audit_read permissions reloaded"
if ! "$IDCTL" --socket "$WORKDIR/unix.sock" audit status >"$WORKDIR/audit-allowed.json" 2>&1; then
    echo "FAIL: audit status failed after SIGHUP granted audit_read" >&2
    cat "$WORKDIR/audit-allowed.json" >&2
    exit 1
fi
python3 - "$WORKDIR/audit-allowed.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "record_count" in d and d["retention"] == 365, d
assert isinstance(d["file_size_bytes"], int) and d["file_size_bytes"] > 0, d
assert isinstance(d["fs_available_bytes"], int), d
assert d["warning_state"] in ("ok", "warning"), d
PY

# SIGHUP changing [audit] retention_days does not change startup-only retention,
# while audit_read from the same SIGHUP still reloads.
python3 - "$FIFO_CONFIG" <<'PY'
import sys
path = sys.argv[1]
text = open(path, encoding="utf-8").read()
assert "audit_read = true" in text
text = text.replace("audit_read = true", "audit_read = false") + "\n[audit]\nretention_days = 30\n"
open(path, "w", encoding="utf-8").write(text)
PY
kill -HUP "$PID"
i=0
while [ "$i" -lt 100 ]; do
    if ! "$IDCTL" --socket "$WORKDIR/unix.sock" audit status >"$WORKDIR/sighup-ret-denied" 2>&1; then
        break
    fi
    i=$((i + 1))
    sleep 0.05
done
grep -q "AuditForbidden" "$WORKDIR/sighup-ret-denied" || {
    echo "FAIL: SIGHUP after editing [audit] retention_days did not reload audit_read" >&2
    cat "$WORKDIR/sighup-ret-denied" >&2 || true
    exit 1
}
python3 - "$FIFO_CONFIG" <<'PY'
import sys
path = sys.argv[1]
text = open(path, encoding="utf-8").read()
text = text.replace("audit_read = false", "audit_read = true")
open(path, "w", encoding="utf-8").write(text)
PY
kill -HUP "$PID"
i=0
while [ "$i" -lt 100 ]; do
    if "$IDCTL" --socket "$WORKDIR/unix.sock" audit status >"$WORKDIR/sighup-ret-allowed.json" 2>&1; then
        break
    fi
    i=$((i + 1))
    sleep 0.05
done
python3 - "$WORKDIR/sighup-ret-allowed.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d["retention"] == 365, d
PY
kill -TERM "$PID"
wait "$PID"
PID=
echo "PASS retention_days is startup-only across SIGHUP"
echo "PASS unix-only startup SIGHUP survived and reloaded audit_read permission"

# TLS startup: hold the CRL file read in a FIFO after cert, key and client_ca
# have been read; replace the cert/key files, send SIGHUP, then release the
# CRL and check that the queued reload serves the new certificate.
PKI="$WORKDIR/pki"
mkdir -p "$PKI"
sh "$SCRIPT_DIR/pki/gen.sh" "$PKI" smoke >/dev/null 2>&1
cat "$PKI/server.pem" "$PKI/ca-issuing.pem" > "$PKI/server-chain.pem"
cat > "$PKI/crl.cnf" <<EOF
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = $PKI
database = \$dir/index.txt
new_certs_dir = \$dir
certificate = \$dir/ca-issuing.pem
private_key = \$dir/ca-issuing.key
serial = \$dir/serial
crlnumber = \$dir/crlnumber
default_md = sha256
default_crl_days = 30
policy = policy_any
[ policy_any ]
commonName = supplied
EOF
: > "$PKI/index.txt"
echo 01 > "$PKI/serial"
echo 01 > "$PKI/crlnumber"
openssl ca -config "$PKI/crl.cnf" -gencrl -crl_lastupdate 20200101000000Z \
    -crl_nextupdate 20991231235959Z -out "$PKI/crl-regular.pem" -batch >/dev/null 2>&1
cat > "$PKI/variants.cnf" <<'EOF'
[newServer]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:new.example
authorityKeyIdentifier = keyid
EOF
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
    -out "$PKI/new-server.key" >/dev/null 2>&1
openssl req -new -key "$PKI/new-server.key" -subj "/CN=new.example" \
    -out "$PKI/new-server.csr" >/dev/null 2>&1
openssl x509 -req -in "$PKI/new-server.csr" -CA "$PKI/ca-issuing.pem" \
    -CAkey "$PKI/ca-issuing.key" -CAcreateserial -days 30 -sha256 \
    -extfile "$PKI/variants.cnf" -extensions newServer \
    -out "$PKI/new-server.pem" >/dev/null 2>&1
cat "$PKI/new-server.pem" "$PKI/ca-issuing.pem" > "$PKI/new-chain.pem"
PORT=$(python3 -c 'import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()')
TLS_SOCKET="$WORKDIR/tls.sock"
TLS_CONFIG="$WORKDIR/tls.conf"
cat > "$TLS_CONFIG" <<EOF
[server]
socket = $TLS_SOCKET
listen = 127.0.0.1:$PORT
workers = 1
crypto_threads = 1
max_connections = 64
[credentials]
key_file = $KEY_FILE_TLS
[database]
path = $WORKDIR/tls-db
[tls]
cert = $PKI/server-chain.pem
key = $PKI/server.key
client_ca = $PKI/ca-issuing.pem
crl = $PKI/client.crl
ktls = prefer
max_tls_connections = 64
[client.smoke]
cert_uri = identityd:client/smoke
[client.admin]
uid = $(id -u)
EOF
mkfifo "$PKI/client.crl" "$WORKDIR/crl-ready" "$WORKDIR/crl-release"
(
    exec 3>"$PKI/client.crl"
    printf 'ready\n' > "$WORKDIR/crl-ready"
    read _ < "$WORKDIR/crl-release"
    cat "$PKI/crl-regular.pem" >&3
    exec 3>&-
) &
WRITER=$!
start_default_hup "$TLS_CONFIG" "$WORKDIR/tls.log"
PID=$START_PID
read _ < "$WORKDIR/crl-ready"
cp "$PKI/new-chain.pem" "$PKI/server-chain.pem"
cp "$PKI/new-server.key" "$PKI/server.key"
rm "$PKI/client.crl"
cp "$PKI/crl-regular.pem" "$PKI/client.crl"
kill -HUP "$PID"
kill -HUP "$PID"
printf 'go\n' > "$WORKDIR/crl-release"
if ! wait "$WRITER"; then
    echo "FAIL: daemon exited on startup SIGHUP before CRL was released" >&2
    cat "$WORKDIR/tls.log" >&2 || true
    exit 1
fi
WRITER=
wait_socket "$TLS_SOCKET" "$WORKDIR/tls.log"
wait_log "$WORKDIR/tls.log" "TLS configuration reloaded"
SUBJECT=$(openssl s_client -connect "127.0.0.1:$PORT" \
    -cert "$PKI/client.pem" -key "$PKI/client.key" \
    -CAfile "$PKI/ca-root.pem" -tls1_3 </dev/null 2>/dev/null |
    openssl x509 -noout -subject 2>/dev/null || true)
case $SUBJECT in
    *CN=new.example*) ;;
    *)
        echo "FAIL: server did not present reloaded certificate: $SUBJECT" >&2
        cat "$WORKDIR/tls.log" >&2 || true
        exit 1
        ;;
esac
openssl pkey -in "$PKI/server.key" -aes-256-cbc -passout pass:test \
    -out "$PKI/server-encrypted.key" >/dev/null 2>&1
cp "$PKI/server-encrypted.key" "$PKI/server.key"
kill -HUP "$PID"
wait_log "$WORKDIR/tls.log" \
    "TLS reload failed: [tls] key $PKI/server.key: the key is encrypted, "\
"a key without a passphrase is needed; keeping current TLS configuration"
if grep -qF "Enter PEM pass phrase" "$WORKDIR/tls.log"; then
    echo "FAIL: encrypted reload key prompted for a passphrase" >&2
    cat "$WORKDIR/tls.log" >&2
    exit 1
fi
if ! kill -0 "$PID" 2>/dev/null; then
    echo "FAIL: daemon exited after encrypted reload key" >&2
    cat "$WORKDIR/tls.log" >&2
    exit 1
fi
echo "PASS encrypted reload key fails without prompting and keeps the current TLS configuration"
kill -TERM "$PID"
wait "$PID"
PID=
echo "PASS startup SIGHUP survived and loaded changed TLS files"
