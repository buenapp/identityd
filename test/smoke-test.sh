#!/bin/sh
# smoke-test.sh: end-to-end integration test for identityd.
# Starts the daemon, exercises protocol operations through idctl, and validates results.
#
# Usage: sh test/smoke-test.sh [path-to-identityd] [path-to-idctl]
#
# Exit codes: 0 = all passed, 1 = failure

set -eu

IDENTITYD="${1:-./zig-out/sbin/identityd}"
IDCTL="${2:-./zig-out/bin/idctl}"
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
WORKDIR=$(mktemp -d "${TMPDIR:-/tmp}/identityd-smoke.XXXXXX")
SOCKET="$WORKDIR/identityd.sock"
DB="$WORKDIR/db"
BACKUP="$WORKDIR/backups"
PIDFILE="$WORKDIR/identityd.pid"
CONFIG="$WORKDIR/identityd.conf"
DAEMON_LOG="$WORKDIR/identityd.log"
READY_TRIES=50
PID=
TLS_PID=
PASS=0
FAIL=0
OUT=
RC=0

cleanup() {
    set +e
    if [ -n "$TLS_PID" ] && kill -0 "$TLS_PID" 2>>"$DAEMON_LOG"; then
        kill -TERM "$TLS_PID"
        wait "$TLS_PID"
    fi
    if [ -n "$PID" ] && kill -0 "$PID" 2>>"$DAEMON_LOG"; then
        kill -TERM "$PID"
        wait "$PID"
    fi
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

pass() {
    PASS=$((PASS + 1))
    printf "  \033[32mPASS\033[0m %s\n" "$1"
}

fail() {
    FAIL=$((FAIL + 1))
    printf "  \033[31mFAIL\033[0m %s: %s\n" "$1" "$2"
}

assert_eq() {
    if [ "$2" = "$3" ]; then
        pass "$1"
    else
        fail "$1" "expected '$3', got '$2'"
    fi
}

assert_contains() {
    if printf '%s\n' "$2" | grep -qF -- "$3"; then
        pass "$1"
    else
        fail "$1" "output does not contain '$3'"
    fi
}

assert_not_contains() {
    if printf '%s\n' "$2" | grep -qF -- "$3"; then
        fail "$1" "output contains '$3'"
    else
        pass "$1"
    fi
}

assert_status() {
    if [ "$2" -eq "$3" ]; then
        pass "$1"
    else
        fail "$1" "exit status $2 (expected $3)"
    fi
}

# Run idctl; its output is in OUT and its exit status in RC. A failed backup
# also prints its error text so CI logs show why the backup failed.
run_idctl() {
    if OUT=$("$IDCTL" --socket "$SOCKET" "$@" 2>&1); then RC=0; else RC=$?; fi
    if [ "$RC" -ne 0 ] && [ "${1:-}" = "backup" ]; then
        printf 'idctl backup failed (exit %s): %s\n' "$RC" "$OUT" >&2
    fi
}

# Run idctl over the test mutual-TLS listener.
run_idctl_tls() {
    if OUT=$("$IDCTL" --tls "$TLS_TARGET" \
        --tls-cert "$TLS_CERT" --tls-key "$TLS_KEY" --tls-ca "$TLS_CA" \
        --tls-server-uri identityd:server/main "$@" 2>&1); then
        RC=0
    else
        RC=$?
    fi
}

# Run idctl with caller-supplied TLS file options and no running daemon.
run_idctl_tls_with() {
    if OUT=$(timeout 10 "$IDCTL" --tls "$TLS_TARGET" \
        --tls-server-uri identityd:server/main "$@" backup 2>&1); then
        RC=0
    else
        RC=$?
    fi
}

assert_tls_file_error() {
    assert_status "$1 exit status" "$RC" 1
    assert_contains "$1 names option" "$OUT" "$2"
    assert_contains "$1 names path" "$OUT" "$3"
    assert_contains "$1 names reason" "$OUT" "$4"
    assert_not_contains "$1 is not a connect failure" "$OUT" "cannot connect"
}

# Run idctl with one password line on stdin.
run_idctl_with_password() {
    password=$1
    shift
    if OUT=$(printf '%s\n' "$password" | "$IDCTL" --socket "$SOCKET" "$@" 2>&1); then
        RC=0
    else
        RC=$?
    fi
}

# Run an offline idctl command (no daemon socket).
run_idctl_offline() {
    if OUT=$("$IDCTL" "$@" 2>&1); then
        RC=0
    else
        RC=$?
    fi
}

# Run identityd once; its output is in OUT and its exit status in RC.
run_identityd_offline() {
    if OUT=$("$IDENTITYD" "$@" 2>&1); then
        RC=0
    else
        RC=$?
    fi
}

# Run an offline idctl command under a specific umask in a subshell.
run_idctl_offline_umask() {
    mask=$1
    shift
    if OUT=$( (umask "$mask"; "$IDCTL" "$@") 2>&1 ); then
        RC=0
    else
        RC=$?
    fi
}

start_daemon() {
    DAEMON_CFG="${1:-$CONFIG}"
    "$IDENTITYD" --config "$DAEMON_CFG" --pid-file "$PIDFILE" >>"$DAEMON_LOG" 2>&1 &
    PID=$!
    ready=0
    try=0
    while [ "$try" -lt "$READY_TRIES" ]; do
        if [ -S "$SOCKET" ]; then
            ready=1
            break
        fi
        sleep 0.1
        try=$((try + 1))
    done
    if [ "$ready" -ne 1 ]; then
        printf "ERROR: identityd did not create %s; see %s\n" "$SOCKET" "$DAEMON_LOG"
        exit 1
    fi
    answers=0
    try=0
    while [ "$try" -lt "$READY_TRIES" ]; do
        run_idctl getuser nonexistent
        if [ "$RC" -eq 1 ]; then
            case $OUT in
                "error: not found ("*)
                    answers=1
                    break
                    ;;
                *) ;;
            esac
        fi
        sleep 0.1
        try=$((try + 1))
    done
    if [ "$answers" -ne 1 ]; then
        printf "ERROR: identityd did not answer its startup probe; see %s\n" "$DAEMON_LOG"
        exit 1
    fi
}

stop_daemon() {
    kill -TERM "$PID"
    if wait "$PID"; then STOP_RC=0; else STOP_RC=$?; fi
    assert_status "daemon SIGTERM exit status" "$STOP_RC" 0
    if [ ! -e "$SOCKET" ]; then
        pass "socket removed on shutdown"
    else
        fail "socket removed on shutdown" "socket file remains"
    fi
    if [ ! -e "$PIDFILE" ]; then
        pass "pid file removed on shutdown"
    else
        fail "pid file removed on shutdown" "pid file remains"
    fi
    PID=
}

mkdir -p "$DB" "$BACKUP"
chmod 700 "$BACKUP"
cat > "$CONFIG" <<EOF
[server]
socket = $SOCKET
[credentials]
key_file = $WORKDIR/key-umask077
[database]
path = $DB
delete_edges_max = 1
[backup]
directory = $BACKUP
max_write_rate = 512M
[client.smoke]
uid = $(id -u)
backup = true
audit_read = true
EOF

# ============================================================================
# Key generation (offline, before the daemon starts)
# ============================================================================

printf "=== Key Generation ===\n"

KEY_UMASK0="$WORKDIR/key-umask0"
run_idctl_offline_umask 0 keygen --out "$KEY_UMASK0"
assert_status "keygen umask 0 status" "$RC" 0
assert_eq "keygen prints only the key id" "${#OUT}" 8
if printf '%s' "$OUT" | grep -Eq '^[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]$'; then
    pass "keygen output is a lowercase hex key id"
else
    fail "keygen output is a lowercase hex key id" "got '$OUT'"
fi
assert_eq "keygen umask 0 mode" "$(stat -f '%Lp' "$KEY_UMASK0")" "600"
assert_eq "keygen key file size" "$(wc -c < "$KEY_UMASK0" | tr -d ' ')" "94"

KEY_UMASK077="$WORKDIR/key-umask077"
run_idctl_offline_umask 077 keygen --out "$KEY_UMASK077"
assert_status "keygen umask 077 status" "$RC" 0
assert_eq "keygen umask 077 prints only the key id" "${#OUT}" 8
assert_eq "keygen umask 077 mode" "$(stat -f '%Lp' "$KEY_UMASK077")" "600"
assert_eq "keygen umask 077 key file size" "$(wc -c < "$KEY_UMASK077" | tr -d ' ')" "94"

KEY_EXISTING="$WORKDIR/key-existing"
printf 'keep this\n' > "$KEY_EXISTING"
run_idctl_offline keygen --out "$KEY_EXISTING"
assert_status "keygen refuses an existing path status" "$RC" 1
assert_contains "keygen existing path error" "$OUT" "idctl: keygen: $KEY_EXISTING: PathAlreadyExists"
assert_not_contains "keygen created-file error has no key bytes" "$OUT" "raw"
assert_eq "keygen keeps existing file" "$(cat "$KEY_EXISTING")" "keep this"

KEY_MISSING_DIR="$WORKDIR/missing-dir/key"
run_idctl_offline keygen --out "$KEY_MISSING_DIR"
assert_status "keygen missing directory status" "$RC" 1
assert_contains "keygen missing directory error names path" "$OUT" \
    "idctl: keygen: $KEY_MISSING_DIR: OpenFailed (open, errno 2)"
assert_not_contains "keygen missing directory error has no key bytes" "$OUT" "raw"
if [ ! -e "$WORKDIR/missing-dir" ]; then
    pass "keygen does not create a missing parent directory"
else
    fail "keygen does not create a missing parent directory" "parent directory exists"
fi

NOKEY_DB="$WORKDIR/nokey-db"
cat > "$WORKDIR/nokey.conf" <<EOF
[server]
socket = $WORKDIR/nokey.sock
[database]
path = $NOKEY_DB
[client.smoke]
uid = $(id -u)
EOF
run_identityd_offline --config "$WORKDIR/nokey.conf"
assert_status "daemon without key_file status" "$RC" 1
assert_contains "daemon without key_file names CredentialKeyRequired" "$OUT" "CredentialKeyRequired"
if [ ! -e "$NOKEY_DB" ]; then
    pass "daemon without key_file does not create the database directory"
else
    fail "daemon without key_file does not create the database directory" "directory exists"
fi

MISSING_KEY="$WORKDIR/missing.key"
MISSING_KEY_DB="$WORKDIR/missing-key-db"
cat > "$WORKDIR/missing-key.conf" <<EOF
[server]
socket = $WORKDIR/missing-key.sock
[credentials]
key_file = $MISSING_KEY
[database]
path = $MISSING_KEY_DB
[client.smoke]
uid = $(id -u)
EOF
run_identityd_offline --config "$WORKDIR/missing-key.conf"
assert_status "daemon with missing key file status" "$RC" 1
assert_contains "daemon missing key file names path" "$OUT" "$MISSING_KEY"
assert_contains "daemon missing key file reports OpenFailed" "$OUT" "OpenFailed"
if [ ! -e "$MISSING_KEY_DB" ]; then
    pass "daemon with missing key file does not create the database directory"
else
    fail "daemon with missing key file does not create the database directory" "directory exists"
fi

BAD_MODE_KEY="$WORKDIR/key-badmode"
cp "$KEY_UMASK077" "$BAD_MODE_KEY"
chmod 644 "$BAD_MODE_KEY"
BAD_MODE_DB="$WORKDIR/badmode-db"
cat > "$WORKDIR/badmode.conf" <<EOF
[server]
socket = $WORKDIR/badmode.sock
[credentials]
key_file = $BAD_MODE_KEY
[database]
path = $BAD_MODE_DB
[client.smoke]
uid = $(id -u)
EOF
run_identityd_offline --config "$WORKDIR/badmode.conf"
assert_status "daemon with bad key mode status" "$RC" 1
assert_contains "daemon bad key mode names error" "$OUT" "InvalidMode"
assert_contains "daemon bad key mode names expected owner and mode" "$OUT" "expected owner"
if [ ! -e "$BAD_MODE_DB" ]; then
    pass "daemon with bad key mode does not create the database directory"
else
    fail "daemon with bad key mode does not create the database directory" "directory exists"
fi

INSIDE_DB="$WORKDIR/inside-db"
mkdir -p "$INSIDE_DB"
cp "$KEY_UMASK077" "$INSIDE_DB/key"
cat > "$WORKDIR/inside.conf" <<EOF
[server]
socket = $WORKDIR/inside.sock
[credentials]
key_file = $INSIDE_DB/key
[database]
path = $INSIDE_DB
[client.smoke]
uid = $(id -u)
EOF
run_identityd_offline --config "$WORKDIR/inside.conf"
assert_status "daemon with key inside database directory status" "$RC" 1
assert_contains "daemon key inside database directory names both paths" "$OUT" \
    "$INSIDE_DB/key"
assert_contains "daemon key inside database directory refusal" "$OUT" \
    "must be outside database directory"

printf "Starting identityd...\n"
start_daemon
printf "identityd running (pid %s, socket %s)\n\n" "$PID" "$SOCKET"

# ============================================================================
# Identity operations
# ============================================================================

printf "=== Identity Operations ===\n"

run_idctl adduser alice "Alice Johnson" --email alice@example.com
assert_status "create identity status" "$RC" 0
assert_contains "create identity" "$OUT" "created identity: user:"
ALICE_ID=$(printf '%s' "$OUT" | sed -n 's/^created identity: //p')

run_idctl adduser alice "Alice Dup"
assert_status "create identity duplicate handle status" "$RC" 1
assert_contains "create identity duplicate handle" "$OUT" "already exists"

run_idctl getuser "$ALICE_ID"
assert_status "get identity status" "$RC" 0
assert_contains "get identity id" "$OUT" "id:           $ALICE_ID"
assert_contains "get identity display_name" "$OUT" "display_name: Alice Johnson"
assert_contains "get identity email" "$OUT" "email:        alice@example.com"
assert_contains "get identity handle" "$OUT" "handle:       alice"
assert_not_contains "get identity no leak" "$OUT" "leaked"

run_idctl getuser --handle alice
assert_status "get identity by handle status" "$RC" 0
assert_contains "get identity by handle" "$OUT" "id:           $ALICE_ID"

run_idctl sethandle "$ALICE_ID" alice2
assert_status "set handle status" "$RC" 0
assert_contains "set handle" "$OUT" "handle set: $ALICE_ID -> alice2"
run_idctl getuser --handle alice
assert_status "old handle status" "$RC" 1
assert_contains "old handle not found" "$OUT" "not found"
run_idctl getuser --handle alice2
assert_status "new handle status" "$RC" 0
assert_contains "new handle resolves" "$OUT" "id:           $ALICE_ID"

run_idctl sethandle "$ALICE_ID" --clear
assert_status "clear handle status" "$RC" 0
assert_contains "clear handle" "$OUT" "handle cleared: $ALICE_ID"
run_idctl getuser --handle alice2
assert_status "cleared handle status" "$RC" 1
assert_contains "cleared handle not found" "$OUT" "not found"
run_idctl getuser "$ALICE_ID"
assert_status "cleared identity status" "$RC" 0
assert_contains "cleared handle absent" "$OUT" "handle:       (none)"

run_idctl getuser nonexistent
assert_status "get missing identity status" "$RC" 1
assert_contains "get identity not found" "$OUT" "not found"

run_idctl adduser bob "Bob Smith"
assert_status "create identity no email status" "$RC" 0
assert_contains "create identity no email" "$OUT" "created identity: user:"
BOB_ID=$(printf '%s' "$OUT" | sed -n 's/^created identity: //p')

run_idctl deluser "$BOB_ID"
assert_status "delete identity status" "$RC" 0
assert_contains "delete identity" "$OUT" "deleted identity: $BOB_ID"
run_idctl deluser "$BOB_ID"
assert_status "delete missing identity status" "$RC" 1
assert_contains "delete identity not found" "$OUT" "not found"

# ============================================================================
# Group operations
# ============================================================================

printf "\n=== Group Operations ===\n"

run_idctl addgroup eng --description "Engineering department" --type group
assert_status "create group status" "$RC" 0
assert_contains "create group" "$OUT" "created group: group:"
ENG_ID=$(printf '%s' "$OUT" | sed -n 's/^created group: //p')

run_idctl addgroup admin-role --type role
assert_status "create role status" "$RC" 0
assert_contains "create role" "$OUT" "created group: group:"
ROLE_ID=$(printf '%s' "$OUT" | sed -n 's/^created group: //p')

run_idctl addgroup eng
assert_status "create duplicate group status" "$RC" 1
assert_contains "create group duplicate name" "$OUT" "already exists"

run_idctl getgroup "$ENG_ID"
assert_status "get group status" "$RC" 0
assert_contains "get group id" "$OUT" "id:          $ENG_ID"
assert_contains "get group name" "$OUT" "name:        eng"
assert_contains "get group description" "$OUT" "description: Engineering department"
assert_contains "get group type" "$OUT" "group_type:  0"
run_idctl getgroup --name eng
assert_status "get group by name status" "$RC" 0
assert_contains "get group by name" "$OUT" "id:          $ENG_ID"
run_idctl getuser --email alice@example.com
assert_status "get user by email status" "$RC" 0
assert_contains "get user by email" "$OUT" "id:           $ALICE_ID"

run_idctl delgroup "$ROLE_ID"
assert_status "delete group status" "$RC" 0
assert_contains "delete group" "$OUT" "deleted group: $ROLE_ID"
run_idctl delgroup "$ROLE_ID"
assert_status "delete missing group status" "$RC" 1
assert_contains "delete group not found" "$OUT" "not found"

# ============================================================================
# Edge operations
# ============================================================================

printf "\n=== Edge Operations ===\n"

run_idctl adduser charlie "Charlie"
assert_status "create charlie status" "$RC" 0
CHARLIE_ID=$(printf '%s' "$OUT" | sed -n 's/^created identity: //p')
run_idctl adduser diana "Diana"
assert_status "create diana status" "$RC" 0
DIANA_ID=$(printf '%s' "$OUT" | sed -n 's/^created identity: //p')
run_idctl addgroup devteam
assert_status "create devteam status" "$RC" 0
DEVTEAM_ID=$(printf '%s' "$OUT" | sed -n 's/^created group: //p')

run_idctl addedge "$ALICE_ID" member_of "$ENG_ID" --data '{"role":"lead"}'
assert_status "add edge status" "$RC" 0
assert_contains "add edge" "$OUT" "added edge: $ALICE_ID --[member_of]--> $ENG_ID"

run_idctl addedge "$CHARLIE_ID" member_of "$DEVTEAM_ID"
assert_status "add charlie edge status" "$RC" 0
run_idctl addedge "$DIANA_ID" member_of "$DEVTEAM_ID"
assert_status "add diana edge status" "$RC" 0
run_idctl addedge "$DEVTEAM_ID" part_of "$ENG_ID"
assert_status "add devteam edge status" "$RC" 0

run_idctl hasedge "$ALICE_ID" member_of "$ENG_ID"
assert_status "has edge status" "$RC" 0
assert_eq "has edge (exists)" "$OUT" "true"
run_idctl getedge "$ALICE_ID" member_of "$ENG_ID"
assert_status "get edge status" "$RC" 0
assert_eq "get edge data" "$OUT" "{\"role\":\"lead\"}"
run_idctl reachable "$ALICE_ID" member_of
assert_status "reachable status" "$RC" 0
assert_contains "reachable lists group" "$OUT" "$ENG_ID"
run_idctl hasedge "$ALICE_ID" member_of "$DEVTEAM_ID"
assert_status "has missing edge status" "$RC" 0
assert_eq "has edge (not exists)" "$OUT" "false"

run_idctl deledge "$ALICE_ID" member_of "$ENG_ID"
assert_status "remove edge status" "$RC" 0
assert_contains "remove edge" "$OUT" "removed edge"
run_idctl hasedge "$ALICE_ID" member_of "$ENG_ID"
assert_status "has removed edge status" "$RC" 0
assert_eq "has edge after removal" "$OUT" "false"

# ============================================================================
# Graph query operations
# ============================================================================

printf "\n=== Graph Queries ===\n"

run_idctl addedge "$ALICE_ID" member_of "$ENG_ID"
assert_status "re-add edge status" "$RC" 0
run_idctl haspath "$ALICE_ID" "$ENG_ID" member_of --depth 1
assert_status "has path direct status" "$RC" 0
assert_eq "has path direct" "$OUT" "true"
run_idctl haspath "$CHARLIE_ID" "$ENG_ID" member_of --depth 3
assert_status "has path single-type status" "$RC" 0
assert_eq "has path single-type (no transitive)" "$OUT" "false"
run_idctl haspath "$DEVTEAM_ID" "$ENG_ID" part_of --depth 2
assert_status "has path part_of status" "$RC" 0
assert_eq "has path part_of" "$OUT" "true"
run_idctl haspath "$ALICE_ID" "$DIANA_ID" member_of --depth 5
assert_status "has missing path status" "$RC" 0
assert_eq "has path (no path)" "$OUT" "false"

# ============================================================================
# Delete with edges (delete_edges_max = 1 in this configuration)
# ============================================================================

printf "\n=== Delete With Edges ===\n"

run_idctl deluser "$CHARLIE_ID"
assert_status "delete identity with one edge status" "$RC" 0
assert_contains "delete identity with one edge" "$OUT" "deleted identity: $CHARLIE_ID"
run_idctl hasedge "$CHARLIE_ID" member_of "$DEVTEAM_ID"
assert_status "edge removed status" "$RC" 0
assert_eq "edge removed with its identity" "$OUT" "false"

run_idctl delgroup "$DEVTEAM_ID"
assert_status "delete group above edge limit status" "$RC" 1
assert_contains "delete group above delete_edges_max" "$OUT" "has edges"
run_idctl hasedge "$DEVTEAM_ID" part_of "$ENG_ID"
assert_status "kept edge status" "$RC" 0
assert_eq "refused delete keeps the edges" "$OUT" "true"

# ============================================================================
# Credential operations
# ============================================================================

printf "\n=== Credentials ===\n"

run_idctl adduser creduser "Credential User"
assert_status "create credential user status" "$RC" 0
CRED_ID=$(printf '%s' "$OUT" | sed -n 's/^created identity: //p')

run_idctl_with_password pw-one passwd "$CRED_ID"
assert_status "passwd status" "$RC" 0
assert_contains "passwd" "$OUT" "password set: $CRED_ID"
run_idctl_with_password pw-one verify "$CRED_ID"
assert_status "verify correct password status" "$RC" 0
assert_eq "verify correct password" "$OUT" "true"
run_idctl_with_password pw-two verify "$CRED_ID"
assert_status "verify wrong password status" "$RC" 0
assert_eq "verify wrong password" "$OUT" "false"
run_idctl_with_password pw-one verify user:missing
assert_status "verify unknown id status" "$RC" 0
assert_eq "verify unknown id" "$OUT" "false"

run_idctl totp "$CRED_ID"
assert_status "totp enroll status" "$RC" 0
SECRET=
case $OUT in
    "secret: "*) SECRET=${OUT#secret: } ;;
    *) SECRET= ;;
esac
SECRET_VALID=1
if [ "${#SECRET}" -ne 32 ]; then SECRET_VALID=0; fi
case $SECRET in
    *[!A-Z2-7]*|'') SECRET_VALID=0 ;;
    *) ;;
esac
if [ "$SECRET_VALID" -eq 1 ]; then
    pass "totp prints a 32-character base32 secret"
else
    fail "totp prints a 32-character base32 secret" "got '$OUT'"
fi

run_idctl totp "$CRED_ID" --verify 12345
assert_status "totp short code status" "$RC" 1
assert_eq "totp short code error" "$OUT" "error: invalid_request: InvalidCode (verify totp)"

run_idctl rmcred "$CRED_ID" password
assert_status "rmcred password status" "$RC" 0
assert_contains "rmcred password" "$OUT" "removed password credential: $CRED_ID"
run_idctl_with_password pw-one verify "$CRED_ID"
assert_status "verify after rmcred status" "$RC" 0
assert_eq "verify after rmcred" "$OUT" "false"

run_idctl rmcred "$CRED_ID" bogus
assert_status "rmcred unknown kind status" "$RC" 2
assert_contains "rmcred unknown kind" "$OUT" "unknown credential kind"

run_idctl_with_password pw-one passwd "$CRED_ID"
assert_status "passwd before delete status" "$RC" 0
run_idctl deluser "$CRED_ID"
assert_status "delete credential user status" "$RC" 0
run_idctl_with_password pw-one verify "$CRED_ID"
assert_status "verify deleted user status" "$RC" 0
assert_eq "verify deleted user" "$OUT" "false"

# ============================================================================
# Concurrent idctl clients
# ============================================================================

printf "\n=== Concurrency ===\n"

CONCURRENT_PIDS=
i=1
while [ "$i" -le 8 ]; do
    "$IDCTL" --socket "$SOCKET" adduser "cu$i" "Concurrent $i" >"$WORKDIR/cu$i.out" 2>&1 &
    CONCURRENT_PIDS="$CONCURRENT_PIDS $!"
    i=$((i + 1))
done
for child in $CONCURRENT_PIDS; do
    if wait "$child"; then CHILD_RC=0; else CHILD_RC=$?; fi
    assert_status "concurrent adduser $child exit" "$CHILD_RC" 0
done
i=1
while [ "$i" -le 8 ]; do
    run_idctl getuser --handle "cu$i"
    assert_status "resolve concurrent handle cu$i status" "$RC" 0
    assert_contains "resolve concurrent handle cu$i" "$OUT" "id:           user:"
    i=$((i + 1))
done

# ============================================================================
# Hot backup
# ============================================================================

printf "\n=== Backup ===\n"

run_idctl backup
assert_status "backup status" "$RC" 0
BACKUP_PATH=$OUT
case $BACKUP_PATH in
    "$BACKUP"/backup-*) pass "backup path under configured directory" ;;
    *) fail "backup path under configured directory" "got '$BACKUP_PATH'" ;;
esac
assert_eq "backup directory mode" "$(stat -f '%Lp' "$BACKUP_PATH")" "700"
assert_eq "backup data mode" "$(stat -f '%Lp' "$BACKUP_PATH/data.mdb")" "600"
assert_eq "backup manifest mode" "$(stat -f '%Lp' "$BACKUP_PATH/manifest")" "600"
assert_eq "backup contains exactly data and manifest" \
    "$(ls -A "$BACKUP_PATH" | sort | tr '\n' ' ')" "data.mdb manifest "
MANIFEST_SIZE=$(awk '/^data-size /{print $2}' "$BACKUP_PATH/manifest")
ACTUAL_SIZE=$(wc -c < "$BACKUP_PATH/data.mdb" | tr -d ' ')
assert_eq "backup manifest size matches data" "$MANIFEST_SIZE" "$ACTUAL_SIZE"
MANIFEST_SHA=$(awk '/^data-sha256 /{print $2}' "$BACKUP_PATH/manifest")
ACTUAL_SHA=$(sha256 -q "$BACKUP_PATH/data.mdb")
assert_eq "backup manifest digest matches data" "$MANIFEST_SHA" "$ACTUAL_SHA"
assert_eq "backup manifest header" "$(sed -n '1p' "$BACKUP_PATH/manifest")" "identityd-backup-v1"
assert_eq "backup manifest format" "$(sed -n '2p' "$BACKUP_PATH/manifest")" "format 1"

SECOND_BACKUP_DB="$WORKDIR/second-backup-db"
SECOND_BACKUP_SOCKET="$WORKDIR/second-backup.sock"
SECOND_BACKUP_PID="$WORKDIR/second-backup.pid"
mkdir -p "$SECOND_BACKUP_DB"
cat > "$WORKDIR/second-backup.conf" <<EOF2
[server]
socket = $SECOND_BACKUP_SOCKET
[credentials]
key_file = $KEY_UMASK077
[database]
path = $SECOND_BACKUP_DB
[backup]
directory = $BACKUP
[client.smoke]
uid = $(id -u)
backup = true
EOF2
mkdir -p "$BACKUP/.tmp-locked-1"
printf 'keep' > "$BACKUP/.tmp-locked-1/data.mdb"
"$IDENTITYD" --config "$WORKDIR/second-backup.conf" --pid-file "$SECOND_BACKUP_PID" \
    >"$WORKDIR/second-backup.log" 2>&1 &
SECOND_BACKUP_DAEMON=$!
try=0
while [ ! -S "$SECOND_BACKUP_SOCKET" ] && [ "$try" -lt "$READY_TRIES" ]; do
    sleep 0.1
    try=$((try + 1))
done
assert_contains "second daemon logs backup lock contention" \
    "$(cat "$WORKDIR/second-backup.log")" "BackupDirectoryInUse"
if OUT=$("$IDCTL" --socket "$SECOND_BACKUP_SOCKET" backup 2>&1); then SECOND_BACKUP_RC=0; else SECOND_BACKUP_RC=$?; fi
assert_status "backup on locked-out daemon status" "$SECOND_BACKUP_RC" 1
assert_contains "backup on locked-out daemon is disabled" "$OUT" "BackupDisabled"
if [ -f "$BACKUP/.tmp-locked-1/data.mdb" ]; then
    pass "locked-out daemon leaves live temp entries"
else
    fail "locked-out daemon leaves live temp entries" "temp was removed"
fi
kill -TERM "$SECOND_BACKUP_DAEMON"
if wait "$SECOND_BACKUP_DAEMON"; then SECOND_BACKUP_STOP=0; else SECOND_BACKUP_STOP=$?; fi
assert_status "second backup daemon shutdown status" "$SECOND_BACKUP_STOP" 0
if [ ! -e "$SECOND_BACKUP_PID" ]; then
    pass "second daemon removes its pid file"
else
    fail "second daemon removes its pid file" "pid file remains"
fi
rm -rf "$BACKUP/.tmp-locked-1"
run_idctl backup
assert_status "first daemon backup still works after contention" "$RC" 0
BACKUP_PATH=$OUT
assert_contains "second backup path under configured directory" "$BACKUP_PATH" "$BACKUP"

if grep -q -- '-p ${pidfile}' "$SCRIPT_DIR/../etc/rc.d/identityd"; then
    fail "rc.d does not use daemon(8) -p" "found -p pidfile"
else
    pass "rc.d does not use daemon(8) -p"
fi
if grep -q -- '--pid-file ${pidfile}' "$SCRIPT_DIR/../etc/rc.d/identityd"; then
    pass "rc.d passes --pid-file to identityd"
else
    fail "rc.d passes --pid-file to identityd" "missing --pid-file"
fi
if grep -Eq '^[[:space:]]*command_args=.*[[:space:]]-u([[:space:]]|=|$)' "$SCRIPT_DIR/../etc/rc.d/identityd"; then
    fail "rc.d does not pass -u to daemon(8)" "found -u in daemon command_args"
else
    pass "rc.d does not pass -u to daemon(8)"
fi
if sh -n "$SCRIPT_DIR/../etc/rc.d/identityd"; then
    pass "rc.d script passes sh -n syntax check"
else
    fail "rc.d script passes sh -n syntax check" "sh -n failed"
fi

# ============================================================================
# Restore verification
# ============================================================================

printf "\n=== Restore Check ===\n"

CHECK_DIR_BEFORE=$(stat -f '%m %Lp %u' "$BACKUP_PATH")
CHECK_DATA_BEFORE=$(stat -f '%m %Lp %u %z %i' "$BACKUP_PATH/data.mdb")
CHECK_MANIFEST_BEFORE=$(stat -f '%m %Lp %u %z %i' "$BACKUP_PATH/manifest")
CHECK_LIST_BEFORE=$(ls -A "$BACKUP_PATH" | sort | tr '\n' ' ')

run_idctl_offline restore --check --config "$CONFIG" --backup "$BACKUP_PATH"
assert_status "restore --check status" "$RC" 0
assert_contains "restore --check path" "$OUT" "path: $BACKUP_PATH"
assert_contains "restore --check creation time" "$OUT" "creation time: "
assert_contains "restore --check size" "$OUT" "size: "
assert_contains "restore --check digest" "$OUT" "digest: "
assert_contains "restore --check records" "$OUT" "records: identities="
assert_contains "restore --check credential count" "$OUT" "credentials: "
assert_contains "restore --check key ids" "$OUT" "key ids:"
assert_contains "restore --check map size note" "$OUT" "map size:"
assert_contains "restore --check verified yes" "$OUT" "verified: yes"
assert_not_contains "restore --check does not claim partial verification" "$OUT" "not fully verified"

CHECK_DIR_AFTER=$(stat -f '%m %Lp %u' "$BACKUP_PATH")
CHECK_DATA_AFTER=$(stat -f '%m %Lp %u %z %i' "$BACKUP_PATH/data.mdb")
CHECK_MANIFEST_AFTER=$(stat -f '%m %Lp %u %z %i' "$BACKUP_PATH/manifest")
CHECK_LIST_AFTER=$(ls -A "$BACKUP_PATH" | sort | tr '\n' ' ')
assert_eq "restore --check leaves backup directory unchanged" "$CHECK_DIR_BEFORE" "$CHECK_DIR_AFTER"
assert_eq "restore --check leaves data.mdb unchanged" "$CHECK_DATA_BEFORE" "$CHECK_DATA_AFTER"
assert_eq "restore --check leaves manifest unchanged" "$CHECK_MANIFEST_BEFORE" "$CHECK_MANIFEST_AFTER"
assert_eq "restore --check creates no files" "$CHECK_LIST_BEFORE" "$CHECK_LIST_AFTER"

run_idctl_offline restore --config "$CONFIG" --backup "$BACKUP_PATH"
assert_status "restore while daemon runs status" "$RC" 1
assert_contains "restore while daemon runs names DatabaseInUse" "$OUT" "DatabaseInUse"
assert_contains "restore while daemon runs target unchanged" "$OUT" "target: unchanged"

run_idctl_offline restore --backup "$BACKUP_PATH"
assert_status "restore usage error status" "$RC" 2
assert_contains "restore usage error names missing option" "$OUT" "missing option: --config"

MISSING_CHECK_KEY="$WORKDIR/missing-check-key"
cat > "$WORKDIR/check-missing-key.conf" <<EOF2
[server]
socket = $SOCKET
[credentials]
key_file = $MISSING_CHECK_KEY
[database]
path = $DB
[backup]
directory = $BACKUP
[client.smoke]
uid = $(id -u)
backup = true
EOF2
run_idctl_offline restore --check --config "$WORKDIR/check-missing-key.conf" --backup "$BACKUP_PATH"
assert_status "restore --check missing key status" "$RC" 1
assert_contains "restore --check missing key names CredentialChecksNotRun" "$OUT" "CredentialChecksNotRun"
assert_contains "restore --check missing key states checks not run" "$OUT" "credential checks were not run"
assert_contains "restore --check missing key not fully verified" "$OUT" "not fully verified"
assert_contains "restore --check missing key verified no" "$OUT" "verified: no"
assert_not_contains "restore --check missing key not verified yes" "$OUT" "verified: yes"
assert_contains "restore --check missing key still reports records" "$OUT" "records: identities="

"$IDCTL" --socket "$SOCKET" backup > "$WORKDIR/concurrent-backup-path" 2>"$WORKDIR/concurrent-backup.err" &
CHECK_BACKUP_PID=$!
CHECK_CONCURRENT_OK=1
CHECK_ITER=1
while [ "$CHECK_ITER" -le 5 ]; do
    if OUT=$("$IDCTL" restore --check --config "$CONFIG" --backup "$BACKUP_PATH" 2>&1); then
        CHECK_CONCURRENT_RC=0
    else
        CHECK_CONCURRENT_RC=$?
    fi
    if [ "$CHECK_CONCURRENT_RC" -ne 0 ]; then
        CHECK_CONCURRENT_OK=0
    fi
    CHECK_ITER=$((CHECK_ITER + 1))
done
if wait "$CHECK_BACKUP_PID"; then CHECK_BACKUP_RC=0; else CHECK_BACKUP_RC=$?; fi
assert_status "concurrent daemon backup status" "$CHECK_BACKUP_RC" 0
assert_eq "restore --check while daemon takes backup keeps passing" "$CHECK_CONCURRENT_OK" 1
CHECK_NEW_BACKUP=$(cat "$WORKDIR/concurrent-backup-path")
assert_contains "concurrent daemon backup path" "$CHECK_NEW_BACKUP" "$BACKUP/backup-"
run_idctl_offline restore --check --config "$CONFIG" --backup "$CHECK_NEW_BACKUP"
assert_status "restore --check new backup status" "$RC" 0
assert_contains "restore --check new backup verified yes" "$OUT" "verified: yes"

# Tight address space limits report OutOfMemory with its own message, never
# BackupDamaged and never a signal crash of the check child.
# Below ~20 MiB the OS C thread runtime itself cannot map libthr's initial
# thread for the full idctl binary before main runs; 32 MiB and 64 MiB both
# enter the check and exercise its own OutOfMemory handling.
for OOM_KB in 32768 65536; do
    if OUT=$(sh -c 'ulimit -v "$1" && exec "$2" restore --check --config "$3" --backup "$4"' sh "$OOM_KB" "$IDCTL" "$CONFIG" "$BACKUP_PATH" 2>&1); then
        RC=0
    else
        RC=$?
    fi
    assert_status "restore --check RLIMIT_AS ${OOM_KB}KB status" "$RC" 1
    assert_contains "restore --check RLIMIT_AS ${OOM_KB}KB names OutOfMemory" "$OUT" "OutOfMemory"
    assert_contains "restore --check RLIMIT_AS ${OOM_KB}KB says out of memory" "$OUT" "out of memory"
    assert_not_contains "restore --check RLIMIT_AS ${OOM_KB}KB never BackupDamaged" "$OUT" "BackupDamaged"
    assert_not_contains "restore --check RLIMIT_AS ${OOM_KB}KB never signal crash" "$OUT" "died from signal"
done

DAMAGED_BACKUP="$WORKDIR/backup-20260102T030405Z-1"
cp -Rp "$BACKUP_PATH" "$DAMAGED_BACKUP"
chmod 700 "$DAMAGED_BACKUP"
chmod 600 "$DAMAGED_BACKUP/data.mdb" "$DAMAGED_BACKUP/manifest"
printf 'Z' > "$WORKDIR/damage-byte"
dd if="$WORKDIR/damage-byte" of="$DAMAGED_BACKUP/data.mdb" bs=1 seek=0 conv=notrunc 2>/dev/null
run_idctl_offline restore --check --config "$CONFIG" --backup "$DAMAGED_BACKUP"
assert_status "restore --check damaged copy status" "$RC" 1
assert_contains "restore --check damaged copy names DigestMismatch" "$OUT" "DigestMismatch"
assert_contains "restore --check damaged copy names file" "$OUT" "file=data.mdb"
assert_not_contains "restore --check damaged copy not verified yes" "$OUT" "verified: yes"

# ============================================================================
# Single instance and stale socket recovery
# ============================================================================

printf "\n=== Instance Lifecycle ===\n"

SECOND_PIDFILE="$WORKDIR/second-identityd.pid"
"$IDENTITYD" --config "$CONFIG" --pid-file "$SECOND_PIDFILE" >>"$WORKDIR/second-identityd.log" 2>&1 &
SECOND_PID=$!
SECOND_ALIVE=1
try=0
while [ "$try" -lt "$READY_TRIES" ]; do
    if kill -0 "$SECOND_PID" 2>>"$DAEMON_LOG"; then
        sleep 0.1
        try=$((try + 1))
    else
        SECOND_ALIVE=0
        break
    fi
done
if [ "$SECOND_ALIVE" -eq 1 ]; then
    fail "second instance exits" "still running after $READY_TRIES tries"
    kill -KILL "$SECOND_PID"
    if wait "$SECOND_PID"; then SECOND_RC=0; else SECOND_RC=$?; fi
else
    if wait "$SECOND_PID"; then SECOND_RC=0; else SECOND_RC=$?; fi
    if [ "$SECOND_RC" -ne 0 ]; then
        pass "second instance exits nonzero"
    else
        fail "second instance exits nonzero" "exit status 0"
    fi
fi
SECOND_LOG=$(cat "$WORKDIR/second-identityd.log")
assert_contains "second instance logs the listener conflict" "$SECOND_LOG" "another instance is listening on"
if [ ! -e "$SECOND_PIDFILE" ]; then
    pass "startup failure removes its pid file"
else
    fail "startup failure removes its pid file" "pid file remains"
fi

# TLS listener port held by an unrelated plain TCP listener (no port sharing):
# must fail on the TLS step naming the TLS address, not the Unix socket.
TLSC_DIR="$WORKDIR/tls-port-conflict"
TLSC_SOCK="$TLSC_DIR/s.sock"
TLSC_PIDFILE="$TLSC_DIR/identityd.pid"
TLSC_LOG="$TLSC_DIR/daemon.log"
TLSC_PORTFILE="$TLSC_DIR/port"
mkdir -p "$TLSC_DIR/db"
sh "$SCRIPT_DIR/pki/gen.sh" "$TLSC_DIR/pki" smoke
cat "$TLSC_DIR/pki/server.pem" "$TLSC_DIR/pki/ca-issuing.pem" > "$TLSC_DIR/pki/server-chain.pem"

TLS_PID=
python3 - "$TLSC_PORTFILE" <<'PY' &
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
s.listen(8)
with open(sys.argv[1], "w") as f:
    f.write(str(s.getsockname()[1]))
    f.flush()
time.sleep(60)
PY
TLS_PID=$!
TLSC_HOLDER_PID=$TLS_PID
try=0
while [ "$try" -lt 100 ] && [ ! -s "$TLSC_PORTFILE" ]; do
    sleep 0.05
    try=$((try + 1))
done
TLSC_PORT=$(cat "$TLSC_PORTFILE" 2>/dev/null || echo "")
TLSC_TARGET="127.0.0.1:$TLSC_PORT"

cat > "$TLSC_DIR/identityd.conf" <<EOF
[server]
socket = $TLSC_SOCK
listen = $TLSC_TARGET
workers = 1
[credentials]
key_file = $KEY_UMASK077
[database]
path = $TLSC_DIR/db
[tls]
cert = $TLSC_DIR/pki/server-chain.pem
key = $TLSC_DIR/pki/server.key
client_ca = $TLSC_DIR/pki/ca-issuing.pem
ktls = prefer
handshake_threads = 1
[client.smoke]
uid = $(id -u)
cert_uri = identityd:client/smoke
EOF

TLSC_ALIVE=1
if [ -n "$TLSC_PORT" ] && kill -0 "$TLSC_HOLDER_PID" 2>/dev/null; then
    "$IDENTITYD" --config "$TLSC_DIR/identityd.conf" --pid-file "$TLSC_PIDFILE" >"$TLSC_LOG" 2>&1 &
    TLSC_DAEMON_PID=$!
    TLSC_ALIVE=1
    try=0
    while [ "$try" -lt 100 ]; do
        if ! kill -0 "$TLSC_DAEMON_PID" 2>/dev/null; then
            TLSC_ALIVE=0
            break
        fi
        sleep 0.05
        try=$((try + 1))
    done
    if [ "$TLSC_ALIVE" -eq 1 ]; then
        kill -KILL "$TLSC_DAEMON_PID" 2>/dev/null
        wait "$TLSC_DAEMON_PID" 2>/dev/null || true
        TLSC_RC=0
    else
        if wait "$TLSC_DAEMON_PID"; then TLSC_RC=0; else TLSC_RC=$?; fi
    fi
else
    TLSC_RC=0
fi

kill -TERM "$TLSC_HOLDER_PID" 2>/dev/null || true
wait "$TLSC_HOLDER_PID" 2>/dev/null || true
TLS_PID=

if [ -n "$TLSC_PORT" ] && [ "$TLSC_ALIVE" -eq 0 ] && [ "$TLSC_RC" -ne 0 ]; then
    pass "TLS port held by another program daemon exits nonzero"
else
    fail "TLS port held by another program daemon exits nonzero" "rc=$TLSC_RC alive=$TLSC_ALIVE port=$TLSC_PORT"
fi
TLSC_LOG_TEXT=$(cat "$TLSC_LOG" 2>/dev/null || echo "")
assert_contains "TLS port conflict log names TLS address as already in use" "$TLSC_LOG_TEXT" "TLS address $TLSC_TARGET is already in use"
assert_not_contains "TLS port conflict log does not claim another instance" "$TLSC_LOG_TEXT" "another instance is listening"
assert_not_contains "TLS port conflict log does not blame Unix socket" "$TLSC_LOG_TEXT" "$TLSC_SOCK"
if [ ! -e "$TLSC_PIDFILE" ]; then
    pass "TLS port conflict failure removes its pid file"
else
    fail "TLS port conflict failure removes its pid file" "pid file remains"
fi
run_idctl getuser nonexistent
assert_status "first instance still answers status" "$RC" 1
assert_contains "first instance still answers" "$OUT" "not found"

run_idctl adduser staleuser "Stale Socket User"
assert_status "create stale-socket user status" "$RC" 0
STALE_ID=$(printf '%s' "$OUT" | sed -n 's/^created identity: //p')

mkdir -p "$BACKUP/.tmp-killed-1"
printf 'partial' > "$BACKUP/.tmp-killed-1/data.mdb"
kill -KILL "$PID"
if wait "$PID"; then KILLED_RC=0; else KILLED_RC=$?; fi
assert_status "killed daemon wait status" "$KILLED_RC" 137
PID=
if [ -S "$SOCKET" ]; then
    pass "kill -9 leaves a stale socket"
else
    fail "kill -9 leaves a stale socket" "socket file is absent"
fi
if [ -f "$PIDFILE" ]; then
    pass "kill -9 leaves a stale pid file"
else
    fail "kill -9 leaves a stale pid file" "pid file is absent"
fi
start_daemon
if [ ! -e "$BACKUP/.tmp-killed-1" ]; then
    pass "restart removes killed backup temp entry under lock"
else
    fail "restart removes killed backup temp entry under lock" "temp entry remains"
fi
run_idctl getuser --handle staleuser
assert_status "data survives stale socket restart status" "$RC" 0
assert_contains "data survives stale socket restart" "$OUT" "id:           $STALE_ID"

# ============================================================================
# Startup refusal without a uid mapping
# ============================================================================

printf "\n=== Startup Refusal ===\n"

NO_UID_CONFIG="$WORKDIR/identityd-nouid.conf"
cat > "$NO_UID_CONFIG" <<EOF
[server]
socket = $SOCKET
[database]
path = $DB
EOF
if "$IDENTITYD" --config "$NO_UID_CONFIG" >"$WORKDIR/nouid.log" 2>&1; then
    NO_UID_RC=0
else
    NO_UID_RC=$?
fi
assert_status "daemon without a uid client exits nonzero" "$NO_UID_RC" 1
NOUID_LOG=$(cat "$WORKDIR/nouid.log")
assert_contains "no-uid refusal names the key" "$NOUID_LOG" "no [client.*] uid"

# ============================================================================
# Startup SIGHUP
# ============================================================================

printf "\n=== Startup SIGHUP ===\n"

if sh "$SCRIPT_DIR/startup-reload-test.sh" "$IDENTITYD" "$IDCTL" > "$WORKDIR/startup-reload.log" 2>&1; then
    pass "startup SIGHUP survives and loads changed TLS files"
else
    fail "startup SIGHUP survives and loads changed TLS files" "see output"
    cat "$WORKDIR/startup-reload.log"
fi

# ============================================================================
# TCP mutual TLS client
# ============================================================================

printf "\n=== TCP Mutual TLS ===\n"

TLS_DIR="$WORKDIR/tls"
TLS_PKI="$TLS_DIR/pki"
TLS_OTHER_PKI="$TLS_DIR/other-pki"
TLS_SOCKET="$TLS_DIR/identityd.sock"
TLS_PIDFILE="$TLS_DIR/identityd.pid"
TLS_DB="$TLS_DIR/db"
TLS_CONFIG="$TLS_DIR/identityd.conf"
TLS_LOG="$TLS_DIR/identityd.log"
mkdir -p "$TLS_DIR" "$TLS_DB"
sh "$SCRIPT_DIR/pki/gen.sh" "$TLS_PKI" smoke
sh "$SCRIPT_DIR/pki/gen.sh" "$TLS_OTHER_PKI" other
cat "$TLS_PKI/server.pem" "$TLS_PKI/ca-issuing.pem" > "$TLS_PKI/server-chain.pem"
TLS_PORT=$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)
TLS_TARGET="127.0.0.1:$TLS_PORT"
TLS_CERT="$TLS_PKI/client.pem"
TLS_KEY="$TLS_PKI/client.key"
TLS_CA="$TLS_PKI/ca-issuing.pem"
cat > "$TLS_CONFIG" <<EOF
[server]
socket = $TLS_SOCKET
listen = $TLS_TARGET
workers = 1
[credentials]
key_file = $KEY_UMASK077
[database]
path = $TLS_DB
[tls]
cert = $TLS_PKI/server-chain.pem
key = $TLS_PKI/server.key
client_ca = $TLS_CA
ktls = prefer
handshake_threads = 1
[client.smoke]
uid = $(id -u)
cert_uri = identityd:client/smoke
audit_read = true
EOF

if OUT=$("$IDCTL" --socket "$TLS_SOCKET" --tls "$TLS_TARGET" backup 2>&1); then
    TLS_CLI_RC=0
else
    TLS_CLI_RC=$?
fi
assert_status "idctl rejects --socket with TLS options" "$TLS_CLI_RC" 2
assert_contains "idctl TLS exclusion diagnostic" "$OUT" \
    "--socket cannot be combined with TLS options"

if OUT=$("$IDCTL" --tls "$TLS_TARGET" backup 2>&1); then
    TLS_CLI_RC=0
else
    TLS_CLI_RC=$?
fi
assert_status "idctl rejects incomplete TLS options" "$TLS_CLI_RC" 2
assert_contains "idctl missing TLS certificate diagnostic" "$OUT" "missing option: --tls-cert"

TLS_WRONG_FILE="$TLS_DIR/wrong.pem"
TLS_WRONG_CRL="$TLS_DIR/wrong-crl.pem"
TLS_MISSING_CERT="$TLS_DIR/missing-client.pem"
TLS_MISSING_KEY="$TLS_DIR/missing-client.key"
TLS_MISSING_CA="$TLS_DIR/missing-ca.pem"
TLS_MISSING_CRL="$TLS_DIR/missing-crl.pem"
TLS_KEY_DIR="$TLS_DIR/key-dir"
TLS_ENCRYPTED_KEY="$TLS_DIR/client-encrypted.key"
TLS_UNREADABLE_CERT="$TLS_DIR/unreadable-cert.pem"
TLS_UNREADABLE_KEY="$TLS_DIR/unreadable-key.pem"
TLS_UNREADABLE_CA="$TLS_DIR/unreadable-ca.pem"
TLS_UNREADABLE_CRL="$TLS_DIR/unreadable-crl.pem"
printf 'not a certificate, key or CA\n' > "$TLS_WRONG_FILE"
printf 'not a CRL list\n' > "$TLS_WRONG_CRL"
mkdir "$TLS_KEY_DIR"
openssl pkey -in "$TLS_KEY" -aes-256-cbc -passout pass:smoke -out "$TLS_ENCRYPTED_KEY"
cp "$TLS_CERT" "$TLS_UNREADABLE_CERT"
cp "$TLS_KEY" "$TLS_UNREADABLE_KEY"
cp "$TLS_CA" "$TLS_UNREADABLE_CA"
printf 'not a CRL list\n' > "$TLS_UNREADABLE_CRL"
chmod 000 "$TLS_UNREADABLE_CERT" "$TLS_UNREADABLE_KEY" "$TLS_UNREADABLE_CA" "$TLS_UNREADABLE_CRL"

run_idctl_tls_with --tls-cert "$TLS_MISSING_CERT" --tls-key "$TLS_KEY" --tls-ca "$TLS_CA"
assert_tls_file_error "idctl missing TLS certificate file" "--tls-cert" "$TLS_MISSING_CERT" \
    "no such file"
run_idctl_tls_with --tls-cert "$TLS_CERT" --tls-key "$TLS_MISSING_KEY" --tls-ca "$TLS_CA"
assert_tls_file_error "idctl missing TLS key file" "--tls-key" "$TLS_MISSING_KEY" "no such file"
run_idctl_tls_with --tls-cert "$TLS_CERT" --tls-key "$TLS_KEY" --tls-ca "$TLS_MISSING_CA"
assert_tls_file_error "idctl missing TLS CA file" "--tls-ca" "$TLS_MISSING_CA" "no such file"
run_idctl_tls_with --tls-cert "$TLS_CERT" --tls-key "$TLS_KEY" --tls-ca "$TLS_CA" \
    --tls-crl "$TLS_MISSING_CRL"
assert_tls_file_error "idctl missing TLS CRL file" "--tls-crl" "$TLS_MISSING_CRL" "no such file"
run_idctl_tls_with --tls-cert "$TLS_WRONG_FILE" --tls-key "$TLS_KEY" --tls-ca "$TLS_CA"
assert_tls_file_error "idctl wrong TLS certificate content" "--tls-cert" "$TLS_WRONG_FILE" \
    "invalid certificate chain"
run_idctl_tls_with --tls-cert "$TLS_CERT" --tls-key "$TLS_WRONG_FILE" --tls-ca "$TLS_CA"
assert_tls_file_error "idctl wrong TLS key content" "--tls-key" "$TLS_WRONG_FILE" \
    "invalid private key"
run_idctl_tls_with --tls-cert "$TLS_CERT" --tls-key "$TLS_KEY" --tls-ca "$TLS_WRONG_FILE"
assert_tls_file_error "idctl wrong TLS CA content" "--tls-ca" "$TLS_WRONG_FILE" "invalid CA bundle"
run_idctl_tls_with --tls-cert "$TLS_CERT" --tls-key "$TLS_KEY" --tls-ca "$TLS_CA" \
    --tls-crl "$TLS_WRONG_CRL"
assert_tls_file_error "idctl wrong TLS CRL content" "--tls-crl" "$TLS_WRONG_CRL" \
    "invalid CRL bundle"
run_idctl_tls_with --tls-cert "$TLS_CERT" --tls-key "$TLS_KEY_DIR" --tls-ca "$TLS_CA"
assert_tls_file_error "idctl TLS key path is a directory" "--tls-key" "$TLS_KEY_DIR" \
    "is a directory"
run_idctl_tls_with --tls-cert "$TLS_CERT" --tls-key "$TLS_ENCRYPTED_KEY" --tls-ca "$TLS_CA"
assert_tls_file_error "idctl encrypted TLS key" "--tls-key" "$TLS_ENCRYPTED_KEY" \
    "the key is encrypted, a key without a passphrase is needed"
assert_not_contains "idctl encrypted TLS key does not prompt" "$OUT" "Enter PEM pass phrase"
run_idctl_tls_with --tls-cert "$TLS_CERT" --tls-key "$TLS_PKI/server.key" --tls-ca "$TLS_CA"
assert_tls_file_error "idctl TLS certificate key mismatch" "--tls-cert" "$TLS_CERT" \
    "key does not match certificate"
assert_contains "idctl TLS key mismatch names key option" "$OUT" "--tls-key"
assert_contains "idctl TLS key mismatch names key path" "$OUT" "$TLS_PKI/server.key"

if [ "$(id -u)" -ne 0 ]; then
    run_idctl_tls_with --tls-cert "$TLS_UNREADABLE_CERT" --tls-key "$TLS_KEY" --tls-ca "$TLS_CA"
    assert_tls_file_error "idctl unreadable TLS certificate file" "--tls-cert" \
        "$TLS_UNREADABLE_CERT" "permission denied"
    run_idctl_tls_with --tls-cert "$TLS_CERT" --tls-key "$TLS_UNREADABLE_KEY" --tls-ca "$TLS_CA"
    assert_tls_file_error "idctl unreadable TLS key file" "--tls-key" \
        "$TLS_UNREADABLE_KEY" "permission denied"
    run_idctl_tls_with --tls-cert "$TLS_CERT" --tls-key "$TLS_KEY" --tls-ca "$TLS_UNREADABLE_CA"
    assert_tls_file_error "idctl unreadable TLS CA file" "--tls-ca" \
        "$TLS_UNREADABLE_CA" "permission denied"
    run_idctl_tls_with --tls-cert "$TLS_CERT" --tls-key "$TLS_KEY" --tls-ca "$TLS_CA" \
        --tls-crl "$TLS_UNREADABLE_CRL"
    assert_tls_file_error "idctl unreadable TLS CRL file" "--tls-crl" \
        "$TLS_UNREADABLE_CRL" "permission denied"
else
    pass "idctl unreadable TLS file cases skipped for root"
fi

TLS_ENCRYPTED_CONFIG="$TLS_DIR/identityd-encrypted.conf"
sed "s|^key = .*|key = $TLS_ENCRYPTED_KEY|" "$TLS_CONFIG" > "$TLS_ENCRYPTED_CONFIG"
if OUT=$(timeout 10 "$IDENTITYD" --config "$TLS_ENCRYPTED_CONFIG" \
    --pid-file "$TLS_DIR/encrypted.pid" 2>&1); then
    TLS_ENCRYPTED_SERVER_RC=0
else
    TLS_ENCRYPTED_SERVER_RC=$?
fi
assert_status "identityd encrypted TLS key exit status" "$TLS_ENCRYPTED_SERVER_RC" 1
assert_contains "identityd encrypted TLS key names option" "$OUT" "[tls] key $TLS_ENCRYPTED_KEY"
assert_contains "identityd encrypted TLS key reason" "$OUT" \
    "the key is encrypted, a key without a passphrase is needed"
assert_not_contains "identityd encrypted TLS key does not prompt" "$OUT" "Enter PEM pass phrase"

"$IDENTITYD" --config "$TLS_CONFIG" --pid-file "$TLS_PIDFILE" >>"$TLS_LOG" 2>&1 &
TLS_PID=$!
TLS_READY=0
TLS_TRY=0
while [ "$TLS_TRY" -lt "$READY_TRIES" ]; do
    run_idctl_tls getuser __tls_ready__
    if [ "$RC" -eq 1 ]; then
        case $OUT in
            "error: not found ("*) TLS_READY=1; break ;;
        esac
    fi
    sleep 0.1
    TLS_TRY=$((TLS_TRY + 1))
done
if [ "$TLS_READY" -ne 1 ]; then
    fail "idctl connects over mutual TLS" "daemon did not answer; see $TLS_LOG"
    cat "$TLS_LOG"
else
    pass "idctl connects over mutual TLS"
    run_idctl_tls adduser tlsuser "TLS User"
    assert_status "idctl creates an identity over mutual TLS" "$RC" 0
    assert_contains "idctl TLS create output" "$OUT" "created identity: user:"
    TLS_USER_ID=$(printf '%s\n' "$OUT" | sed -n 's/^created identity: //p')
    run_idctl_tls getuser "$TLS_USER_ID"
    assert_status "idctl reads an identity over mutual TLS" "$RC" 0
    assert_contains "idctl TLS read output" "$OUT" "display_name: TLS User"

    if OUT=$("$IDCTL" --tls "$TLS_TARGET" --tls-cert "$TLS_CERT" --tls-key "$TLS_KEY" \
        --tls-ca "$TLS_CA" --tls-server-uri identityd:server/wrong \
        getuser "$TLS_USER_ID" 2>&1); then
        TLS_BAD_URI_RC=0
    else
        TLS_BAD_URI_RC=$?
    fi
    assert_status "idctl rejects the wrong server URI" "$TLS_BAD_URI_RC" 1
    assert_contains "idctl wrong URI diagnostic" "$OUT" "WrongServerIdentity"

    if OUT=$("$IDCTL" --tls "$TLS_TARGET" --tls-cert "$TLS_CERT" --tls-key "$TLS_KEY" \
        --tls-ca "$TLS_OTHER_PKI/ca-issuing.pem" --tls-server-uri identityd:server/main \
        getuser "$TLS_USER_ID" 2>&1); then
        TLS_BAD_CA_RC=0
    else
        TLS_BAD_CA_RC=$?
    fi
    assert_status "idctl rejects an untrusted server CA" "$TLS_BAD_CA_RC" 1
    assert_contains "idctl untrusted server diagnostic" "$OUT" "ServerNotTrusted"

    if OUT=$(printf '%s\n' "$TLS_USER_ID" | timeout 10 "$IDCTL" --tls "$TLS_TARGET" \
        --tls-cert "$TLS_CERT" --tls-key "$TLS_KEY" --tls-ca "$TLS_CA" \
        --tls-server-uri identityd:server/main audit expunge "$TLS_USER_ID" 2>&1); then
        TLS_EXPUNGE_RC=0
    else
        TLS_EXPUNGE_RC=$?
    fi
    assert_status "idctl TLS audit expunge refusal status" "$TLS_EXPUNGE_RC" 1
    assert_contains "idctl TLS audit expunge names refusal" "$OUT" "AuditExpungeForbidden"
    assert_not_contains "idctl TLS audit expunge reached the server" "$OUT" "confirmation"
fi

# Second daemon of the same user with its own socket and database on the same
# TLS port: refuses to start naming the TLS address, removes its pid file, and
# leaves the first daemon answering over TLS.
TLSC2_DIR="$TLS_DIR/second-tls-port"
TLSC2_SOCK="$TLSC2_DIR/s.sock"
TLSC2_PIDFILE="$TLSC2_DIR/identityd.pid"
TLSC2_LOG="$TLSC2_DIR/daemon.log"
TLSC2_CONFIG="$TLSC2_DIR/identityd.conf"
mkdir -p "$TLSC2_DIR/db"
cat > "$TLSC2_CONFIG" <<EOF
[server]
socket = $TLSC2_SOCK
listen = $TLS_TARGET
workers = 1
[credentials]
key_file = $KEY_UMASK077
[database]
path = $TLSC2_DIR/db
[tls]
cert = $TLS_PKI/server-chain.pem
key = $TLS_PKI/server.key
client_ca = $TLS_CA
ktls = prefer
handshake_threads = 1
[client.smoke]
uid = $(id -u)
cert_uri = identityd:client/smoke
EOF

"$IDENTITYD" --config "$TLSC2_CONFIG" --pid-file "$TLSC2_PIDFILE" >"$TLSC2_LOG" 2>&1 &
TLSC2_PID=$!
TLSC2_ALIVE=1
try=0
while [ "$try" -lt 100 ]; do
    if ! kill -0 "$TLSC2_PID" 2>/dev/null; then
        TLSC2_ALIVE=0
        break
    fi
    sleep 0.05
    try=$((try + 1))
done
if [ "$TLSC2_ALIVE" -eq 1 ]; then
    kill -KILL "$TLSC2_PID" 2>/dev/null || true
    wait "$TLSC2_PID" 2>/dev/null || true
    TLSC2_RC=0
else
    if wait "$TLSC2_PID"; then TLSC2_RC=0; else TLSC2_RC=$?; fi
fi

if [ "$TLSC2_ALIVE" -eq 0 ] && [ "$TLSC2_RC" -ne 0 ]; then
    pass "second daemon on used TLS port exits nonzero"
else
    fail "second daemon on used TLS port exits nonzero" "rc=$TLSC2_RC alive=$TLSC2_ALIVE"
fi
TLSC2_LOG_TEXT=$(cat "$TLSC2_LOG" 2>/dev/null || echo "")
assert_contains "second daemon on used TLS port names TLS address in use" "$TLSC2_LOG_TEXT" "TLS address $TLS_TARGET is already in use"
assert_not_contains "second daemon TLS conflict does not blame Unix socket" "$TLSC2_LOG_TEXT" "$TLSC2_SOCK"
if [ ! -e "$TLSC2_PIDFILE" ]; then
    pass "second daemon TLS conflict removes its pid file"
else
    fail "second daemon TLS conflict removes its pid file" "pid file remains"
fi
run_idctl_tls getuser "$TLS_USER_ID"
assert_status "first TLS daemon still answers over TLS after conflict" "$RC" 0
assert_contains "first TLS daemon still returns user after conflict" "$OUT" "display_name: TLS User"

if [ -n "$TLS_PID" ]; then
    if kill -0 "$TLS_PID" 2>/dev/null; then
        kill -TERM "$TLS_PID"
    fi
    if wait "$TLS_PID"; then TLS_STOP_RC=0; else TLS_STOP_RC=$?; fi
    assert_status "TLS daemon SIGTERM exit status" "$TLS_STOP_RC" 0
    TLS_PID=
fi

# ============================================================================
# Shutdown
# ============================================================================

printf "\n=== Shutdown ===\n"

stop_daemon

run_idctl_offline restore --check --config "$CONFIG" --backup "$BACKUP_PATH"
assert_status "restore --check works with daemon stopped status" "$RC" 0
assert_contains "restore --check works with daemon stopped verified" "$OUT" "verified: yes"

cat > "$WORKDIR/existing-nokey.conf" <<EOF
[server]
socket = $SOCKET
[database]
path = $DB
delete_edges_max = 1
[client.smoke]
uid = $(id -u)
EOF
run_identityd_offline --config "$WORKDIR/existing-nokey.conf"
assert_status "daemon with existing database and no key_file status" "$RC" 1
assert_contains "daemon existing database without key_file names CredentialKeyRequired" "$OUT" \
    "CredentialKeyRequired"

WRONG_KEY="$WORKDIR/wrong-key"
cp "$KEY_UMASK077" "$WRONG_KEY"
printf 'A' | dd of="$WRONG_KEY" bs=1 seek=50 conv=notrunc 2>/dev/null
if cmp -s "$KEY_UMASK077" "$WRONG_KEY"; then
    printf 'B' | dd of="$WRONG_KEY" bs=1 seek=50 conv=notrunc 2>/dev/null
fi
cat > "$WORKDIR/wrong-key.conf" <<EOF
[server]
socket = $SOCKET
[credentials]
key_file = $WRONG_KEY
[database]
path = $DB
delete_edges_max = 1
[client.smoke]
uid = $(id -u)
EOF
run_identityd_offline --config "$WORKDIR/wrong-key.conf"
assert_status "daemon with wrong key for existing database status" "$RC" 1
assert_contains "daemon wrong key reports CredentialCheckFailed" "$OUT" "CredentialCheckFailed"

# ============================================================================
# Audit read (idctl audit)
# ============================================================================

printf "\n=== Audit Read ===\n"

start_daemon
for i in $(seq 1 70); do
    run_idctl adduser "audent$i" "Audit User $i"
    if [ "$RC" -ne 0 ]; then
        break
    fi
done
assert_eq "audit fixture identities created" "$RC" 0

run_idctl audit status
assert_status "idctl audit status status" "$RC" 0
if printf '%s\n' "$OUT" | python3 -c '
import json, sys
d = json.loads(sys.stdin.read())
assert d["record_count"] >= 70, d
assert d["retention"] == 365, d
fsz = d["file_size_bytes"]
assert isinstance(fsz, int) and fsz > 0, d
assert isinstance(d["fs_total_bytes"], int) and d["fs_total_bytes"] > 0, d
assert isinstance(d["fs_free_bytes"], int) and d["fs_free_bytes"] >= 0, d
assert isinstance(d["fs_available_bytes"], int) and d["fs_available_bytes"] >= 0, d
assert d["fs_available_bytes"] <= d["fs_free_bytes"], d
assert 0 <= d["fs_free_percent"] <= 100 and 0 <= d["fs_available_percent"] <= 100, d
th = max(1024 * 1024 * 1024, (fsz * 10) // 100)
assert d["warning_threshold_bytes"] == th, d
assert d["warning_state"] == ("warning" if d["fs_available_bytes"] < th else "ok"), d
assert d["removed_records"] == 0 and d["removed_ranges"] == [] and d["ranges_evicted"] == 0, d
'; then
    pass "audit status is machine-readable JSON with step three fields populated"
else
    fail "audit status is machine-readable JSON with step three fields populated" "$OUT"
fi

run_idctl audit export --limit 16
assert_status "idctl audit export paged status" "$RC" 0
if printf '%s\n' "$OUT" | python3 -c '
import json, sys
lines = [line for line in sys.stdin.buffer.read().splitlines() if line]
assert len(lines) >= 70, len(lines)
for line in lines:
    d = json.loads(line)
    assert "seq" in d and "part" in d and "log_id" in d, d
'; then
    pass "idctl audit export pages until done and emits JSON lines"
else
    fail "idctl audit export pages until done and emits JSON lines" "invalid JSON lines"
fi

run_idctl audit export --limit 17
assert_status "idctl audit export rejects limit 17 status" "$RC" 2

run_idctl audit list --limit 16
assert_status "idctl audit list status" "$RC" 0

AUDIT_TARGET=$(printf '%s' "$OUT" | python3 -c '
import json, sys
for line in sys.stdin:
    if line.strip():
        d = json.loads(line)
        if d.get("op") == "create_identity" and d.get("id", "").startswith("user:"):
            print(d["id"])
            break
')
if [ -n "$AUDIT_TARGET" ]; then
    pass "audit export finds a created identity id for lookup"
else
    fail "audit export finds a created identity id for lookup" "no create record"
fi

run_idctl audit --id "$AUDIT_TARGET"
assert_status "idctl audit by id status" "$RC" 0
if [ -n "$AUDIT_TARGET" ] && printf '%s\n' "$OUT" | python3 -c '
import json, sys
want = sys.argv[1]
def names(d):
    vals = [d.get("id"), d.get("from"), d.get("to")]
    for e in d.get("edges") or []:
        vals.extend(e)
    return want in vals
lines = [line for line in sys.stdin.read().splitlines() if line]
assert lines and all(names(json.loads(line)) for line in lines)
' "$AUDIT_TARGET"; then
    pass "idctl audit --id returns only matching records"
else
    fail "idctl audit --id returns only matching records" "$OUT"
fi

run_idctl audit --client smoke --limit 16
assert_status "idctl audit by client status" "$RC" 0
if printf '%s\n' "$OUT" | python3 -c '
import json, sys
lines = [line for line in sys.stdin.read().splitlines() if line]
assert lines and all(json.loads(line).get("client") == "smoke" for line in lines)
'; then
    pass "idctl audit --client filters records locally"
else
    fail "idctl audit --client filters records locally" "$OUT"
fi

NOW_SEC=$(date +%s)
run_idctl audit --start "$((NOW_SEC - 3600))" --end "$((NOW_SEC + 3600))" --limit 16
assert_status "idctl audit time range status" "$RC" 0

run_idctl audit export --limit 5 --max-pages 1
assert_status "idctl audit incomplete export exits non-zero" "$RC" 1
assert_contains "idctl audit incomplete export names reason" "$OUT" "AuditExportIncomplete"

if python3 - "$IDCTL" "$SOCKET" <<'PY'
import json, socket, struct, subprocess, sys, time

idctl, sock = sys.argv[1], sys.argv[2]
weird = "svc:esc\n\x1b[31m\x7f\u009b-end"
def field(s):
    b = s.encode("utf-8")
    return struct.pack("<H", len(b)) + b
payload = (
    field(weird) + field("escape test") + b"\x00" +
    bytes([1, 0]) + struct.pack("<QQ", int(time.time()), int(time.time())) + b"\x00"
)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sock)
s.sendall(struct.pack("<II", len(payload) + 5, 77) + b"\x01" + payload)
hdr = s.recv(4)
length = struct.unpack("<I", hdr)[0]
body = b""
while len(body) < length:
    chunk = s.recv(length - len(body))
    if not chunk:
        raise SystemExit("connection closed before create reply")
    body += chunk
s.close()
assert body[4] == 0x80, body

p = subprocess.run(
    [idctl, "--socket", sock, "audit", "--id", weird],
    capture_output=True,
    check=False,
)
assert p.returncode == 0, (p.returncode, p.stderr)
assert b"\x1b" not in p.stdout and b"\x7f" not in p.stdout
for line in p.stdout.splitlines():
    d = json.loads(line)
    assert d["id"] == weird, d
PY
then
    pass "idctl audit escapes record control characters in terminal-safe JSON"
else
    fail "idctl audit escapes record control characters in terminal-safe JSON" "escape check failed"
fi

stop_daemon

# Retention startup-only configuration: 30 days, forever and invalid values.
AUDIT_30_CONF="$WORKDIR/audit-30.conf"
cat > "$AUDIT_30_CONF" <<EOF
[server]
socket = $SOCKET
[credentials]
key_file = $WORKDIR/key-umask077
[database]
path = $DB
delete_edges_max = 1
[audit]
retention_days = 30
[client.smoke]
uid = $(id -u)
backup = true
audit_read = true
EOF
start_daemon "$AUDIT_30_CONF"
run_idctl audit status
assert_status "audit status with retention_days 30 status" "$RC" 0
if printf '%s\n' "$OUT" | python3 -c '
import json, sys
d = json.loads(sys.stdin.read())
assert d["retention"] == 30, d
assert d["warning_state"] in ("ok", "warning"), d
'; then
    pass "audit status reports configured retention_days 30"
else
    fail "audit status reports configured retention_days 30" "$OUT"
fi
stop_daemon

AUDIT_FOREVER_CONF="$WORKDIR/audit-forever.conf"
sed 's/^retention_days = 30$/retention_days = forever/' "$AUDIT_30_CONF" > "$AUDIT_FOREVER_CONF"
start_daemon "$AUDIT_FOREVER_CONF"
run_idctl audit status
assert_status "audit status with retention forever status" "$RC" 0
if printf '%s\n' "$OUT" | python3 -c '
import json, sys
d = json.loads(sys.stdin.read())
assert d["retention"] == "forever", d
'; then
    pass "audit status reports retention forever"
else
    fail "audit status reports retention forever" "$OUT"
fi
stop_daemon

for bad in 0 36501 -1 Forever FOREVER 1.5 36500x notanumber; do
    BAD_CONF="$WORKDIR/bad-retention.conf"
    cat > "$BAD_CONF" <<EOF
[server]
socket = $SOCKET
[credentials]
key_file = $WORKDIR/key-umask077
[database]
path = $DB
[audit]
retention_days = $bad
[client.smoke]
uid = $(id -u)
EOF
    run_identityd_offline --config "$BAD_CONF"
    BAD_LINE=$(grep -n '^retention_days' "$BAD_CONF" | cut -d: -f1)
    if [ "$RC" -ne 0 ] && \
       printf '%s' "$OUT" | grep -q "bad-retention.conf:$BAD_LINE:" && \
       printf '%s' "$OUT" | grep -q "retention_days" && \
       printf '%s' "$OUT" | grep -q "1..36500 or forever"; then
        pass "invalid retention_days '$bad' fails startup with line and key diagnostic"
    else
        fail "invalid retention_days '$bad' fails startup with line and key diagnostic" "rc=$RC out=$OUT"
    fi
done

BAD_CONF="$WORKDIR/bad-audit-key.conf"
cat > "$BAD_CONF" <<EOF
[server]
socket = $SOCKET
[credentials]
key_file = $WORKDIR/key-umask077
[database]
path = $DB
[audit]
retention_days_extra = 30
[client.smoke]
uid = $(id -u)
EOF
run_identityd_offline --config "$BAD_CONF"
BAD_LINE=$(grep -n '^retention_days_extra' "$BAD_CONF" | cut -d: -f1)
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q "bad-audit-key.conf:$BAD_LINE:" && \
   printf '%s' "$OUT" | grep -q "unknown key in \[audit\]"; then
    pass "unknown [audit] key fails startup with line diagnostic"
else
    fail "unknown [audit] key fails startup with line diagnostic" "rc=$RC out=$OUT"
fi

# Tombstone unit case (status = deleted row in identities) is covered in
# writer unit tests; idctl deluser removes the row outright.

# ============================================================================
# Audit expunge (Unix permission, prompt retype, refusals, summary, validator)
# ============================================================================

printf "\n=== Audit Expunge ===\n"

EXP_NUID_CONF="$WORKDIR/exp-no-uid.conf"
cat > "$EXP_NUID_CONF" <<EOF
[server]
socket = $SOCKET
[credentials]
key_file = $WORKDIR/key-umask077
[database]
path = $DB
[client.web]
cert_uri = identityd:client/web
audit_expunge = true
[client.smoke]
uid = $(id -u)
EOF
run_identityd_offline --config "$EXP_NUID_CONF"
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q "audit_expunge = true requires uid"; then
    pass "audit_expunge without uid fails startup validation"
else
    fail "audit_expunge without uid fails startup validation" "rc=$RC out=$OUT"
fi

EXP_BADBOOL_CONF="$WORKDIR/exp-bad-bool.conf"
sed 's/^audit_expunge = true$/audit_expunge = yes/' "$EXP_NUID_CONF" > "$EXP_BADBOOL_CONF"
run_identityd_offline --config "$EXP_BADBOOL_CONF"
EXP_BOOL_LINE=$(grep -n '^audit_expunge' "$EXP_BADBOOL_CONF" | cut -d: -f1)
if [ "$RC" -ne 0 ] && \
   printf '%s' "$OUT" | grep -q "exp-bad-bool.conf:$EXP_BOOL_LINE:" && \
   printf '%s' "$OUT" | grep -q "audit_expunge"; then
    pass "non-boolean audit_expunge fails startup with line diagnostic"
else
    fail "non-boolean audit_expunge fails startup with line diagnostic" "rc=$RC out=$OUT"
fi

# Default permission is false on $CONFIG.
start_daemon "$CONFIG"
run_idctl adduser expdeny "Exp Deny User"
assert_status "expunge default-deny setup adduser" "$RC" 0
EX_DENY_ID=$(printf '%s' "$OUT" | sed -n 's/^created identity: //p')
run_idctl_with_password "$EX_DENY_ID" audit expunge "$EX_DENY_ID"
assert_status "expunge default-deny refused status" "$RC" 1
assert_contains "expunge default-deny names AuditExpungeForbidden" "$OUT" "AuditExpungeForbidden"
assert_not_contains "expunge refusal error hides target id" "$OUT" "$EX_DENY_ID"
stop_daemon

EXP_BACKUP_DIR="$WORKDIR/backups-exp"
mkdir -p "$EXP_BACKUP_DIR"
chmod 700 "$EXP_BACKUP_DIR"
EXP_CONF="$WORKDIR/exp-enabled.conf"
cat > "$EXP_CONF" <<EOF
[server]
socket = $SOCKET
[credentials]
key_file = $WORKDIR/key-umask077
[database]
path = $DB
delete_edges_max = 1
[backup]
directory = $EXP_BACKUP_DIR
max_write_rate = 512M
[client.smoke]
uid = $(id -u)
backup = true
audit_read = true
audit_expunge = true
EOF
start_daemon "$EXP_CONF"

run_idctl adduser exptargeta "Exp Target A"
assert_status "expunge setup adduser A" "$RC" 0
EX_A=$(printf '%s' "$OUT" | sed -n 's/^created identity: //p')
run_idctl adduser exptargetb "Exp Target B"
assert_status "expunge setup adduser B" "$RC" 0
EX_B=$(printf '%s' "$OUT" | sed -n 's/^created identity: //p')
run_idctl_with_password pw-exp-a passwd "$EX_A"
assert_status "expunge setup passwd A" "$RC" 0

# Live entity refused; after hard delete tombstone still refused.
run_idctl_with_password "$EX_A" audit expunge "$EX_A"
assert_status "expunge live entity refused rc" "$RC" 1
assert_contains "expunge live entity refusal error" "$OUT" "AuditExpungeEntityPresent"
assert_not_contains "expunge live refusal hides target id" "$OUT" "$EX_A"

run_idctl deluser "$EX_A"
assert_status "expunge deluser A status" "$RC" 0

# Edge in reverse direction naming deleted id refuses until removed.
run_idctl addedge "$EX_B" expunge_rel "$EX_A"
assert_status "expunge setup edge to target" "$RC" 0
run_idctl_with_password "$EX_A" audit expunge "$EX_A"
assert_status "expunge edge present refused rc" "$RC" 1
assert_contains "expunge edge refusal error" "$OUT" "AuditExpungeHasEdges"
assert_not_contains "expunge edge refusal hides target id" "$OUT" "$EX_A"
run_idctl deledge "$EX_B" expunge_rel "$EX_A"
assert_status "expunge cleanup edge removed" "$RC" 0

# Wrong retyped confirmation exits non-zero without creating a job.
run_idctl_with_password "wrong-id-confirmation" audit expunge "$EX_A"
assert_status "expunge prompt mismatch rc" "$RC" 1
assert_contains "expunge prompt mismatch diagnostic" "$OUT" "confirmation"
assert_not_contains "expunge prompt mismatch hides target id" "$OUT" "$EX_A"
run_idctl audit --id "$EX_A"
assert_status "audit by id still finds pre-expunge target" "$RC" 0
if [ -n "$OUT" ]; then
    pass "mismatched prompt left target audit records untouched"
else
    fail "mismatched prompt left target audit records untouched" "no records found before expunge"
fi
EX_PRE_RECORDS=$(printf '%s\n' "$OUT" | grep -c .)

# Correct retype accepted at once with summary receipt id.
run_idctl_with_password "$EX_A" audit expunge "$EX_A"
assert_status "expunge accepted status" "$RC" 0
assert_not_contains "expunge accepted reply hides target id" "$OUT" "$EX_A"
EX_RECEIPT=$(printf '%s' "$OUT" | python3 -c 'import json,sys; d=json.loads(sys.stdin.read()); r=d["receipt_id"]; assert len(r)==32; print(r)')

EXP_FINISHED=0
i=0
while [ "$i" -lt 100 ]; do
    run_idctl audit status
    assert_status "expunge poll status rc" "$RC" 0
    assert_not_contains "expunge status never shows target id" "$OUT" "$EX_A"
    if printf '%s' "$OUT" | python3 -c 'import json,sys; d=json.loads(sys.stdin.read()); sys.exit(0 if not d["expunge_running"] else 1)'; then
        EXP_FINISHED=1
        break
    fi
    sleep 0.1
    i=$((i + 1))
done
if [ "$EXP_FINISHED" -eq 1 ]; then
    if printf '%s' "$OUT" | EX_EXPECT="$EX_RECEIPT" EX_PRE="$EX_PRE_RECORDS" python3 -c '
import json, os, sys
d = json.loads(sys.stdin.read())
assert d["expunge_last_receipt_id"] == os.environ["EX_EXPECT"], d
assert d["expunge_last_records_changed"] == int(os.environ["EX_PRE"]), d
assert d["expunge_last_fields_redacted"] >= d["expunge_last_records_changed"], d
assert d["expunge_failures"] == 0, d
'; then
        pass "audit status reports last finished expunge receipt and totals"
    else
        fail "audit status reports last finished expunge receipt and totals" "$OUT"
    fi
else
    fail "expunge job finishes in time" "still running after 10 s"
fi

run_idctl audit --id "$EX_A"
assert_status "audit by expunged id status" "$RC" 0
assert_eq "audit by expunged id returns no records" "$OUT" ""
run_idctl audit --id "$EX_B"
assert_status "audit by other id status" "$RC" 0
if [ -n "$OUT" ]; then
    pass "other identity audit records remain findable after expunge"
else
    fail "other identity audit records remain findable after expunge" "other records missing"
fi
run_idctl audit export --limit 16
assert_status "audit export after expunge status" "$RC" 0
assert_not_contains "full audit export has no expunged id" "$OUT" "$EX_A"

# Hot backup after expunge passes the backup validator including marker checks.
run_idctl backup
assert_status "expunge post-expunge backup status" "$RC" 0
EXP_BK="$OUT"
run_idctl_offline restore --check --config "$EXP_CONF" --backup "$EXP_BK"
assert_status "expunge post-expunge restore --check status" "$RC" 0
assert_contains "expunge post-expunge backup verified" "$OUT" "verified: yes"
stop_daemon

# ============================================================================
# Offline restore
# ============================================================================

printf "\n=== Offline Restore ===\n"

start_daemon
run_idctl adduser restoreuser "Restore User"
assert_status "restore setup adduser status" "$RC" 0
RESTORE_ID=$(printf '%s' "$OUT" | sed -n 's/^created identity: //p')
run_idctl_with_password old-password passwd "$RESTORE_ID"
assert_status "restore setup passwd status" "$RC" 0
run_idctl backup
assert_status "restore setup backup status" "$RC" 0
RESTORE_BACKUP=$OUT
case $RESTORE_BACKUP in
    "$BACKUP"/backup-*) pass "restore backup path under configured directory" ;;
    *) fail "restore backup path under configured directory" "got '$RESTORE_BACKUP'" ;;
esac
run_idctl_with_password new-password passwd "$RESTORE_ID"
assert_status "restore setup password change status" "$RC" 0
run_idctl adduser postbackup "Post Backup User"
assert_status "restore setup post-backup user status" "$RC" 0
stop_daemon

run_idctl_offline restore --config "$CONFIG" --backup "$RESTORE_BACKUP"
assert_status "restore existing target without --replace status" "$RC" 1
assert_contains "restore existing target names TargetExists" "$OUT" "TargetExists"
assert_contains "restore existing target reports target unchanged" "$OUT" "target: unchanged"

run_idctl_offline restore --config "$CONFIG" --backup "$RESTORE_BACKUP" --replace
assert_status "restore --replace status" "$RC" 0
assert_contains "restore reports backup path" "$OUT" "restored: $RESTORE_BACKUP"
assert_contains "restore reports creation time" "$OUT" "creation time: "
assert_contains "restore reports records" "$OUT" "records: identities="
assert_contains "restore reports credentials" "$OUT" "credentials: "
assert_contains "restore reports preserved file" "$OUT" "preserved: $DB/data.mdb.replaced-"
assert_contains "restore warns changes are gone" "$OUT" "changes made after the backup are gone"
assert_contains "restore warns old passwords and TOTP codes" "$OUT" "old passwords and TOTP codes are valid again"
RESTORE_PRESERVED=$(printf '%s\n' "$OUT" | sed -n 's/^preserved: //p')
if [ -f "$RESTORE_PRESERVED" ]; then
    pass "restore preserved file exists"
else
    fail "restore preserved file exists" "missing '$RESTORE_PRESERVED'"
fi
if [ ! -e "$DB/lock.mdb" ]; then
    pass "restore removes old target lock file"
else
    fail "restore removes old target lock file" "lock.mdb remains"
fi
if ls -A "$DB" | grep -q '^\.restore-'; then
    fail "restore removes staging directory" "staging entry remains"
else
    pass "restore removes staging directory"
fi

# Restore trace sidecar is durable and present before daemon start; --check
# never writes or removes sidecars in the target database directory.
TRACE_SIDECAR_BEFORE=$(stat -f '%d %i %Lp' "$DB/restore.trace" 2>/dev/null || echo missing)
run_idctl_offline restore --check --config "$CONFIG" --backup "$RESTORE_BACKUP"
assert_status "restore --check with pending sidecar status" "$RC" 0
TRACE_SIDECAR_AFTER_CHECK=$(stat -f '%d %i %Lp' "$DB/restore.trace" 2>/dev/null || echo missing)
assert_eq "restore --check leaves pending sidecar unchanged" "$TRACE_SIDECAR_BEFORE" "$TRACE_SIDECAR_AFTER_CHECK"
if [ -f "$DB/restore.trace" ] && [ ! -L "$DB/restore.trace" ]; then
    pass "restore.trace sidecar regular file before daemon start"
else
    fail "restore.trace sidecar regular file before daemon start" "missing or not regular"
fi

if "$IDCTL" restore --config "$CONFIG" --backup "$RESTORE_BACKUP" --replace 1>&- 2>"$WORKDIR/restore-closed-stdout.err"; then
    RESTORE_STDOUT_RC=0
else
    RESTORE_STDOUT_RC=$?
fi
assert_status "restore with closed stdout status" "$RESTORE_STDOUT_RC" 0
RESTORE_STDOUT_ERR=$(cat "$WORKDIR/restore-closed-stdout.err")
assert_contains "restore with closed stdout reports completion" "$RESTORE_STDOUT_ERR" "restore completed"
assert_contains "restore with closed stdout reports preserved file" "$RESTORE_STDOUT_ERR" "preserved old database: $DB/data.mdb.replaced-"
if [ ! -e "$DB/lock.mdb" ]; then
    pass "restore with closed stdout removes old lock file"
else
    fail "restore with closed stdout removes old lock file" "lock.mdb remains"
fi

start_daemon
run_idctl_with_password old-password verify "$RESTORE_ID"
assert_status "restored old password verify status" "$RC" 0
assert_eq "restored old password verifies" "$OUT" "true"
run_idctl_with_password new-password verify "$RESTORE_ID"
assert_status "restored new password verify status" "$RC" 0
assert_eq "restored new password does not verify" "$OUT" "false"
run_idctl getuser "$RESTORE_ID"
assert_status "restored identity status" "$RC" 0
assert_contains "restored identity display name" "$OUT" "display_name: Restore User"
run_idctl getuser --handle postbackup
assert_status "post-backup identity gone status" "$RC" 1
assert_contains "post-backup identity gone" "$OUT" "not found"

# Step 5: startup consumed restore sidecar and wrote restore record (op 11);
# idctl audit and idctl audit export show it and validator accepts it.
if [ ! -e "$DB/restore.trace" ] && ! ls "$DB"/restore.trace.* >/dev/null 2>&1; then
    pass "restore sidecars removed after daemon start"
else
    fail "restore sidecars removed after daemon start" "sidecar file still present in $DB"
fi
TRACE_MANIFEST_SHA=$(sha256 -q "$RESTORE_BACKUP/manifest")
run_idctl audit list --limit 16
assert_status "idctl audit list after restore status" "$RC" 0
assert_contains "idctl audit list shows restore op 11" "$OUT" '"op":"restore"'
assert_contains "idctl audit list shows restore manifest digest" "$OUT" '"restore_manifest_digest":"'"$TRACE_MANIFEST_SHA"'"'
if printf '%s\n' "$OUT" | python3 -c '
import json, sys
rows = [json.loads(line) for line in sys.stdin if line.strip()]
restores = [r for r in rows if r["op"] == "restore"]
assert len(restores) == 1, restores
r = restores[0]
assert r["client"] is None, r
assert r["id"] is None, r
assert r["part"] == 0, r
assert len(r["restore_id"]) == 32, r
assert r["log_id"] != "", r
'; then
    pass "restore record JSON fields clean (one restore, null client/id, field 26 set)"
else
    fail "restore record JSON fields clean (one restore, null client/id, field 26 set)" "$OUT"
fi
run_idctl audit export --limit 16
assert_status "idctl audit export after restore status" "$RC" 0
assert_contains "idctl audit export shows restore op 11" "$OUT" '"op":"restore"'
assert_contains "idctl audit export shows restore_id" "$OUT" '"restore_id":"'
run_idctl audit
assert_status "plain idctl audit status after restore status" "$RC" 0
run_idctl backup
assert_status "post-restore backup status" "$RC" 0
POST_RESTORE_BK=$OUT
run_idctl_offline restore --check --config "$CONFIG" --backup "$POST_RESTORE_BK"
assert_status "post-restore backup validator status" "$RC" 0
assert_contains "post-restore backup validator accepts restore record" "$OUT" "verified: yes"

# Backup name collision across daemon restart: next_backup_id starts at 1 in
# each daemon process. Two backups falling in one UTC second must publish under
# distinct counters without replacing the first. Bounded loop until both land
# in the same UTC second; no sleep and no waiting for a new second.
COLLISION_TRIES=40
COLLISION_FOUND=0
COLLISION_ERR=
COL_B1=
COL_B2=
COL_B1_SHA=
col_try=1
while [ "$col_try" -le "$COLLISION_TRIES" ]; do
    run_idctl backup
    if [ "$RC" -ne 0 ]; then
        COLLISION_ERR="pre-restart backup failed on try $col_try (rc=$RC): $OUT"
        break
    fi
    b1_path=$OUT
    b1_sha=$(sha256 -q "$b1_path/data.mdb")
    stop_daemon
    start_daemon
    run_idctl backup
    if [ "$RC" -ne 0 ]; then
        COLLISION_ERR="post-restart backup failed on try $col_try (rc=$RC): $OUT"
        break
    fi
    b2_path=$OUT
    col_name1=${b1_path##*/}
    col_name2=${b2_path##*/}
    col_ts1=${col_name1#backup-}
    col_ts2=${col_name2#backup-}
    col_ts1=${col_ts1%-*}
    col_ts2=${col_ts2%-*}
    if [ "$col_ts1" = "$col_ts2" ]; then
        COLLISION_FOUND=1
        COL_B1=$b1_path
        COL_B2=$b2_path
        COL_B1_SHA=$b1_sha
        break
    fi
    col_try=$((col_try + 1))
done
if [ -n "$COLLISION_ERR" ]; then
    fail "same-second restart backup step completed backups" "$COLLISION_ERR"
else
    if [ "$COLLISION_FOUND" -eq 1 ] && [ "$COL_B1" != "$COL_B2" ]; then
        pass "same-second restart backups publish under distinct names"
    else
        fail "same-second restart backups publish under distinct names" "not reached in $COLLISION_TRIES tries"
    fi
fi
if [ "$COLLISION_FOUND" -eq 1 ]; then
    COL_B1_SHA_NOW=$(sha256 -q "$COL_B1/data.mdb")
    if [ "$COL_B1_SHA_NOW" = "$COL_B1_SHA" ]; then
        pass "first same-second backup data.mdb was not modified by second backup"
    else
        fail "first same-second backup data.mdb was not modified" "data.mdb sha256 changed"
    fi
    COL_CHECK_OK=1
    run_idctl_offline restore --check --config "$CONFIG" --backup "$COL_B1"
    if [ "$RC" -ne 0 ]; then COL_CHECK_OK=0; fi
    case $OUT in *"verified: yes"*) ;; *) COL_CHECK_OK=0 ;; esac
    run_idctl_offline restore --check --config "$CONFIG" --backup "$COL_B2"
    if [ "$RC" -ne 0 ]; then COL_CHECK_OK=0; fi
    case $OUT in *"verified: yes"*) ;; *) COL_CHECK_OK=0 ;; esac
    if [ "$COL_CHECK_OK" -eq 1 ]; then
        pass "both same-second backups pass full restore validator"
    else
        fail "both same-second backups pass full restore validator" "$OUT"
    fi
fi

stop_daemon

printf "\n"
TOTAL=$((PASS + FAIL))
if [ "$FAIL" -eq 0 ]; then
    printf "\033[32m✓ All %d tests passed\033[0m\n" "$TOTAL"
    exit 0
else
    printf "\033[31m✗ %d/%d tests failed\033[0m\n" "$FAIL" "$TOTAL"
    exit 1
fi
