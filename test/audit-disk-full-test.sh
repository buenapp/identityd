#!/bin/sh
# Real-filesystem storage-full test for audit retention, disk status, writes and
# startup with a pending restore sidecar. Creates its own sparse vnode-backed
# mdconfig UFS filesystem (2.5 GiB) in a private temp directory (TMPDIR respected),
# fills it (including reserved blocks), and removes the mount, md unit and backing
# file in its EXIT trap.
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if [ -z "${IDENTITYD:-}" ]; then
    zig build -Doptimize=ReleaseSafe || exit 1
    IDENTITYD="$ROOT/zig-out/sbin/identityd"
    IDCTL="$ROOT/zig-out/bin/idctl"
fi
if [ -z "${AUDIT_SEED_TOOL:-}" ]; then
    zig build audit-seed-tool -Doptimize=ReleaseSafe || exit 1
    AUDIT_SEED_TOOL="$ROOT/zig-out/bin/audit-seed-tool"
fi

BASE_TMP="${TMPDIR:-/tmp}"
WORKDIR=$(mktemp -d "$BASE_TMP/identityd-diskfull.XXXXXX") || exit 1
IMG="$WORKDIR/disk.img"
MNT="$WORKDIR/mnt"
DB="$MNT/db"
SOCK="$WORKDIR/s.sock"
PIDFILE="$WORKDIR/identityd.pid"
KEY_FILE="$WORKDIR/credential.key"
DLOG="$WORKDIR/daemon.log"
MDUNIT=
MOUNTED=0
DPID=
BKP_AUDIT_STATUS=

passes=0
fails=0
pass() {
    passes=$((passes + 1))
    printf 'ok %d - %s\n' "$passes" "$1"
}
fail() {
    fails=$((fails + 1))
    printf 'FAIL - %s: %s\n' "$1" "${2:-}"
}

cleanup() {
    set +e
    if [ -n "$DPID" ]; then
        if kill -0 "$DPID" 2>/dev/null; then
            kill -TERM "$DPID" 2>/dev/null
            i=0
            while kill -0 "$DPID" 2>/dev/null && [ "$i" -lt 100 ]; do
                sleep 0.05
                i=$((i + 1))
            done
            if kill -0 "$DPID" 2>/dev/null; then
                kill -KILL "$DPID" 2>/dev/null
            fi
        fi
        wait "$DPID" 2>/dev/null
        DPID=
    fi
    if [ "$MOUNTED" -eq 1 ]; then
        umount "$MNT" 2>/dev/null || umount -f "$MNT" 2>/dev/null
        MOUNTED=0
    fi
    case "$MDUNIT" in
        md[0-9]*)
            mdconfig -d -u "$MDUNIT" 2>/dev/null
            ;;
    esac
    MDUNIT=
    rm -rf "$WORKDIR"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

mkdir -p "$MNT"
truncate -s 2560M "$IMG" || { fail "create sparse backing file" "truncate failed"; exit 1; }
MDUNIT=$(mdconfig -a -t vnode -f "$IMG") || { fail "mdconfig attach" "failed"; exit 1; }
# Soft updates release deleted blocks late, so a write right after removing the
# filler could still fail with ENOSPC. Without them the blocks are free at once.
if newfs /dev/"$MDUNIT" >"$WORKDIR/newfs.log" 2>&1 &&
    tunefs -n disable /dev/"$MDUNIT" >>"$WORKDIR/newfs.log" 2>&1 &&
    mount /dev/"$MDUNIT" "$MNT" >>"$WORKDIR/newfs.log" 2>&1; then
    MOUNTED=1
    chown "$(id -u):$(id -g)" "$MNT"
    chmod 700 "$MNT"
    pass "private 2.5 GiB UFS scratch filesystem mounted on $MDUNIT"
else
    fail "private 2.5 GiB UFS scratch filesystem mounted" "$(cat "$WORKDIR/newfs.log")"
    exit 1
fi

"$IDCTL" keygen --out "$KEY_FILE" >/dev/null 2>&1 || { fail "keygen" "failed"; exit 1; }
mkdir -p "$WORKDIR/backups"
chmod 700 "$WORKDIR/backups"

write_conf() {
    conf_path=$1
    retention_val=$2
    cat > "$conf_path" <<EOF
[server]
socket = $SOCK
[credentials]
key_file = $KEY_FILE
[database]
path = $DB
map_size = 536870912
[backup]
directory = $WORKDIR/backups
[audit]
retention_days = $retention_val
[client.disktest]
uid = $(id -u)
audit_read = true
backup = true
EOF
}

CONF_FOREVER="$WORKDIR/forever.conf"
CONF_RET1="$WORKDIR/ret1.conf"
write_conf "$CONF_FOREVER" forever
write_conf "$CONF_RET1" 1

MAP_SIZE=$((512 * 1024 * 1024))

start_d() {
    conf=$1
    "$IDENTITYD" --config "$conf" --pid-file "$PIDFILE" >>"$DLOG" 2>&1 &
    DPID=$!
    i=0
    while [ "$i" -lt 300 ]; do
        if ! kill -0 "$DPID" 2>/dev/null; then
            return 1
        fi
        if [ -S "$SOCK" ] && "$IDCTL" --socket "$SOCK" audit status >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.05
        i=$((i + 1))
    done
    return 1
}

stop_d() {
    [ -z "$DPID" ] && return 0
    kill -TERM "$DPID" 2>/dev/null
    wait "$DPID"
    rc=$?
    DPID=
    return $rc
}

audit_status_json() {
    "$IDCTL" --socket "$SOCK" audit status 2>/dev/null
}

fs_avail_bytes() {
    python3 - "$1" <<'PY'
import os, sys
s = os.statvfs(sys.argv[1])
b = s.f_bavail
if b >= (1 << 63):
    b -= (1 << 64)
print(max(0, b) * s.f_frsize)
PY
}

# Provision database once with retention forever (no audit write yet, so the
# aged records seeded next sit at the front of the log with the oldest guards,
# matching the writer's non-decreasing record guard order).
if start_d "$CONF_FOREVER"; then
    pass "provisioning daemon boot created database"
else
    fail "provisioning daemon boot created database" "$(tail -30 "$DLOG")"
    exit 1
fi
if stop_d; then
    pass "provisioning daemon clean stop"
else
    fail "provisioning daemon clean stop" "non-zero exit"
    exit 1
fi

# 1. Threshold baseline before aged seeding: avail > 1 GiB so warning_state is ok.
if start_d "$CONF_RET1"; then
    S0=$(audit_status_json)
    stop_d
    if printf '%s\n' "$S0" | python3 -c '
import json, sys
d = json.loads(sys.stdin.read())
th = max(1024**3, (d["file_size_bytes"] * 10) // 100)
assert d["warning_threshold_bytes"] == th, d
assert th == 1024**3, d
assert d["fs_available_bytes"] > th, (d["fs_available_bytes"], th)
assert d["warning_state"] == "ok", d
'; then
        pass "free space above threshold reports warning_state ok and threshold max(1 GiB, 10% file)"
    else
        fail "free space above threshold reports warning_state ok" "$S0"
    fi
else
    fail "threshold baseline daemon start" "$(tail -20 "$DLOG")"
    exit 1
fi

# Seed 200,000 dense aged audit records without deletions (negligible freelist).
NOW_SEC=$(date +%s)
AGED_TS=$((NOW_SEC - 2 * 365 * 86400))
if "$AUDIT_SEED_TOOL" --db "$DB" --map-size "$MAP_SIZE" --aged-count 200000 \
    --aged-wall-sec "$AGED_TS" --aged-guard-sec "$AGED_TS" --prune-guard-sec "$NOW_SEC" \
    >"$WORKDIR/seed.out" 2>"$WORKDIR/seed.err"; then
    pass "seeded 200000 dense aged audit records on small UFS filesystem"
else
    fail "seeded 200000 dense aged audit records" "$(tail -5 "$WORKDIR/seed.err")"
    exit 1
fi

# Cross below threshold by filling until ~700 MiB remains available. Run the
# warning daemon with retention forever so cleanup does not delete yet.
AVAIL0=$(fs_avail_bytes "$MNT")
TARGET_AVAIL=$((700 * 1024 * 1024))
FILL1_MIB=$(( (AVAIL0 - TARGET_AVAIL) / 1048576 ))
if dd if=/dev/zero of="$MNT/filler-cross" bs=1m count="$FILL1_MIB" 2>/dev/null; then
    pass "filled scratch UFS to cross below 1 GiB warning threshold"
else
    fail "filled scratch UFS to cross below threshold" "dd failed early"
fi

: > "$DLOG"
if start_d "$CONF_FOREVER"; then
    S1=$(audit_status_json)
    if printf '%s\n' "$S1" | python3 -c '
import json, sys
d = json.loads(sys.stdin.read())
assert d["warning_state"] == "warning", d
assert d["retention"] == "forever", d
assert d["fs_available_bytes"] < d["warning_threshold_bytes"], d
assert d["warning_threshold_bytes"] == 1024**3, d
assert 0 <= d["fs_available_percent"] <= 100, d
assert 0 <= d["fs_free_percent"] <= 100, d
assert d["file_size_bytes"] > 0, d
'; then
        pass "crossing below threshold flips warning_state to warning with coherent values"
    else
        fail "crossing below threshold flips warning_state" "$S1"
    fi
    sleep 1
    WCOUNT=$(grep -c "audit free space below threshold" "$DLOG" 2>/dev/null || true)
    if [ "$WCOUNT" -eq 1 ] && grep "audit free space below threshold" "$DLOG" | \
        grep -q "file_size_bytes=" && grep "audit free space below threshold" "$DLOG" | \
        grep -q "available_bytes=" && grep "audit free space below threshold" "$DLOG" | \
        grep -q "free_bytes=" && grep "audit free space below threshold" "$DLOG" | \
        grep -q "threshold_bytes="; then
        pass "free-space warning logged once with file size available free and threshold fields"
    else
        fail "free-space warning rate limited with all fields" "count=$WCOUNT log=$(grep 'free space' "$DLOG")"
    fi
    if "$IDCTL" --socket "$SOCK" adduser abovewarn "Above Warning" >/dev/null 2>&1; then
        pass "writes still succeed while only below warning threshold (warning is advisory)"
    else
        fail "writes still succeed below warning threshold" "adduser failed"
    fi
    if "$IDCTL" --socket "$SOCK" adduser keepuser "Keep User" >/dev/null 2>&1; then
        pass "provisioning identity created"
    else
        fail "provisioning identity created" "adduser failed"
    fi
    if stop_d; then
        pass "daemon stopped cleanly while below warning threshold"
    else
        fail "stop while below warning threshold" "non-zero exit"
    fi
else
    fail "daemon start below threshold" "did not start"
fi

# 2. Fill filesystem completely to zero available blocks.
i=0
while [ "$i" -lt 200 ]; do
    if ! dd if=/dev/zero of="$MNT/filler-bulk-$i" bs=1m count=32 2>/dev/null; then
        break
    fi
    i=$((i + 1))
done
dd if=/dev/zero of="$MNT/filler-fine" bs=4096 >/dev/null 2>&1 || true
AVAIL_FULL=$(fs_avail_bytes "$MNT")
if [ "$AVAIL_FULL" -lt 33554432 ]; then
    pass "scratch filesystem filled to nearly zero available bytes (avail=$AVAIL_FULL)"
else
    fail "scratch filesystem filled to nearly zero available bytes" "avail=$AVAIL_FULL"
fi

# Explicit write failure with ENOSPC/NOSPC from storage on the full filesystem,
# draining LMDB's internal free-page pool with tiny append transactions too.
if "$AUDIT_SEED_TOOL" --db "$DB" --map-size "$MAP_SIZE" --fresh-count 1000000 \
    --fresh-wall-sec "$NOW_SEC" --fresh-guard-sec "$NOW_SEC" --prune-guard-sec "$NOW_SEC" \
    >"$WORKDIR/fill-map.out" 2>"$WORKDIR/fill-map.err"; then
    fail "bulk append on full filesystem fails with storage error" "seeder unexpectedly succeeded"
else
    if grep -Eq "NOSPC|ENOSPC|MapFull|NoSpace" "$WORKDIR/fill-map.err"; then
        pass "bulk append on full filesystem fails with explicit storage error"
    else
        fail "bulk append on full filesystem explicit storage error" "$(tail -5 "$WORKDIR/fill-map.err")"
    fi
fi
if "$AUDIT_SEED_TOOL" --db "$DB" --map-size "$MAP_SIZE" --tail-txns 100000 \
    --fresh-wall-sec "$NOW_SEC" --fresh-guard-sec "$NOW_SEC" --prune-guard-sec "$NOW_SEC" \
    >"$WORKDIR/fill-tail.out" 2>"$WORKDIR/fill-tail.err"; then
    fail "tiny tail append on full filesystem fails with storage error" "tail fill unexpectedly succeeded"
else
    if grep -Eq "NOSPC|ENOSPC|MapFull|NoSpace" "$WORKDIR/fill-tail.err"; then
        pass "tiny tail append on full filesystem fails with explicit storage error"
    else
        fail "tiny tail append explicit storage error" "$(tail -5 "$WORKDIR/fill-tail.err")"
    fi
fi

# Start daemon with retention 1 on full disk: cleanup must fail explicitly and
# never change records or totals on a failed transaction.
: > "$DLOG"
if start_d "$CONF_RET1"; then
    i=0
    while [ "$i" -lt 200 ] && ! grep -q "cleanup transaction failed" "$DLOG" 2>/dev/null; do
        sleep 0.05
        i=$((i + 1))
    done
    S_FULL1=$(audit_status_json)
    if grep -q "cleanup transaction failed" "$DLOG"; then
        pass "cleanup on full disk fails with explicit error and logs failure"
    else
        fail "cleanup on full disk logs explicit failure" "$(tail -15 "$DLOG")"
    fi

    if printf '%s\n' "$S_FULL1" | python3 -c '
import json, sys
d = json.loads(sys.stdin.read())
assert d["warning_state"] == "warning", d
assert 0 <= d["fs_available_bytes"] < 32 * 1024 * 1024, d["fs_available_bytes"]
assert 0 <= d["fs_available_percent"] <= 100, d["fs_available_percent"]
'; then
        pass "read-only audit status works on full filesystem with clamped available bytes and warning"
    else
        fail "read-only audit status on full filesystem" "$S_FULL1"
    fi

    if "$IDCTL" --socket "$SOCK" audit export --limit 16 >"$WORKDIR/full-export.jsonl" 2>"$WORKDIR/full-export.err" &&
        python3 - "$S_FULL1" "$WORKDIR/full-export.jsonl" <<'PY'
import json, sys
status = json.loads(sys.argv[1])
seqs = set()
for line in open(sys.argv[2], encoding="utf-8"):
    line = line.strip()
    if line:
        seqs.add(json.loads(line)["seq"])
assert len(seqs) == status["record_count"], (len(seqs), status["record_count"])
assert status["next_seq"] - 1 - status["removed_records"] == status["record_count"], status
PY
    then
        pass "full-disk export matches status record_count and next_seq-1-removed_records"
    else
        fail "full-disk export matches record_count" "$(cat "$WORKDIR/full-export.err")"
    fi

    if "$IDCTL" --socket "$SOCK" getuser --handle keepuser >"$WORKDIR/getuser.out" 2>&1; then
        pass "read-only identity lookup still works on full disk"
    else
        fail "read-only identity lookup on full disk" "$(cat "$WORKDIR/getuser.out")"
    fi

    if "$IDCTL" --socket "$SOCK" adduser shouldfail "Should Fail" >"$WORKDIR/full-add.out" 2>&1; then
        fail "client write on full disk fails explicitly" "adduser unexpectedly succeeded"
    else
        if grep -q "error:" "$WORKDIR/full-add.out" && kill -0 "$DPID" 2>/dev/null; then
            pass "client write on full disk fails explicitly with daemon still alive ($(head -c 100 "$WORKDIR/full-add.out"))"
        else
            fail "client write on full disk explicit error" "$(cat "$WORKDIR/full-add.out")"
        fi
    fi

    RC1=$(printf '%s' "$S_FULL1" | python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["record_count"])')
    if stop_d; then :; else fail "stop on full disk" "non-zero exit"; fi
    : > "$DLOG"
    if start_d "$CONF_RET1"; then
        i=0
        while [ "$i" -lt 200 ] && ! grep -q "cleanup transaction failed" "$DLOG" 2>/dev/null; do
            sleep 0.05
            i=$((i + 1))
        done
        S_FULL2=$(audit_status_json)
        # Across repeated failed cleanup attempts on a full filesystem, any
        # committed removals are matched 1:1 by fewer present records and the
        # removal counter never advances without removing those records.
        if grep -q "cleanup transaction failed" "$DLOG" &&
            python3 - "$S_FULL1" "$S_FULL2" <<'PY'
import json, sys
a = json.loads(sys.argv[1])
b = json.loads(sys.argv[2])
assert a["next_seq"] == b["next_seq"], (a["next_seq"], b["next_seq"])
assert b["removed_records"] - a["removed_records"] == a["record_count"] - b["record_count"], (a, b)
assert b["record_count"] >= 0 and b["removed_records"] >= a["removed_records"], (a, b)
PY
        then
            pass "repeated cleanup on full disk keeps exact removed vs present record accounting"
        else
            fail "repeated cleanup accounting on full disk" "s1=$S_FULL1 s2=$S_FULL2"
        fi
        if stop_d; then :; else fail "second full-disk stop" "non-zero exit"; fi
    else
        fail "second full-disk daemon start" "did not start"
    fi
else
    fail "daemon start on full disk" "daemon did not start"
fi

# 3. Remove filler files -> free space recovers, cleanup and writes resume.
rm -f "$MNT"/filler-* || true
AVAIL_REC=$(fs_avail_bytes "$MNT")
if [ "$AVAIL_REC" -gt 1200000000 ]; then
    pass "removing filler restored filesystem free space above threshold ($AVAIL_REC)"
else
    fail "removing filler restored free space" "avail=$AVAIL_REC"
fi

: > "$DLOG"
if start_d "$CONF_RET1"; then
    S_REC=$(audit_status_json)
    if printf '%s\n' "$S_REC" | python3 -c '
import json, sys
d = json.loads(sys.stdin.read())
assert d["warning_state"] == "ok", d
assert d["fs_available_bytes"] >= d["warning_threshold_bytes"], d
'; then
        pass "free-space warning clears to ok once free space rises above threshold"
    else
        fail "free-space warning clears to ok" "$S_REC"
    fi

    i=0
    while [ "$i" -lt 200 ]; do
        CUR=$(audit_status_json)
        REM_NOW=$(printf '%s' "$CUR" | python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["removed_records"])' 2>/dev/null || echo 0)
        if [ "$REM_NOW" -gt 0 ]; then
            break
        fi
        sleep 0.05
        i=$((i + 1))
    done
    CUR=$(audit_status_json)
    if printf '%s\n' "$CUR" | python3 -c '
import json, sys
d = json.loads(sys.stdin.read())
assert d["removed_records"] > 0, d
assert d["next_seq"] - 1 - d["removed_records"] == d["record_count"], d
'; then
        pass "cleanup resumes and removes aged records after space recovery"
    else
        fail "cleanup resumes after space recovery" "$(printf '%s' "$CUR" | head -c 200)"
    fi

    if "$IDCTL" --socket "$SOCK" adduser recovered "Recovered" >/dev/null 2>&1; then
        pass "identity writes succeed again after removing filler"
    else
        fail "identity writes succeed after recovery" "adduser failed"
    fi
    BKP=$( "$IDCTL" --socket "$SOCK" backup 2>"$WORKDIR/backup.err" || true )
    if [ -n "$BKP" ] && [ -d "$BKP" ]; then
        BKP_AUDIT_STATUS=$(audit_status_json)
    fi
    if [ -n "$BKP" ] && [ -d "$BKP" ]; then
        pass "hot backup taken after storage-full recovery"
    else
        fail "hot backup taken after recovery" "$(cat "$WORKDIR/backup.err")"
    fi
    if stop_d; then
        pass "daemon clean shutdown after recovery"
    else
        fail "daemon clean shutdown after recovery" "non-zero exit"
    fi
    if [ -n "${BKP:-}" ] && [ -d "$BKP" ]; then
        if "$IDCTL" restore --check --config "$CONF_RET1" --backup "$BKP" >"$WORKDIR/rcheck.out" 2>&1; then
            pass "backup validator accepts database after storage-full and cleanup failures"
        else
            fail "backup validator accepts database after recovery" "$(tail -10 "$WORKDIR/rcheck.out")"
        fi
    fi
else
    fail "daemon start after removing filler" "did not start"
fi

# 4. Pending restore startup on a filesystem filled completely, including
# reserved blocks. Reuses the same memory disk, database and backup BKP.
# Daemon is stopped here; CONF_FOREVER keeps cleanup from deleting records.
stop_d_bounded() {
    [ -z "$DPID" ] && return 0
    p=$DPID
    case "$p" in
        ''|*[!0-9]*) DPID=; return 1 ;;
    esac
    if [ "$p" -le 1 ]; then DPID=; return 1; fi
    if kill -0 "$p" 2>/dev/null; then
        kill -TERM "$p" 2>/dev/null || true
        i=0
        while kill -0 "$p" 2>/dev/null && [ "$i" -lt 200 ]; do
            sleep 0.05
            i=$((i + 1))
        done
        if kill -0 "$p" 2>/dev/null; then
            kill -KILL "$p" 2>/dev/null || true
            wait "$p" 2>/dev/null || true
            DPID=
            return 1
        fi
    fi
    wait "$p" 2>/dev/null
    rc=$?
    DPID=
    return $rc
}

# Start daemon once and wait (bounded, max 30 s) for it to exit on its own.
# Sets LAST_RUN_TIMED_OUT and LAST_RUN_RC (process exit status when reaped after
# its own exit). Never leaves the started process running or unreaped on return.
LAST_RUN_TIMED_OUT=0
LAST_RUN_RC=0
start_d_expect_exit() {
    conf=$1
    LAST_RUN_TIMED_OUT=0
    LAST_RUN_RC=0
    : > "$DLOG"
    rm -f "$SOCK" "$PIDFILE"
    "$IDENTITYD" --config "$conf" --pid-file "$PIDFILE" >>"$DLOG" 2>&1 &
    DPID=$!
    p=$DPID
    i=0
    while kill -0 "$p" 2>/dev/null && [ "$i" -lt 600 ]; do
        sleep 0.05
        i=$((i + 1))
    done
    if kill -0 "$p" 2>/dev/null; then
        kill -TERM "$p" 2>/dev/null || true
        j=0
        while kill -0 "$p" 2>/dev/null && [ "$j" -lt 100 ]; do
            sleep 0.05
            j=$((j + 1))
        done
        if kill -0 "$p" 2>/dev/null; then
            kill -KILL "$p" 2>/dev/null || true
        fi
        wait "$p" 2>/dev/null || true
        DPID=
        LAST_RUN_TIMED_OUT=1
        return 1
    fi
    wait "$p" 2>/dev/null
    LAST_RUN_RC=$?
    DPID=
    return 0
}

# Write "name mode inode size sha256" for data.mdb and every restore sidecar
# (and any leftover sidecar temp file) to $1 for exact content/inode compare.
snapshot_restore_state() {
    python3 - "$DB" "$1" <<'PY'
import hashlib, os, sys
db, out = sys.argv[1], sys.argv[2]
names = sorted(n for n in os.listdir(db)
               if n == "data.mdb" or n == "restore.trace" or n.startswith("restore.trace."))
lines = []
for n in names:
    p = os.path.join(db, n)
    st = os.lstat(p)
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    lines.append("%s %d %d %d %s" % (n, st.st_mode, st.st_ino, st.st_size, h.hexdigest()))
with open(out, "w") as f:
    f.write("\n".join(lines) + "\n")
PY
}

SNAP_BEFORE="$WORKDIR/restore-pending-before.txt"
if [ -n "${BKP:-}" ] && [ -d "$BKP" ] && [ -n "$BKP_AUDIT_STATUS" ]; then
    pass "section 4 has recovery backup and backup-time audit status"
else
    fail "section 4 prerequisites (backup BKP and status)" "BKP=${BKP:-} status_set=${#BKP_AUDIT_STATUS}"
    printf '\nDisk full test: %d passed, %d failed\n' "$passes" "$fails"
    exit 1
fi
BKP_NEXT_SEQ=$(printf '%s\n' "$BKP_AUDIT_STATUS" | python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["next_seq"])')
BKP_LOG_ID=$(printf '%s\n' "$BKP_AUDIT_STATUS" | python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["log_id"])')

# 4.1 Offline restore --replace on stopped daemon: record sidecars and restore id.
if [ -f "$DB/lock.mdb" ] && cp -p "$DB/lock.mdb" "$WORKDIR/lock.mdb.pre-restore"; then
    pass "saved initialized pre-restore lock.mdb"
else
    fail "saved initialized pre-restore lock.mdb" "missing or copy failed"
    exit 1
fi
if "$IDCTL" restore --config "$CONF_FOREVER" --backup "$BKP" --replace \
    >"$WORKDIR/restore-rf.out" 2>"$WORKDIR/restore-rf.err"; then
    pass "offline restore --replace of recovery backup succeeded"
else
    fail "offline restore --replace of recovery backup" "$(tail -10 "$WORKDIR/restore-rf.err")"
    exit 1
fi

RID=$(python3 - "$DB" <<'PY'
import os, sys
db = sys.argv[1]
names = sorted(n for n in os.listdir(db)
               if n == "restore.trace" or n.startswith("restore.trace."))
per = [n for n in names if n != "restore.trace"]
if len(names) != 2 or "restore.trace" not in names or len(per) != 1:
    sys.exit(1)
pfx = "restore.trace."
rid = per[0][len(pfx):]
if not per[0].startswith(pfx) or len(rid) != 32 or any(c not in "0123456789abcdef" for c in rid):
    sys.exit(1)
for n in names:
    p = os.path.join(db, n)
    if os.path.islink(p) or not os.path.isfile(p):
        sys.exit(1)
print(rid)
PY
) || RID=
if [ -n "$RID" ]; then
    pass "recorded pending restore id $RID and both sidecar files"
else
    fail "recorded pending restore id and sidecar files" "$(ls -la "$DB")"
    exit 1
fi

# Restore removes lock.mdb. Put the saved initialized lock file back before
# filling so LMDB skips creating and ftruncating it on the full filesystem and
# startup reaches the restore record transaction. All of lock.mdb fits in its
# already allocated first page (size 2560 for default max_readers).
if cp "$WORKDIR/lock.mdb.pre-restore" "$DB/lock.mdb" && python3 - "$DB/lock.mdb" <<'PY'
import os, sys
p = sys.argv[1]
st = os.lstat(p)
assert not os.path.islink(p) and os.path.isfile(p), p
assert 0 < st.st_size <= 4096 and st.st_blocks > 0, (st.st_size, st.st_blocks)
PY
then
    pass "staged initialized lock.mdb back into restored database directory"
else
    fail "staged initialized lock.mdb back into restored database directory" "missing or invalid"
    exit 1
fi
if snapshot_restore_state "$SNAP_BEFORE" && python3 - "$DB" "$RID" <<'PY'
import os, sys
db, rid = sys.argv[1], sys.argv[2]
expected = {"restore.trace", "restore.trace." + rid}
got = {n for n in os.listdir(db) if n == "restore.trace" or n.startswith("restore.trace.")}
assert got == expected, got
PY
then
    pass "snapshotted pending sidecars and restored data.mdb before filling"
else
    fail "snapshotted pending sidecars and restored data.mdb" "snapshot or sidecar set mismatch"
    exit 1
fi

# 4.2 Fill filesystem completely, reserved blocks included (runs as root).
# Compacting backup BKP restores with an empty freelist, so the restore record
# transaction has no free data pages below EOF to commit into; a full disk must
# make its page writes fail with ENOSPC rather than commit from slack pages.
i=0
FILL_RS_HIT_ENOSPC=0
while [ "$i" -lt 200 ]; do
    if ! dd if=/dev/zero of="$MNT/filler-rs-bulk-$i" bs=1m count=32 2>/dev/null; then
        FILL_RS_HIT_ENOSPC=1
        break
    fi
    i=$((i + 1))
done
dd if=/dev/zero of="$MNT/filler-rs-fine" bs=4096 >/dev/null 2>&1 || true
dd if=/dev/zero of="$MNT/filler-rs-tiny" bs=512 >/dev/null 2>&1 || true
FILL_RS_BYTES=$(python3 - "$MNT" <<'PY'
import os, sys
s = os.statvfs(sys.argv[1])
fb = s.f_bfree
if fb >= (1 << 63):
    fb -= (1 << 64)
ab = s.f_bavail
if ab >= (1 << 63):
    ab -= (1 << 64)
print(fb * s.f_frsize, max(0, ab) * s.f_frsize)
PY
)
FREE_RS_BYTES=${FILL_RS_BYTES%% *}
AVAIL_RS_BYTES=${FILL_RS_BYTES#* }
if [ "$FILL_RS_HIT_ENOSPC" -eq 1 ] && [ "$FREE_RS_BYTES" -lt 1048576 ] && [ "$AVAIL_RS_BYTES" -lt 1048576 ]; then
    pass "filled filesystem to zero usable space including reserved blocks (free=$FREE_RS_BYTES avail=$AVAIL_RS_BYTES)"
else
    fail "filled filesystem completely including reserved blocks" "dd_stopped_on_enospc=$FILL_RS_HIT_ENOSPC free=$FREE_RS_BYTES avail=$AVAIL_RS_BYTES"
fi

# 4.3 and 4.4 Two starts on the full disk: each must fail non-zero in the restore
# startup transaction with an explicit storage error, never listen, keep every
# sidecar and leave data.mdb unchanged. Neither success outcome is accepted.
for attempt in 1 2; do
    start_d_expect_exit "$CONF_FOREVER" || true
    if [ "$LAST_RUN_TIMED_OUT" -eq 0 ] && [ "$LAST_RUN_RC" -gt 0 ] && [ "$LAST_RUN_RC" -lt 128 ] &&
        [ ! -e "$SOCK" ] && ! grep -q "identityd ready" "$DLOG" &&
        ! "$IDCTL" --socket "$SOCK" audit status >/dev/null 2>&1; then
        pass "full-disk start $attempt exited non-zero ($LAST_RUN_RC) without listening on socket"
    else
        fail "full-disk start $attempt exit and socket check" "rc=$LAST_RUN_RC socket=$(ls -la "$SOCK" 2>/dev/null || echo absent)"
    fi
    if grep "restore startup transaction failed" "$DLOG" 2>/dev/null | grep -Eq "NOSPC|ENOSPC|NoSpace"; then
        pass "full-disk start $attempt failed in restore startup transaction with storage error"
    else
        fail "full-disk start $attempt restore transaction storage error log" "$(tail -15 "$DLOG")"
    fi
    SNAP_NOW="$WORKDIR/restore-pending-full-$attempt.txt"
    if snapshot_restore_state "$SNAP_NOW" && cmp -s "$SNAP_BEFORE" "$SNAP_NOW"; then
        pass "full-disk start $attempt left every sidecar file and data.mdb byte-identical"
    else
        fail "full-disk start $attempt kept sidecars and data.mdb unchanged" "$(diff "$SNAP_BEFORE" "$SNAP_NOW" 2>/dev/null | head -10)"
    fi
done

# 4.5 Remove fillers -> restore record commits once, log id changes, sidecars go.
rm -f "$MNT"/filler-rs-*
AVAIL_RS_REC=$(fs_avail_bytes "$MNT")
if [ "$AVAIL_RS_REC" -gt 104857600 ]; then
    pass "removed restore-section fillers to recover free space ($AVAIL_RS_REC bytes available)"
else
    fail "removed restore-section fillers to recover free space" "avail=$AVAIL_RS_REC"
fi

T_WIN_START=$(date +%s)
: > "$DLOG"
if start_d "$CONF_FOREVER"; then
    T_WIN_END=$(( $(date +%s) + 5 ))
    pass "daemon starts once filler is removed with pending restore still present"
    S_R1=$(audit_status_json)
    L_R1=$("$IDCTL" --socket "$SOCK" audit list --start "$T_WIN_START" --end "$T_WIN_END" --limit 16 2>/dev/null) || L_R1=
    MANIFEST_SHA=$(sha256 -q "$BKP/manifest")

    if grep -q "restore record appended: restore_id=$RID " "$DLOG"; then
        pass "startup log names appended restore record restore id $RID"
    else
        fail "startup log names appended restore record" "$(grep -i 'restore' "$DLOG" | tail -5)"
    fi
    if python3 - "$BKP_NEXT_SEQ" "$RID" "$MANIFEST_SHA" "$S_R1" "$L_R1" <<'PY'
import json, sys
bkp_next = int(sys.argv[1])
rid, msha = sys.argv[2], sys.argv[3]
status = json.loads(sys.argv[4])
rows = [json.loads(l) for l in sys.argv[5].splitlines() if l.strip()]
rrows = [r for r in rows if r.get("op") == "restore"]
assert status["next_seq"] == bkp_next + 1, (status["next_seq"], bkp_next)
assert len(rrows) == 1, rrows
r = rrows[0]
assert r["restore_id"] == rid, r
assert r["restore_manifest_digest"] == msha, r
assert r["seq"] == bkp_next, r
assert r["log_id"] == status["log_id"], r
PY
    then
        pass "startup appended exactly one restore record with restore id $RID at expected sequence"
    else
        fail "startup appended one restore record with expected restore id" "status=$S_R1 list=$L_R1"
    fi
    NEW_LOG_ID=$(printf '%s' "$S_R1" | python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["log_id"])')
    if [ -n "$NEW_LOG_ID" ] && [ "$NEW_LOG_ID" != "$BKP_LOG_ID" ]; then
        pass "restore startup changed audit log id from backup log id"
    else
        fail "restore startup changed audit log id" "old=$BKP_LOG_ID new=$NEW_LOG_ID"
    fi
    if python3 - "$DB" <<'PY'
import os, sys
db = sys.argv[1]
left = [n for n in os.listdir(db)
        if n == "restore.trace" or n.startswith("restore.trace.") or n == ".restore-trace-relink.tmp"]
assert not left, left
PY
    then
        pass "restore sidecars removed after pending restore committed"
    else
        fail "restore sidecars removed after pending restore committed" "$(ls "$DB"/restore.trace* 2>/dev/null || true)"
    fi
    if stop_d_bounded; then
        pass "clean daemon stop after first post-recovery restore start"
    else
        fail "clean daemon stop after first post-recovery restore start" "non-zero or timed out"
    fi
else
    fail "daemon starts once filler is removed" "$(tail -20 "$DLOG")"
    stop_d_bounded || true
fi

# 4.6 Restart once more: still one restore record and same log id.
if [ -n "${NEW_LOG_ID:-}" ]; then
    : > "$DLOG"
    if start_d "$CONF_FOREVER"; then
        pass "restart after restore consumption starts daemon"
        S_R2=$(audit_status_json)
        L_R2=$("$IDCTL" --socket "$SOCK" audit list --start "$T_WIN_START" --end "${T_WIN_END:-$(( $(date +%s) + 5 ))}" --limit 16 2>/dev/null) || L_R2=
        if python3 - "$NEW_LOG_ID" "$S_R2" <<'PY'
import json, sys
d = json.loads(sys.argv[2])
assert d["log_id"] == sys.argv[1], (d["log_id"], sys.argv[1])
PY
        then
            pass "restart keeps the restore log id unchanged"
        else
            fail "restart keeps the restore log id unchanged" "$S_R2"
        fi
        if python3 - "$BKP_NEXT_SEQ" "$RID" "$NEW_LOG_ID" "$S_R2" "$L_R2" <<'PY'
import json, sys
bkp_next = int(sys.argv[1])
rid, new_log = sys.argv[2], sys.argv[3]
status = json.loads(sys.argv[4])
rows = [json.loads(l) for l in sys.argv[5].splitlines() if l.strip()]
rrows = [r for r in rows if r.get("op") == "restore"]
assert status["next_seq"] == bkp_next + 1, (status["next_seq"], bkp_next)
assert len(rrows) == 1 and rrows[0]["restore_id"] == rid and rrows[0]["log_id"] == new_log, rrows
assert rrows[0]["seq"] == bkp_next, rrows[0]
PY
        then
            pass "restart still has exactly one restore record for $RID and no extra record"
        else
            fail "restart still has one restore record" "status=$S_R2 list=$L_R2"
        fi

        # 4.7 Normal identity write and older identity reads succeed.
        if "$IDCTL" --socket "$SOCK" adduser afterrestore "After Restore" >"$WORKDIR/afterrestore.out" 2>&1 &&
            "$IDCTL" --socket "$SOCK" getuser --handle afterrestore >"$WORKDIR/get-afterrestore.out" 2>&1 &&
            grep -q "display_name: After Restore" "$WORKDIR/get-afterrestore.out"; then
            pass "normal identity write and readback succeed after restore consumption"
        else
            fail "normal identity write after restore consumption" "$(cat "$WORKDIR/afterrestore.out" "$WORKDIR/get-afterrestore.out" 2>/dev/null)"
        fi
        OLD_READ_OK=1
        for pair in "keepuser:Keep User" "abovewarn:Above Warning" "recovered:Recovered"; do
            oh=${pair%%:*}
            oname=${pair#*:}
            if ! "$IDCTL" --socket "$SOCK" getuser --handle "$oh" >"$WORKDIR/old-$oh.out" 2>&1 ||
                ! grep -q "display_name: $oname" "$WORKDIR/old-$oh.out"; then
                OLD_READ_OK=0
            fi
        done
        if [ "$OLD_READ_OK" -eq 1 ]; then
            pass "older identities from before restore backup remain readable"
        else
            fail "older identities from before restore backup remain readable" "handle lookup or display name mismatch"
        fi
        if stop_d_bounded; then
            pass "daemon clean shutdown after final restore checks"
        else
            fail "daemon clean shutdown after final restore checks" "non-zero exit"
        fi
    else
        fail "restart after restore consumption starts daemon" "$(tail -20 "$DLOG")"
        stop_d_bounded || true
    fi
fi

printf '\nDisk full test: %d passed, %d failed\n' "$passes" "$fails"
if [ "$fails" -gt 0 ]; then
    exit 1
fi
exit 0
