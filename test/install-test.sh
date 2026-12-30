#!/bin/sh
# Install contract test: default install into a temporary prefix produces only
# sbin/identityd, bin/idctl and etc/identityd/identityd.conf.sample.
# Uses ReleaseSafe by default so it reuses the ReleaseSafe build cache rather
# than compiling a second time in another optimize mode. TMPDIR is respected.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
cd "$ROOT"

OPTIMIZE="${1:-ReleaseSafe}"
WORKDIR=$(mktemp -d "${TMPDIR:-/tmp}/identityd-install.XXXXXX") || exit 1
cleanup() {
    rm -rf "$WORKDIR"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

PREFIX="$WORKDIR/prefix"
mkdir -p "$PREFIX"
zig build -Doptimize="$OPTIMIZE" --prefix "$PREFIX" --summary all

EXPECTED="$WORKDIR/expected.txt"
ACTUAL="$WORKDIR/actual.txt"
printf '%s\n' \
    bin/idctl \
    etc/identityd/identityd.conf.sample \
    sbin/identityd | LC_ALL=C sort > "$EXPECTED"
(cd "$PREFIX" && find . ! -type d | sed 's|^\./||' | LC_ALL=C sort) > "$ACTUAL"

if cmp -s "$EXPECTED" "$ACTUAL" &&
    [ -x "$PREFIX/sbin/identityd" ] &&
    [ -x "$PREFIX/bin/idctl" ] &&
    [ -f "$PREFIX/etc/identityd/identityd.conf.sample" ]; then
    printf 'Install contract OK (optimize=%s), installed files:\n' "$OPTIMIZE"
    cat "$ACTUAL"
    exit 0
fi

printf 'Install contract mismatch (optimize=%s):\n' "$OPTIMIZE" >&2
diff -u "$EXPECTED" "$ACTUAL" >&2 || true
exit 1
