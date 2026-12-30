#!/bin/sh
# Run the real-daemon SIGKILL crash test for the audit write path.
set -eu
cd "$(dirname "$0")/.."
exec zig build test-audit-crash "$@"
