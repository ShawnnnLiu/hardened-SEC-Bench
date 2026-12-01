#!/bin/bash
# Run the qpdf qtest regression suite in a container and record per-test lines.
# Usage: aes85gate_run_tests.sh CONTAINER OUTLOG STATUSFILE NAME
# Uses NO_REBUILD=1 so the ASan binaries built by `secb build` are used as is.
# The last line written to STATUSFILE is "<NAME> DONE <timestamp>".
set -u
CONTAINER="$1"; OUTLOG="$2"; STATUSFILE="$3"; NAME="$4"
docker exec "$CONTAINER" bash -lc 'cd /src/qpdf && make check NO_REBUILD=1 2>&1' > "$OUTLOG" 2>&1
echo "$NAME DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUSFILE"
