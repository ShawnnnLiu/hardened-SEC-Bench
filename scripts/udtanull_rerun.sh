#!/bin/bash
# One rerun pass for gpac.cve-2023-46001: run route.sh and socket.sh (the two
# scripts that own the tests differing between the full before/after runs) in
# one build container and concatenate their RESULT lines into OUTLOG.
#
# Usage: scripts/udtanull_rerun.sh CONTAINER OUTLOG
#
# CONTAINER must already have /tools/gpac_run_tests.sh, /external_media,
# /external_media.sha256 and the GNU-time shim in place (same as the full run).
set -u
C=$1 OUTLOG=$2
: > "$OUTLOG"
for s in route.sh socket.sh; do
  docker exec "$C" bash /tools/gpac_run_tests.sh \
    /src/gpac/testsuite /external_media /external_media.sha256 -timeout=180 "scripts/$s" \
    >> "$OUTLOG" 2>&1
done
echo "done $(basename "$OUTLOG")"
