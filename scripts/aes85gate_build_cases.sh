#!/bin/bash
# Build a plain (non-instrumented) qpdf variant and run the case set.
# Usage: aes85gate_build_cases.sh CONTAINER OUTDIR VARIANT [SOURCE_DIFF]
set -u
CONTAINER="$1"; OUTDIR="$2"; VARIANT="$3"; SRC="${4:-}"
docker exec "$CONTAINER" bash -lc 'cd /src/qpdf && git checkout -- . && git clean -fdq libqpdf include ChangeLog 2>/dev/null' >/dev/null 2>&1
if [ -n "$SRC" ]; then
    docker cp "$SRC" "$CONTAINER":/tmp/src.diff
    docker exec "$CONTAINER" bash -lc 'cd /src/qpdf && git apply --whitespace=nowarn /tmp/src.diff' || { echo "APPLY FAILED $VARIANT"; exit 1; }
fi
docker exec "$CONTAINER" bash -lc 'cd /src/qpdf && secb build' > "$OUTDIR/variants/$VARIANT.build.log" 2>&1
grep -q "BUILD COMPLETED SUCCESSFULLY" "$OUTDIR/variants/$VARIANT.build.log" || { echo "BUILD FAILED $VARIANT"; exit 1; }
bash "$(dirname "$0")/aes85gate_run_cases.sh" "$CONTAINER" "$OUTDIR" "$VARIANT"
echo "cases done $VARIANT"
