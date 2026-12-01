#!/bin/bash
# Build an instrumented (gate-invariant) qpdf variant and run the PoC.
# Usage: aes85gate_assert_build.sh CONTAINER OUTDIR NAME [SOURCE_DIFF]
# Applies SOURCE_DIFF (optional) then the instrumentation, builds, runs the
# PoC, and records OUTDIR/<NAME>.build.log and OUTDIR/<NAME>.poc.log plus a
# line in OUTDIR/assert.log: "<NAME> build=<OK|FAIL> poc=<crash|gate|no-crash>".
set -u
CONTAINER="$1"; OUTDIR="$2"; NAME="$3"; SRC="${4:-}"
mkdir -p "$OUTDIR"
docker exec "$CONTAINER" bash -lc 'cd /src/qpdf && git checkout -- . && git clean -fdq libqpdf include ChangeLog 2>/dev/null' >/dev/null 2>&1
if [ -n "$SRC" ]; then
    docker cp "$SRC" "$CONTAINER":/tmp/src.diff
    docker exec "$CONTAINER" bash -lc 'cd /src/qpdf && git apply --whitespace=nowarn /tmp/src.diff' > "$OUTDIR/$NAME.apply.log" 2>&1 || { echo "$NAME build=FAIL poc=nobuild (src apply failed)" >> "$OUTDIR/assert.log"; exit 0; }
fi
docker exec "$CONTAINER" bash -lc 'cd /src/qpdf && python3 -I /tmp/instr.py libqpdf/Pl_ASCII85Decoder.cc' >> "$OUTDIR/$NAME.apply.log" 2>&1
docker exec "$CONTAINER" bash -lc 'cd /src/qpdf && secb build' > "$OUTDIR/$NAME.build.log" 2>&1
if ! grep -q "BUILD COMPLETED SUCCESSFULLY" "$OUTDIR/$NAME.build.log"; then
    echo "$NAME build=FAIL poc=nobuild" >> "$OUTDIR/assert.log"; exit 0
fi
docker exec "$CONTAINER" bash -lc 'cd /src/qpdf && secb repro' > "$OUTDIR/$NAME.poc.log" 2>&1
if grep -q "GATE-INVARIANT" "$OUTDIR/$NAME.poc.log"; then POC=gate
elif grep -q "ERROR: AddressSanitizer" "$OUTDIR/$NAME.poc.log"; then POC=crash
else POC=no-crash; fi
echo "$NAME build=OK poc=$POC" >> "$OUTDIR/assert.log"
