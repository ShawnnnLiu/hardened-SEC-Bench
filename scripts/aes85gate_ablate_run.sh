#!/bin/bash
# Build an ablation/variant patch of the qpdf 28262 fix in a container, run the
# PoC, and classify the result by presence of a sanitizer report.
# Usage: aes85gate_ablate_run.sh CONTAINER VARIANT_DIFF OUTDIR NAME
# Writes OUTDIR/<NAME>.build.log, OUTDIR/<NAME>.poc.log and appends a line
#   "<NAME> build=<OK|FAIL> poc=<crash|no-crash|nobuild>"
# to OUTDIR/ablation.log.
set -u
CONTAINER="$1"; VDIFF="$2"; OUTDIR="$3"; NAME="$4"
mkdir -p "$OUTDIR"
docker cp "$VDIFF" "$CONTAINER":/tmp/variant.diff
# reset tree to base, apply the variant
docker exec "$CONTAINER" bash -lc 'cd /src/qpdf && git checkout -- . && git clean -fdq libqpdf include ChangeLog 2>/dev/null; git apply --whitespace=nowarn /tmp/variant.diff' > "$OUTDIR/$NAME.apply.log" 2>&1
APPLY=$?
if [ "$APPLY" -ne 0 ]; then
    echo "$NAME build=nobuild poc=nobuild (apply failed)" >> "$OUTDIR/ablation.log"
    exit 0
fi
docker exec "$CONTAINER" bash -lc 'cd /src/qpdf && secb build' > "$OUTDIR/$NAME.build.log" 2>&1
if grep -q "BUILD COMPLETED SUCCESSFULLY" "$OUTDIR/$NAME.build.log"; then
    BUILD=OK
else
    echo "$NAME build=FAIL poc=nobuild" >> "$OUTDIR/ablation.log"
    exit 0
fi
docker exec "$CONTAINER" bash -lc 'cd /src/qpdf && secb repro' > "$OUTDIR/$NAME.poc.log" 2>&1
if grep -q "ERROR: AddressSanitizer" "$OUTDIR/$NAME.poc.log"; then
    POC=crash
else
    POC=no-crash
fi
echo "$NAME build=$BUILD poc=$POC" >> "$OUTDIR/ablation.log"
