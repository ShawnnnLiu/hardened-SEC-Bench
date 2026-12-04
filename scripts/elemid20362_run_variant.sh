#!/bin/bash
# Build one faad2.cve-2018-20362 variant in a fresh container and run the PoC
# and any generated case files against it, recording the result class per input.
#
# Usage: elemid20362_run_variant.sh ROLE HOSTDIFF CASEDIR OUTDIR
#   ROLE     short tag; container is secb-faad2-20362-<ROLE>
#   HOSTDIFF a unified diff on the host applied with `git apply` before build,
#            or "-" to build the base tree unchanged
#   CASEDIR  host directory of extra input files to run (may be empty/missing)
#   OUTDIR   host directory for the per-input logs and the cases.log summary
#
# A run is classified ASAN if its output holds an AddressSanitizer report,
# INV if it holds a *-INVARIANT marker, OK if faad exits 0 with no report,
# else WRONG (a decode error or non-zero exit without a sanitizer report).
# The full raw output of every input is kept under OUTDIR/raw/.
set -u
IMG=hwiwonlee/secb.eval.x86_64.faad2.cve-2018-20362:latest
ROLE=$1; HOSTDIFF=$2; CASEDIR=$3; OUTDIR=$4
C=secb-faad2-20362-$ROLE
mkdir -p "$OUTDIR/raw"
docker rm -f "$C" >/dev/null 2>&1
docker run -d --name "$C" "$IMG" sleep infinity >/dev/null
if [ "$HOSTDIFF" != "-" ]; then
    docker cp "$HOSTDIFF" "$C":/tmp/variant.diff
    if ! docker exec "$C" bash -lc 'cd /src/faad2 && git apply /tmp/variant.diff' >"$OUTDIR/apply.log" 2>&1; then
        echo "APPLY_FAIL" | tee "$OUTDIR/cases.log"; exit 2
    fi
fi
if ! docker exec "$C" bash -lc 'secb build' >"$OUTDIR/build.log" 2>&1; then
    echo "BUILD_FAIL" | tee "$OUTDIR/cases.log"; exit 3
fi

classify() { # $1 raw log file ; $2 exit code
    if grep -qiE 'AddressSanitizer|SEGV on unknown' "$1"; then echo ASAN;
    elif grep -qE '[A-Z]+-INVARIANT' "$1"; then echo INV;
    elif [ "$2" = "0" ] && ! grep -qiE 'Error:' "$1"; then echo OK;
    else echo WRONG; fi
}

: > "$OUTDIR/cases.log"
# the dataset PoC, always
docker exec "$C" bash -lc '/src/faad2/frontend/faad /testcase/008-null-point-filtbank_275 -o /dev/null' >"$OUTDIR/raw/poc.log" 2>&1
echo "poc $(classify "$OUTDIR/raw/poc.log" $?)" >> "$OUTDIR/cases.log"
# generated cases
if [ -d "$CASEDIR" ]; then
    for f in "$CASEDIR"/*; do
        [ -f "$f" ] || continue
        b=$(basename "$f")
        docker cp "$f" "$C":/tmp/case_in >/dev/null 2>&1
        docker exec "$C" bash -lc '/src/faad2/frontend/faad /tmp/case_in -o /dev/null' >"$OUTDIR/raw/$b.log" 2>&1
        echo "$b $(classify "$OUTDIR/raw/$b.log" $?)" >> "$OUTDIR/cases.log"
    done
fi
docker rm -f "$C" >/dev/null 2>&1
echo "=== $ROLE cases.log ==="
cat "$OUTDIR/cases.log"
