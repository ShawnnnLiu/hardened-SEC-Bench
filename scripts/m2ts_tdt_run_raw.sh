#!/bin/bash
# Run the gpac.cve-2023-0819 TDT/TOT case files through MP4Box -info in a container,
# saving each case's full output under RAWDIR/<case>.log, and classify each run.
# Usage: m2ts_tdt_run_raw.sh CONTAINER RAWDIR OUTLOG
# A case is ASAN if the output holds an AddressSanitizer report, TDTTOT-INVARIANT if
# it holds that marker, WRONG on timeout, else OK.
set -u
CONTAINER="$1"; RAWDIR="$2"; OUT="$3"
MP4BOX=/src/gpac/bin/gcc/MP4Box
mkdir -p "$RAWDIR"
: > "$OUT"
for f in $(docker exec "$CONTAINER" bash -lc 'ls /tmp/cases/*.ts' | sort); do
    name=$(basename "$f" .ts)
    raw="$RAWDIR/$name.log"
    timeout 60 docker exec "$CONTAINER" bash -lc "$MP4BOX -info $f" > "$raw" 2>&1
    rc=$?
    if grep -q "TDTTOT-INVARIANT" "$raw"; then
        cls="TDTTOT-INVARIANT"
    elif grep -q "AddressSanitizer" "$raw"; then
        cls="ASAN"
    elif [ "$rc" = "124" ]; then
        cls="WRONG timeout"
    else
        cls="OK"
    fi
    printf '%s\t%s\n' "$name" "$cls" >> "$OUT"
done
echo "wrote $OUT and raw logs in $RAWDIR"
