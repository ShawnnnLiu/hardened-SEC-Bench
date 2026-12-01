#!/bin/bash
# Run the gpac.cve-2023-0819 TDT/TOT case files through MP4Box -info in a container
# and classify each run.  Usage: m2ts_tdt_run.sh CONTAINER VARIANT OUTLOG
# A case is ASAN if the output holds an AddressSanitizer report, INV if it holds
# the TDTTOT-INVARIANT marker, WRONG on timeout, else OK.
set -u
CONTAINER="$1"; VARIANT="$2"; OUT="$3"
MP4BOX=/src/gpac/bin/gcc/MP4Box
: > "$OUT"
for f in $(docker exec "$CONTAINER" bash -lc 'ls /tmp/cases/*.ts' | sort); do
    name=$(basename "$f" .ts)
    log=$(timeout 60 docker exec "$CONTAINER" bash -lc "$MP4BOX -info $f 2>&1"; echo "RC=$?")
    rc=$(printf '%s' "$log" | tail -1 | sed 's/RC=//')
    if printf '%s' "$log" | grep -q "TDTTOT-INVARIANT"; then
        cls="TDTTOT-INVARIANT"
    elif printf '%s' "$log" | grep -q "AddressSanitizer"; then
        cls="ASAN"
    elif [ "$rc" = "124" ]; then
        cls="WRONG timeout"
    else
        cls="OK"
    fi
    printf '%s\t%s\n' "$name" "$cls" >> "$OUT"
done
echo "wrote $OUT"
