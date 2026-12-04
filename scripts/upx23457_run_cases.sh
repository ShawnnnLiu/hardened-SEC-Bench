#!/bin/bash
# Run every generated case through the upx binary in a container and classify.
# Usage: upx23457_run_cases.sh CONTAINER CASEDIR_IN_CONTAINER RAWDIR_ON_HOST
# Prints "<case> <class>" lines for check_predictions.py / render_cases_table.py:
#   ASAN               a sanitizer report (reported defect reachable)
#   DTNAMES-INVARIANT  the instrumented bounds check fired
#   OK                 a clean rejection (CantPack/UnknownFormat) or a clean pack
#   WRONG              any other outcome (anomaly to inspect)
# Full per-case output is saved under RAWDIR_ON_HOST/<case>.log.
set -u
CONT="$1"; CASEDIR="$2"; RAW="$3"
mkdir -p "$RAW"
UPX=/src/upx/build/debug/upx
for c in $(docker exec "$CONT" bash -lc "ls $CASEDIR" | sort); do
    out=$(docker exec "$CONT" bash -lc "ASAN_OPTIONS=abort_on_error=1 $UPX $CASEDIR/$c 2>&1")
    echo "$out" > "$RAW/$c.log"
    if echo "$out" | grep -q "DTNAMES-INVARIANT"; then
        cls=DTNAMES-INVARIANT
    elif echo "$out" | grep -q "AddressSanitizer:"; then
        cls=ASAN
    elif echo "$out" | grep -qi "CantPack\|UnknownExecutableFormat\|NotCompressible\|Exception\|Packed 1 file\|Packed 0 files"; then
        cls=OK
    else
        cls=WRONG
    fi
    echo "$c $cls"
done
