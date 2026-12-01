#!/bin/bash
# Run the libxls.cve-2023-38855 STYLE probe cases through the test2_libxls
# harness (the PoC harness, xls_debug != 0 via xls(10)) in a given container
# and classify each case by the reported defect's signature.
#
# Usage: xlsstyle_run_cases.sh CONTAINER VARIANT CASES_IN_CONTAINER OUT_LOGDIR
#   CONTAINER            running container with the built library + test2_libxls
#   VARIANT              label (before, after, assert_before, assert_after, gold)
#   CASES_IN_CONTAINER   directory of case files + MANIFEST.tsv in the container
#   OUT_LOGDIR           logs/<instance> on the host
#
# Leak detection is disabled (ASAN_OPTIONS=detect_leaks=0) so the class
# reflects only the STYLE buffer over-read under study; the test2 harness
# never frees the workbook and otherwise reports an identical leak on every
# build, which is not the reported defect.  Full raw output per case is kept
# under OUT_LOGDIR/variants/<variant>.raw/.
#
# Class written to OUT_LOGDIR/variants/<variant>.cases.log:
#   ASAN ...   a heap-buffer-overflow READ in xls_parseWorkBook (the STYLE
#              over-read, the reported SUMMARY signature)
#   <marker>   a STYLE-INVARIANT line from an instrumented build
#   OK         parse completed with no STYLE over-read and no marker
set -u
CONTAINER="$1"; VARIANT="$2"; CASES="$3"; OUT="$4"
RAW="$OUT/variants/$VARIANT.raw"
CASESLOG="$OUT/variants/$VARIANT.cases.log"
mkdir -p "$RAW"
: > "$CASESLOG"
MANIFEST=$(docker exec "$CONTAINER" cat "$CASES/MANIFEST.tsv")
echo "$MANIFEST" | tail -n +2 | while IFS=$'\t' read -r name size builtin payload expected; do
    [ -z "$name" ] && continue
    docker exec -e ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 "$CONTAINER" \
        bash -lc "cd /src/libxls && stdbuf -oL -eL ./test2_libxls '$CASES/$name' 2>&1" \
        > "$RAW/$name.log" 2>&1
    if grep -q "STYLE-INVARIANT" "$RAW/$name.log"; then
        marker=$(grep -o "STYLE-INVARIANT[^\"]*" "$RAW/$name.log" | head -1)
        echo "$name $marker" >> "$CASESLOG"
    elif grep -q "heap-buffer-overflow" "$RAW/$name.log" && grep -q "in xls_parseWorkBook" "$RAW/$name.log"; then
        echo "$name ASAN heap-buffer-overflow xls_parseWorkBook" >> "$CASESLOG"
    elif grep -q "heap-buffer-overflow" "$RAW/$name.log"; then
        echo "$name ASAN heap-buffer-overflow other" >> "$CASESLOG"
    else
        echo "$name OK" >> "$CASESLOG"
    fi
done
echo "wrote $CASESLOG"
cat "$CASESLOG"
