#!/bin/bash
# Run the exiv2 summary print over the generated ICC-profile cases and
# classify each, for exiv2.cve-2018-17230.
# Usage (inside the container): iccprof_run_cases.sh CASES_DIR BIN OUT_CASES_LOG RAW_DIR
#   CASES_DIR      directory of <case>.tiff files
#   BIN            path to the exiv2 binary to run (summary print, as secb repro)
#   OUT_CASES_LOG  output file: one `<case> <result>` line per case
#   RAW_DIR        directory to hold each case's full combined output
# A case is ASAN if the output holds an AddressSanitizer report, INV if it
# holds an ICCALLOC-INVARIANT marker, else OK.  The result cell keeps the
# SUMMARY/marker line so render_cases_table.py and check_predictions.py can
# read the class.  Crash detection is by sanitizer/marker text, not exit code.
set -u
CASES_DIR="$1"; BIN="$2"; OUT="$3"; RAW="$4"
mkdir -p "$RAW"
: > "$OUT"
for f in $(ls "$CASES_DIR"/*.tiff | sort -V); do
    case=$(basename "$f" .tiff)
    out=$("$BIN" "$f" 2>&1)
    echo "$out" > "$RAW/$case.log"
    if echo "$out" | grep -q "AddressSanitizer"; then
        summ=$(echo "$out" | grep -m1 "SUMMARY: AddressSanitizer" | sed 's/^[[:space:]]*//')
        echo "$case ASAN ${summ:-AddressSanitizer}" >> "$OUT"
    elif echo "$out" | grep -q "ICCALLOC-INVARIANT"; then
        mark=$(echo "$out" | grep -m1 "ICCALLOC-INVARIANT")
        echo "$case $mark" >> "$OUT"
    else
        echo "$case OK" >> "$OUT"
    fi
done
echo "RAN $(wc -l < "$OUT") cases -> $OUT"
