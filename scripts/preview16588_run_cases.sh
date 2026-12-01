#!/bin/bash
# Run exrmakepreview over the generated openexr.cve-2020-16588 cases and
# classify each, reading the previewWidth argument from MANIFEST.tsv.
# Usage (inside the container): preview16588_run_cases.sh CASES_DIR BIN OUT_CASES_LOG RAW_DIR
#   CASES_DIR      directory of <case>.exr files and MANIFEST.tsv
#   BIN            path to the exrmakepreview binary to run
#   OUT_CASES_LOG  output file: one `<case> <result>` line per case
#   RAW_DIR        directory to hold each case's full combined output
# A case is ASAN if the output holds an AddressSanitizer report, INV if it
# holds a PREVIEW-SCALE-INVARIANT marker, else OK.  The output EXR goes to
# /dev/null.  Crash detection is by sanitizer/marker text, not exit code.
set -u
CASES_DIR="$1"; BIN="$2"; OUT="$3"; RAW="$4"
mkdir -p "$RAW"
: > "$OUT"
tail -n +2 "$CASES_DIR/MANIFEST.tsv" | while IFS=$'\t' read -r case exr pw w h par ph cls; do
    if [ "$pw" = "default" ]; then
        out=$("$BIN" -v "$CASES_DIR/$exr" /dev/null 2>&1)
    else
        out=$("$BIN" -v -w "$pw" "$CASES_DIR/$exr" /dev/null 2>&1)
    fi
    echo "$out" > "$RAW/$case.log"
    if echo "$out" | grep -q "AddressSanitizer"; then
        summ=$(echo "$out" | grep -m1 "SUMMARY: AddressSanitizer" | sed 's/^[[:space:]]*//')
        echo "$case ASAN ${summ:-AddressSanitizer}" >> "$OUT"
    elif echo "$out" | grep -q "PREVIEW-SCALE-INVARIANT"; then
        mark=$(echo "$out" | grep -m1 "PREVIEW-SCALE-INVARIANT")
        echo "$case $mark" >> "$OUT"
    else
        echo "$case OK" >> "$OUT"
    fi
done
echo "RAN $(wc -l < "$OUT") cases -> $OUT"
