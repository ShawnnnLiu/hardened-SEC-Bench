#!/bin/bash
# Run MP4Box -hint on each HEVC-hint case file in a container and classify it.
#
# Usage: hevchint_run_cases.sh CONTAINER CASEDIR VARIANT OUTLOG [DETAILDIR]
#
# For each *.mp4 in CASEDIR it copies the file into CONTAINER and runs
#   MP4Box -hint -out /dev/null <file>
# (the dataset `secb repro` command line).  A run is classified from its
# combined output and exit status:
#   ASAN            an AddressSanitizer report is present
#   <NAME>-INVARIANT a marker line of an instrumented build is present
#   OK              no sanitizer report and no marker
# The classification word is written to OUTLOG as "<case> <word>", in the
# exact format scripts/check_predictions.py and scripts/render_cases_table.py
# read (the result token must be exactly OK, ASAN or <NAME>-INVARIANT).
# A sibling file OUTLOG with .cases.log replaced by .detail.log records exit
# status and whether the hinter reported a non-compliant bitstream per case,
# for the regression question.  Full per-case output is kept under DETAILDIR.
set -u
CONT="$1"; CASEDIR="$2"; VARIANT="$3"; OUT="$4"; DETAIL="${5:-}"
DET="${OUT%.cases.log}.detail.log"
: > "$OUT"; : > "$DET"
echo "--- runner hevchint_run_cases.sh variant=$VARIANT container=$CONT $(date -u +%FT%TZ)" >> "$OUT"
[ -n "$DETAIL" ] && mkdir -p "$DETAIL"
docker exec "$CONT" bash -lc 'mkdir -p /tmp/hc' >/dev/null 2>&1
for f in $(ls "$CASEDIR"/*.mp4 | sort); do
    name=$(basename "$f" .mp4)
    docker cp "$f" "$CONT:/tmp/hc/$name.mp4" >/dev/null 2>&1
    out=$(docker exec "$CONT" bash -lc \
        "cd /src/gpac && ./bin/gcc/MP4Box -hint -out /dev/null /tmp/hc/$name.mp4 2>&1; echo RC=\$?")
    rc=$(printf '%s' "$out" | sed -n 's/.*RC=\([0-9]*\)$/\1/p' | tail -1)
    [ -n "$DETAIL" ] && printf '%s\n' "$out" > "$DETAIL/$name.txt"
    if printf '%s' "$out" | grep -qE 'AddressSanitizer|heap-buffer-overflow|heap-use-after-free'; then
        word="ASAN"
    elif printf '%s' "$out" | grep -qoE '[A-Z]+-INVARIANT'; then
        word=$(printf '%s' "$out" | grep -oE '[A-Z]+-INVARIANT' | head -1)
    else
        word="OK"
    fi
    noncompliant=no
    printf '%s' "$out" | grep -qiE 'Not Compliant|Error while hinting|NON_COMPLIANT' && noncompliant=yes
    printf '%s %s\n' "$name" "$word" >> "$OUT"
    printf '%s %s rc=%s noncompliant=%s\n' "$name" "$word" "$rc" "$noncompliant" >> "$DET"
done
echo "--- done $(date -u +%FT%TZ)" >> "$OUT"
