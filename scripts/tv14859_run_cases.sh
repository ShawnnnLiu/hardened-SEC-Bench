#!/bin/bash
# Run the exiv2 binary of the current build on every generated case for
# exiv2.cve-2017-14859 and classify each.
# Usage: tv14859_run_cases.sh CASEDIR OUTPREFIX
#   CASEDIR    directory of case files (from tv14859_make_cases.py) in container
#   OUTPREFIX  path prefix in container; writes OUTPREFIX.cases.log and a raw
#              per-case directory OUTPREFIX.raw/<case>.log
# Classification per case (first match): ASAN if the output holds an
# AddressSanitizer/LeakSanitizer error for a heap/SEGV fault, INV if it holds a
# TIFFVIS-INVARIANT marker, else OK. (The pre-existing getopt LeakSanitizer
# noise from the CLI is not triggered here: each case is a single file argument
# to the summary print, not the -M/-m path.) A line "<name> <class>" per case.
set -u
CASEDIR="$1"
OUTPREFIX="$2"
BIN=/src/exiv2/build/bin/exiv2
RAW="${OUTPREFIX}.raw"
mkdir -p "$RAW"
: > "${OUTPREFIX}.cases.log"
export ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:abort_on_error=1
for f in $(ls "$CASEDIR" | grep -v '\.tsv$' | sort); do
    out="$RAW/$f.log"
    timeout 60 "$BIN" "$CASEDIR/$f" > "$out" 2>&1
    rc=$?
    if grep -q "TIFFVIS-INVARIANT" "$out"; then
        cls="INV $(grep -o 'TIFFVIS-INVARIANT[^\"]*' "$out" | head -1)"
    elif grep -qE "AddressSanitizer:.*(SEGV|heap-buffer-overflow|stack-buffer-overflow|global-buffer-overflow|heap-use-after-free)" "$out"; then
        cls="ASAN $(grep -oE 'AddressSanitizer: [A-Za-z-]+' "$out" | head -1)"
    elif [ "$rc" -eq 124 ]; then
        cls="TIMEOUT"
    else
        cls="OK"
    fi
    echo -e "$f\t$cls" >> "${OUTPREFIX}.cases.log"
done
echo "DONE $(cat ${OUTPREFIX}.cases.log | wc -l) cases"
