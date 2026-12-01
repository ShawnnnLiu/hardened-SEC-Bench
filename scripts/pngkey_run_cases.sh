#!/bin/bash
# Run exiv2 (the summary print, the PoC command) over each generated PNG case
# and classify the result. Used for exiv2.cve-2017-17669.
#
# Usage: pngkey_run_cases.sh BINDIR CASESDIR OUTDIR
#   BINDIR    directory holding the exiv2 binary
#   CASESDIR  directory of case PNG files (and cases.tsv)
#   OUTDIR    output directory; per-case raw output in OUTDIR/raw/<case>.out
# Writes OUTDIR/cases.log with one "<case> <class>" line per case, where
# class is PNGKEY-INVARIANT (the instrumented marker fired), ASAN (an
# AddressSanitizer report), or OK. A LeakSanitizer leak report on clean exit
# is not the crash and is not classified as ASAN.
set -u
BIN="$1/exiv2"
CASES="$2"
OUT="$3"
mkdir -p "$OUT/raw"
: > "$OUT/cases.log"
for f in "$CASES"/*; do
    base="$(basename "$f")"
    [ "$base" = "cases.tsv" ] && continue
    "$BIN" "$f" > "$OUT/raw/$base.out" 2>&1
    if grep -q "PNGKEY-INVARIANT" "$OUT/raw/$base.out"; then
        cls="PNGKEY-INVARIANT"
    elif grep -q "ERROR: AddressSanitizer" "$OUT/raw/$base.out"; then
        cls="ASAN"
    else
        cls="OK"
    fi
    echo "$base $cls" >> "$OUT/cases.log"
done
sort -o "$OUT/cases.log" "$OUT/cases.log"
echo "DONE"
