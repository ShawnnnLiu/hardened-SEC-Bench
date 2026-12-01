#!/bin/bash
# Run exiv2 (the summary print, the PoC command) over each generated TIFF/EXIF
# case and classify the result. Used for exiv2.cve-2017-14864.
#
# Usage: tiffentry_run_cases.sh BINDIR CASESDIR OUTDIR
#   BINDIR    directory holding the exiv2 binary
#   CASESDIR  directory of case files (and cases.tsv)
#   OUTDIR    output directory; per-case raw output in OUTDIR/raw/<case>.out
# Writes OUTDIR/cases.log with one "<case> <class>" line per case, where
# class is TIFFENTRY-INVARIANT (the instrumented marker fired), ASAN (an
# AddressSanitizer report), or OK. The marker is checked before the
# AddressSanitizer report because the instrumented build aborts after
# printing the marker.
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
    if grep -q "TIFFENTRY-INVARIANT" "$OUT/raw/$base.out"; then
        cls="TIFFENTRY-INVARIANT"
    elif grep -q "ERROR: AddressSanitizer" "$OUT/raw/$base.out"; then
        cls="ASAN"
    else
        cls="OK"
    fi
    echo "$base $cls" >> "$OUT/cases.log"
done
sort -o "$OUT/cases.log" "$OUT/cases.log"
echo "DONE"
