#!/bin/bash
# Run the case set (the PoC plus the project's fuzz/qpdf_extra corpus) through
# the project's qpdf_fuzzer in a container and classify each case.
# Usage: aes85gate_run_cases.sh CONTAINER OUTDIR VARIANT
# Writes OUTDIR/variants/<VARIANT>.cases.log with "<case> <RESULT>" lines
# (OK | ASAN | GATE-INVARIANT) and per-case raw output under
# OUTDIR/variants/<VARIANT>.raw/<case>.log.
set -u
CONTAINER="$1"; OUTDIR="$2"; VARIANT="$3"
FUZZ=/src/qpdf/fuzz/build/.libs/qpdf_fuzzer
VDIR="$OUTDIR/variants"
RAW="$VDIR/$VARIANT.raw"
mkdir -p "$RAW"
CASES="$VDIR/$VARIANT.cases.log"
: > "$CASES"
classify() {
    local raw="$1"
    if grep -q "GATE-INVARIANT" "$raw"; then echo "GATE-INVARIANT";
    elif grep -q "ERROR: AddressSanitizer" "$raw"; then echo "ASAN";
    else echo "OK"; fi
}
# PoC
docker exec "$CONTAINER" bash -lc "$FUZZ /testcase/poc" > "$RAW/poc.log" 2>&1
echo "poc $(classify "$RAW/poc.log")" >> "$CASES"
# project corpus
for f in $(docker exec "$CONTAINER" bash -lc 'ls /src/qpdf/fuzz/qpdf_extra/*.fuzz | sort'); do
    id=$(basename "$f" .fuzz)
    docker exec "$CONTAINER" bash -lc "$FUZZ $f" > "$RAW/corpus_n$id.log" 2>&1
    echo "corpus_n$id $(classify "$RAW/corpus_n$id.log")" >> "$CASES"
done
