#!/bin/bash
# Run the libredwg.cve-2023-36273 auxheader-CRC case set in a built tree of
# a SEC-bench libredwg container and classify each case.
#
# Usage (inside the container):
#   auxcrc_run.sh VARIANT
#
# Expects /tmp/auxcrc_cases.py (the generator) to be present and the tree
# built at /src/libredwg.  Generates the cases into /tmp/auxcrc_cases/, runs
# programs/dwg2dxf on each, and writes, under /tmp/auxcrc_out/VARIANT/:
#   cases.log    one "<case> <CLASS>" line per case (CLASS = OK|WRONG|ASAN|
#                a line containing AUXCRC-INVARIANT)
#   detail.log   "<case> <CLASS> rc=<rc> | <first interesting line>"
#   raw/<case>.log   the full stdout+stderr of the run (kept for every case)
# A crash is a sanitizer report in the output, not a non-zero exit.
set -u
variant=${1:?variant}
SRC=/src/libredwg
GEN=/tmp/auxcrc_cases.py
CASES=/tmp/auxcrc_cases
OUT=/tmp/auxcrc_out/$variant
RAW=$OUT/raw
rm -rf "$CASES" "$OUT"
mkdir -p "$CASES" "$RAW"

python3 "$GEN" "$CASES" \
  /testcase/poc0.bit_calc_CRC \
  "$SRC/test/test-data/r11/entities-2d.dwg" \
  entities2d="$SRC/test/test-data/r11/entities-2d.dwg" \
  entities3d="$SRC/test/test-data/r11/entities-3d.dwg" \
  aceb10="$SRC/test/test-data/r11/ACEB10.dwg" \
  r10entities="$SRC/test/test-data/r10/entities.dwg" \
  r9entities="$SRC/test/test-data/r9/entities.dwg" >&2

cases=$(cd "$CASES" && ls *.dwg | sed 's/\.dwg$//' | sort)
: > "$OUT/cases.log"
: > "$OUT/detail.log"
echo "HEAD $(cd "$SRC" && git rev-parse HEAD) variant=$variant" >> "$OUT/detail.log"
for c in $cases; do
  log=$RAW/$c.log
  ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 \
    "$SRC/programs/dwg2dxf" -y -o /tmp/auxcrc_out.dxf "$CASES/$c.dwg" > "$log" 2>&1
  rc=$?
  if grep -q "ERROR: AddressSanitizer" "$log"; then
    cls=ASAN
  elif grep -q "AUXCRC-INVARIANT" "$log"; then
    cls="AUXCRC-INVARIANT"
  elif [ "$rc" -eq 0 ]; then
    cls=OK
  else
    cls=WRONG
  fi
  short=$cls
  [ "$cls" = ASAN ] && short="ASAN"
  echo "$c $short" >> "$OUT/cases.log"
  line=$(grep -E "AddressSanitizer: |AUXCRC-INVARIANT|AUXPROBE|Invalid auxheader" "$log" | head -1)
  echo "$c $cls rc=$rc | $line" >> "$OUT/detail.log"
done
sort -o "$OUT/cases.log" "$OUT/cases.log"
n=$(grep -c . "$OUT/cases.log")
ok=$(grep -c ' OK$' "$OUT/cases.log")
asan=$(grep -c ' ASAN$' "$OUT/cases.log")
inv=$(grep -c 'AUXCRC-INVARIANT' "$OUT/cases.log")
echo "summary: $variant $n cases; $ok OK, $asan ASAN, $inv INV" | tee -a "$OUT/cases.log" >&2
