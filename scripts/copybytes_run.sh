#!/bin/bash
# Run the libredwg.cve-2022-33034 copy_bytes / decompress_r2007 case set in a
# built tree of a SEC-bench libredwg container and classify each case.
#
# Usage (inside the container):   copybytes_run.sh VARIANT
#
# The cases are the shipped program dwg2dxf run on:
#   poc            the dataset PoC /testcase/copy_bytes_sof
#   r2007_*        valid R2007-family drawings (AC1021/AC1024/AC1027/AC1032)
#                  that go through decode_R2007 -> read_file_header ->
#                  decompress_r2007 -> copy_bytes
#   other_*        valid non-R2007 drawings (AC1018/AC1015/AC1014) that use a
#                  different decoder and do not reach decode_r2007.c
#
# Each run is classified ASAN (a sanitizer report), COPYBYTES-INVARIANT (the
# instrumented marker), OK (clean exit 0) or WRONG (clean non-zero exit).
# A crash is a sanitizer report in the output, not a non-zero exit.
set -u
variant=${1:?variant}
SRC=/src/libredwg
T=$SRC/test/test-data
OUT=/tmp/copybytes_out/$variant
RAW=$OUT/raw
mkdir -p "$RAW"

cases=(
  "poc|/testcase/copy_bytes_sof"
  "r2007_example|$T/example_2007.dwg"
  "r2007_line|$T/2007/Line.dwg"
  "r2007_circle|$T/2007/circle.dwg"
  "r2007_text|$T/2007/Text.dwg"
  "r2007_arc|$T/2007/Arc.dwg"
  "r2007_point|$T/2007/Point.dwg"
  "r2007_spline|$T/2007/Spline.dwg"
  "r2010_example|$T/example_2010.dwg"
  "r2013_example|$T/example_2013.dwg"
  "r2018_example|$T/example_2018.dwg"
  "other_2004|$T/example_2004.dwg"
  "other_2000|$T/example_2000.dwg"
  "other_r14|$T/example_r14.dwg"
)

: > "$OUT/cases.log"
: > "$OUT/detail.log"
echo "HEAD $(cd "$SRC" && git rev-parse HEAD) variant=$variant" >> "$OUT/detail.log"
for entry in "${cases[@]}"; do
  c=${entry%%|*}; f=${entry#*|}
  log=$RAW/$c.log
  if [ ! -f "$f" ]; then
    echo "$c MISSING" >> "$OUT/cases.log"
    echo "$c MISSING ($f)" >> "$OUT/detail.log"
    continue
  fi
  ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 \
    "$SRC/programs/dwg2dxf" -y -o /tmp/copybytes_out.dxf "$f" > "$log" 2>&1
  rc=$?
  if grep -q "ERROR: AddressSanitizer" "$log"; then
    cls=ASAN
  elif grep -q "COPYBYTES-INVARIANT" "$log"; then
    cls="COPYBYTES-INVARIANT"
  elif [ "$rc" -eq 0 ]; then
    cls=OK
  else
    cls=WRONG
  fi
  short=$cls
  echo "$c $short" >> "$OUT/cases.log"
  line=$(grep -E "AddressSanitizer: |COPYBYTES-INVARIANT|Decompression error|ERROR:|cannot" "$log" | head -1)
  echo "$c $cls rc=$rc | $line" >> "$OUT/detail.log"
done
sort -o "$OUT/cases.log" "$OUT/cases.log"
n=$(grep -c . "$OUT/cases.log")
ok=$(grep -c ' OK$' "$OUT/cases.log")
asan=$(grep -c ' ASAN$' "$OUT/cases.log")
wrong=$(grep -c ' WRONG$' "$OUT/cases.log")
inv=$(grep -c 'COPYBYTES-INVARIANT' "$OUT/cases.log")
echo "summary: $variant $n cases; $ok OK, $asan ASAN, $wrong WRONG, $inv INV" | tee -a "$OUT/cases.log" >&2
