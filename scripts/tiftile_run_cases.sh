#!/bin/bash
# tiftile_run_cases.sh CONTAINER CASEDIR_IN_CONTAINER VARIANT LOGDIR
#
# Run every *.tif case in CASEDIR (a path inside CONTAINER) through the
# container's magick, classify each as OK / ASAN / TILE-INVARIANT, and
# write one line "<case> <result>" to LOGDIR/variants/<VARIANT>.cases.log.
# The full per-case raw output is kept under LOGDIR/variants/<VARIANT>.raw/.
#
# Classification (a heap-buffer-overflow is judged from the sanitizer
# report, not the exit status):
#   ASAN  if the output contains "AddressSanitizer" (with the summary line)
#   TILE-INVARIANT if the instrumented marker "TILE-INVARIANT" is printed
#                  and no sanitizer report appears
#   OK    otherwise (ordinary TIFF warnings or a clean convert)
# A case that is both instrumented-marker and ASAN is classified ASAN, so
# the sanitizer verdict is never hidden by the marker; the marker-only
# cells come from the patched marker builds where no overflow occurs.
# detect_leaks is off: the reported fault is a read overflow, not a leak.
set -u
C="$1"; CASEDIR="$2"; VARIANT="$3"; LOGDIR="$4"
OUT="$LOGDIR/variants/${VARIANT}.cases.log"
RAW="$LOGDIR/variants/${VARIANT}.raw"
mkdir -p "$RAW"
: > "$OUT"
for name in $(docker exec "$C" bash -lc "cd $CASEDIR && ls *.tif | sort"); do
  base="${name%.tif}"
  docker exec "$C" bash -lc "export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1; \
    /src/imagemagick/utilities/magick convert $CASEDIR/$name /dev/null" \
    > "$RAW/$base.log" 2>&1
  if grep -q "AddressSanitizer" "$RAW/$base.log"; then
    loc=$(grep -m1 -E "is located|heap-buffer-overflow on address" "$RAW/$base.log" | sed 's/^ *//')
    echo "$base ASAN $loc" >> "$OUT"
  elif grep -q "TILE-INVARIANT" "$RAW/$base.log"; then
    mk=$(grep -m1 "TILE-INVARIANT" "$RAW/$base.log" | sed 's/^ *//')
    echo "$base TILE-INVARIANT $mk" >> "$OUT"
  else
    echo "$base OK" >> "$OUT"
  fi
done
echo "wrote $OUT"
cat "$OUT"
