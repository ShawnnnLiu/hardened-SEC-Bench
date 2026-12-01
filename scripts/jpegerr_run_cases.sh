#!/bin/bash
# jpegerr_run_cases.sh CONTAINER BUILDNAME LOGDIR [CASESDIR_IN_CONTAINER]
#
# Run every generated JPEG case through `magick convert <case> /dev/null`
# inside CONTAINER and classify the result for imagemagick.cve-2019-17541
# (topic prefix jpegerr_).  The full per-case output is kept under
# LOGDIR/variants/<BUILDNAME>.raw/<case>.log; a one-line-per-case summary is
# written to LOGDIR/variants/<BUILDNAME>.cases.log.
#
# Classification, in order of priority:
#   ICCPROF-INVARIANT  the assertion marker fired (invariant violated)
#   ASAN:<kind>        an AddressSanitizer/LeakSanitizer report appeared
#   OK                 neither
# The marker takes priority so an assertion build that both fires the marker
# and then crashes is recorded as the invariant hit.
set -u
CONTAINER="$1"; BUILD="$2"; LOGDIR="$3"; CASES="${4:-/tmp/cases}"
RAW="$LOGDIR/variants/${BUILD}.raw"
SUM="$LOGDIR/variants/${BUILD}.cases.log"
mkdir -p "$RAW"
: > "$SUM"
names=$(docker exec "$CONTAINER" bash -lc "ls $CASES/*.jpg 2>/dev/null | xargs -n1 basename | sed s/.jpg//")
for n in $names; do
  out=$(docker exec "$CONTAINER" bash -lc "ASAN_OPTIONS=detect_leaks=1:exitcode=1 /src/imagemagick/utilities/magick convert $CASES/$n.jpg /dev/null 2>&1")
  echo "$out" > "$RAW/$n.log"
  if echo "$out" | grep -q "ICCPROF-INVARIANT"; then
    cls="ICCPROF-INVARIANT"
  elif echo "$out" | grep -q "AddressSanitizer"; then
    kind=$(echo "$out" | grep -oE 'heap-use-after-free|heap-buffer-overflow|LeakSanitizer: detected memory leaks|stack-buffer-overflow' | head -1)
    cls="ASAN:${kind:-unknown}"
  else
    cls="OK"
  fi
  echo "$n $cls" >> "$SUM"
done
echo "--- $BUILD done $(date -u +%FT%TZ) ---" >> "$SUM"
cat "$SUM"
