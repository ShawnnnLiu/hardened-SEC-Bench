#!/bin/bash
# patleak_run_cases.sh CONTAINER VARIANT LOGDIR [--assert]
#
# Run the imagemagick.cve-2018-5246 case matrix (scripts/patleak_make_cases.py)
# inside CONTAINER and classify each case by the LeakSanitizer oracle.
# Writes LOGDIR/variants/<VARIANT>.cases.log with one "<name> <RESULT>" line
# per case, and keeps each case's full output under
# LOGDIR/variants/<VARIANT>.raw/<name>.log (BRIEF point 3).
#
# Classification (per case):
#   INV   output contains the marker PATLEAK-INVARIANT (assertion builds)
#   ASAN  output contains 'LeakSanitizer: detected memory leaks'
#   OK    neither
# With --assert the marker takes precedence over a leak, so an instrumented
# build reports INV on every case that reaches the blob==NULL branch.
set -u
CONTAINER="$1"; VARIANT="$2"; LOGDIR="$3"; shift 3
ASSERT=0
[ "${1:-}" = "--assert" ] && ASSERT=1
CASES="$(dirname "$0")/patleak_make_cases.py"
OUTDIR="$LOGDIR/variants"
RAW="$OUTDIR/${VARIANT}.raw"
mkdir -p "$RAW"
CASELOG="$OUTDIR/${VARIANT}.cases.log"
: > "$CASELOG"
python3 "$CASES" | while IFS=$'\t' read -r name cmd; do
  [ -z "$name" ] && continue
  out=$(docker exec "$CONTAINER" bash -lc "export ASAN_OPTIONS=detect_leaks=1:exitcode=1; $cmd" 2>&1)
  echo "$out" > "$RAW/${name}.log"
  if [ "$ASSERT" = "1" ] && echo "$out" | grep -q "PATLEAK-INVARIANT"; then
    res="PATLEAK-INVARIANT"
  elif echo "$out" | grep -q "LeakSanitizer: detected memory leaks"; then
    bytes=$(echo "$out" | grep -oE "[0-9]+ byte\(s\) leaked in [0-9]+ allocation" | tail -1)
    res="ASAN ${bytes}"
  else
    res="OK"
  fi
  echo "$name $res" >> "$CASELOG"
done
echo "=== $VARIANT cases done $(date -u +%FT%TZ) ==="
cat "$CASELOG"
