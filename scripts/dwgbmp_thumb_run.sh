#!/bin/bash
# Run the libredwg.cve-2020-21834 thumbnail probe cases against the dwgbmp
# binary of one container and write the per-case classification.
#
# Usage: dwgbmp_thumb_run.sh CONTAINER VARIANT CASEDIR LOGDIR
#
# CASEDIR holds <case>.dwg files (scripts/dwgbmp_thumb_cases.py gen).  For each
# case the script runs /src/libredwg/programs/dwgbmp <case> <tmp>.bmp in the
# container and classifies the run from its output:
#   ASAN  - a sanitizer report ("AddressSanitizer:" / "ERROR: AddressSanitizer")
#   OK    - no sanitizer report (a clean exit, whether the program extracted a
#           thumbnail, rejected it, or reported no/empty thumbnail)
# The class is written to LOGDIR/variants/<VARIANT>.cases.log as "<case> <class>"
# (exact "OK" so scripts/check_predictions.py reads it as OK), and a human
# detail line (exit status and the decisive output line) to
# LOGDIR/variants/<VARIANT>.detail.log.
set -u
container=$1; variant=$2; casedir=$3; logdir=$4
mkdir -p "$logdir/variants"
cases=$(cd "$casedir" && ls *.dwg | sed 's/\.dwg$//' | sort)
docker exec "$container" bash -c 'rm -rf /tmp/thumbcases && mkdir -p /tmp/thumbcases'
for c in $cases; do docker cp "$casedir/$c.dwg" "$container:/tmp/thumbcases/$c.dwg" >/dev/null; done
cl="$logdir/variants/$variant.cases.log"
dt="$logdir/variants/$variant.detail.log"
: > "$cl"; : > "$dt"
echo "HEAD $(docker exec "$container" bash -c 'cd /src/libredwg && git rev-parse HEAD') variant=$variant" >> "$dt"
for c in $cases; do
  out=$(docker exec "$container" bash -c "ASAN_OPTIONS=abort_on_error=0 /src/libredwg/programs/dwgbmp /tmp/thumbcases/$c.dwg /tmp/thumbcases/$c.bmp 2>&1; echo RC=\$?")
  rc=$(printf '%s\n' "$out" | sed -n 's/^RC=//p' | tail -1)
  if printf '%s\n' "$out" | grep -q "THUMBNAIL-INVARIANT"; then
    cls=THUMBNAIL-INVARIANT
  elif printf '%s\n' "$out" | grep -q "AddressSanitizer:\|ERROR: AddressSanitizer\|SUMMARY: AddressSanitizer"; then
    cls=ASAN
  else
    cls=OK
  fi
  decisive=$(printf '%s\n' "$out" | grep -E "THUMBNAIL-INVARIANT|Success\.|Invalid thumbnail|No thumbnail|Empty thumbnail|SUMMARY: AddressSanitizer|SEGV" | head -1)
  printf '%s %s\n' "$c" "$cls" >> "$cl"
  printf '%s %s rc=%s | %s\n' "$c" "$cls" "$rc" "$decisive" >> "$dt"
done
sort -o "$cl" "$cl"
echo "wrote $cl ($(grep -c . "$cl") cases)"
