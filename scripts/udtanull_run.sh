#!/bin/bash
# Run the gpac.cve-2023-46001 case matrix against one build and classify.
#
# Usage: scripts/udtanull_run.sh CONTAINER CASEDIR RAWDIR
#
# CONTAINER  a running gpac container after "secb build"
# CASEDIR    host directory with <case>.mp4 produced by udtanull_cases.py
# RAWDIR     host directory for per-case full output (RAWDIR/<case>.log)
#
# Each case is run with the reported command, the file given twice:
#   MP4Box -quiet -dash 1000 -profile live -out session.mpd F:@reframer:sap=1 F
# One line per case is written to stdout as "<case> <class>", where class is
# ASAN (an AddressSanitizer report), UUID-INVARIANT (the assertion marker
# fired) or OK; the full per-case output is kept in RAWDIR/<case>.log.  The
# stdout is the variants/<build>.cases.log consumed by check_predictions.py
# and render_cases_table.py.
set -u
C=$1 CASEDIR=$2 RAWDIR=$3
mkdir -p "$RAWDIR"
docker exec "$C" bash -lc 'rm -rf /tmp/udtanull && mkdir -p /tmp/udtanull' >/dev/null
for f in $(ls "$CASEDIR"/*.mp4 | sort); do
  name=$(basename "$f" .mp4)
  docker cp "$f" "$C:/tmp/udtanull/$name.mp4" >/dev/null
  docker exec -e ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 "$C" bash -lc \
    "/src/gpac/bin/gcc/MP4Box -quiet -dash 1000 -profile live -out /tmp/udtanull/$name.mpd /tmp/udtanull/$name.mp4:@reframer:sap=1 /tmp/udtanull/$name.mp4" \
    > "$RAWDIR/$name.log" 2>&1
  rc=$?
  echo "rc=$rc" >> "$RAWDIR/$name.log"
  if grep -q "UUID-INVARIANT" "$RAWDIR/$name.log"; then
    cls=UUID-INVARIANT
  elif grep -qE "AddressSanitizer|SEGV on unknown" "$RAWDIR/$name.log"; then
    cls=ASAN
  else
    cls=OK
  fi
  echo "$name $cls"
done
