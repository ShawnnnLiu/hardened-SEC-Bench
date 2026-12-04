#!/bin/bash
# Run the gpac.cve-2023-3291 MP3/ID3 case files through MP4Box -info in an
# already-built container and classify each run.
#
# Usage: scripts/id3flush_run_cases.sh <container> <variant> <logdir> <casesdir>
#
# Copies <casesdir>/*.mp3 into the container, runs MP4Box -info on each with
# a timeout, and writes <logdir>/variants/<variant>.cases.log with one
# "<case> <RESULT>" line per file, plus the full output of every run under
# <logdir>/variants/<variant>.raw/<case>.log. RESULT is ASAN (a sanitizer
# report), INV (an IDBUF-INVARIANT marker), OK (exit 0, no report, no
# marker) or WRONG (anything else, including a timeout). A crash is judged
# by the sanitizer report, not by exit status.
set -eu
c=$1 variant=$2 logdir=$3 casesdir=$4
mp4box=/src/gpac/bin/gcc/MP4Box
vdir=$logdir/variants
raw=$vdir/$variant.raw
mkdir -p "$raw"
out=$vdir/$variant.cases.log
: > "$out"
docker exec "$c" rm -rf /tmp/cases >/dev/null 2>&1 || true
docker cp "$casesdir" "$c":/tmp/cases >/dev/null
echo "--- runner id3flush_run_cases.sh variant=$variant $(date -u +%FT%TZ)" >> "$out"
echo "--- HEAD $(docker exec "$c" git -C /src/gpac rev-parse HEAD)" >> "$out"
for f in $(docker exec "$c" bash -lc 'ls /tmp/cases/*.mp3 | sort'); do
  name=$(basename "$f" .mp3)
  rc=0
  docker exec "$c" bash -lc "cd /tmp/cases && ASAN_OPTIONS=abort_on_error=0:exitcode=1 timeout -k 5 60 $mp4box -info $name.mp3" \
    > "$raw/$name.log" 2>&1 || rc=$?
  if grep -q "AddressSanitizer" "$raw/$name.log"; then
    res="ASAN"
  elif grep -q "IDBUF-INVARIANT" "$raw/$name.log"; then
    res="INV $(grep -o 'IDBUF-INVARIANT[^\"]*' "$raw/$name.log" | head -1)"
  elif [ "$rc" = "124" ] || [ "$rc" = "137" ]; then
    res="WRONG timeout rc=$rc"
  elif [ "$rc" = "0" ]; then
    res="OK"
  else
    res="WRONG rc=$rc"
  fi
  echo "$name $res" >> "$out"
done
echo "--- done $(date -u +%FT%TZ)" >> "$out"
cat "$out"
