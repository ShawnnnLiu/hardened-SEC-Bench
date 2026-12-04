#!/bin/bash
# Run the dcmuaf DICOM cases through one build and classify each result.
#
# Usage: dcmuaf_run_cases.sh CONTAINER BUILD CASEDIR LOGDIR
#
# CONTAINER is a running secb container whose /src/imagemagick is already
# built; BUILD is the label (before, after, assert_before, assert_after);
# CASEDIR holds the <case>.dcm files made by dcmuaf_make_cases.py; LOGDIR is
# logs/imagemagick.cve-2021-3962.  Each case is read with
#   magick convert <case>.dcm /dev/null
# under ASAN_OPTIONS=abort_on_error=0:detect_leaks=0 (the fault here is a
# heap-use-after-free, reported without aborting).  The full output of every
# case is kept at LOGDIR/variants/<BUILD>.raw/<case>.log, and one line per
# case <case> <class> is written to LOGDIR/variants/<BUILD>.cases.log, where
# <class> is INV (the DCMFREE-INVARIANT marker fired), ASAN<...> (a sanitizer
# report), or OK.
set -u
CONTAINER="$1"; BUILD="$2"; CASEDIR="$3"; LOGDIR="$4"
RAW="$LOGDIR/variants/$BUILD.raw"
OUT="$LOGDIR/variants/$BUILD.cases.log"
mkdir -p "$RAW"
: > "$OUT"
docker exec "$CONTAINER" bash -lc 'rm -rf /tmp/dcmuaf_cases && mkdir -p /tmp/dcmuaf_cases'
docker cp "$CASEDIR/." "$CONTAINER":/tmp/dcmuaf_cases/ >/dev/null
for f in $(cd "$CASEDIR" && ls *.dcm | sort); do
  name="${f%.dcm}"
  docker exec "$CONTAINER" bash -lc \
    "cd /src/imagemagick && export ASAN_OPTIONS=abort_on_error=0:detect_leaks=0; ./utilities/magick convert /tmp/dcmuaf_cases/$f /dev/null" \
    > "$RAW/$name.log" 2>&1
  if grep -q "DCMFREE-INVARIANT" "$RAW/$name.log"; then
    cls="DCMFREE-INVARIANT fired"
  elif grep -q "AddressSanitizer" "$RAW/$name.log"; then
    kind=$(grep -oE "heap-use-after-free|heap-buffer-overflow|double-free|SEGV|attempting free" "$RAW/$name.log" | head -1)
    cls="ASAN ${kind:-unknown}"
  else
    cls="OK"
  fi
  printf '%s %s\n' "$name" "$cls" >> "$OUT"
done
echo "--- $BUILD ---"
cat "$OUT"
