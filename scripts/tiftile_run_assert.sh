#!/bin/bash
# tiftile_run_assert.sh CONTAINER CASEDIR_IN_CONTAINER VARIANT LOGDIR
#
# Like tiftile_run_cases.sh but for the instrumented marker builds
# (assertb = base+marker, asserta = developer 4* + marker, assertr =
# root + marker). The marker TILE-INVARIANT is printed just before
# ImportQuantumPixels whenever the tile import would read past the tile
# buffer (off+need>extent). Because the base and developer builds also
# crash on those cases, the marker is printed before the crash; here the
# marker takes precedence over the sanitizer report so the cell shows
# where the invariant is broken, which is the point of the assertion
# variant. On the root build the marker never fires and nothing crashes.
#
# Classification: TILE-INVARIANT if the marker printed; else ASAN if a
# sanitizer report appears (marker did not fire but an overflow happened,
# which would be a gap in the marker); else OK. The TILEINFO line of each
# case is copied to LOGDIR/variants/<VARIANT>.tileinfo for the oracle.
set -u
C="$1"; CASEDIR="$2"; VARIANT="$3"; LOGDIR="$4"
OUT="$LOGDIR/variants/${VARIANT}.cases.log"
RAW="$LOGDIR/variants/${VARIANT}.raw"
TI="$LOGDIR/variants/${VARIANT}.tileinfo"
mkdir -p "$RAW"
: > "$OUT"; : > "$TI"
for name in $(docker exec "$C" bash -lc "cd $CASEDIR && ls *.tif | sort"); do
  base="${name%.tif}"
  docker exec "$C" bash -lc "export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1; \
    /src/imagemagick/utilities/magick convert $CASEDIR/$name /dev/null" \
    > "$RAW/$base.log" 2>&1
  grep -m1 "TILEINFO" "$RAW/$base.log" | sed "s/^/$base /" >> "$TI" || true
  if grep -q "TILE-INVARIANT" "$RAW/$base.log"; then
    mk=$(grep -m1 "TILE-INVARIANT" "$RAW/$base.log" | sed 's/^ *//')
    echo "$base TILE-INVARIANT $mk" >> "$OUT"
  elif grep -q "AddressSanitizer" "$RAW/$base.log"; then
    loc=$(grep -m1 -E "is located|heap-buffer-overflow on address" "$RAW/$base.log" | sed 's/^ *//')
    echo "$base ASAN $loc" >> "$OUT"
  else
    echo "$base OK" >> "$OUT"
  fi
done
echo "wrote $OUT"; cat "$OUT"
