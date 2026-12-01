#!/bin/bash
# montinfo_run_tests.sh CONTAINER OUTLOG STATUSFILE NAME
#
# Run ImageMagick's own automake test suite (`make check`) inside CONTAINER
# (built with the secb build flags, ASan) and collect per-test results.
#
# At this base (ImageMagick 7.0.6, 2017) the LSan-default full suite aborts at
# Magick++/demo/demos.tap with a fatal tap-driver error (a demo binary's
# LeakSanitizer output breaks the TAP consumer), identically on both builds and
# unrelated to MagickWand/montage.c; that abort is recorded in
# lsan_suite_abort_before.log.  To obtain a COMPLETE per-test comparison across
# builds this runner sets ASAN_OPTIONS=detect_leaks=0 so the suite runs to
# completion (all 17 TAP files); AddressSanitizer's memory-error detection
# stays on.  The leak behaviour of the fix is covered separately by the PoC and
# the 16 generated cases under detect_leaks=1.
# The LSan-default abort itself is not re-captured to a separate log here; it is
# the environment behaviour recorded for imagemagick.cve-2017-12644
# (lsan_suite_abort_before.log there) and is independent of MagickWand/montage.c.
#
# The combined output goes to OUTLOG; the per-test .trs result lines are
# appended under a marker for a per-test comparison.  STATUSFILE's last line is
# "<NAME> DONE <timestamp>".
#
# imagemagick.cve-2017-18022 (topic prefix montinfo_).
set -u
CONTAINER="$1"; OUTLOG="$2"; STATUS="$3"; NAME="$4"
: > "$OUTLOG"
docker exec "$CONTAINER" bash -lc '
  cd /src/imagemagick || exit 2
  export ASAN_OPTIONS=detect_leaks=0
  echo "=== make check START $(date -u +%FT%TZ) (ASAN_OPTIONS=detect_leaks=0) ==="
  make check -k
  rc=$?
  echo "=== make check END rc=$rc $(date -u +%FT%TZ) ==="
  echo "=== PER-TEST TRS RESULTS ==="
  find . -name "*.trs" | sort | while read f; do
    base=${f%.trs}
    res=$(grep -h "^:test-result:" "$f" | sed "s/^:test-result: //" | tr "\n" "," )
    echo "TRS ${base} ${res}"
  done
  echo "=== TEST-SUITE.LOG SUMMARIES ==="
  find . -name "test-suite.log" | sort | while read f; do echo "--- $f ---"; sed -n "1,25p" "$f"; done
' >> "$OUTLOG" 2>&1
echo "$NAME DONE $(date -u +%FT%TZ)" >> "$STATUS"
