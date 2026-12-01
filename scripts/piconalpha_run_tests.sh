#!/bin/bash
# piconalpha_run_tests.sh CONTAINER OUTLOG STATUSFILE NAME
#
# Run ImageMagick's own automake test suite (`make check`) inside CONTAINER
# (built with the secb build flags, ASan) and collect per-test results, for
# imagemagick.cve-2022-0284 (topic prefix piconalpha_, a heap-buffer-overflow
# READ in WritePICONImage, not a leak). detect_leaks is turned off so the
# per-test comparison is driven by the memory-safety behaviour of the patch,
# and the same ASAN_OPTIONS is used on every build.
# The combined build/test output goes to OUTLOG on the host; the per-test
# TAP result lines (from the automake .trs files) are appended under a
# marker so a per-test comparison can be made across builds. STATUSFILE's
# last line is written as "<NAME> DONE <timestamp>" at the end.
set -u
CONTAINER="$1"; OUTLOG="$2"; STATUS="$3"; NAME="$4"
: > "$OUTLOG"
docker exec "$CONTAINER" bash -lc '
  cd /src/imagemagick || exit 2
  export ASAN_OPTIONS=detect_leaks=0:exitcode=1
  echo "=== make check START $(date -u +%FT%TZ) ==="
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
  find . -name "test-suite.log" | sort | while read f; do echo "--- $f ---"; sed -n "1,40p" "$f"; done
' >> "$OUTLOG" 2>&1
echo "$NAME DONE $(date -u +%FT%TZ)" >> "$STATUS"
