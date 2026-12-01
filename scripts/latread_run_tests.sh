#!/bin/bash
# latread_run_tests.sh CONTAINER OUTLOG STATUSFILE NAME
#
# Run ImageMagick's own automake test suite (`make check`) inside CONTAINER
# (built with the secb build flags, ASan) and collect per-test results.
# The combined build/test output goes to OUTLOG on the host; the per-test
# TAP result lines (from the automake .trs files) are appended under a
# marker so a per-test comparison can be made across builds.
# STATUSFILE's last line is written as "<NAME> DONE <timestamp>".
#
# The reported defect is a heap-buffer-overflow read, not a leak, so the
# suite runs with detect_leaks=0 (the same options on both builds) to make
# the per-test comparison fair and free of unrelated pre-existing leaks.
# Topic prefix latread_ for imagemagick.cve-2019-13295.
set -u
CONTAINER="$1"; OUTLOG="$2"; STATUS="$3"; NAME="$4"
: > "$OUTLOG"
docker exec "$CONTAINER" bash -lc '
  cd /src/imagemagick || exit 2
  export ASAN_OPTIONS=detect_leaks=0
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
