#!/bin/bash
# pngqlk_run_tests.sh CONTAINER OUTLOG STATUSFILE NAME
#
# Run ImageMagick's own automake test suite (`make check`) inside CONTAINER
# (built with the secb build flags, ASan) and collect per-test results.
# The combined build/test output goes to OUTLOG on the host; the per-test
# TAP result lines (from the automake .trs files) are appended under a marker
# so a per-test comparison can be made across the before/after/root builds.
# STATUSFILE's last line is written as "<NAME> DONE <timestamp>" at the end.
#
# Used for imagemagick.cve-2017-11539 (topic prefix pngqlk_); the body follows
# scripts/insleak_run_tests.sh (imagemagick.cve-2019-13309) unchanged so the
# per-test comparison is made on the same basis as that finished instance.
set -u
CONTAINER="$1"; OUTLOG="$2"; STATUS="$3"; NAME="$4"
: > "$OUTLOG"
docker exec "$CONTAINER" bash -lc '
  cd /src/imagemagick || exit 2
  export ASAN_OPTIONS=detect_leaks=1:exitcode=1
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
