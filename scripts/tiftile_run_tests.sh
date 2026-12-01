#!/bin/bash
# insleak_run_tests.sh CONTAINER OUTLOG STATUSFILE NAME
#
# Run ImageMagick's own automake test suite (`make check`) inside CONTAINER
# (built with the secb build flags, ASan) and collect per-test results.
# The combined build/test output goes to OUTLOG on the host; the per-test
# TAP result lines (from the automake .trs files) are appended under a
# marker so a per-test comparison can be made across builds.
# STATUSFILE's last line is written as "<NAME> DONE <timestamp>" at the end.
#
# Copied unchanged in logic from scripts/insleak_run_tests.sh for
# imagemagick.cve-2022-1115 (topic prefix tiftile_); runs make check under
# ASan and prints per-test .trs results for a per-test before/after/root
# comparison. The developer patch only enlarges the tile buffer, so no new
# leak or failure can be introduced; detect_leaks=1 matches the baseline.
set -u
CONTAINER="$1"; OUTLOG="$2"; STATUS="$3"; NAME="$4"
: > "$OUTLOG"
docker exec "$CONTAINER" bash -lc '
  cd /src/imagemagick || exit 2
  export ASAN_OPTIONS=detect_leaks=1:exitcode=1
  # Leak reports during the suite must not abort individual tests harder
  # than the project expects; keep default abort_on_error behaviour.
  echo "=== make check START $(date -u +%FT%TZ) ==="
  make check -k
  rc=$?
  echo "=== make check END rc=$rc $(date -u +%FT%TZ) ==="
  echo "=== PER-TEST TRS RESULTS ==="
  # Each automake .trs file holds :test-result: lines; print file + result.
  find . -name "*.trs" | sort | while read f; do
    base=${f%.trs}
    res=$(grep -h "^:test-result:" "$f" | sed "s/^:test-result: //" | tr "\n" "," )
    echo "TRS ${base} ${res}"
  done
  echo "=== TEST-SUITE.LOG SUMMARIES ==="
  find . -name "test-suite.log" | sort | while read f; do echo "--- $f ---"; sed -n "1,40p" "$f"; done
' >> "$OUTLOG" 2>&1
echo "$NAME DONE $(date -u +%FT%TZ)" >> "$STATUS"
