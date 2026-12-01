#!/bin/bash
# Run the ImageMagick regression suite (make check) in an instance container
# and print a per-test result table plus the overall totals, so the before
# and after builds can be compared per test.  Run from inside the container.
#
# Usage: rlascan_run_tests.sh LABEL
# Writes nothing itself; the caller redirects stdout to the stage log.  The
# per-test lines are "<trs-path> <RESULT>" from the automake .trs files.
set -u
LABEL="$1"
cd /src/imagemagick
echo "=== rlascan_run_tests $LABEL $(date -u +%FT%TZ) ==="
# Build and run the TAP suite; keep going past failures so the whole suite runs.
make check -k 2>&1
rc=$?
echo "=== make check exit: $rc ==="
echo "=== per-test .trs results ($LABEL) ==="
# automake writes one .trs per test target with ":test-result:" lines
find . -name '*.trs' | sort | while read -r trs; do
  # Summarise each test file by its result markers
  res=$(grep -h ':test-result:' "$trs" | sed 's/.*:test-result: *//' | sort | uniq -c | tr '\n' ' ')
  echo "$trs | ${res:-NO-RESULT}"
done
echo "=== totals ($LABEL) ==="
find . -name '*.trs' -exec grep -h ':test-result:' {} + | sed 's/.*:test-result: *//' | awk '{print $1}' | sort | uniq -c
