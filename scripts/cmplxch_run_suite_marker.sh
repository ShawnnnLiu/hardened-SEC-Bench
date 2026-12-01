#!/bin/bash
# cmplxch_run_suite_marker.sh CONTAINER OUTLOG STATUSFILE NAME
# Run make check on an instrumented build and count COMPLEXCH-ENTER markers
# emitted by ComplexImages over the whole suite (imagemagick.cve-2019-13302).
set -u
CONTAINER="$1"; OUTLOG="$2"; STATUS="$3"; NAME="$4"
: > "$OUTLOG"
docker exec "$CONTAINER" bash -lc '
  cd /src/imagemagick || exit 2
  export ASAN_OPTIONS=detect_leaks=1:exitcode=1
  echo "=== make check START $(date -u +%FT%TZ) ==="
  make check -k
  echo "=== make check END rc=$? $(date -u +%FT%TZ) ==="
  echo "=== COMPLEXCH-ENTER total over suite logs ==="
  find . -name "*.log" -newer Makefile | xargs grep -h COMPLEXCH-ENTER 2>/dev/null | wc -l
' >> "$OUTLOG" 2>&1
echo "ENTER markers in OUTLOG: $(grep -c COMPLEXCH-ENTER "$OUTLOG")" >> "$OUTLOG"
echo "$NAME DONE $(date -u +%FT%TZ)" >> "$STATUS"
