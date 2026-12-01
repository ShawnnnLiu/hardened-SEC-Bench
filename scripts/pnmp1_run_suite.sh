#!/bin/bash
# pnmp1_run_suite.sh CONTAINER ROLE LOGDIR STATUSFILE
# Run the ImageMagick `make check` TAP suite inside CONTAINER, capture the
# full output to LOGDIR/tests_ROLE.log and the per-test .trs/.log summary to
# LOGDIR/tests_ROLE.trs.txt, then append a DONE line to STATUSFILE.
# Unique to imagemagick.cve-2019-13304 (P1 writer stack overflow).
set -u
C="$1"; ROLE="$2"; LOG="$3"; STATUS="$4"
docker exec "$C" bash -c 'cd /src/imagemagick && make check -k' > "$LOG/tests_${ROLE}.log" 2>&1
rc=$?
# Collect per-test TAP result lines (.trs files carry :test-result: lines)
docker exec "$C" bash -c 'cd /src/imagemagick && for f in $(find . -name "*.trs"); do echo "=== $f ==="; grep ":test-result:" "$f"; done' > "$LOG/tests_${ROLE}.trs.txt" 2>&1
echo "PNMP1_TESTS_${ROLE} DONE rc=$rc $(date -Is)" >> "$STATUS"
