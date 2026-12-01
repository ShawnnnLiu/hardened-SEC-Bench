#!/bin/bash
# Detached driver: run the GPAC test suite on the gpac.cve-2023-4755 before
# and after containers, 6 workers each, make_tests.sh -timeout=120, with the
# reftkw_test_watchdog.sh bound on setup hangs (SAME LIMIT on both builds).
# Writes tests_before.log and tests_after.log and a status file whose last
# line is "REGRESSION DONE <timestamp>".
#
# Usage: scripts/reftkw_run_regression.sh
set -u
ROOT=/local0/rcs/xl3704/hardened-SEC-Bench
LOGDIR=$ROOT/logs/gpac.cve-2023-4755
STATUS=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2023-4755/regression.status
KILLLOG=$LOGDIR/tests_watchdog.log
LIMIT=180
cd "$ROOT"
: > "$STATUS"
echo "REGRESSION START $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUS"

# watchdog bounds setup hangs in the 4755 worker containers, same limit both builds
scripts/reftkw_test_watchdog.sh "$STATUS" "$KILLLOG" "$LIMIT" 21600 &
wd=$!

for role in before after; do
  echo "RUN $role START $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUS"
  timeout 7200 scripts/gpac_run_tests_parallel.sh "secb-gpac-4755-$role" 6 \
      "$LOGDIR/tests_$role.log" -timeout=120 >> "$STATUS" 2>&1
  echo "RUN $role END rc=$? $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUS"
done

echo "TESTS DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUS"
wait "$wd" 2>/dev/null
echo "REGRESSION DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUS"
