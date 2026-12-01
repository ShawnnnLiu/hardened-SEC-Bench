#!/bin/bash
# Run the GPAC regression suite on the before, developer-patch and minimal-patch
# builds of gpac.cve-2021-32439, one suite at a time (3 workers each), so no
# more than 3 worker containers plus the 3 idle source containers run at once.
# softstretch.sh is excluded on every build (raw-video disk bomb on this 2021
# base; it exercises the 2D rasterizer, not isomedia). make_tests.sh runs with
# -p=0 -timeout=120. Writes tests_before.log, tests_after.log, tests_min.log and
# a status file whose last line is "SUITES DONE <timestamp>".
set -u
ROOT=/local0/rcs/xl3704/hardened-SEC-Bench
L=$ROOT/logs/gpac.cve-2021-32439
STATUS=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2021-32439/suites.status
SCRIPTS=$(cat /local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2021-32439/scriptlist.txt)
export SCRIPTS
: > "$STATUS"
run() { # source-container outlog label
  local c=$1 out=$2 label=$3
  echo "$label START $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUS"
  bash "$ROOT/scripts/gpac_run_tests_parallel.sh" "$c" 3 "$out" -p=0 -timeout=120 \
    > "$L/${label}.run.log" 2>&1
  echo "$label END $(date -u +%Y-%m-%dT%H:%M:%SZ) summary: $(grep -m1 '^SUMMARY' "$out" 2>/dev/null)" >> "$STATUS"
}
run secb-gpac-32439-before "$L/tests_before.log" before
run secb-gpac-32439-after  "$L/tests_after.log"  after
run secb-gpac-32439-min    "$L/tests_min.log"    min
echo "SUITES DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUS"
