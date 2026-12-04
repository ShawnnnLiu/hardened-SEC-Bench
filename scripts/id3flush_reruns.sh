#!/bin/bash
# Paired reruns of the two scripts that hold a test differing between the
# before and after full suite runs of gpac.cve-2023-3291 (avmix.sh holds
# avmix-live_port_deadlock_ka, dash-read.sh holds dash-read-hls). Three
# passes; in each pass the before and after builds run at the same time.
set -u
repo=$1 scratch=$2
L=$repo/logs/gpac.cve-2023-3291
status=$scratch/reruns_status.txt
cd "$repo"
: > "$status"
echo "RERUNS START $(date -u +%FT%TZ)" >> "$status"
for p in p1 p2 p3; do
  echo "PASS $p START $(date -u +%FT%TZ)" >> "$status"
  SCRIPTS="avmix.sh dash-read.sh" bash scripts/gpac_run_tests_parallel.sh \
    secb-gpac-3291-before 2 "$L/tests_reruns/before.$p.log" -timeout=120 >> "$status" 2>&1 &
  b=$!
  SCRIPTS="avmix.sh dash-read.sh" bash scripts/gpac_run_tests_parallel.sh \
    secb-gpac-3291-after 2 "$L/tests_reruns/after.$p.log" -timeout=120 >> "$status" 2>&1 &
  a=$!
  wait $b $a
  echo "PASS $p DONE $(date -u +%FT%TZ)" >> "$status"
done
echo "RERUNS DONE $(date -u +%FT%TZ)" >> "$status"
