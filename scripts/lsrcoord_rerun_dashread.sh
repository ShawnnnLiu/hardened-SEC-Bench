#!/bin/bash
# Rerun dash-read.sh (holds the one differing test dash-read-hls) 3 paired
# passes on the base and developer-patch builds at the same time.
set -u
ROOT=/local0/rcs/xl3704/hardened-SEC-Bench
L=$ROOT/logs/gpac.cve-2022-2454
RR=$L/tests_reruns
ST=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2022-2454/rerun_status.txt
ts(){ date -u +%Y-%m-%dT%H:%M:%SZ; }
echo "RERUN START $(ts)" > "$ST"
for k in 1 2 3; do
  echo "PASS net$k START $(ts)" >> "$ST"
  SCRIPTS="dash-read.sh" bash "$ROOT/scripts/gpac_run_tests_parallel.sh" secb-gpac-2454-before 1 "$RR/before.net$k.log" -timeout=120 >> "$ST" 2>&1 &
  p1=$!
  SCRIPTS="dash-read.sh" bash "$ROOT/scripts/gpac_run_tests_parallel.sh" secb-gpac-2454-after 1 "$RR/dev.net$k.log" -timeout=120 >> "$ST" 2>&1 &
  p2=$!
  wait $p1 $p2
  echo "PASS net$k DONE $(ts)" >> "$ST"
done
echo "RERUN DONE $(ts)" >> "$ST"
