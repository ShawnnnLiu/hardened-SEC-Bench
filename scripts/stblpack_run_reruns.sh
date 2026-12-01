#!/bin/bash
# Three paired rerun passes of the scripts holding the differing tests of
# gpac.cve-2021-32439 (gpac-units.sh -> gpac-filter-1source-1filter-1sink-ref-4th,
# http.sh -> http-mp4-seek), on the before, developer and minimal builds at the
# same time, to classify the full-run differences as persistent or not
# reproduced. Writes tests_reruns/<build>.p<k>.log and a status file whose last
# line is "RERUNS DONE <timestamp>".
set -u
ROOT=/local0/rcs/xl3704/hardened-SEC-Bench
L=$ROOT/logs/gpac.cve-2021-32439
RR=$L/tests_reruns
STATUS=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2021-32439/reruns.status
mkdir -p "$RR"
: > "$STATUS"
export SCRIPTS="gpac-units.sh http.sh"
for k in 1 2 3; do
  echo "pass p$k START $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUS"
  for b in before after min; do
    bash "$ROOT/scripts/gpac_run_tests_parallel.sh" "secb-gpac-32439-$b" 1 \
      "$RR/$b.p$k.log" -p=0 -timeout=120 > "$RR/$b.p$k.run.log" 2>&1 &
  done
  wait
  echo "pass p$k END $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUS"
done
echo "RERUNS DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUS"
