#!/bin/bash
# Rerun the scripts that hold the 4 differing tests (avmix.sh produces the
# three avmix-live_port_* tests, dash-read.sh produces dash-read-hls), 3
# paired passes per build, the before and after builds run at the same time.
# Writes tests_reruns/<build>.p<k>.log and a status file.
set -u
cd /local0/rcs/xl3704/hardened-SEC-Bench
SC=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2024-50665
LOG=logs/gpac.cve-2024-50665
mkdir -p "$LOG/tests_reruns"
STATUS=$SC/rerun_status.txt
: > "$STATUS"
log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" >> "$STATUS"; }
export SCRIPTS="avmix.sh dash-read.sh"

one() { # build container pass
  local build=$1 cont=$2 p=$3
  timeout 7200 bash scripts/gpac_run_tests_parallel.sh "$cont" 1 \
    "$LOG/tests_reruns/${build}.p${p}.log" -timeout=120 \
    >> "$SC/rerun_${build}_p${p}.driver.log" 2>&1
  log "done ${build}.p${p} rc=$?"
}

log "START reruns (avmix.sh dash-read.sh, 3 paired passes)"
for p in 1 2 3; do
  one before secb-gpac-2024-50665-before $p &
  one after  secb-gpac-2024-50665-after  $p &
done
wait
log "CENCSAI-RERUN DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)"
