#!/bin/bash
# Detached driver: run the GPAC test suite on the before and after builds of
# gpac.cve-2024-50665, one build at a time, 6 workers, softstretch.sh excluded
# (raw-video disk bomb), -timeout=120. Writes a status file whose last line is
# "CENCSAI-TESTS DONE <ts>".
set -u
cd /local0/rcs/xl3704/hardened-SEC-Bench
SC=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2024-50665
LOG=logs/gpac.cve-2024-50665
STATUS=$SC/tests_status.txt
SCRIPTS=$(cat "$SC/scripts_list.txt")
export SCRIPTS
: > "$STATUS"
log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" >> "$STATUS"; }

log "START before"
timeout 7200 bash scripts/gpac_run_tests_parallel.sh secb-gpac-2024-50665-before 6 \
  "$LOG/tests_before.log" -timeout=120 >> "$SC/tests_before.driver.log" 2>&1
log "END before rc=$? summary=$(grep -m1 '^SUMMARY' "$LOG/tests_before.log" 2>/dev/null)"

log "START after"
timeout 7200 bash scripts/gpac_run_tests_parallel.sh secb-gpac-2024-50665-after 6 \
  "$LOG/tests_after.log" -timeout=120 >> "$SC/tests_after.driver.log" 2>&1
log "END after rc=$? summary=$(grep -m1 '^SUMMARY' "$LOG/tests_after.log" 2>/dev/null)"

log "CENCSAI-TESTS DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)"
