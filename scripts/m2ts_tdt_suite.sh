#!/bin/bash
# Drive the GPAC regression suite for gpac.cve-2023-0819 on the before and after
# builds, sequentially, writing a status file whose last line is a DONE marker.
# Usage: m2ts_tdt_suite.sh REPO WORKERS STATUS
# REPO is the hardened-SEC-Bench checkout, WORKERS the worker count, STATUS the
# status file in scratch.  Logs go to logs/gpac.cve-2023-0819/tests_{before,after}.log.
set -u
REPO=$1; WORKERS=$2; STATUS=$3
LD="$REPO/logs/gpac.cve-2023-0819"
cd "$REPO"
echo "SUITE START $(date -u +%FT%TZ)" > "$STATUS"
for role in before after; do
  c="secb-gpac-0819-$role"
  echo "$role START $(date -u +%FT%TZ)" >> "$STATUS"
  t0=$(date +%s)
  bash scripts/gpac_run_tests_parallel.sh "$c" "$WORKERS" "$LD/tests_$role.log" -p=0 -timeout=120 \
    >> "$STATUS" 2>&1
  rc=$?
  t1=$(date +%s)
  echo "$role END rc=$rc wall=$((t1-t0))s $(date -u +%FT%TZ)" >> "$STATUS"
done
echo "SUITE DONE $(date -u +%FT%TZ)" >> "$STATUS"
