#!/bin/bash
set -u
ROOT=/local0/rcs/xl3704/hardened-SEC-Bench
L=$ROOT/logs/gpac.cve-2022-2454
ST=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2022-2454/before_rerun_status.txt
ts(){ date -u +%Y-%m-%dT%H:%M:%SZ; }
echo "BEFORE_RERUN START $(ts)" > "$ST"
bash "$ROOT/scripts/gpac_run_tests_parallel.sh" secb-gpac-2454-before 6 "$L/tests_before.log" -timeout=120 >> "$ST" 2>&1
echo "BEFORE_RERUN DONE $(ts)" >> "$ST"
