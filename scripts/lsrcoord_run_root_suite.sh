#!/bin/bash
# Run the GPAC test suite on the broader-patch (root) build and a fresh base
# build at the same time (equal load), 3 workers each to stay within the
# container budget, writing a status file whose last line marks completion.
set -u
ROOT=/local0/rcs/xl3704/hardened-SEC-Bench
L=$ROOT/logs/gpac.cve-2022-2454
ST=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2022-2454/root_suite_status.txt
ts(){ date -u +%Y-%m-%dT%H:%M:%SZ; }
echo "ROOT_SUITE START $(ts)" > "$ST"
bash "$ROOT/scripts/gpac_run_tests_parallel.sh" secb-gpac-2454-root 3 "$L/tests_root.log" -timeout=120 >> "$ST" 2>&1 &
p1=$!
bash "$ROOT/scripts/gpac_run_tests_parallel.sh" secb-gpac-2454-base 3 "$L/tests_base_eqload.log" -timeout=120 >> "$ST" 2>&1 &
p2=$!
wait $p1 $p2
echo "ROOT_SUITE DONE $(ts)" >> "$ST"
