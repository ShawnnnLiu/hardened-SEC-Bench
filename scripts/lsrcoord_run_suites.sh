#!/bin/bash
# Run the GPAC test suite on the base and developer-patch builds of
# gpac.cve-2022-2454 sequentially (one at a time, 6 workers each, to stay
# within the container budget), writing a status file whose last line marks
# completion.
set -u
ROOT=/local0/rcs/xl3704/hardened-SEC-Bench
L=$ROOT/logs/gpac.cve-2022-2454
ST=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2022-2454/suite_status.txt
ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
echo "SUITES START $(ts)" > "$ST"
echo "BEFORE START $(ts)" >> "$ST"
bash "$ROOT/scripts/gpac_run_tests_parallel.sh" secb-gpac-2454-before 6 "$L/tests_before.log" -timeout=120 >> "$ST" 2>&1
echo "BEFORE DONE $(ts)" >> "$ST"
echo "AFTER START $(ts)" >> "$ST"
bash "$ROOT/scripts/gpac_run_tests_parallel.sh" secb-gpac-2454-after 6 "$L/tests_after.log" -timeout=120 >> "$ST" 2>&1
echo "AFTER DONE $(ts)" >> "$ST"
echo "SUITES DONE $(ts)" >> "$ST"
