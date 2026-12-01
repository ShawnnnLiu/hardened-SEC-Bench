#!/bin/bash
# Run the GPAC test suite on the base and developer-patch builds of
# gpac.cve-2022-1795 sequentially (6 workers each), writing a status file whose
# last line marks completion. softstretch.sh is excluded on both builds (it is
# the script that wrote 222 GB of raw video dumps on a 2021 base; it exercises
# video stretch filters, unrelated to the BIFS global-quantizer decoder this
# instance patches), so the per-test comparison omits it symmetrically.
set -u
ROOT=/local0/rcs/xl3704/hardened-SEC-Bench
L=$ROOT/logs/gpac.cve-2022-1795
SCR=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2022-1795
ST=$SCR/suite_status.txt
SCRIPTS=$(tr '\n' ' ' < "$SCR/suite_scripts.txt")
export SCRIPTS
ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
echo "SUITES START $(ts)" > "$ST"
echo "scripts=$(wc -w <<<"$SCRIPTS") (softstretch.sh excluded)" >> "$ST"
echo "BEFORE START $(ts)" >> "$ST"
bash "$ROOT/scripts/gpac_run_tests_parallel.sh" secb-gpac-1795-before 6 "$L/tests_before.log" -timeout=120 >> "$ST" 2>&1
echo "BEFORE DONE $(ts)" >> "$ST"
echo "AFTER START $(ts)" >> "$ST"
bash "$ROOT/scripts/gpac_run_tests_parallel.sh" secb-gpac-1795-after 6 "$L/tests_after.log" -timeout=120 >> "$ST" 2>&1
echo "AFTER DONE $(ts)" >> "$ST"
echo "SUITES DONE $(ts)" >> "$ST"
