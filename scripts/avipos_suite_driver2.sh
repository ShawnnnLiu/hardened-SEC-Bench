#!/bin/bash
# Detached driver v2 for gpac.cve-2023-4682: run the GPAC test suite on the
# unpatched (before) and developer-patched (after) build, EXCLUDING the five
# variable/slow network and live-port scripts (avmix.sh dash.sh rtsp.sh route.sh
# gpac-units.sh), the same exclusion on both builds.  Those scripts vary between
# runs and do not exercise the patched AVI demux; avmix.sh alone (~100 min) would
# exceed the per-build cap under the shared host load.  188 of 193 scripts run.
set -u
ROOT=/local0/rcs/xl3704/hardened-SEC-Bench
LOG=$ROOT/logs/gpac.cve-2023-4682
SD=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2023-4682
STATUS=$SD/suite2_status.log
N=5
TO=120
CAP=4500
SCR=$(tr '\n' ' ' < "$SD/incl_scripts.txt")
export SCRIPTS="$SCR"
cd "$ROOT"
echo "START2 $(date -u +%FT%TZ) workers=$N make_tests_timeout=$TO cap=${CAP}s scripts=188of193 excluded=avmix.sh,dash.sh,rtsp.sh,route.sh,gpac-units.sh" > "$STATUS"

SCRIPTS="$SCR" timeout "$CAP" bash scripts/gpac_run_tests_parallel.sh secb-gpac-4682-before "$N" "$LOG/tests_before.log" -timeout=$TO
echo "BEFORE2 done rc=$? $(date -u +%FT%TZ)" >> "$STATUS"

SCRIPTS="$SCR" timeout "$CAP" bash scripts/gpac_run_tests_parallel.sh secb-gpac-4682-after "$N" "$LOG/tests_after.log" -timeout=$TO
echo "AFTER2 done rc=$? $(date -u +%FT%TZ)" >> "$STATUS"

python3 scripts/gpac_compare_tests.py "$LOG/tests_before.log" "$LOG/tests_after.log" > "$LOG/tests_compare.log" 2>&1
echo "COMPARE2 done rc=$? $(date -u +%FT%TZ)" >> "$STATUS"

docker ps -a --format '{{.Names}}' | grep '^gpac-tests-secb-gpac-4682-' | xargs -r docker rm -f >/dev/null 2>&1
docker images --format '{{.Repository}}:{{.Tag}}' | grep '^gpac-tests-secb-gpac-4682-' | xargs -r docker rmi -f >/dev/null 2>&1
echo "SUITE2 DONE $(date -u +%FT%TZ)" >> "$STATUS"
