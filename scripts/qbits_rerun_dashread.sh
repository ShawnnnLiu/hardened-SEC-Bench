#!/bin/bash
set -u
LOG=/local0/rcs/xl3704/hardened-SEC-Bench/logs/gpac.cve-2023-42298
SC=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2023-42298
mkdir -p "$LOG/tests_reruns"
one() { # container build pass
  docker exec "$1" bash -lc \
    "bash /tools/gpac_run_tests.sh /src/gpac/testsuite /x /external_media.sha256 -p=0 -timeout=60 scripts/dash-read.sh" \
    > "$LOG/tests_reruns/$2.dr$3.log" 2>&1
}
for k in 1 2 3; do
  one secb-gpac-42298-tbefore before "$k" &
  one secb-gpac-42298-tdev dev "$k" &
  wait
done
echo "DASHREAD RERUNS DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$SC/rerun_status.txt"
