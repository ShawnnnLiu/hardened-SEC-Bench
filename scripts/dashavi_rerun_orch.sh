#!/bin/bash
# Rerun the two gpac test scripts that hold a differing test (avmix.sh, route.sh)
# three paired passes on the base and the developer-patch build, to classify each
# differing test as persistent or not reproduced.
#
# Usage: scripts/dashavi_rerun_orch.sh
#
# Uses the existing source containers secb-gpac-4681-testsrc-before and
# secb-gpac-4681-testsrc-after (built, with GNU-time wrapper, media and tools).
# Each (build, script) pair runs three sequential passes via
# gpac_run_tests_parallel.sh with one worker, writing
# logs/gpac.cve-2023-4681/tests_reruns/<build>.<script>.p<pass>.log.
# A status file line marks completion of each stream and a final ALL line.
set -u
cd /local0/rcs/xl3704/hardened-SEC-Bench
OUT=logs/gpac.cve-2023-4681/tests_reruns
mkdir -p "$OUT"
SC=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2023-4681
: > "$SC/reruns.status"

stream() { # srccontainer buildlabel script
  local src=$1 build=$2 script=$3
  for p in 1 2 3; do
    SCRIPTS="$script" bash scripts/gpac_run_tests_parallel.sh "$src" 1 \
      "$OUT/$build.$script.p$p.log" -timeout=120 > "$SC/rerun.$build.$script.p$p.run.log" 2>&1
  done
  echo "STREAM $build $script DONE $(date -u +%FT%TZ)" >> "$SC/reruns.status"
}

stream secb-gpac-4681-testsrc-before before route.sh &
stream secb-gpac-4681-testsrc-after  after  route.sh &
stream secb-gpac-4681-testsrc-before before avmix.sh &
stream secb-gpac-4681-testsrc-after  after  avmix.sh &
wait
echo "ALL RERUNS DONE $(date -u +%FT%TZ)" >> "$SC/reruns.status"
