#!/bin/bash
# Detached: rerun the two scripts that hold the three differing tests of
# gpac.cve-2023-4755 (avmix.sh -> avmix-live_port_abort, avmix-live_port_deadlock_ka;
# dash-read.sh -> dash-read-hls), 3 paired passes, on the before and after
# containers, same make_tests.sh -timeout=120 as the full run. Logs go to
# logs/gpac.cve-2023-4755/tests_reruns/<build>.<pass>.log; the status file's
# last line is "RERUNS DONE <timestamp>".
#
# Usage: scripts/reftkw_run_reruns.sh
set -u
ROOT=/local0/rcs/xl3704/hardened-SEC-Bench
LOGDIR=$ROOT/logs/gpac.cve-2023-4755/tests_reruns
STATUS=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2023-4755/reruns.status
cd "$ROOT"
mkdir -p "$LOGDIR"
: > "$STATUS"
echo "RERUNS START $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUS"
export SCRIPTS="avmix.sh dash-read.sh"
for pass in p1 p2 p3; do
  echo "PASS $pass START $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUS"
  for role in before after; do
    timeout 7200 scripts/gpac_run_tests_parallel.sh "secb-gpac-4755-$role" 2 \
        "$LOGDIR/$role.$pass.log" -timeout=120 >> "$STATUS" 2>&1 &
  done
  wait
  echo "PASS $pass END $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUS"
done
echo "RERUNS DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUS"
