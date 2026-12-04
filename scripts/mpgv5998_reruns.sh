#!/bin/bash
# Paired reruns of the GPAC scripts that hold the tests differing between the
# before and after full suite runs of gpac.cve-2023-5998 (brief point 8).
# Each pass runs the four scripts (avmix.sh route.sh rtsp.sh gpac-units.sh) so
# that every differing test has a RESULT line on both builds; the three passes
# of both builds run at the same time.  Writes
# logs/gpac.cve-2023-5998/tests_reruns/<build>.net<k>.log and a status marker.
#
# Usage: scripts/mpgv5998_reruns.sh <before-container> <after-container> <logdir> <statusfile>
set -u
here=$(cd "$(dirname "$0")" && pwd)
bc=$1 ac=$2 logdir=$3 statusfile=$4
mkdir -p "$logdir/tests_reruns"
export SCRIPTS="avmix.sh route.sh rtsp.sh gpac-units.sh"
echo "reruns START $(date -Is)" > "$statusfile"
pids=()
for k in 1 2 3; do
  bash "$here/gpac_run_tests_parallel.sh" "$bc" 1 "$logdir/tests_reruns/before.net$k.log" -timeout=120 \
    > "$logdir/tests_reruns/before.net$k.drv.log" 2>&1 &
  pids+=($!)
  bash "$here/gpac_run_tests_parallel.sh" "$ac" 1 "$logdir/tests_reruns/after.net$k.log" -timeout=120 \
    > "$logdir/tests_reruns/after.net$k.drv.log" 2>&1 &
  pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
echo "reruns DONE $(date -Is)" >> "$statusfile"
