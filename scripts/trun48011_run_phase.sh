#!/bin/bash
# Launch the paired rerun passes for one phase of the gpac.cve-2023-48011
# regression correction, using the shared scripts/gpac_run_tests_parallel.sh.
# Unique to this instance (prefix trun48011_); modifies no shared script.
#
# Usage: scripts/trun48011_run_phase.sh <phase>
#   dev  : dash-read.sh on secb-gpac-48011-before and -dev, passes dr1 dr2 dr3
#   gold : avmix.sh dash-read.sh gpac-units.sh on -before and -gold, gr1 gr2 gr3
# Each pass runs one runner per build with N=1 worker, both builds launched at
# the same time; the three passes run concurrently. Writes
# logs/gpac.cve-2023-48011/tests_reruns/<build>.<pass>.log and, on completion,
# a marker line to the scratch status file.
set -eu
repo=/local0/rcs/xl3704/hardened-SEC-Bench
rerun=$repo/logs/gpac.cve-2023-48011/tests_reruns
scratch=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2023-48011
phase=$1
cd "$repo"

case "$phase" in
  dev)
    other=secb-gpac-48011-dev; opre=dev; scripts="dash-read.sh"; prefix=dr ;;
  gold)
    other=secb-gpac-48011-gold; opre=gold; scripts="avmix.sh dash-read.sh gpac-units.sh"; prefix=gr ;;
  *) echo "unknown phase $phase" >&2; exit 2 ;;
esac

pids=()
for k in 1 2 3; do
  p="$prefix$k"
  SCRIPTS="$scripts" scripts/gpac_run_tests_parallel.sh secb-gpac-48011-before 1 \
    "$rerun/before.$p.log" -timeout=120 > "$scratch/before.$p.runner.log" 2>&1 &
  pids+=($!)
  SCRIPTS="$scripts" scripts/gpac_run_tests_parallel.sh "$other" 1 \
    "$rerun/$opre.$p.log" -timeout=120 > "$scratch/$opre.$p.runner.log" 2>&1 &
  pids+=($!)
done
rc=0
for pid in "${pids[@]}"; do wait "$pid" || rc=1; done
echo "PHASE_${phase}_DONE rc=$rc $(date -u +%FT%TZ)" >> "$scratch/run.marker"
