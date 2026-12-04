#!/bin/bash
# Run the full GPAC test suite on the before, after and cover builds of
# gpac.cve-2023-3291, one build at a time, and write a status file whose
# last line marks completion. Detached long run (see BRIEF).
#
# Usage: scripts/id3flush_suite.sh <repo> <scratch> <workers>
set -u
repo=$1 scratch=$2 n=$3
L=$repo/logs/gpac.cve-2023-3291
status=$scratch/suite_status.txt
cd "$repo"
: > "$status"
echo "SUITE START $(date -u +%FT%TZ) workers=$n" >> "$status"

run() {
  local role=$1 src=$2; shift 2
  echo "RUN $role START $(date -u +%FT%TZ)" >> "$status"
  "$@" bash scripts/gpac_run_tests_parallel.sh "$src" "$n" "$L/tests_$role.log" -timeout=120 \
    >> "$status" 2>&1
  echo "RUN $role DONE $(date -u +%FT%TZ) $(grep -c '^RESULT ' "$L/tests_$role.log") RESULT lines" >> "$status"
}

run before secb-gpac-3291-before
run after  secb-gpac-3291-after
ARCHIVE_DIR="$scratch/cover_results" MARKER=IDBUF-INVARIANT \
  run cover secb-gpac-3291-cover

echo "SUITE DONE $(date -u +%FT%TZ)" >> "$status"
