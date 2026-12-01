#!/bin/bash
# Stage runner for libredwg.cve-2020-21819 (htmlescape heap-buffer-overflow,
# GH #182 item 3, reproducer r3 = the dataset PoC). One fresh container of
# the instance image per role (before, after=developer patch 7e4c59b6,
# gold=/testcase/model_patch.diff). Produces the stage logs with the exact
# names the procedure asks for:
#   before: build_before.log poc_before.log tests_before.log
#   after : apply.log build_after.log poc_after.log tests_after.log
#   gold  : apply_gold.log build_gold.log poc_gold.log tests_gold.log
# A crash is judged by a sanitizer report in the PoC output, not exit status.
# Run from the repository root. Writes a DONE marker to the status file.
#
# Usage: esc21819_stages.sh <image> <logdir> <devpatch> <goldpatch> <statusfile>
set -u
image=$1 logdir=$2 dev=$3 gold=$4 status=$5
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$logdir"
envset='export UBSAN_OPTIONS=silence_unsigned_overflow=1; unset ASAN_OPTIONS;'

run_role() {  # run_role <role> <applylog|-> <patch|->
  local role=$1 applylog=$2 patch=$3
  local c=secb-libredwg-21819-$role
  docker run -d --name "$c" --platform linux/amd64 "$image" sleep infinity >/dev/null
  docker cp "$here/libredwg_run_tests.sh" "$c:/tmp/libredwg_run_tests.sh" >/dev/null
  if [ "$patch" != "-" ]; then
    docker cp "$patch" "$c:/tmp/patch.diff" >/dev/null
    { docker exec "$c" git -C /src/libredwg rev-parse HEAD
      docker exec "$c" bash -c 'cd /src/libredwg && git apply --check -v /tmp/patch.diff 2>&1 && git apply /tmp/patch.diff && echo APPLIED && git diff --stat' 2>&1
    } > "$logdir/$applylog" 2>&1
  fi
  { echo "--- container $c image $image"
    echo "--- HEAD $(docker exec "$c" git -C /src/libredwg rev-parse HEAD)"
    echo "--- started $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    docker exec "$c" secb build 2>&1
    echo "--- finished $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } > "$logdir/build_$role.log" 2>&1
  docker exec "$c" bash -c "$envset timeout -k 5 120 secb repro" > "$logdir/poc_$role.log" 2>&1 || true
  docker exec "$c" bash -c "$envset bash /tmp/libredwg_run_tests.sh /src/libredwg" > "$logdir/tests_$role.log" 2>&1 || true
  echo "role $role: poc sanitizer reports $(grep -c 'ERROR: AddressSanitizer' "$logdir/poc_$role.log"); $(grep -m1 '^SUMMARY' "$logdir/tests_$role.log")"
}

run_role before  -         -    &
run_role after   apply.log "$dev" &
run_role gold    apply_gold.log "$gold" &
wait
echo "STAGES21819 DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$status"
