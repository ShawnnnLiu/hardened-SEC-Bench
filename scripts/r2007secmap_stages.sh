#!/bin/bash
# Stage driver for libredwg.cve-2021-42585 (copy_compressed_bytes heap
# overflow via a crafted R2007 section map). Runs one stage in a fresh
# container of the instance image with the exact log names the procedure
# asks for. Reuses scripts/libredwg_run_tests.sh for the test suite.
#
# Usage: r2007secmap_stages.sh <image> <role> <logdir> [<patch>]
#   <role>  before | after | <name>  (chooses the log suffix)
#           before: no patch, writes build_before.log, poc_before.log,
#                   tests_before.log
#           after:  needs <patch>, writes apply.log, build_after.log,
#                   poc_after.log, tests_after.log
#           other:  needs <patch>, writes apply_<role>.log, build_<role>.log,
#                   poc_<role>.log, tests_<role>.log
# The container is secb-libredwg-42585-<role>; a crash is judged by a
# sanitizer report in poc output, not by exit status. Extra docker run
# options come from SECB_DOCKER_OPTS.
set -eu
image=$1 role=$2 logdir=$3; patch=${4:-}
here=$(cd "$(dirname "$0")" && pwd)
opts=${SECB_DOCKER_OPTS:-}
c=secb-libredwg-42585-$role
mkdir -p "$logdir"
if [ "$role" = before ]; then bs=before; else bs=${role#after}; bs=${role}; fi
# log suffix: before -> before; after -> after; other -> role
case "$role" in
  before) sfx=before; applylog="";;
  after)  sfx=after;  applylog="$logdir/apply.log";;
  *)      sfx=$role;  applylog="$logdir/apply_$role.log";;
esac
docker rm -f "$c" >/dev/null 2>&1 || true
# shellcheck disable=SC2086
docker run -d --name "$c" --platform linux/amd64 $opts "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1 || true' EXIT
docker cp "$here/libredwg_run_tests.sh" "$c:/tmp/libredwg_run_tests.sh"
if [ -n "$patch" ]; then
  docker cp "$patch" "$c:/tmp/patch.diff"
  { echo "--- HEAD $(docker exec "$c" git -C /src/libredwg rev-parse HEAD)"
    docker exec "$c" bash -c 'cd /src/libredwg && git apply --check -v /tmp/patch.diff 2>&1 && git apply /tmp/patch.diff && echo APPLIED && git diff --stat' 2>&1
  } > "$applylog"
fi
TIMEFORMAT='%R s wall clock'
{ echo "--- container $c image $image"
  echo "--- image id $(docker inspect --format '{{.Id}}' "$image")"
  echo "--- HEAD $(docker exec "$c" git -C /src/libredwg rev-parse HEAD)"
  { time docker exec "$c" secb build 2>&1; } 2>&1
} > "$logdir/build_$sfx.log" || true
{ { time docker exec "$c" secb repro 2>&1; } 2>&1; } > "$logdir/poc_$sfx.log" || true
{ time docker exec "$c" bash /tmp/libredwg_run_tests.sh /src/libredwg 2>&1; } > "$logdir/tests_$sfx.log" 2>&1 || true
echo "role=$role poc sanitizer reports: $(grep -c 'ERROR: AddressSanitizer' "$logdir/poc_$sfx.log")"
tail -n 1 "$logdir/tests_$sfx.log" 2>/dev/null | cut -c1-200 || true
