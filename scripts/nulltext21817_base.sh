#!/bin/bash
# Runs the base (unpatched) stages build_before, poc_before and tests_before
# of libredwg.cve-2020-21817 in one fresh container of the instance image,
# with the same commands and log layout as the libredwg stage runner.
#
# Usage: nulltext21817_base.sh <image> <logdir>
#
# The container is secb-libredwg-21817-before; the build and PoC logs end in
# a line with the wall-clock time. New script for this instance; it does not
# modify the shared libredwg scripts.
set -eu
image=$1 logdir=$2
here=$(cd "$(dirname "$0")" && pwd)
opts=${SECB_DOCKER_OPTS:-}
c=secb-libredwg-21817-before
mkdir -p "$logdir"
docker rm -f "$c" >/dev/null 2>&1 || true
# shellcheck disable=SC2086
docker run -d --name "$c" --platform linux/amd64 $opts "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null' EXIT
docker cp "$here/libredwg_run_tests.sh" "$c:/tmp/libredwg_run_tests.sh"
TIMEFORMAT='%R s wall clock'
docker exec "$c" git -C /src/libredwg rev-parse HEAD > "$logdir/build_before.log"
{ echo "--- container $c image $image docker-opts: ${opts:-<none>}"
  { time docker exec "$c" secb build 2>&1; } 2>&1
} >> "$logdir/build_before.log" 2>&1 || true
{ { time docker exec "$c" secb repro 2>&1; } 2>&1; } > "$logdir/poc_before.log" 2>&1 || true
{ time docker exec "$c" bash /tmp/libredwg_run_tests.sh /src/libredwg 2>&1; } > "$logdir/tests_before.log" 2>&1 || true
grep -c 'ERROR: AddressSanitizer' "$logdir/poc_before.log" | sed 's/^/poc sanitizer reports: /'
tail -n 1 "$logdir/tests_before.log" 2>/dev/null | cut -c1-200 || true
echo "nulltext21817_base DONE $(date -u +%FT%TZ)"
