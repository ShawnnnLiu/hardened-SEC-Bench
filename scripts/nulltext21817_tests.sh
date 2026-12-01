#!/bin/bash
# Runs libredwg's own test suite for libredwg.cve-2020-21817 on a fresh,
# CPU-limited container of the instance image, optionally after applying a
# patch, and writes tests_<suffix>.log to the log directory plus a DONE
# marker to the status file. CPU limit keeps parallel make bounded on the
# shared host; the shared libredwg_run_tests.sh is used unchanged.
#
# Usage: nulltext21817_tests.sh <image> <suffix> <logdir> <statusfile> [<patch>]
set -eu
image=$1 suffix=$2 logdir=$3 statusfile=$4 patch=${5:-}
here=$(cd "$(dirname "$0")" && pwd)
cpus=${SECB_CPUSET:-16-23}
c=secb-libredwg-21817-t$suffix
mkdir -p "$logdir"
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 --cpuset-cpus="$cpus" "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null' EXIT
docker cp "$here/libredwg_run_tests.sh" "$c:/tmp/libredwg_run_tests.sh"
if [ -n "$patch" ]; then
  docker cp "$patch" "$c:/tmp/patch.diff"
  docker exec "$c" bash -c 'cd /src/libredwg && git apply /tmp/patch.diff && echo PATCH-APPLIED'
fi
docker exec "$c" secb build >/dev/null 2>&1 || true
docker exec "$c" bash /tmp/libredwg_run_tests.sh /src/libredwg > "$logdir/tests_$suffix.log" 2>&1 || true
tail -n 1 "$logdir/tests_$suffix.log" | cut -c1-200
echo "nulltext21817_tests $suffix DONE $(date -u +%FT%TZ)" >> "$statusfile"
