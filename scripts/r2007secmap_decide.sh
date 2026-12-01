#!/bin/bash
# Build one patch variant of libredwg.cve-2021-42585 and run the PoC only,
# to decide which hunk of the developer patch resolves the reported crash.
# Writes apply_<role>.log, build_<role>.log, poc_<role>.log to <logdir> and
# appends a count line to the status file. A crash is judged by a sanitizer
# report in the PoC output, not by exit status.
#
# Usage: r2007secmap_decide.sh <image> <role> <patch> <logdir> <statusfile>
set -eu
image=$1 role=$2 patch=$3 logdir=$4 statusfile=$5
c=secb-libredwg-42585-$role
mkdir -p "$logdir"
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 ${SECB_DOCKER_OPTS:-} "$image" sleep infinity >/dev/null
cleanup() { docker rm -f "$c" >/dev/null 2>&1 || true; }
trap cleanup EXIT
{ echo "--- HEAD $(docker exec "$c" git -C /src/libredwg rev-parse HEAD)"
  docker cp "$patch" "$c:/tmp/patch.diff" >/dev/null
  docker exec "$c" bash -c 'cd /src/libredwg && git apply --check -v /tmp/patch.diff 2>&1 && git apply /tmp/patch.diff && echo APPLIED && git diff --stat' 2>&1
} > "$logdir/apply_$role.log"
docker exec "$c" secb build > "$logdir/build_$role.log" 2>&1 || true
docker exec "$c" secb repro > "$logdir/poc_$role.log" 2>&1 || true
n=$(grep -c 'ERROR: AddressSanitizer' "$logdir/poc_$role.log" || true)
echo "$role poc sanitizer reports: $n" >> "$statusfile"
