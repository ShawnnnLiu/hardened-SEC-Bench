#!/bin/bash
# Before-stage for libredwg.cve-2020-6612: build the base image tree, run the
# PoC, and run the project test suite in one fresh container, writing
# build_before.log, poc_before.log and tests_before.log under the log dir.
# Unique prefix cmprbytes6612_ for this instance only.
# Usage: cmprbytes6612_before.sh <image> <logdir> <scratchdir>
set -u
IMG=$1 LOG=$2 S=$3
here=$(cd "$(dirname "$0")" && pwd)
C=secb-libredwg-6612-before
docker run -d --name "$C" "$IMG" sleep infinity >/dev/null
docker cp "$here/libredwg_run_tests.sh" "$C:/tmp/libredwg_run_tests.sh"
{ echo "--- container $C image $IMG"
  echo "--- HEAD $(docker exec "$C" git -C /src/libredwg rev-parse HEAD)"
  echo "--- started $(date -u +%FT%TZ)"
  docker exec "$C" secb build 2>&1
  echo "--- finished $(date -u +%FT%TZ)"; } > "$LOG/build_before.log" 2>&1
docker exec "$C" secb repro > "$LOG/poc_before.log" 2>&1
docker exec "$C" bash /tmp/libredwg_run_tests.sh /src/libredwg > "$LOG/tests_before.log" 2>&1
docker rm -f "$C" >/dev/null 2>&1
echo "BEFORE DONE $(date -u +%FT%TZ)" > "$S/before.status"
