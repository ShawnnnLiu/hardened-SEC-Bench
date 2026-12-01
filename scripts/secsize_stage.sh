#!/bin/bash
# Runs the apply/build/PoC/tests stages of one build of the
# libredwg.cve-2021-42586 instance in a fresh container of the instance
# image, writing the standard log names into logs/libredwg.cve-2021-42586/.
# Topic-prefixed (secsize_) driver for this instance; the libredwg suite
# scripts stay unchanged.
#
# Usage: secsize_stage.sh <image> <role> <logdir> [<patch>]
#
#   <role>   base|after|min|gold (base runs no patch)
#   <patch>  diff applied with plain `git apply` for a non-base role
#
# For role base it writes build_<base>.log->build_before.log,
# poc_before.log, tests_before.log. For a patched role it writes
# apply[_<role>].log, build_<role>.log, poc_<role>.log, tests_<role>.log.
# The developer role writes apply.log/build_after.log/poc_after.log/
# tests_after.log. A crash is judged by an AddressSanitizer report in the
# PoC output, not by exit status.
set -eu
image=$1 role=$2 logdir=$3; patch=${4:-}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$logdir"
cve=42586
c=secb-libredwg-$cve-$role
case "$role" in
  base)   applylog="" buildlog="build_before.log" poclog="poc_before.log" testlog="tests_before.log" ;;
  after)  applylog="apply.log"       buildlog="build_after.log" poclog="poc_after.log" testlog="tests_after.log" ;;
  *)      applylog="apply_$role.log" buildlog="build_$role.log"  poclog="poc_$role.log"  testlog="tests_$role.log" ;;
esac
docker run -d --name "$c" --platform linux/amd64 "$image" sleep infinity >/dev/null
trap 'docker rm -f secb-libredwg-'"$cve"'-'"$role"' >/dev/null 2>&1 || true' EXIT
docker cp "$here/libredwg_run_tests.sh" "$c:/tmp/libredwg_run_tests.sh"
if [ -n "$patch" ]; then
  docker cp "$patch" "$c:/tmp/patch.diff"
  { docker exec "$c" git -C /src/libredwg rev-parse HEAD
    echo "--- git apply --check -v of $(basename "$patch")"
    docker exec "$c" bash -c 'cd /src/libredwg && git apply --check -v /tmp/patch.diff 2>&1 && git apply /tmp/patch.diff && echo APPLIED && git diff --stat'
  } > "$logdir/$applylog" 2>&1
fi
TIMEFORMAT='%R s wall clock'
{ echo "--- container $c image $image"
  echo "--- HEAD $(docker exec "$c" git -C /src/libredwg rev-parse HEAD)"
  echo "--- started $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  { time docker exec "$c" secb build 2>&1; } 2>&1
  echo "--- finished $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$logdir/$buildlog" 2>&1 || true
{ { time docker exec "$c" secb repro 2>&1; } 2>&1; } > "$logdir/$poclog" 2>&1 || true
{ time docker exec "$c" bash /tmp/libredwg_run_tests.sh /src/libredwg 2>&1; } > "$logdir/$testlog" 2>&1 || true
echo "$role poc ASan reports: $(grep -c 'ERROR: AddressSanitizer' "$logdir/$poclog" || true)"
grep -m1 '^SUMMARY tests=' "$logdir/$testlog" || echo "$role no tests summary"
