#!/bin/bash
# Build one patch variant of libredwg.cve-2020-6609 in a fresh container and
# record the build, the CVE PoC (poc1.dwg, the read_pages_map over-read), the
# shipped secb repro (poc7.dwg, the output_BLOCK_HEADER SEGV of CVE-2020-6615),
# and optionally the test suite. The SEC-bench image for this instance ships
# poc7.dwg as `secb repro`, which is a different bug than the CVE names, so the
# CVE PoC poc1.dwg is run directly through examples/dwg2svg2.
#
# Usage: pagesmap6609_stage.sh [--tests] <role> <logdir> [<diff>...]
#
# Writes <logdir>/build_<role>.log, <logdir>/poc_<role>.log (poc1.dwg),
# <logdir>/shipped_<role>.log (poc7.dwg via secb repro), <logdir>/apply_<role>.log
# (git apply of the diffs) and, with --tests, <logdir>/tests_<role>.log.
# A crash is judged by a sanitizer report in the output, not by exit status.
# Container: secb-libredwg-6609-<role> (removed on exit).
set -eu
tests=0
[ "${1:-}" = "--tests" ] && { tests=1; shift; }
role=$1 logdir=$2; shift 2
here=$(cd "$(dirname "$0")" && pwd)
IMG=hwiwonlee/secb.eval.x86_64.libredwg.cve-2020-6609
c=secb-libredwg-6609-$role
mkdir -p "$logdir"
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 "$IMG" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1 || true' EXIT

# Apply diffs with plain git apply.
: > "$logdir/apply_$role.log"
i=0
for d in "$@"; do
  i=$((i+1))
  docker cp "$d" "$c:/tmp/variant$i.diff"
  echo "--- git apply $(basename "$d")" >> "$logdir/apply_$role.log"
  docker exec "$c" bash -c "cd /src/libredwg && git apply --verbose /tmp/variant$i.diff" >> "$logdir/apply_$role.log" 2>&1
done
docker exec "$c" bash -c "cd /src/libredwg && git diff --stat" >> "$logdir/apply_$role.log" 2>&1

# Build.
{ echo "--- container $c image $IMG"
  echo "--- image id $(docker inspect --format '{{.Id}}' "$IMG")"
  echo "--- HEAD $(docker exec "$c" git -C /src/libredwg rev-parse HEAD)"
  echo "--- started $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  docker exec "$c" secb build 2>&1
  echo "--- finished $(date -u +%Y-%m-%dT%H:%M:%SZ)"; } > "$logdir/build_$role.log" 2>&1

# CVE PoC: poc1.dwg through dwg2svg2 (read_pages_map).
docker exec "$c" bash -c "ASAN_OPTIONS=detect_leaks=0 /src/libredwg/examples/dwg2svg2 /testcase/poc1.dwg; echo EXIT=\$?" \
  > "$logdir/poc_$role.log" 2>&1 || true
# Shipped secb repro: poc7.dwg (output_BLOCK_HEADER SEGV, CVE-2020-6615 bug).
docker exec "$c" bash -c "ASAN_OPTIONS=detect_leaks=0 secb repro; echo EXIT=\$?" \
  > "$logdir/shipped_$role.log" 2>&1 || true

if [ $tests = 1 ]; then
  docker cp "$here/libredwg_run_tests.sh" "$c:/tmp/libredwg_run_tests.sh"
  docker exec "$c" bash /tmp/libredwg_run_tests.sh /src/libredwg > "$logdir/tests_$role.log" 2>&1 || true
fi

pc=$(grep -cE 'ERROR: AddressSanitizer|runtime error:' "$logdir/poc_$role.log" || true)
sc=$(grep -cE 'ERROR: AddressSanitizer|runtime error:' "$logdir/shipped_$role.log" || true)
echo "role=$role build_ok=$(grep -c 'BUILD COMPLETED SUCCESSFULLY' "$logdir/build_$role.log") poc1_sanitizer=$pc poc7_sanitizer=$sc"
