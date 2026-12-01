#!/bin/bash
# Build one patch variant of gpac.cve-2022-3178 in a fresh container, run the
# PoC and run the Xtra-box probe cases. The dump-path counterpart of
# scripts/gpac_run_variant.sh; regression tests are run separately with
# scripts/gpac_run_tests_parallel.sh, so this runner does not run them.
#
# Usage: scripts/xtrau16_run_variant.sh [--ref <ref> <path>] <image> <casesdir> <outdir> <name> <desc> [<diff>...]
#
# <casesdir> is a host directory of .dat files from scripts/xtrau16_cases.py.
# Several diffs are applied in order (e.g. a patch then the instrumentation
# diff). With --ref the tree is checked out at <ref> fetched from
# https://github.com/gpac/gpac and <name>.diff is the diff of <path> from the
# base commit to <ref>. Writes <outdir>/<name>.{diff,build.log,poc.log,
# cases.log} and appends a one-line summary to <outdir>.log. A crash is judged
# by a sanitizer report, not by exit status. The container is
# secb-gpac-2022-3178-<name>.
set -eu
ref="" refpath=""
if [ "$1" = "--ref" ]; then ref=$2 refpath=$3; shift 3; fi
image=$1 casesdir=$2 outdir=$3 name=$4 desc=$5; shift 5
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$outdir" "$outdir/variants"
out=$outdir/variants/$name
c=secb-gpac-2022-3178-$name
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1 || true' EXIT

if [ -n "$ref" ]; then
  docker exec "$c" bash -c "cd /src/gpac && git fetch -q --depth=1 https://github.com/gpac/gpac '$ref' && git checkout -q FETCH_HEAD &&
    git diff \$(cat /testcase/base_commit_hash) HEAD -- '$refpath'" > "$out.diff" 2>/dev/null || \
  docker exec "$c" bash -c "cd /src/gpac && git fetch -q https://github.com/gpac/gpac '$ref' && git checkout -q FETCH_HEAD && git diff HEAD -- '$refpath'" > "$out.diff"
  desc="$desc, $(docker exec "$c" git -C /src/gpac rev-parse HEAD)"
else
  i=0
  for diff in "$@"; do
    i=$((i+1))
    docker cp "$diff" "$c:/tmp/variant$i.diff"
    docker exec "$c" bash -c "cd /src/gpac && git apply /tmp/variant$i.diff"
  done
  docker exec "$c" bash -c 'cd /src/gpac && git diff' > "$out.diff"
fi

docker exec "$c" secb build > "$out.build.log" 2>&1 || true
if ! grep -q 'BUILD COMPLETED SUCCESSFULLY' "$out.build.log"; then
  printf '%s | %s | build=FAIL\n' "$name" "$desc" >> "$outdir.log"
  exit 0
fi

docker exec "$c" secb repro > "$out.poc.log" 2>&1 || true
if grep -q -E 'ERROR: AddressSanitizer|runtime error:' "$out.poc.log"; then poc=crash
elif grep -q 'XTRAU16-INVARIANT' "$out.poc.log"; then poc=invariant
else poc=no-crash; fi

docker exec "$c" rm -rf /tmp/xcases && docker exec "$c" mkdir -p /tmp/xcases
docker cp "$casesdir/." "$c:/tmp/xcases/"
docker cp "$here/xtrau16_cases_run.sh" "$c:/tmp/xtrau16_cases_run.sh"
docker exec "$c" bash /tmp/xtrau16_cases_run.sh /tmp/xcases > "$out.cases.log" 2>&1 || true
cases=$(grep '^summary:' "$out.cases.log" | tail -1 | sed 's/^summary: //')

printf '%s | %s | build=OK | poc=%s | cases: %s | digest=- | tests: not run\n' \
  "$name" "$desc" "$poc" "$cases" >> "$outdir.log"
echo "done $name: poc=$poc cases: $cases"
