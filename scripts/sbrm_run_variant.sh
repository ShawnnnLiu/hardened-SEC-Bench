#!/bin/bash
# Builds one patch variant of faad2.cve-2018-20196 in a fresh container and records
# the build, the PoC and the SBR header-sweep cases (scripts/sbrm_cases/, run by
# scripts/sbrm_run_cases.sh). faad2 ships no test suite at this base commit, so no
# regression suite is run here; the case corpus is the behavioural oracle.
#
# Usage: sbrm_run_variant.sh <image> <outdir> <name> <desc> [<diff>...]
#
# Several diffs are applied in the order given. Writes
# <outdir>/<name>.{diff,build.log,poc.log,cases.log} and appends a one-line
# summary to <outdir>.log. A crash is judged by the presence of a sanitizer
# report, not by exit status. The marker SMIDX-INVARIANT (from the assertion
# variant) is reported as poc=invariant.
set -eu
image=$1 outdir=$2 name=$3 desc=$4; shift 4
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$outdir" "$outdir.raw"
out=$outdir/$name
c=secb-faad2-20196-$name
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1 || true' EXIT

docker exec "$c" mkdir -p /tmp/scripts /tmp/cases
docker cp "$here/sbrm_run_cases.sh" "$c:/tmp/scripts/sbrm_run_cases.sh"
docker cp "$here/sbrm_cases/." "$c:/tmp/cases/"

i=0
for diff in "$@"; do
  i=$((i+1))
  docker cp "$diff" "$c:/tmp/variant$i.diff"
  docker exec "$c" git -C /src/faad2 apply "/tmp/variant$i.diff"
done
docker exec "$c" git -C /src/faad2 diff > "$out.diff"

docker exec "$c" secb build > "$out.build.log" 2>&1 || true
if ! grep -q 'BUILD COMPLETED SUCCESSFULLY' "$out.build.log"; then
  printf '%s | %s | build=FAIL\n' "$name" "$desc" >> "$outdir.log"
  exit 0
fi

docker exec "$c" secb repro > "$out.poc.log" 2>&1 || true
if grep -q 'ERROR: AddressSanitizer' "$out.poc.log"; then poc=crash
elif grep -q 'SMIDX-INVARIANT' "$out.poc.log"; then poc=invariant
else poc=no-crash; fi

# run the case corpus; raw per-case output kept under <outdir>.raw/<name>/
docker exec "$c" bash /tmp/scripts/sbrm_run_cases.sh \
  /src/faad2/frontend/faad /tmp/cases "$name" > "$out.cases.log" 2>&1 || true
docker cp "$c:/tmp/caseraw" "$outdir.raw/$name" >/dev/null 2>&1 || true
cases=$(tail -1 "$out.cases.log" | sed 's/^summary: //')

printf '%s | %s | build=OK | poc=%s | cases: %s\n' \
  "$name" "$desc" "$poc" "$cases" >> "$outdir.log"
