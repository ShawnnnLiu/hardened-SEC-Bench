#!/bin/bash
# Build one patch variant of gpac.cve-2023-4754 in a fresh container and
# record the build, the PoC and the SWF DefineFont case matrix. A crash is
# judged by a sanitizer report, not by exit status. No video is written, so
# the writable layer stays small.
#
# Usage: scripts/swffont_run_variant.sh <image> <outdir> <name> <description> [<diff>...]
#
# Several diffs are applied in the order given (e.g. the developer patch
# followed by an instrumentation diff). Writes <outdir>/<name>.build.log,
# <outdir>/variants/<name>.poc.log, <outdir>/variants/<name>.cases.log and
# <outdir>/variants/<name>.raw/<case>__<consumer>.log, and appends a
# one-line summary to <outdir>/variants.log. Container is
# secb-gpac-4754-<name>; it is removed on exit.
set -eu
image=$1 outdir=$2 name=$3 desc=$4; shift 4
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$outdir/variants"
c=secb-gpac-4754-$name
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1 || true' EXIT

i=0
for diff in "$@"; do
  i=$((i+1))
  docker cp "$diff" "$c:/tmp/variant$i.diff"
  docker exec "$c" bash -c "cd /src/gpac && git apply /tmp/variant$i.diff"
done
docker exec "$c" bash -c 'cd /src/gpac && git diff' > "$outdir/variants/$name.diff"

docker exec "$c" secb build > "$outdir/$name.build.log" 2>&1 || true
if ! grep -q 'BUILD COMPLETED SUCCESSFULLY' "$outdir/$name.build.log"; then
  printf '%s | %s | build=FAIL\n' "$name" "$desc" >> "$outdir/variants.log"
  echo "build FAIL $name"; exit 0
fi

docker exec "$c" mkdir -p /tmp/scripts /tmp/swfcases
docker cp "$here/swffont_cases.py" "$c:/tmp/scripts/swffont_cases.py"
docker cp "$here/swffont_cases_run.py" "$c:/tmp/scripts/swffont_cases_run.py"

# PoC
out=$outdir/variants/$name
docker exec "$c" secb repro > "$out.poc.log" 2>&1 || true
if grep -q -E 'ERROR: AddressSanitizer|runtime error:' "$out.poc.log"; then poc=crash
elif grep -q 'SWFFONT-INVARIANT' "$out.poc.log"; then poc=invariant
else poc=no-crash; fi

# cases
docker exec "$c" bash -c 'python3 /tmp/scripts/swffont_cases.py /tmp/swfcases | sed -n "s/^oracle: /--- oracle: /p";
  python3 /tmp/scripts/swffont_cases_run.py /tmp/swfcases/expected.tsv /tmp/swfcases /src/gpac/bin/gcc /tmp/swfraw' > "$out.cases.log" 2>&1 || true
cases=$(grep -m1 '^summary:' "$out.cases.log" | sed 's/^summary: //' || echo "no summary")

# copy raw per-case logs out
rm -rf "$out.raw"; mkdir -p "$out.raw"
docker cp "$c:/tmp/swfraw/." "$out.raw/" >/dev/null 2>&1 || true

printf '%s | %s | build=OK | poc=%s | cases: %s | digest=- | tests: %s\n' \
  "$name" "$desc" "$poc" "$cases" "${TESTS:-not run}" >> "$outdir/variants.log"
echo "done $name poc=$poc cases: $cases"
