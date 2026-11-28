#!/bin/bash
# Build one patch variant of the gpac.cve-2024-0321 instance in a fresh
# container and record the build, the PoC and the text-subtitle cases of
# scripts/txtutf8_make_cases.py.  The load_text.c counterpart of
# scripts/gpac_run_variant.sh; it does not run the GPAC test suite (that is
# scripts/gpac_run_tests_parallel.sh, run separately on the before and after
# builds).
#
# Usage: scripts/txtutf8_run_variant.sh <image> <outdir> <name> <desc> [<diff>...]
#
# Several diffs are applied in order (e.g. the developer patch then the
# instrumentation diff).  Writes <outdir>/<name>.{diff,build.log,poc.log,
# cases.log} and appends a one-line summary to <outdir>.log.  A crash is
# judged by a sanitizer report, not by exit status.  The container is
# secb-gpac-0321-<name> and is removed on exit.
set -eu
image=$1 outdir=$2 name=$3 desc=$4; shift 4
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$outdir" "$outdir/variants"
out=$outdir/variants/$name
c=secb-gpac-0321-$name
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1 || true' EXIT

docker exec "$c" mkdir -p /tmp/scripts /tmp/cv
docker cp "$here/txtutf8_make_cases.py" "$c:/tmp/scripts/txtutf8_make_cases.py"
docker cp "$here/txtutf8_run_cases.py" "$c:/tmp/scripts/txtutf8_run_cases.py"
i=0
for diff in "$@"; do
  i=$((i+1))
  docker cp "$diff" "$c:/tmp/variant$i.diff"
  docker exec "$c" bash -c "cd /src/gpac && git apply /tmp/variant$i.diff"
done
docker exec "$c" bash -c 'cd /src/gpac && git diff' > "$out.diff"

docker exec "$c" secb build > "$out.build.log" 2>&1 || true
if ! docker exec "$c" test -x /src/gpac/bin/gcc/MP4Box; then
  printf '%s | %s | build=FAIL\n' "$name" "$desc" >> "$outdir/variants.log"
  echo "build failed, MP4Box missing"; exit 0
fi

docker exec "$c" secb repro > "$out.poc.log" 2>&1 || true
if grep -q -E 'ERROR: AddressSanitizer|runtime error:' "$out.poc.log"; then poc=crash; else poc=no-crash; fi

docker exec "$c" python3 /tmp/scripts/txtutf8_make_cases.py /tmp/cv >/dev/null
docker exec "$c" python3 /tmp/scripts/txtutf8_run_cases.py /tmp/cv > "$out.cases.log" 2>&1 || true
cases=$(grep '^summary:' "$out.cases.log" | sed 's/^summary: //')

printf '%s | %s | build=OK | poc=%s | cases: %s | digest=na | tests: not run\n' \
  "$name" "$desc" "$poc" "$cases" >> "$outdir/variants.log"
echo "done: $name poc=$poc cases: $cases"
