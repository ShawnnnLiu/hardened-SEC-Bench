#!/bin/bash
# Build one patch variant of gpac.cve-2022-3178 in a fresh container, run the
# PoC, and run the Xtra-box probe cases. The dump-path counterpart of
# scripts/gpac_run_variant.sh for this instance; the GPAC regression suite is
# run separately with scripts/gpac_run_tests_parallel.sh, so this runner does
# not run it.
#
# Usage: scripts/xtra3178_run_variant.sh <image> <casesdir> <outdir> <name> <desc> [<diff>...]
#
# <casesdir> is a host directory of .dat inputs from scripts/xtra3178_cases.py
# (with expected.tsv). Diffs are applied in order (e.g. the developer patch
# then an instrumentation diff). Writes <outdir>/variants/<name>.{diff,
# build.log,poc.log,cases.log} and appends a one-line summary to
# <outdir>/variants.log. A crash is judged by a sanitizer report, an
# invariant stop by the XTRAUTF-INVARIANT marker, not by exit status. The
# container is secb-gpac-3178-<name>.
set -eu
image=$1 casesdir=$2 outdir=$3 name=$4 desc=$5; shift 5
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$outdir/variants"
out=$outdir/variants/$name
c=secb-gpac-3178-$name
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1 || true' EXIT

i=0
for diff in "$@"; do
  i=$((i+1))
  docker cp "$diff" "$c:/tmp/variant$i.diff"
  docker exec "$c" bash -c "cd /src/gpac && git apply /tmp/variant$i.diff"
done
docker exec "$c" bash -c 'cd /src/gpac && git diff' > "$out.diff"

docker exec "$c" secb build > "$out.build.log" 2>&1 || true
if ! grep -q 'BUILD COMPLETED SUCCESSFULLY' "$out.build.log"; then
  printf '%s | %s | build=FAIL\n' "$name" "$desc" >> "$outdir/variants.log"
  echo "build FAILED for $name"; exit 0
fi

docker exec "$c" secb repro > "$out.poc.log" 2>&1 || true
if grep -q -E 'ERROR: AddressSanitizer|runtime error:' "$out.poc.log"; then poc=crash
elif grep -q 'XTRAUTF-INVARIANT' "$out.poc.log"; then poc=invariant
else poc=no-crash; fi

docker exec "$c" rm -rf /tmp/xcases && docker exec "$c" mkdir -p /tmp/xcases
docker cp "$casesdir/." "$c:/tmp/xcases/"
docker cp "$here/xtra3178_cases_run.sh" "$c:/tmp/xtra3178_cases_run.sh"
docker exec "$c" bash /tmp/xtra3178_cases_run.sh /tmp/xcases > "$out.cases.log" 2>&1 || true
cases=$(grep '^summary:' "$out.cases.log" | tail -1 | sed 's/^summary: //')

printf '%s | %s | build=OK | poc=%s | cases: %s | digest=- | tests: not run\n' \
  "$name" "$desc" "$poc" "$cases" >> "$outdir/variants.log"
echo "done $name: poc=$poc cases: $cases"
docker rm -f "$c" >/dev/null 2>&1 || true
trap - EXIT
