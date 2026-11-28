#!/bin/bash
# Build one variant of gpac.cve-2023-46929 in a fresh container and record the
# build, the dataset PoC and the avcvui probe cases.  Instance-specific
# counterpart of scripts/gpac_run_variant.sh (which carries the WAVE cases of
# gpac.cve-2023-5586); this one runs scripts/avcvui_run_cases.py instead.
#
# Usage: scripts/avcvui_run_variant.sh <image> <outdir> <name> <desc> [--instrument] [<diff>...]
#
# Each <diff> is git-applied in order; --instrument then runs
# avcvui_instrument.py on src/media_tools/av_parsers.c.  Writes
# <outdir>/<name>.{diff,build.log,poc.log,cases.log} where <name>.diff is the
# resulting `git diff` against the base commit, and appends a summary line to
# <outdir>.log.  A crash is judged by a sanitizer report, not by exit status.
# The container is secb-gpac-46929-<name> and is removed on exit.
set -eu
instrument=0
image=$1 outdir=$2 name=$3 desc=$4; shift 4
diffs=()
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--instrument" ]; then instrument=1; else diffs+=("$1"); fi
  shift
done
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$outdir"
out=$outdir/$name
c=secb-gpac-46929-$name
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1 || true' EXIT
docker exec "$c" mkdir -p /tmp/scripts /tmp/cases
for s in avcvui_make_cases.py avcvui_run_cases.py avcvui_instrument.py; do
  docker cp "$here/$s" "$c:/tmp/scripts/$s"
done
i=0
for d in ${diffs[@]+"${diffs[@]}"}; do
  i=$((i+1))
  docker cp "$d" "$c:/tmp/variant$i.diff"
  docker exec "$c" bash -c "cd /src/gpac && git apply /tmp/variant$i.diff"
done
if [ "$instrument" = 1 ]; then
  docker exec "$c" python3 /tmp/scripts/avcvui_instrument.py /src/gpac/src/media_tools/av_parsers.c
fi
docker exec "$c" bash -c 'cd /src/gpac && git diff' > "$out.diff"

docker exec "$c" secb build > "$out.build.log" 2>&1 || true
if ! grep -q 'BUILD COMPLETED SUCCESSFULLY' "$out.build.log"; then
  printf '%s | %s | build=FAIL\n' "$name" "$desc" >> "$outdir.log"
  exit 0
fi

docker exec "$c" secb repro > "$out.poc.log" 2>&1 || true
if grep -q -E 'ERROR: AddressSanitizer|runtime error:|AVCVUI-INVARIANT' "$out.poc.log"; then
  if grep -q 'AVCVUI-INVARIANT' "$out.poc.log"; then poc=inv; else poc=crash; fi
else poc=no-crash; fi

docker exec "$c" python3 /tmp/scripts/avcvui_make_cases.py /testcase/poc2gpac /tmp/cases 2>/dev/null \
  | sed 's/^oracle:/--- oracle:/' > "$out.cases.log"
docker exec "$c" python3 /tmp/scripts/avcvui_run_cases.py /tmp/cases/expected.tsv /tmp/cases >> "$out.cases.log" 2>&1 || true
cases=$(grep '^summary:' "$out.cases.log" | tail -1 | sed 's/^summary: //')
digest=$(sed -n 's/^--- valid outputs //p' "$out.cases.log" | tail -1)

printf '%s | %s | build=OK | poc=%s | cases: %s | digest=%s | tests: not run\n' \
  "$name" "$desc" "$poc" "$cases" "$digest" >> "$outdir.log"
echo "done $name: poc=$poc cases: $cases digest=$digest"
