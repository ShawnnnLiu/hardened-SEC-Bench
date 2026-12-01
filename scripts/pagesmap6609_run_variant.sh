#!/bin/bash
# Build one variant of libredwg.cve-2020-6609 from the pre-built base image
# and record the CVE PoC, the case set (with per-case raw output), the corpus,
# and optionally the test suite.  Unlike scripts/libredwg_run_variant.sh this
# runner keeps variants/<name>.raw/ with the full output of every non-OK case
# (point 3 of the batch brief).  Uses `make -j` (the base image is already
# configured) so a variant recompiles only what its diff changes.
#
# Usage: pagesmap6609_run_variant.sh [--no-tests] <built-image> <outdir> <name>
#          <desc> [<diff>...]
set -eu
tests=1
[ "${1:-}" = "--no-tests" ] && { tests=0; shift; }
image=$1 outdir=$2 name=$3 desc=$4; shift 4
here=$(cd "$(dirname "$0")" && pwd)
S=/local0/rcs/xl3704/secb_examiner_work/scratch/libredwg.cve-2020-6609
c=secb-libredwg-6609-$name
mkdir -p "$outdir" "$outdir/$name.raw"
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1 || true' EXIT
docker exec "$c" mkdir -p /tmp/scripts/inputs /tmp/raw
docker cp "$here/pagesmap6609_cases.py" "$c:/tmp/scripts/pagesmap6609_cases.py"
docker cp "$here/libredwg_run_tests.sh" "$c:/tmp/scripts/libredwg_run_tests.sh"
docker cp "$S/inputs/." "$c:/tmp/scripts/inputs"

: > "$outdir/$name.diff"
i=0
for d in "$@"; do
  i=$((i+1))
  docker cp "$d" "$c:/tmp/variant$i.diff"
  docker exec "$c" bash -c "cd /src/libredwg && git apply /tmp/variant$i.diff"
done
[ $i -gt 0 ] && docker exec "$c" bash -c 'cd /src/libredwg && git diff' > "$outdir/$name.diff"

{ echo "--- container $c image $image"
  echo "--- HEAD $(docker exec "$c" git -C /src/libredwg rev-parse HEAD)"
  echo "--- started $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  docker exec "$c" bash -c 'cd /src/libredwg && make -j$(nproc) 2>&1 | tail -5'
  echo "BUILD DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)"; } > "$outdir/$name.build.log" 2>&1

docker exec -e PAGESMAP_RAW=/tmp/raw "$c" bash -c "python3 -B /tmp/scripts/pagesmap6609_cases.py run --inputs /tmp/scripts/inputs" > "$outdir/$name.cases.log" 2>&1 || true
docker cp "$c:/tmp/raw/." "$outdir/$name.raw" 2>/dev/null || true
docker exec "$c" bash -c "python3 -B /tmp/scripts/pagesmap6609_cases.py corpus" > "$outdir/$name.digest.log" 2>&1 || true
if [ $tests = 1 ]; then
  docker exec "$c" bash /tmp/scripts/libredwg_run_tests.sh /src/libredwg > "$outdir/$name.tests.log" 2>&1 || true
fi

cs=$(grep '^summary:' "$outdir/$name.cases.log" | tail -1)
ts=$(grep -m1 '^SUMMARY tests=' "$outdir/$name.tests.log" 2>/dev/null | sed 's/^SUMMARY //' || echo "not run")
printf '%s | %s | %s | tests: %s\n' "$name" "$desc" "$cs" "$ts" >> "$outdir.log"
