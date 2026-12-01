#!/bin/bash
# Build one variant of the gpac.cve-2023-4758 tree in a fresh container and
# run the crafted AVI cases (scripts/avihdr_cases.sh), for the case table of
# notes/gpac.cve-2023-4758.md. Optionally instrument with
# scripts/avihdr_invariant.py. A crash is judged by a sanitizer report.
#
# Usage: avihdr_build_variant.sh IMAGE OUTDIR NAME CASEDIR [--instrument] [DIFF...]
#
# DIFFs are applied in order with `git apply`. --instrument runs
# avihdr_invariant.py after the diffs. Writes OUTDIR/variants/NAME.cases.log,
# OUTDIR/variants/NAME.raw/<case>.log and a summary line to OUTDIR/variants.log.
# The container is secb-gpac-4758-<name>; it is removed on exit.
set -eu
image=$1 outdir=$2 name=$3 casedir=$4; shift 4
instrument=0
if [ "${1:-}" = "--instrument" ]; then instrument=1; shift; fi
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$outdir/variants" "$outdir/variants/$name.raw"
c=secb-gpac-4758-$name
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1 || true' EXIT

i=0
for diff in "$@"; do
  i=$((i+1))
  docker cp "$diff" "$c:/tmp/v$i.diff"
  docker exec "$c" bash -c "cd /src/gpac && git apply /tmp/v$i.diff"
done
if [ "$instrument" = 1 ]; then
  docker cp "$here/avihdr_invariant.py" "$c:/tmp/avihdr_invariant.py"
  docker exec "$c" python3 /tmp/avihdr_invariant.py /src/gpac/src/media_tools/avilib.c
fi

docker exec "$c" secb build > "$outdir/variants/$name.build.log" 2>&1 || true
if ! grep -q 'BUILD COMPLETED SUCCESSFULLY' "$outdir/variants/$name.build.log"; then
  echo "$name | build=FAIL" >> "$outdir/variants.log"
  echo "BUILD FAILED for $name"; exit 1
fi

# PoC (dataset repro), sanitizer-judged
docker exec "$c" secb repro > "$outdir/variants/$name.poc.log" 2>&1 || true
if grep -qE 'ERROR: AddressSanitizer: (heap-buffer-overflow|heap-use-after-free|stack-buffer-overflow)' "$outdir/variants/$name.poc.log"; then poc=crash; else poc=no-crash; fi

# cases
docker exec "$c" rm -rf /tmp/cases /tmp/cases2
docker cp "$casedir" "$c:/tmp/cases2" >/dev/null
docker exec "$c" bash -c "mv /tmp/cases2 /tmp/cases"
docker cp "$here/avihdr_cases.sh" "$c:/tmp/avihdr_cases.sh"
docker exec "$c" bash /tmp/avihdr_cases.sh /tmp/cases > "$outdir/variants/$name.cases.log" 2>&1
for f in "$casedir"/*.avi; do
  cn=$(basename "$f" .avi)
  docker exec -e ASAN_OPTIONS="detect_leaks=0:abort_on_error=0:exitcode=0" "$c" \
    /src/gpac/bin/gcc/MP4Box -dash 1000 -out /dev/null /tmp/cases/$cn.avi > "$outdir/variants/$name.raw/$cn.log" 2>&1 || true
done
cases=$(grep -vE '^HEAD|^---|^ |changed|^ASAN_OPT' "$outdir/variants/$name.cases.log" | awk '{print $2}' | sort | uniq -c | tr '\n' ' ')
echo "$name | build=OK | poc=$poc | cases: $cases | digest=n/a | tests: not run" >> "$outdir/variants.log"
echo "$name built: poc=$poc cases: $cases"
