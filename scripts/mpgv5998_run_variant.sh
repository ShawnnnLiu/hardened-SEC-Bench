#!/bin/bash
# Build one source variant of gpac.cve-2023-5998 in a fresh container and run
# the PoC and the mpgv5998 case matrix on it.  Instance-local (prefix
# mpgv5998_); the WAV-specific scripts/gpac_run_variant.sh does not apply to
# this MPEG-video instance.
#
# Usage: scripts/mpgv5998_run_variant.sh <image> <outdir> <name> [<diff>...]
#
# Diffs are applied in order (e.g. the developer patch then the assertion).
# Writes <outdir>/variants/<name>.{diff,build.log,poc.log,cases.log} and the
# per-case raw output under <outdir>/variants/<name>.raw/, and appends a
# one-line summary to <outdir>/variants.log.  A crash is judged by a
# sanitizer report, not by exit status.  Container: secb-gpac-5998-<name>.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
image=$1 outdir=$2 name=$3; shift 3
mkdir -p "$outdir/variants"
c=secb-gpac-5998-$name
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 "$image" sleep infinity >/dev/null
docker exec "$c" mkdir -p /tmp
i=0
for d in "$@"; do
  i=$((i+1))
  docker cp "$d" "$c:/tmp/variant$i.diff"
  docker exec "$c" bash -c "cd /src/gpac && git apply /tmp/variant$i.diff"
done
docker exec "$c" bash -c 'cd /src/gpac && git --no-pager diff' > "$outdir/variants/$name.diff"

docker exec "$c" secb build > "$outdir/variants/$name.build.log" 2>&1 || true
if ! grep -q 'BUILD COMPLETED SUCCESSFULLY' "$outdir/variants/$name.build.log"; then
  echo "$name | build=FAIL" >> "$outdir/variants.log"
  docker rm -f "$c" >/dev/null 2>&1 || true
  exit 0
fi

docker exec "$c" secb repro > "$outdir/variants/$name.poc.log" 2>&1 || true
if grep -q -E 'ERROR: AddressSanitizer|runtime error:' "$outdir/variants/$name.poc.log"; then poc=crash
elif grep -q 'MPGVID-INVARIANT' "$outdir/variants/$name.poc.log"; then poc=marker
else poc=no-crash; fi

docker cp "$here/mpgv5998_cases.py" "$c:/tmp/mpgv5998_cases.py"
docker cp "$here/mpgv5998_run_cases.py" "$c:/tmp/mpgv5998_run_cases.py"
docker exec "$c" bash -c 'cd /tmp && rm -rf cases rawv && python3 -I mpgv5998_cases.py /tmp/cases >/dev/null && python3 -I mpgv5998_run_cases.py /tmp/cases /tmp/rawv' \
  > "$outdir/variants/$name.cases.log" 2>&1 || true
# keep the per-case raw output
docker cp "$c:/tmp/rawv" "$outdir/variants/$name.raw" >/dev/null 2>&1 || true
cases=$(tail -1 "$outdir/variants/$name.cases.log" | sed 's/^summary: //')

echo "$name | build=OK | poc=$poc | cases: $cases" >> "$outdir/variants.log"
docker rm -f "$c" >/dev/null 2>&1 || true
