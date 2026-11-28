#!/bin/bash
# Build one instrumented or patched variant of gpac.cve-2023-46930 in a fresh
# container, run the PoC and the case matrix, and record a git diff and logs.
#
# Usage: scripts/odidtk_run_variant.sh IMAGE OUTDIR NAME [--patch PATCH] [--instrument MODE]
#
# NAME names the container secb-gpac-46930-<NAME> and the output files
# OUTDIR/<NAME>.{diff,build.log,poc.log,cases.log}. --patch applies a diff
# (git apply) before instrumenting; --instrument runs
# scripts/odidtk_instrument.py MODE on src/isomedia/media_odf.c (assert or
# entrylog). A one-line summary is appended to OUTDIR.log. A crash is judged
# by a sanitizer report, not by exit status. The container is removed at the
# end.
set -u
REPO=/local0/rcs/xl3704/hardened-SEC-Bench
SCR=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2023-46930
image=$1 outdir=$2 name=$3; shift 3
patch="" mode=""
while [ $# -gt 0 ]; do
  case "$1" in
    --patch) patch=$2; shift 2;;
    --instrument) mode=$2; shift 2;;
    *) echo "unknown arg $1"; exit 2;;
  esac
done
mkdir -p "$outdir"
out=$outdir/$name
c=secb-gpac-46930-$name
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1' EXIT

if [ -n "$patch" ]; then
  docker cp "$patch" "$c:/tmp/variant.diff"
  docker exec "$c" bash -c 'cd /src/gpac && git apply /tmp/variant.diff'
fi
if [ -n "$mode" ]; then
  docker cp "$REPO/scripts/odidtk_instrument.py" "$c:/tmp/odidtk_instrument.py"
  docker exec "$c" python3 /tmp/odidtk_instrument.py "$mode" /src/gpac/src/isomedia/media_odf.c
fi
docker exec "$c" bash -c 'cd /src/gpac && git diff -- src/isomedia/media_odf.c' > "$out.diff"

docker exec "$c" secb build > "$out.build.log" 2>&1 || true
if ! grep -q 'BUILD COMPLETED SUCCESSFULLY' "$out.build.log"; then
  printf '%s | build=FAIL\n' "$name" >> "$outdir.log"
  echo "BUILD FAILED for $name"; exit 0
fi

docker exec "$c" secb repro > "$out.poc.log" 2>&1 || true
if grep -q -E 'ERROR: AddressSanitizer|runtime error:|ODIDTK-INVARIANT' "$out.poc.log"; then
  if grep -q 'ODIDTK-INVARIANT' "$out.poc.log"; then poc=inv; else poc=crash; fi
else poc=no-crash; fi

docker exec "$c" mkdir -p /tmp/odidtk/cases
docker cp "$SCR/cases/." "$c:/tmp/odidtk/cases/" >/dev/null
docker cp "$REPO/logs/gpac.cve-2023-46930/expected.tsv" "$c:/tmp/odidtk/expected.tsv" >/dev/null
docker cp "$REPO/scripts/odidtk_run_cases.py" "$c:/tmp/odidtk/run_cases.py" >/dev/null
docker cp "$SCR/poc5gpac" "$c:/tmp/odidtk/poc5gpac" >/dev/null
docker exec "$c" python3 /tmp/odidtk/run_cases.py /src/gpac/bin/gcc/MP4Box /tmp/odidtk/cases /tmp/odidtk/expected.tsv /tmp/odidtk/poc5gpac > "$out.cases.log" 2>&1 || true
cases=$(tail -1 "$out.cases.log" | sed 's/^summary: //')
printf '%s | build=OK | poc=%s | %s\n' "$name" "$poc" "$cases" >> "$outdir.log"
echo "$name done: poc=$poc cases=[$cases]"
