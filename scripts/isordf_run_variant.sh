#!/bin/bash
# Build one patch variant of gpac.cve-2023-48013 in a fresh container and
# record the build and the PoC. Instance-specific runner (double free in
# isor_reader_get_sample, MP4 -dash PoC); the WAVE-oriented
# scripts/gpac_run_variant.sh does not apply to this instance.
#
# Usage: scripts/isordf_run_variant.sh <image> <outdir> <name> [<diff>...]
#
# With no diff the base tree is built. With "GOLD" as the single diff the
# container's /testcase/model_patch.diff (the SEC-bench gold patch) is
# applied. Otherwise each <diff> is applied in order with git apply.
# Writes <outdir>/<name>.{diff,build.log,poc.log} and appends a one-line
# summary to <outdir>.log. A crash is judged by a sanitizer report in the
# PoC output, not by exit status. The container is secb-gpac-48013-<name>
# and is removed on exit.
set -eu
image=$1 outdir=$2 name=$3; shift 3
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$outdir"
out=$outdir/$name
c=secb-gpac-48013-$name
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1 || true' EXIT

if [ "${1:-}" = "GOLD" ]; then
  docker exec "$c" bash -c 'cd /src/gpac && git apply /testcase/model_patch.diff'
  shift
elif [ "$#" -ge 1 ]; then
  i=0
  for diff in "$@"; do
    i=$((i+1))
    docker cp "$diff" "$c:/tmp/variant$i.diff"
    docker exec "$c" bash -c "cd /src/gpac && git apply /tmp/variant$i.diff"
  done
fi
docker exec "$c" bash -c 'cd /src/gpac && git diff' > "$out.diff"

docker exec "$c" secb build > "$out.build.log" 2>&1 || true
if ! grep -q 'BUILD COMPLETED SUCCESSFULLY' "$out.build.log"; then
  printf '%s | build=FAIL\n' "$name" >> "$outdir.log"
  exit 0
fi
docker exec "$c" secb repro > "$out.poc.log" 2>&1 || true
if grep -q -E 'ERROR: AddressSanitizer|runtime error:' "$out.poc.log"; then poc=crash; else poc=no-crash; fi
printf '%s | build=OK | poc=%s\n' "$name" "$poc" >> "$outdir.log"
