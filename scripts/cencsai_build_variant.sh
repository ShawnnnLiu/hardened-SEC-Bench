#!/bin/bash
# Build one patch/instrument variant of gpac.cve-2024-50665 in a fresh
# container. Usage: cencsai_build_variant.sh NAME [diff ...] [INSTRUMENT]
set -u
cd /local0/rcs/xl3704/hardened-SEC-Bench
IMG=hwiwonlee/secb.eval.x86_64.gpac.cve-2024-50665
LOG=logs/gpac.cve-2024-50665
name=$1; shift
c="secb-gpac-2024-50665-${name}"
instr=0; diffs=()
for a in "$@"; do
  if [ "$a" = INSTRUMENT ]; then instr=1; else diffs+=("$a"); fi
done
docker run -d --name "$c" --platform linux/amd64 "$IMG" sleep infinity >/dev/null
i=0
for d in "${diffs[@]:-}"; do
  [ -z "$d" ] && continue
  i=$((i+1))
  docker cp "$d" "$c:/tmp/v$i.diff"
  docker exec "$c" bash -c "cd /src/gpac && git apply /tmp/v$i.diff" || echo "$name apply v$i FAIL"
done
if [ "$instr" = 1 ]; then
  docker cp scripts/cencsai_instrument.py "$c:/tmp/instr.py"
  docker exec "$c" python3 -I /tmp/instr.py /src/gpac/src/isomedia/drm_sample.c
fi
docker exec "$c" bash -c 'cd /src/gpac && git diff --stat'
if docker exec "$c" secb build > "$LOG/build_${name}.log" 2>&1; then
  echo "$name BUILD done"
else
  echo "$name BUILD FAIL"
fi
tail -1 "$LOG/build_${name}.log"
