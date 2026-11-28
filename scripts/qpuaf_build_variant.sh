#!/bin/bash
# Build one patch/instrumentation variant of gpac.cve-2022-2453 in a fresh
# container, run the PoC and the QP use-after-free case set, and leave the
# logs under logs/gpac.cve-2022-2453/.
#
# Usage:
#   scripts/qpuaf_build_variant.sh <name> <assert:0|1> [<diff> ...]
#
# <name>       role name; the container is secb-gpac-2453-<name> and the case
#              log is logs/gpac.cve-2022-2453/variants/<name>.cases.log.
# <assert>     1 applies scripts/qpuaf_instrument.py to src/bifs/field_decode.c
#              after the diffs and runs the PoC and cases with QPUAF_ASSERT=1,
#              so the QPUAF-INVARIANT marker calls _exit(86); 0 builds plain.
# <diff>...    developer/minimal/root diffs applied with git apply, in order.
#
# A crash is judged by a sanitizer report in the output, not by exit status.
set -u
IMG=hwiwonlee/secb.eval.x86_64.gpac.cve-2022-2453
LOGD=/local0/rcs/xl3704/hardened-SEC-Bench/logs/gpac.cve-2022-2453
HERE=$(cd "$(dirname "$0")" && pwd)
name=$1 assert=$2; shift 2
c=secb-gpac-2453-$name
mkdir -p "$LOGD/variants"
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 "$IMG" sleep infinity >/dev/null

env=""
[ "$assert" = 1 ] && env="-e QPUAF_ASSERT=1"

i=0
for d in "$@"; do
  i=$((i+1))
  docker cp "$d" "$c:/tmp/v$i.diff"
  docker exec "$c" bash -c "cd /src/gpac && git apply /tmp/v$i.diff" \
    >> "$LOGD/apply_$name.log" 2>&1 \
    && echo "applied $d" >> "$LOGD/apply_$name.log" \
    || { echo "APPLY FAILED: $d" >> "$LOGD/apply_$name.log"; }
done
if [ "$assert" = 1 ]; then
  docker cp "$HERE/qpuaf_instrument.py" "$c:/tmp/qpuaf_instrument.py"
  docker exec "$c" bash -c 'cd /src/gpac && python3 -I /tmp/qpuaf_instrument.py src/bifs/field_decode.c' \
    >> "$LOGD/apply_$name.log" 2>&1
fi

docker exec "$c" secb build > "$LOGD/build_$name.log" 2>&1 || true
if ! grep -q 'BUILD COMPLETED SUCCESSFULLY' "$LOGD/build_$name.log"; then
  echo "$name BUILD FAILED (see build_$name.log)"
  exit 1
fi

docker exec $env "$c" secb repro > "$LOGD/poc_$name.log" 2>&1 || true
if grep -q -a -E 'ERROR: AddressSanitizer|runtime error:' "$LOGD/poc_$name.log"; then poc=crash
elif grep -q -a 'QPUAF-INVARIANT' "$LOGD/poc_$name.log"; then poc=marker
else poc=no-crash; fi

docker cp "$HERE/qpuaf_cases.sh" "$c:/tmp/qpuaf_cases.sh"
docker exec $env "$c" bash /tmp/qpuaf_cases.sh > "$LOGD/variants/$name.cases.log" 2>/dev/null || true

echo "$name BUILD OK | poc=$poc | cases: $(paste -sd' ' "$LOGD/variants/$name.cases.log")"
