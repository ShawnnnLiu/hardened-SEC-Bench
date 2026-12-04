#!/bin/bash
# Build the instrumented (assertion) variants for gpac.cve-2023-4682 and run the
# probe cases on each.  base -> variant assert_before, patched -> assert_after.
# The same instrumentation (scripts/avipos_instrument.py) is inserted on both;
# only the underlying developer fix differs.  Runs the two roles sequentially
# so at most one extra container exists at a time.
set -u
ROOT=/local0/rcs/xl3704/hardened-SEC-Bench
LOG=$ROOT/logs/gpac.cve-2023-4682
SD=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2023-4682
IMG=hwiwonlee/secb.eval.x86_64.gpac.cve-2023-4682:latest
cd "$ROOT"

do_role() {
  local role=$1 variant=$2 C=secb-gpac-4682-assert-$1
  docker rm -f "$C" >/dev/null 2>&1
  docker run -d --name "$C" "$IMG" sleep infinity >/dev/null
  if [ "$role" = patched ]; then
    docker cp patches/gpac.cve-2023-4682.diff "$C":/tmp/dev.diff
    docker exec "$C" bash -lc 'cd /src/gpac && git apply /tmp/dev.diff && echo PATCH_OK'
  fi
  docker cp scripts/avipos_instrument.py "$C":/tmp/avipos_instrument.py
  docker exec "$C" bash -lc 'python3 -I /tmp/avipos_instrument.py /src/gpac/src/media_tools/avilib.c'
  docker exec "$C" bash -lc 'cd /src/gpac && secb build' > "$LOG/build_${variant}.log" 2>&1
  echo "build_${variant} rc=$? tail:"; tail -2 "$LOG/build_${variant}.log"
  # confirm the markers are compiled into the binary
  docker exec "$C" bash -lc 'strings /src/gpac/bin/gcc/MP4Box | grep -c "AVI.POS-INVARIANT"' \
    | sed "s/^/markers_in_binary=/"
  docker exec "$C" bash -lc 'mkdir -p /tmp/avipos/gen'
  docker cp "$SD/cases/gen/." "$C":/tmp/avipos/gen/
  bash scripts/avipos_cases_run.sh "$C" "$variant" /tmp/avipos/gen "$LOG"
  docker rm -f "$C" >/dev/null 2>&1
}

do_role base assert_before
do_role patched assert_after
echo "ASSERT DONE $(date -u +%FT%TZ)"
