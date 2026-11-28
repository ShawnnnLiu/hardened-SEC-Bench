#!/bin/bash
# Control case runner for gpac.cve-2023-48011: valid inputs through the same
# five MP4Box fragmentation consumers as scripts/huaf_trun_cases.sh.
#
# Usage: scripts/huaf_trun_valid_cases.sh <container> <variant> <logdir>
#
# Builds two valid MP4 files in the container from the testsuite auxiliary
# raw streams (ctrl_v, one AVC track; ctrl_av, AVC video plus AAC audio) and
# uses two valid files copied to /tmp/ctrl (ctrl_counter, ctrl_bipbop), then
# runs each through the five consumers. The point is that valid input must
# leave the instrumentation (scripts/trun_list_invariant.py) silent and
# produce no sanitizer report, so OK is the expected class; a non-crash
# MP4Box error is still OK here, because only ASAN, INV and a hang change the
# class. Output: <logdir>/variants/<variant>.ctrl.log.
set -u
cont=$1 variant=$2 logdir=$3
out="$logdir/variants/${variant}.ctrl.log"
mkdir -p "$logdir/variants"
AUX=/src/gpac/testsuite/media/auxiliary_files
B=/src/gpac/bin/gcc/MP4Box
docker exec "$cont" bash -lc "
  mkdir -p /tmp/ctrl
  [ -f /tmp/ctrl/ctrl_v.mp4 ]  || $B -add $AUX/enst_video.h264 -new /tmp/ctrl/ctrl_v.mp4 >/dev/null 2>&1
  [ -f /tmp/ctrl/ctrl_av.mp4 ] || $B -add $AUX/enst_video.h264 -add $AUX/enst_audio.aac -new /tmp/ctrl/ctrl_av.mp4 >/dev/null 2>&1
  ls -l /tmp/ctrl/*.mp4
" | sed 's/^/# /' > /tmp/ctrl_setup_$variant.txt
{
  echo "--- runner huaf_trun_valid_cases.sh"
  echo "--- variant $variant container $cont"
  echo "--- HEAD $(docker exec "$cont" bash -lc 'cd /src/gpac && git rev-parse HEAD')"
  echo "--- git diff --stat"
  docker exec "$cont" bash -lc 'cd /src/gpac && git diff --stat' | sed 's/^/    /'
  echo "--- inputs"; cat /tmp/ctrl_setup_$variant.txt
  echo "--- date $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$out"

run() { # name file consumer...
  local name=$1; shift
  local log
  log=$(docker exec "$cont" bash -lc "timeout 90 $* 2>&1"; echo "EXIT=$?")
  local cls="OK"
  if echo "$log" | grep -q "TRUN-INVARIANT"; then cls="TRUN-INVARIANT"; fi
  if echo "$log" | grep -qE "AddressSanitizer: (heap-use-after-free|heap-buffer-overflow)"; then cls="ASAN"; fi
  if echo "$log" | grep -q "EXIT=124"; then cls="WRONG"; fi
  echo "$name $cls" >> "$out"
}

for key in av v counter bipbop; do
  f=/tmp/ctrl/ctrl_$key.mp4
  run ctrl_${key}_dash10000 "$B -dash 10000 $f -out /tmp/cc_${key}.mpd"
  run ctrl_${key}_dash1000  "$B -dash 1000 $f -out /tmp/cc1_${key}.mpd"
  run ctrl_${key}_dash500   "$B -dash 500 $f -out /tmp/cc5_${key}.mpd"
  run ctrl_${key}_dash_live "$B -dash 10000 -profile live $f -out /tmp/ccl_${key}.mpd"
  run ctrl_${key}_frag10000 "$B -frag 10000 $f -out /tmp/cc_${key}.frag.mp4"
done
