#!/bin/bash
# Run the mpgviddmx_process header-accumulation cases and classify each.
#
# Usage: mpgvid_uaf_cases.sh MP4BOX_BIN
#
# Inputs live at /cases in the container: poc (the dataset PoC, a malformed
# MPEG-4 Visual ES that drives the M4V VOL branch of mpgviddmx_process),
# count_video.cmp (a valid MPEG-4 Visual ES, M4V branch) and dead.m1v (a
# valid MPEG-1 video ES that drives the is_mpg12 M2V branch). Each case
# runs MP4Box as -info (probe/import) or -add (import to mp4).
# One line "<name> <result>" is printed per case: a result starting
# with ASAN for a sanitizer report, containing MPGVID-INVARIANT for the
# instrumentation marker, exactly OK for a clean run, else WRONG.
# Set MPGVID_ASSERT=1 to make the instrumented build _exit(86) at the
# marker.
set -u
BIN=$1
run() { # name cmd...
  local name=$1; shift
  local out rc
  out=$("$@" 2>&1); rc=$?
  if echo "$out" | grep -q "AddressSanitizer"; then
    echo "$name ASAN $(echo "$out" | grep -o 'heap-use-after-free\|heap-buffer-overflow\|SEGV' | head -1)"
  elif echo "$out" | grep -q "MPGVID-INVARIANT"; then
    echo "$name $(echo "$out" | grep -o 'MPGVID-INVARIANT branch[A-Za-z0-9]*' | head -1)"
  elif [ "$rc" -eq 0 ]; then
    echo "$name OK"
  else
    echo "$name WRONG exit=$rc $(echo "$out" | tail -1 | cut -c1-40)"
  fi
}
run poc_info        "$BIN" -info /cases/poc
run poc_add         "$BIN" -add /cases/poc -new /tmp/o_poc.mp4
run ctrl_m4v_info   "$BIN" -info /cases/count_video.cmp
run ctrl_m4v_add    "$BIN" -add /cases/count_video.cmp -new /tmp/o_m4v.mp4
run ctrl_m1v_info   "$BIN" -info /cases/dead.m1v
run ctrl_m1v_add    "$BIN" -add /cases/dead.m1v -new /tmp/o_m1v.mp4
