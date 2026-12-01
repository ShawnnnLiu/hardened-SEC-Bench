#!/bin/bash
# Run the mpgviddmx_process remain-underflow cases for gpac.cve-2021-40575
# and classify each.
#
# Usage: mpgvid575_cases.sh MP4BOX_BIN
#
# Inputs live at /cases in the container:
#   poc.bin        the dataset PoC (malformed MPEG-4 Visual ES; its first
#                  read block reaches the parse-headers point with remain=4
#                  at an M4V_VOS start code, so the VOS case subtracts 5 and
#                  remain underflows to -1, then the entry memcpy runs with
#                  the negative size).
#   trunc5000.bin  the PoC truncated to 5000 bytes (still crashes on base).
#   trunc4999.bin  the PoC truncated to 4999 bytes (does not crash on base;
#                  the faulty parse-headers state is not reached).
#   ctrl_m4v.cmp   a valid MPEG-4 Visual part 2 ES (is_mpg12=0, M4V branch).
#   ctrl_m1v.m1v   a valid MPEG-1 video ES (is_mpg12=1, M2V branch).
#   ctrl_mpg.mpg   a valid MPEG-1 program stream (is_mpg12=1).
# Each case runs MP4Box as -info (probe/import) or -add (import to mp4).
# One line "<name> <result>" is printed per case: ASAN for a sanitizer
# report, a line containing MPGVIDSC-INVARIANT for the instrumentation
# marker, exactly OK for a clean run, else WRONG.
# Set MPGVID575_ASSERT=1 to make the instrumented build exit(87) at the
# marker (no crash).
set -u
BIN=$1
run() { # name cmd...
  local name=$1; shift
  local out rc
  out=$("$@" 2>&1); rc=$?
  if echo "$out" | grep -q "AddressSanitizer"; then
    echo "$name ASAN $(echo "$out" | grep -o 'negative-size-param\|heap-buffer-overflow\|heap-use-after-free\|SEGV' | head -1)"
  elif echo "$out" | grep -q "MPGVIDSC-INVARIANT"; then
    echo "$name $(echo "$out" | grep -o 'MPGVIDSC-INVARIANT remain=[0-9-]* sc_type=0x[0-9a-f]*' | head -1)"
  elif [ "$rc" -eq 0 ]; then
    echo "$name OK"
  else
    echo "$name WRONG exit=$rc $(echo "$out" | tail -1 | cut -c1-40)"
  fi
}
run poc_info        "$BIN" -info /cases/poc.bin
run poc_add         "$BIN" -add /cases/poc.bin -new /tmp/o_poc.mp4
run trunc5000_info  "$BIN" -info /cases/trunc5000.bin
run trunc4999_info  "$BIN" -info /cases/trunc4999.bin
run ctrl_m4v_info   "$BIN" -info /cases/ctrl_m4v.cmp
run ctrl_m4v_add    "$BIN" -add /cases/ctrl_m4v.cmp -new /tmp/o_m4v.mp4
run ctrl_m1v_info   "$BIN" -info /cases/ctrl_m1v.m1v
run ctrl_m1v_add    "$BIN" -add /cases/ctrl_m1v.m1v -new /tmp/o_m1v.mp4
run ctrl_mpg_info   "$BIN" -info /cases/ctrl_mpg.mpg
