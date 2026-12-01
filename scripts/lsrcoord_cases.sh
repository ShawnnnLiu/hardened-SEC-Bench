#!/bin/bash
# Run the gpac.cve-2022-2454 LASeR coordinate cases in a given container and
# classify each by sanitizer/marker output.
#
# Usage: scripts/lsrcoord_cases.sh <container> <outlog> [assert]
#
# <container> is a running SEC-bench gpac.cve-2022-2454 container after
# "secb build", with the crafted scenes in /tmp/cases (scene_cb{0,1,2,12,31}.mp4,
# scene_mx_cb0.mp4, scene_mx_cb12.mp4) and the dataset PoC at
# /testcase/poc_intof1_s.dat. With a third argument "assert", LSRCOORD_ASSERT=1
# is set so the instrumented builds exit at the LSRCOORD-INVARIANT marker.
# Each case line is "<name> <class>", class in OK/ASAN/INV, where ASAN is any
# UBSan/sanitizer runtime error and INV is the LSRCOORD-INVARIANT marker.
set -u
c=$1; out=$2; assertenv=${3:-}
MP4BOX=/src/gpac/bin/gcc/MP4Box
env_pfx=""
[ "$assertenv" = "assert" ] && env_pfx="-e LSRCOORD_ASSERT=1"

run() { # name command...
  local name=$1; shift
  local o
  o=$(docker exec $env_pfx "$c" bash -lc "$* 2>&1")
  local cls=OK
  # INV is checked first: under LSRCOORD_ASSERT the marker exits before the
  # shift, so a sanitizer line cannot also appear for the same case.
  if printf '%s' "$o" | grep -qF "LSRCOORD-INVARIANT"; then
    cls=LSRCOORD-INVARIANT
  elif printf '%s' "$o" | grep -qE "runtime error|SUMMARY: .*Sanitizer|AddressSanitizer"; then
    cls=ASAN
  fi
  echo "$name $cls"
}

{
  run poc_bt  "$MP4BOX -bt  /testcase/poc_intof1_s.dat -out /dev/null"
  run poc_xmt "$MP4BOX -xmt /testcase/poc_intof1_s.dat -out /dev/null"
  run poc_x3d "$MP4BOX -x3d /testcase/poc_intof1_s.dat -out /dev/null"
  run poc_lsr "$MP4BOX -lsr /testcase/poc_intof1_s.dat -out /dev/null"
  run cb0_bt  "$MP4BOX -bt /tmp/cases/scene_cb0.mp4  -out /dev/null"
  run cb1_bt  "$MP4BOX -bt /tmp/cases/scene_cb1.mp4  -out /dev/null"
  run cb2_bt  "$MP4BOX -bt /tmp/cases/scene_cb2.mp4  -out /dev/null"
  run cb12_bt "$MP4BOX -bt /tmp/cases/scene_cb12.mp4 -out /dev/null"
  run cb31_bt "$MP4BOX -bt /tmp/cases/scene_cb31.mp4 -out /dev/null"
  run mx_cb0_bt  "$MP4BOX -bt /tmp/cases/scene_mx_cb0.mp4  -out /dev/null"
  run mx_cb12_bt "$MP4BOX -bt /tmp/cases/scene_mx_cb12.mp4 -out /dev/null"
} > "$out"
