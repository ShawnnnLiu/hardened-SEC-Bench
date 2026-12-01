#!/bin/bash
# gpac.cve-2022-1795 case harness: dump each GlobalQuantizer probe scene with
# MP4Box -bt (the consumer the dataset PoC uses) in a given build container and
# classify the result for scripts/check_predictions.py and
# scripts/render_cases_table.py.
#
# Usage: scripts/globalqp_cases.sh <container> <variant> <outlog> [assert]
#   <container>  a running secb-gpac-1795-* container after "secb build"
#   <variant>    column name written into <outlog> lines (e.g. before, dev)
#   <outlog>     written as "<case> <CLASS...>" lines, one per case
#   assert       4th arg "assert": set GLOBALQP_ASSERT=1 so the invariant
#                marker stops the process with exit 86 on its first fire
#
# Cases (scene inputs staged in the container before the run):
#   poc    /testcase/POC1              error branch, USE'd non-QP node (the PoC)
#   fresh  /tmp/gqp_fresh.mp4          valid branch, one fresh QuantizationParameter
#   two    /tmp/gqp_two.mp4            valid branch, two fresh QuantizationParameters
#   use    /tmp/gqp_use.mp4           valid branch, a DEF'd QP USE'd by a later GLOBALQP
#   plain  /tmp/gqp_plain.mp4         no GLOBALQP command (negative control)
#
# CLASS: INV (GLOBALQP-INVARIANT marker fired), ASAN-UAF (heap-use-after-free or
# buffer-overflow), ASAN-LEAK (LeakSanitizer leak), ASAN (other sanitizer
# report), OK (clean). All ASAN* start with "ASAN" so check_predictions.py and
# render_cases_table.py classify them as ASAN.
set -u
c=$1; variant=$2; out=$3; mode=${4:-noassert}
env=""
[ "$mode" = assert ] && env="GLOBALQP_ASSERT=1"
declare -A INPUT=(
  [poc]=/testcase/POC1
  [fresh]=/tmp/gqp_fresh.mp4
  [two]=/tmp/gqp_two.mp4
  [use]=/tmp/gqp_use.mp4
  [plain]=/tmp/gqp_plain.mp4
)
: > "$out"
for name in poc fresh two use plain; do
  in=${INPUT[$name]}
  log=$(docker exec ${env:+-e $env} "$c" bash -lc "/src/gpac/bin/gcc/MP4Box -bt '$in' -out /tmp/gqp_dump.bt 2>&1; echo RC=\$?")
  if   echo "$log" | grep -q "GLOBALQP-INVARIANT"; then cls="GLOBALQP-INVARIANT (marker, exit 86)"
  elif echo "$log" | grep -qE "heap-use-after-free|buffer-overflow"; then cls="ASAN-UAF"
  elif echo "$log" | grep -q "detected memory leaks"; then
        nb=$(echo "$log" | sed -n 's/.*: \([0-9]*\) byte(s) leaked.*/\1/p' | head -1)
        cls="ASAN-LEAK ${nb:-?}bytes"
  elif echo "$log" | grep -q "ERROR: AddressSanitizer"; then cls="ASAN"
  else cls="OK"
  fi
  echo "$name $cls" >> "$out"
done
