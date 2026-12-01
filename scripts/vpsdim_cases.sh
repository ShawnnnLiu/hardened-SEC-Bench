#!/bin/bash
# Run the gpac.cve-2023-48014 case set in one container and classify each run.
#
# Usage: scripts/vpsdim_cases.sh CONTAINER LABEL SET OUTDIR
#   CONTAINER  a running SEC-bench gpac container after "secb build"
#   LABEL      build label printed in each CASE line (before, dev, assert_before, assert_dev)
#   SET        poc | valid
#   OUTDIR     directory on the host for the per-run logs and the summary
#
# poc set: the dataset PoC /testcase/sbo_7735 through six MP4Box consumers
#   that each route the raw HEVC elementary stream into hevc_parse_vps_extension.
# valid set: three valid HEVC files copied to /tmp in the container
#   (shvc.265 and hockeymatch.265 are multi-layer SHVC that reach the VPS
#   extension parser with splitting_flag 0; counter.hevc is single layer).
#
# Classification of each run, by the run log:
#   ASAN                an AddressSanitizer report is present
#   VPS-DIM-INVARIANT   the instrumented marker is present
#   OK                  neither
# A line "<name> <class>" is printed per run, in the form the repository
# scripts check_predictions.py and render_cases_table.py read.
set -u
C=$1 LABEL=$2 SET=$3 OUT=$4
mkdir -p "$OUT"
POC=/testcase/sbo_7735

run() { # name cmd...
  local name=$1; shift
  local log="$OUT/${LABEL}.${SET}.${name}.log"
  docker exec "$C" bash -lc "cd /src/gpac && timeout 120 ./bin/gcc/MP4Box $* > /tmp/run.out 2>&1; cat /tmp/run.out" > "$log" 2>&1
  local cls=OK
  if grep -aq "AddressSanitizer" "$log"; then cls=ASAN; fi
  if grep -aq "VPS-DIM-INVARIANT" "$log"; then cls="VPS-DIM-INVARIANT"; fi
  echo "$name $cls"
}

if [ "$SET" = poc ]; then
  run info   "-info $POC"
  run dash10000 "-dash 10000 $POC -out /tmp/o.mpd"
  run dash500 "-dash 500 $POC -out /tmp/o.mpd"
  run dashlive "-dash 10000 -profile live $POC -out /tmp/o.mpd"
  run add    "-add $POC -new /tmp/o.mp4"
  run import "-add $POC:fmt=HEVC -new /tmp/o2.mp4"
elif [ "$SET" = valid ]; then
  for vf in shvc hockeymatch counter; do
    case $vf in
      shvc) f=/tmp/shvc.265;;
      hockeymatch) f=/tmp/hockeymatch.265;;
      counter) f=/tmp/counter.hevc;;
    esac
    run "${vf}_info" "-info $f"
    run "${vf}_dash" "-dash 10000 $f -out /tmp/o_$vf.mpd"
  done
else
  echo "unknown set $SET" >&2; exit 2
fi
