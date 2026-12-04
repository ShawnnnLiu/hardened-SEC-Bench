#!/bin/bash
# Run the gpac.cve-2023-2840 OD-fragment case matrix inside a built container.
# Usage: odnull_cases_run.sh <container> <variant> <outdir>
# <outdir> on the host receives <variant>.cases.log and a <variant>.raw/ dir
# with each case's full output. Inputs are copied into the container at
# /tmp/odnull/{poc7,poc_vide,valid_scene.mp4}. A case is ASAN on a sanitizer
# report, INV on the ODNULL-INVARIANT marker, WRONG on timeout, else OK.
set -u
c=$1 variant=$2 outdir=$3
raw="$outdir/$variant.raw"; mkdir -p "$raw"
log="$outdir/$variant.cases.log"; : > "$log"
# case list: name input consumer
cases="
poc__dash poc7 dash
poc__info poc7 info
poc__diso poc7 diso
poc__inspect poc7 inspect
vide__dash poc_vide dash
valid__dash valid_scene.mp4 dash
"
run_one() {
  local name=$1 in=$2 cons=$3
  local bin out rc
  case "$cons" in
    dash)    cmd="/src/gpac/bin/gcc/MP4Box -dash 1000 /tmp/odnull/$in -out /tmp/odnull/out_$name.mpd";;
    info)    cmd="/src/gpac/bin/gcc/MP4Box -info /tmp/odnull/$in";;
    diso)    cmd="/src/gpac/bin/gcc/MP4Box -diso /tmp/odnull/$in";;
    inspect) cmd="/src/gpac/bin/gcc/gpac -i /tmp/odnull/$in inspect";;
  esac
  docker exec "$c" bash -lc "cd /tmp/odnull && timeout 90 $cmd" > "$raw/$name.log" 2>&1
  rc=$?
  local cls="OK"
  if grep -qE 'AddressSanitizer|DEADLYSIGNAL' "$raw/$name.log"; then cls="ASAN"; fi
  if grep -q 'ODNULL-INVARIANT' "$raw/$name.log"; then cls="INV"; fi
  if [ "$cls" = "OK" ] && [ $rc -eq 124 ]; then cls="WRONG"; fi
  local detail=""
  if [ "$cls" = "ASAN" ]; then detail=$(grep -aE 'SUMMARY: AddressSanitizer|ERROR: AddressSanitizer' "$raw/$name.log" | head -1 | sed 's/\x1b\[[0-9;]*m//g'); fi
  if [ "$cls" = "INV" ]; then detail=$(grep -a 'ODNULL-INVARIANT' "$raw/$name.log" | head -1 | sed 's/\x1b\[[0-9;]*m//g'); fi
  if [ -n "$detail" ]; then echo "$name $cls $detail" >> "$log"; else echo "$name $cls" >> "$log"; fi
}
echo "$cases" | while read -r name in cons; do
  [ -z "$name" ] && continue
  run_one "$name" "$in" "$cons"
done
echo "--- $variant"; cat "$log"
