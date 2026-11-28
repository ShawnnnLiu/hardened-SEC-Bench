#!/bin/bash
# Run the gpac.cve-2023-48013 invariant case set in one built container and
# classify each case. Instance-specific; the cases probe the fetch sites of
# isor_reader_get_sample (edit lists, seeks, normal reads) rather than the PoC
# alone.
#
# Usage: scripts/isordf_cases_run.sh <container> <mode>
#   mode plain : ASAN if a sanitizer report appears, else OK
#   mode assert: INV if an ISORDF-INVARIANT marker fires, else OK
#   mode trace : per-case summary of sites reached and faulty flags
#
# The container must have /cases/{poc.mp4,e_three.mp4,e_rate.mp4,e_empty2.mp4,
# e_farmedia.mp4,v_noedit.mp4} and a built /src/gpac/bin/gcc. Emits one
# "<case>\t<result>" line per case (plain/assert), or "<case>: <sites>" (trace).
set -u
C=$1; MODE=$2
MB=/src/gpac/bin/gcc/MP4Box; GP=/src/gpac/bin/gcc/gpac
# case name -> consumer command (run inside the container)
cases=(
 "poc_dash|$MB -dash 10000 -out /tmp/o.mpd /cases/poc.mp4"
 "poc_reframe|$GP -i /cases/poc.mp4 -o /tmp/o.mp4"
 "vedit3_dash|$MB -dash 1000 -out /tmp/o.mpd /cases/e_three.mp4"
 "vedit3_seek|$GP -i /cases/e_three.mp4:start=1.5 -o /tmp/o.mp4"
 "vrate_dash|$MB -dash 1000 -out /tmp/o.mpd /cases/e_rate.mp4"
 "vnormal_remux|$GP -i /cases/v_noedit.mp4 -o /tmp/o.mp4"
 "vempty2_dash|$MB -dash 1000 -out /tmp/o.mpd /cases/e_empty2.mp4"
 "vfar_dash|$MB -dash 1000 -out /tmp/o.mpd /cases/e_farmedia.mp4"
)
for entry in "${cases[@]}"; do
  name=${entry%%|*}; cmd=${entry#*|}
  out=$(timeout 90 docker exec "$C" bash -c "$cmd 2>&1" | sed 's/\x1b\[[0-9;]*m//g')
  if [ "$MODE" = trace ]; then
    sites=$(printf '%s\n' "$out" | grep '^ISORDF-SITE' | awk '{print $2"/"$NF}' | sort | uniq -c | awk '{print $2"x"$1}' | paste -sd' ' -)
    printf '%s: %s\n' "$name" "${sites:-none}"
  elif [ "$MODE" = assert ]; then
    if printf '%s\n' "$out" | grep -q 'ISORDF-INVARIANT'; then
      printf '%s\tINV %s\n' "$name" "$(printf '%s\n' "$out" | grep -m1 ISORDF-INVARIANT)"
    else printf '%s\tOK\n' "$name"; fi
  else
    if printf '%s\n' "$out" | grep -qE 'AddressSanitizer: (attempting double-free|heap-|.*use-after-free)|runtime error:'; then
      printf '%s\tASAN %s\n' "$name" "$(printf '%s\n' "$out" | grep -m1 'SUMMARY: AddressSanitizer')"
    else printf '%s\tOK\n' "$name"; fi
  fi
done
