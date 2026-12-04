#!/bin/bash
# Run the gpac.cve-2023-4682 AVI probe cases in a container and classify each.
# Usage: avipos_cases_run.sh <container> <variant> <case_dir_in_container> <host_logdir>
# Each case is run as the PoC command: MP4Box -dash 1000 -out /dev/null <file>.
# Classification (memory-safety oracle): a line containing AVI*POS-INVARIANT
# (the instrumented invariant marker) -> that marker; else an AddressSanitizer
# report -> "ASAN <type>"; else "OK" (ran with no sanitizer report and no
# marker, the invariant held).  Full per-case output is kept under
# <host_logdir>/variants/<variant>.raw/<case>.log.
set -u
C=$1; V=$2; CD=$3; LOG=$4
CASES="poc v_fixlen v_altframe a_bigonly ctrl_v ctrl_a"
mkdir -p "$LOG/variants/$V.raw"
: > "$LOG/variants/$V.cases.log"
for f in $CASES; do
  out=$(docker exec "$C" bash -lc "ulimit -c 0; cd /src/gpac && ASAN_OPTIONS=disable_coredumps=1 timeout 150 ./bin/gcc/MP4Box -dash 1000 -out /dev/null $CD/$f 2>&1; echo RUNEXIT=\$?")
  printf '%s\n' "$out" > "$LOG/variants/$V.raw/$f.log"
  rc=$(grep -o 'RUNEXIT=[0-9]*' <<<"$out" | tail -1 | cut -d= -f2)
  if mark=$(grep -o 'AVI[A-Z]*POS-INVARIANT' <<<"$out" | head -1); [ -n "$mark" ]; then
    res="$mark"
  elif grep -q 'AddressSanitizer' <<<"$out"; then
    t=$(grep -o 'AddressSanitizer: [a-z-]*' <<<"$out" | head -1 | sed 's/AddressSanitizer: //')
    res="ASAN ${t:-unknown}"
  elif [ "${rc:-0}" = "124" ]; then
    res="WRONG timeout"
  else
    res="OK"
  fi
  echo "$f $res" >> "$LOG/variants/$V.cases.log"
done
echo "--- $V"; cat "$LOG/variants/$V.cases.log"
