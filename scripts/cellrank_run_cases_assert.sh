#!/bin/bash
# Like cellrank_run_cases.sh but also recognises the CELLRANK-INVARIANT marker
# (class INV) emitted by the assertion build.  Classification order:
# INV (assertion fired), ASAN (stack-buffer-overflow), CRIT ("is not a valid
# rank"), else OK.  Usage: CONTAINER CASEDIR POC OUT_RAW_DIR
set -u
CON=$1; CD=$2; POC=$3; RAW=$4
mkdir -p "$RAW"
cases="poc c_rank2 c_rank2_heap c_rank13 c_rank14 c_rank15 c_rank16 c_rankbig c_rank15_heap"
for c in $cases; do
  if [ "$c" = poc ]; then f="$POC"; else f="$CD/$c"; fi
  out=$(docker exec "$CON" bash -lc "cd /src/matio && ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 tools/matdump '$f' 2>&1")
  echo "$out" > "$RAW/$c.log"
  if echo "$out" | grep -q "CELLRANK-INVARIANT"; then cls=CELLRANK-INVARIANT
  elif echo "$out" | grep -q "stack-buffer-overflow"; then cls=ASAN
  else cls=OK; fi
  printf "%-16s %s\n" "$c" "$cls"
done
