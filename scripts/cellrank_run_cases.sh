#!/bin/bash
# Run the probe cases (plus the PoC) in a given container, classify each as
# ASAN (stack-buffer-overflow in ReadNextCell), OK, or CRIT (Mat_Critical reject).
# Usage: cellrank_run_cases.sh CONTAINER CASEDIR_IN_CONTAINER POC_PATH OUT_RAW_DIR
# Leaks excluded (detect_leaks=0): matio leaks the partial cell structure on
# the reject/early paths on every build; only the stack over-read is the oracle.
set -u
CON=$1; CD=$2; POC=$3; RAW=$4
mkdir -p "$RAW"
cases="poc c_rank2 c_rank2_heap c_rank13 c_rank14 c_rank15 c_rank16 c_rankbig c_rank15_heap"
for c in $cases; do
  if [ "$c" = poc ]; then f="$POC"; else f="$CD/$c"; fi
  out=$(docker exec "$CON" bash -lc "cd /src/matio && ASAN_OPTIONS=detect_leaks=0 tools/matdump '$f' 2>&1")
  echo "$out" > "$RAW/$c.log"
  if echo "$out" | grep -q "stack-buffer-overflow"; then cls=ASAN
  else cls=OK; fi
  printf "%-16s %s\n" "$c" "$cls"
done
