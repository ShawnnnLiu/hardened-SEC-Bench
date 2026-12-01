#!/bin/bash
# Run the ReadNextStructField probe cases (plus the dataset PoC) in a container,
# classify each under AddressSanitizer, and write a cases.log plus per-case raw
# logs.  Usage:
#   structfield_run_cases.sh CONTAINER CASEDIR_IN_CONTAINER POC_PATH CASES_LOG RAW_DIR
# Classification of each case's matdump output:
#   INV  : the STRUCTFIELD-INVARIANT assertion marker fired (assertion builds)
#   ASAN : AddressSanitizer stack-buffer-overflow in ReadNextStructField
#   OK   : neither (a Mat_Critical "is not a valid rank" reject is OK: no crash)
# Leaks excluded (detect_leaks=0): matio leaks the partial struct on the reject
# and early-return paths on every build; only the stack over-read / marker is
# the oracle.
set -u
CON=$1; CD=$2; POC=$3; CASES_LOG=$4; RAW=$5
mkdir -p "$RAW"
cases="poc w_dataerr w_rank15 w_rank16 w_rank64 w_rank256 c_small_rank2 c_small_rank14"
: > "$CASES_LOG"
for c in $cases; do
  if [ "$c" = poc ]; then f="$POC"; else f="$CD/$c"; fi
  out=$(docker exec "$CON" bash -lc "cd /src/matio && ASAN_OPTIONS=abort_on_error=0:exitcode=0:detect_leaks=0 timeout 20 tools/matdump '$f' 2>&1")
  echo "$out" > "$RAW/$c.log"
  if echo "$out" | grep -q "STRUCTFIELD-INVARIANT"; then cls=STRUCTFIELD-INVARIANT
  elif echo "$out" | grep -q "stack-buffer-overflow"; then cls=ASAN
  else cls=OK; fi
  printf "%-16s %s\n" "$c" "$cls" >> "$CASES_LOG"
done
cat "$CASES_LOG"
