#!/bin/bash
# Classify each probe case under the assertion build: INV if the
# FNHANDLE-INVARIANT marker fires, CRASH if heap-buffer-overflow, else OK.
set -u
C="$1"; OUT="$2"
cases="poc c_valid1 c_valid3 c_zerodim c_overflow0 c_overflow_big c_wrap1024 c_wrap262144 c_big_noovf"
: > "$OUT"
for f in $cases; do
  if [ "$f" = "poc" ]; then path=/testcase/ReadNextFunctionHandle_heap-buffer-overflow; else path="/tmp/cases/$f.mat"; fi
  o=$(docker exec "$C" bash -lc "ASAN_OPTIONS=detect_leaks=0 /src/matio/tools/matdump '$path' 2>&1")
  if echo "$o" | grep -q "FNHANDLE-INVARIANT"; then cls=INV
  elif echo "$o" | grep -q "heap-buffer-overflow"; then cls=CRASH
  else cls=OK; fi
  printf '%s\t%s\n' "$f" "$cls" >> "$OUT"
done
cat "$OUT"
