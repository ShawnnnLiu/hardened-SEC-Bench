#!/bin/bash
# Run the matio.cve-2019-9036 probe cases through matdump in one container and
# classify each by whether a heap-buffer-overflow (the CVE fault) is reported.
# Usage: fnhandle_run_cases.sh CONTAINER CASEDIR_IN_CONTAINER OUTFILE
# Oracle: CRASH if the output contains "heap-buffer-overflow", else OK.
# Also records whether ReadNextFunctionHandle's Mat_Critical message printed.
set -u
C="$1"; CASEDIR="$2"; OUT="$3"
cases="poc c_valid1 c_valid3 c_zerodim c_overflow0 c_overflow_big c_wrap1024 c_wrap262144 c_big_noovf"
: > "$OUT"
for f in $cases; do
  if [ "$f" = "poc" ]; then path=/testcase/ReadNextFunctionHandle_heap-buffer-overflow; else path="$CASEDIR/$f.mat"; fi
  o=$(docker exec "$C" bash -lc "ASAN_OPTIONS=detect_leaks=0 /src/matio/tools/matdump '$path' 2>&1")
  if echo "$o" | grep -q "heap-buffer-overflow"; then cls=CRASH; else cls=OK; fi
  inv=no; echo "$o" | grep -q "Invalid number of functions" && inv=yes
  printf '%s\t%s\tinvalid_msg=%s\n' "$f" "$cls" "$inv" >> "$OUT"
done
cat "$OUT"
