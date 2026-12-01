#!/bin/bash
# Run the matio.cve-2019-9037 Mat_VarPrint probe cases through matdump in one
# container and classify each by whether the stack-buffer-overflow READ (the
# CVE fault) is reported, or the inserted invariant marker fired.
# Usage: vprint_run_cases.sh CONTAINER CASEDIR_IN_CONTAINER OUTFILE RAWDIR
#   poc  -> the dataset testcase /testcase/Mat_VarPrint_global-buffer-overflow
#   dtN  -> CASEDIR/dtN.mat
# Oracle: INV if the output holds VARPRINT-INVARIANT (the assertion marker),
#         else ASAN if AddressSanitizer reports a fault, else OK.
set -u
C="$1"; CASEDIR="$2"; OUT="$3"; RAW="$4"
cases="poc dt1 dt18 dt22 dt23 dt24 dt25 dt100 dt255"
docker exec "$C" bash -lc "mkdir -p '$RAW'"
: > "$OUT"
for f in $cases; do
  if [ "$f" = "poc" ]; then path=/testcase/Mat_VarPrint_global-buffer-overflow; else path="$CASEDIR/$f.mat"; fi
  docker exec "$C" bash -lc "/src/matio/tools/matdump '$path' > '$RAW/$f.log' 2>&1; true"
  o=$(docker exec "$C" bash -lc "cat '$RAW/$f.log'")
  if echo "$o" | grep -q "VARPRINT-INVARIANT"; then
    cls="INV VARPRINT-INVARIANT"
  elif echo "$o" | grep -q "AddressSanitizer"; then
    kind=$(echo "$o" | grep -o 'AddressSanitizer: [a-z-]*' | head -1 | sed 's/AddressSanitizer: //')
    cls="ASAN $kind"
  else
    cls="OK"
  fi
  printf '%s\t%s\n' "$f" "$cls" >> "$OUT"
done
cat "$OUT"
