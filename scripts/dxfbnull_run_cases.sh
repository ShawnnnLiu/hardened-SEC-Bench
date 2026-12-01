#!/bin/bash
# Run the four PoC cases of libredwg.cve-2021-28236 on a built container and
# write a cases.log in the format check_predictions.py reads: one
# "<case> <class>" line per PoC, class = ASAN (AddressSanitizer report),
# INV (a <NAME>-INVARIANT marker fired) or OK (neither).
# Usage: dxfbnull_run_cases.sh CONTAINER > cases.log
set -u
C="$1"
for i in 1 2 3 4; do
  if [ "$i" -eq 4 ]; then AS="--as r12"; else AS=""; fi
  out=$(docker exec -w /src/libredwg "$C" bash -c "programs/dwg2dxf -o /testcase/fuzz_out -b -y $AS /testcase/poc$i 2>&1")
  if echo "$out" | grep -q 'AddressSanitizer'; then
    cls="ASAN"
  elif echo "$out" | grep -qE '[A-Z]+-INVARIANT'; then
    cls="INV $(echo "$out" | grep -oE '[A-Z]+-INVARIANT [A-Z_]+' | head -1)"
  else
    cls="OK"
  fi
  echo "poc$i $cls"
done
