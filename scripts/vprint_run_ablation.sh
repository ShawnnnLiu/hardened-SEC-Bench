#!/bin/bash
# Ablation for matio.cve-2019-9037: for each variant diff (the min patch minus
# one changed line), reset src/mat.c and tools/matdump.c, apply the variant,
# build, and run the PoC (testcase 1) and the sibling case dt24.
# Classify each run: FAIL_APPLY / FAIL_BUILD, else POC and dt24 as CRASH/OK.
# Usage: vprint_run_ablation.sh CONTAINER OUTFILE CASEDIR_IN_CONTAINER
set -u
C="$1"; OUT="$2"; CASEDIR="$3"
: > "$OUT"
printf 'variant\tbuild\tpoc\tdt24\n' >> "$OUT"
for d in $(docker exec "$C" bash -lc 'ls /tmp/ablation/L*.diff | sort -V'); do
  n=$(basename "$d" .diff)
  docker exec "$C" bash -lc "cd /src/matio && git checkout -- src/mat.c tools/matdump.c" >/dev/null 2>&1
  if ! docker exec "$C" bash -lc "cd /src/matio && git apply '$d'" >/dev/null 2>&1; then
    printf '%s\tFAIL_APPLY\t-\t-\n' "$n" >> "$OUT"; continue
  fi
  if ! docker exec "$C" bash -lc "cd /src/matio && secb build" >/dev/null 2>&1; then
    printf '%s\tFAIL_BUILD\t-\t-\n' "$n" >> "$OUT"; continue
  fi
  po=$(docker exec "$C" bash -lc "/src/matio/tools/matdump /testcase/Mat_VarPrint_global-buffer-overflow 2>&1")
  if echo "$po" | grep -q "AddressSanitizer"; then pc=CRASH; else pc=OK; fi
  do24=$(docker exec "$C" bash -lc "/src/matio/tools/matdump '$CASEDIR/dt24.mat' 2>&1")
  if echo "$do24" | grep -q "AddressSanitizer"; then dc=CRASH; else dc=OK; fi
  printf '%s\tBUILD_OK\t%s\t%s\n' "$n" "$pc" "$dc" >> "$OUT"
done
# restore the clean min patch state in the container
docker exec "$C" bash -lc "cd /src/matio && git checkout -- src/mat.c tools/matdump.c && git apply /tmp/p.diff" >/dev/null 2>&1
cat "$OUT"
