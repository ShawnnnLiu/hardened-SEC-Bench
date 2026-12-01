#!/bin/bash
# For each ablation variant diff, reset src, apply it, build, run the PoC.
# Classify: FAIL_APPLY / FAIL_BUILD / POC_CRASH / POC_OK.
set -u
C="$1"; OUT="$2"
: > "$OUT"
for d in $(docker exec "$C" bash -lc 'ls /tmp/ablation/L*.diff | sort -V'); do
  n=$(basename "$d" .diff)
  docker exec "$C" bash -lc "cd /src/matio && git checkout -- src/mat5.c" >/dev/null 2>&1
  if ! docker exec "$C" bash -lc "cd /src/matio && git apply '$d'" >/dev/null 2>&1; then
    echo -e "$n\tFAIL_APPLY" >> "$OUT"; continue
  fi
  if ! docker exec "$C" bash -lc "cd /src/matio && secb build" >/dev/null 2>&1; then
    echo -e "$n\tFAIL_BUILD" >> "$OUT"; continue
  fi
  o=$(docker exec "$C" bash -lc "ASAN_OPTIONS=detect_leaks=0 /src/matio/tools/matdump /testcase/ReadNextFunctionHandle_heap-buffer-overflow 2>&1")
  if echo "$o" | grep -q heap-buffer-overflow; then echo -e "$n\tPOC_CRASH" >> "$OUT"; else echo -e "$n\tPOC_OK" >> "$OUT"; fi
done
# restore clean dev patch state in container afterwards
docker exec "$C" bash -lc "cd /src/matio && git checkout -- src/mat5.c && git apply /tmp/min.diff" >/dev/null 2>&1
cat "$OUT"
