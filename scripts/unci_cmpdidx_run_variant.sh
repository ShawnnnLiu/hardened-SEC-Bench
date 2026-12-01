#!/bin/bash
# Run every libheif.cve-2023-49464 probe case through heif-convert in a
# container and classify each as OK, ASAN <kind>, or LUMA-INVARIANT.
# Usage: unci_cmpdidx_run_variant.sh CONTAINER CASEDIR_IN_CONTAINER VARIANT OUTDIR
# OUTDIR gets <VARIANT>.cases.log and <VARIANT>.raw/<case>.log (full output).
set -u
cont="$1"; casedir="$2"; variant="$3"; outdir="$4"
mkdir -p "$outdir/$variant.raw"
log="$outdir/$variant.cases.log"
: > "$log"
cases=$(docker exec "$cont" bash -lc "ls $casedir | grep -v MANIFEST" | sort)
for c in $cases; do
  out=$(docker exec "$cont" bash -lc "cd /src/libheif/build/examples && ./heif-convert $casedir/$c /tmp/out.png 2>&1")
  echo "$out" > "$outdir/$variant.raw/$c.log"
  if echo "$out" | grep -q "LUMA-INVARIANT"; then
    cls="LUMA-INVARIANT"
  elif echo "$out" | grep -q "AddressSanitizer: heap-buffer-overflow"; then
    cls="ASAN heap-buffer-overflow"
  elif echo "$out" | grep -q "AddressSanitizer: container-overflow"; then
    cls="ASAN container-overflow"
  elif echo "$out" | grep -qE "AddressSanitizer: (SEGV|stack-buffer|global-buffer|heap-use-after-free)"; then
    cls="ASAN other"
  else
    cls="OK"
  fi
  printf '%s %s\n' "${c%.heif}" "$cls" >> "$log"
done
cat "$log"
