#!/bin/bash
# dilv19432_run_cases.sh : run every case of the manifest and classify.
# Usage: dilv19432_run_cases.sh MANIFEST.tsv RAWDIR
# Prints "<name> <RESULT>" per case (RESULT: OK, ASAN or an INVARIANT line).
# Full output of each case is kept in RAWDIR/<name>.log.
# A case is ASAN if its output holds a sanitizer/SEGV report, INV if it
# holds a *-INVARIANT marker, else OK (ran to completion or exited with a
# clean error message and no sanitizer report).
set -u
man="$1" ; raw="$2"
mkdir -p "$raw"
export ASAN_OPTIONS="abort_on_error=1:handle_segv=1:detect_leaks=0"
while IFS=$'\t' read -r name prog arg ; do
  [ -z "$name" ] && continue
  out=$("$prog" "$arg" 2>&1)
  if printf '%s' "$out" | grep -qoE '[A-Z]+-INVARIANT'; then
    mark=$(printf '%s' "$out" | grep -oE '[A-Z]+-INVARIANT[^\n]*' | head -1)
    echo "$name $mark"
  elif printf '%s' "$out" | grep -qE 'AddressSanitizer|LeakSanitizer|SUMMARY: |runtime error:|DEADLYSIGNAL'; then
    echo "$name ASAN"
  else
    echo "$name OK"
  fi
  printf '%s\n' "$out" > "$raw/$name.log"
done < "$man"
