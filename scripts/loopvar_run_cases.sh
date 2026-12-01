#!/bin/bash
# Run the yara.cve-2016-10211 loop-variable case set inside a built container.
# Usage: loopvar_run_cases.sh CONTAINER HOST_CASEDIR CONT_CASEDIR HOST_RAWDIR
# HOST_CASEDIR is the host directory of *.yar files, used only to enumerate
# case names; CONT_CASEDIR is where the same files live inside CONTAINER;
# HOST_RAWDIR (on the host) receives the full per-case output.
# Classifies each case rule file as ASAN (a sanitizer report), <NAME>-INVARIANT
# (a marker printed by the instrumented build), OK (no sanitizer report; a
# valid_* rule compiled; an err_*/poc rule produced a graceful syntax error),
# or WRONG (a valid_* rule failed to compile, or an err_* rule crashed the
# process without a sanitizer report). Writes one "<case> <class> <detail>"
# line to stdout and the full per-case output to OUTDIR/<case>.log.
set -u
CONT="$1"; HOSTDIR="$2"; CASEDIR="$3"; RAW="$4"
YARA=/src/yara/yara
mkdir -p "$RAW"
for f in "$HOSTDIR"/*.yar; do
  name=$(basename "$f" .yar)
  out=$(docker exec "$CONT" bash -lc "$YARA '$CASEDIR/$name.yar' /dev/null 2>&1"; echo "RC=$?")
  rc=$(printf '%s' "$out" | sed -n 's/.*RC=\([0-9]*\)$/\1/p' | tail -1)
  body=$(printf '%s' "$out" | sed 's/RC=[0-9]*$//')
  printf '%s\n' "$body" > "$RAW/$name.log"
  if printf '%s' "$body" | grep -qE "AddressSanitizer|LeakSanitizer|runtime error:"; then
    kind=$(printf '%s' "$body" | grep -oE "heap-use-after-free|heap-buffer-overflow|stack-buffer-overflow|global-buffer-overflow|LeakSanitizer|SEGV|runtime error:[^ ]*" | head -1)
    echo "$name ASAN $kind"
  elif printf '%s' "$body" | grep -qE "[A-Z]+-INVARIANT"; then
    mark=$(printf '%s' "$body" | grep -oE "[A-Z]+-INVARIANT[^ ]*" | head -1)
    echo "$name $mark rc=$rc"
  elif [[ "$name" == valid_* ]]; then
    if printf '%s' "$body" | grep -qE "error:"; then
      echo "$name WRONG compile-error"
    else
      echo "$name OK"
    fi
  else
    # err_* / poc: graceful syntax error expected; a bare nonzero without a
    # sanitizer report is OK, but a signal kill (rc >= 128) is WRONG.
    if [[ "${rc:-0}" -ge 128 ]]; then
      echo "$name WRONG signal-rc=$rc"
    else
      echo "$name OK"
    fi
  fi
done
