#!/bin/bash
# Run the yara.cve-2017-5924 for-loop case set inside a built container.
# Usage: destroyuaf_run_cases.sh SUFFIX
# Copies scratch/<inst>/cases/*.yar into the container secb-yara-5924-<SUFFIX>,
# runs /src/yara/yara <case>.yar /dev/null on each, and classifies:
#   ASAN   a sanitizer report (the reported use-after-free)
#   <NAME>-INVARIANT  a marker printed by an instrumented build
#   OK     no sanitizer report; a valid_* rule compiled, or an err_*/poc rule
#          produced a graceful syntax error (nonzero exit, no signal)
#   WRONG  a valid_* rule failed to compile, or an err_*/poc rule was killed
#          by a signal (rc >= 128) without a sanitizer report
# Writes one "<case> <class> <detail>" line to logs/<inst>/variants/<SUFFIX>.cases.log
# and the full per-case output to logs/<inst>/variants/<SUFFIX>.raw/<case>.log.
set -u
INST=yara.cve-2017-5924
ROOT=/local0/rcs/xl3704/hardened-SEC-Bench
SC=/local0/rcs/xl3704/secb_examiner_work/scratch/$INST
LOG=$ROOT/logs/$INST
SUFFIX="$1"
CONT=secb-yara-5924-${2:-$SUFFIX}
YARA=/src/yara/yara
RAW="$LOG/variants/$SUFFIX.raw"
mkdir -p "$RAW" "$LOG/variants"
docker exec "$CONT" bash -lc 'rm -rf /tmp/cases && mkdir -p /tmp/cases'
for f in "$SC"/cases/*.yar; do docker cp "$f" "$CONT":/tmp/cases/ >/dev/null; done
: > "$LOG/variants/$SUFFIX.cases.log"
for f in "$SC"/cases/*.yar; do
  name=$(basename "$f" .yar)
  out=$(docker exec "$CONT" bash -lc "$YARA /tmp/cases/$name.yar /dev/null 2>&1"; echo "RC=$?")
  rc=$(printf '%s' "$out" | sed -n 's/.*RC=\([0-9]*\)$/\1/p' | tail -1)
  body=$(printf '%s' "$out" | sed 's/RC=[0-9]*$//')
  printf '%s\n' "$body" > "$RAW/$name.log"
  if printf '%s' "$body" | grep -qE "AddressSanitizer|LeakSanitizer|runtime error:"; then
    kind=$(printf '%s' "$body" | grep -oE "heap-use-after-free|heap-buffer-overflow|stack-buffer-overflow|global-buffer-overflow|LeakSanitizer|SEGV" | head -1)
    echo "$name ASAN $kind" | tee -a "$LOG/variants/$SUFFIX.cases.log"
  elif printf '%s' "$body" | grep -qE "[A-Z]+-INVARIANT"; then
    mark=$(printf '%s' "$body" | grep -oE "[A-Z]+-INVARIANT[^ ]*" | head -1)
    echo "$name $mark rc=$rc" | tee -a "$LOG/variants/$SUFFIX.cases.log"
  elif [[ "$name" == valid_* ]]; then
    if printf '%s' "$body" | grep -qE "error:"; then
      echo "$name WRONG compile-error" | tee -a "$LOG/variants/$SUFFIX.cases.log"
    else
      echo "$name OK" | tee -a "$LOG/variants/$SUFFIX.cases.log"
    fi
  else
    if [[ "${rc:-0}" -ge 128 ]]; then
      echo "$name WRONG signal-rc=$rc" | tee -a "$LOG/variants/$SUFFIX.cases.log"
    else
      echo "$name OK" | tee -a "$LOG/variants/$SUFFIX.cases.log"
    fi
  fi
done
