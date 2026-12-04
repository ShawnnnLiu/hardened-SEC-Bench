#!/bin/bash
# Run the faad2 CVE-2021-32278 case corpus on one build variant in a container.
#
# Usage: ltplag_run_variant.sh CONTAINER VARIANT LOGDIR CASEDIR_IN_CONTAINER
#
# CONTAINER is an already-built container whose /src/faad2 holds the variant's
# source (base, developer, gold, or an instrumented tree). VARIANT names the
# output files. The faad frontend is run on every case listed in
# CASEDIR_IN_CONTAINER/CASES with the same flags as `secb repro`
# (faad -w -b 5 <case>) and ASAN_OPTIONS=halt_on_error=0 so the
# print-instrumented oracle prints every LTP lag before any report.
#
# For each case the full output is saved to LOGDIR/variants/VARIANT.raw/<case>.log
# and one line `<case> <class>` is appended to LOGDIR/variants/VARIANT.cases.log,
# where class is ASAN (a sanitizer report), INV (an LTPLAG-INVARIANT marker) or
# OK (neither). A summary line is appended to LOGDIR/variants.log.
set -u
C="$1"; V="$2"; LOGDIR="$3"; CASEDIR="$4"
RAW="$LOGDIR/variants/$V.raw"
mkdir -p "$RAW"
CASES_LOG="$LOGDIR/variants/$V.cases.log"
: > "$CASES_LOG"
mapfile -t CASES < <(docker exec "$C" bash -lc "cat $CASEDIR/CASES")
n_ok=0; n_asan=0; n_inv=0
for case in "${CASES[@]}"; do
    out=$(docker exec "$C" bash -lc \
        "ASAN_OPTIONS=halt_on_error=0:abort_on_error=0:exitcode=0 \
         /src/faad2/frontend/faad -w -b 5 $CASEDIR/$case 2>&1" )
    printf '%s\n' "$out" > "$RAW/$case.log"
    if printf '%s' "$out" | grep -q "LTPLAG-INVARIANT"; then
        cls=LTPLAG-INVARIANT; n_inv=$((n_inv+1))
    elif printf '%s' "$out" | grep -q "AddressSanitizer"; then
        cls=ASAN; n_asan=$((n_asan+1))
    else
        cls=OK; n_ok=$((n_ok+1))
    fi
    printf '%s %s\n' "$case" "$cls" >> "$CASES_LOG"
done
total=$(( n_ok + n_asan + n_inv ))
summary="cases: $n_ok OK, $n_asan ASAN, $n_inv inv of $total"
echo "summary: $summary" >> "$CASES_LOG"
echo "$V | build=OK | $summary" >> "$LOGDIR/variants.log"
echo "$V: $summary"
