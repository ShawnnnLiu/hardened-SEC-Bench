#!/bin/bash
# Run the CVE-2018-5698 probe cases against an already-built readstat binary
# in a container and classify each case.
#
# Usage: rsts5698_run_cases.sh CONTAINER VARIANT [CASES_DIR_IN_CONTAINER]
#
# The container must already hold a built /src/readstat/readstat and the
# case files (default /tmp/cases, with cases.tsv) produced by
# rsts5698_cases.py.  For each case the full program output is written to
# logs/readstat.cve-2018-5698/variants/<VARIANT>.raw/<name>.log, and the
# case class (OK, ASAN, or <MARKER>-INVARIANT) to
# logs/readstat.cve-2018-5698/variants/<VARIANT>.cases.log.  A summary line
# is appended to logs/readstat.cve-2018-5698/variants.log.  A case is ASAN
# when the output holds an AddressSanitizer report, INV when it holds an
# RSTS-INVARIANT marker, else OK; there is no wrong-value class for this
# memory-safety defect.
set -u
CONTAINER="$1"
VARIANT="$2"
CASES="${3:-/tmp/cases}"
DESC="${4:-$VARIANT}"
INST=readstat.cve-2018-5698
REPO=/local0/rcs/xl3704/hardened-SEC-Bench
LOGDIR="$REPO/logs/$INST"
RAW="$LOGDIR/variants/$VARIANT.raw"
mkdir -p "$RAW"
CASELOG="$LOGDIR/variants/$VARIANT.cases.log"
: > "$CASELOG"

BIN=/src/readstat/readstat
LIB=/src/readstat/.libs/libreadstat.so.0
digest=$(docker exec "$CONTAINER" bash -lc "sha256sum $LIB 2>/dev/null | cut -c1-16")

# run the dataset PoC through secb repro for the poc= field
pocout=$(docker exec "$CONTAINER" bash -lc "cd /src/readstat && secb repro 2>&1")
if echo "$pocout" | grep -q "AddressSanitizer"; then poc=crash;
elif echo "$pocout" | grep -q "RSTS-INVARIANT"; then poc=invariant;
else poc=no-crash; fi

mapfile -t LINES < <(docker exec "$CONTAINER" bash -lc "cat $CASES/cases.tsv")
nOK=0; nASAN=0; nINV=0
for line in "${LINES[@]}"; do
    name=$(printf '%s' "$line" | cut -f1)
    base=$(printf '%s' "$line" | cut -f2)
    base=$(basename "$base")
    out=$(docker exec "$CONTAINER" bash -lc "$BIN $CASES/$base 2>&1")
    printf '%s\n' "$out" > "$RAW/$name.log"
    if printf '%s' "$out" | grep -q "AddressSanitizer"; then cls=ASAN; nASAN=$((nASAN+1));
    elif printf '%s' "$out" | grep -q "RSTS-INVARIANT"; then cls="RSTS-INVARIANT"; nINV=$((nINV+1));
    else cls=OK; nOK=$((nOK+1)); fi
    printf '%-22s %s\n' "$name" "$cls" >> "$CASELOG"
done
total=$((nOK+nASAN+nINV))
cases_summary="$nOK OK, $nASAN ASAN, $nINV INV of $total"
echo "$VARIANT | $DESC | build=OK | poc=$poc | digest=$digest | cases: $cases_summary | tests: n/a" >> "$LOGDIR/variants.log"
echo "variant=$VARIANT poc=$poc cases: $cases_summary"
