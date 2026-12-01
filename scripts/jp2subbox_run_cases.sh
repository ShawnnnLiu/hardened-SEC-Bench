#!/bin/bash
# Run the exiv2 -pX print-structure action over the generated jp2 cases in a
# container and classify each case for exiv2.cve-2020-18899.
#
# Usage: jp2subbox_run_cases.sh CONTAINER BIN CASES_DIR_IN_CONTAINER RAWDIR_HOST LABEL MANIFEST
#   CONTAINER  docker container name
#   BIN        path to the exiv2 binary inside the container
#   CASES_DIR  directory inside the container holding case_*.jp2
#   RAWDIR     host directory to receive per-case raw output (created)
#   LABEL      printed in the summary line
#   MANIFEST   host tsv: name<TAB>group<TAB>length
#
# A case is ASAN if the output contains "AddressSanitizer:", INV if it
# contains "SUBBOXLEN-INVARIANT", TIMEOUT if the run times out, else OK
# (clean run or a handled Exiv2 exception: no sanitizer report).
set -u
CONTAINER="$1"; BIN="$2"; CASES="$3"; RAW="$4"; LABEL="$5"; MANIFEST="$6"
mkdir -p "$RAW"
# cases.log sits next to the raw dir: variants/<LABEL>.raw -> variants/<LABEL>.cases.log
CASESLOG="$(dirname "$RAW")/${LABEL}.cases.log"
: > "$CASESLOG"
printf '# cases for %s (%s)\n' "$CONTAINER" "$LABEL" > "$RAW/summary.txt"
n_ok=0; n_asan=0; n_inv=0; n_to=0; total=0
while IFS=$'\t' read -r name group length; do
    [ -z "$name" ] && continue
    case "$name" in \#*) continue;; esac
    total=$((total+1))
    f="$CASES/case_${name}.jp2"
    out="$RAW/${name}.log"
    timeout 30 docker exec "$CONTAINER" bash -lc "ASAN_OPTIONS=allocator_may_return_null=0 '$BIN' -pX '$f'" > "$out" 2>&1
    rc=$?
    if [ $rc -eq 124 ]; then
        cls=TIMEOUT; res="WRONG TIMEOUT"; n_to=$((n_to+1))
    elif grep -q "SUBBOXLEN-INVARIANT" "$out"; then
        cls=INV; res="SUBBOXLEN-INVARIANT"; n_inv=$((n_inv+1))
    elif grep -q "AddressSanitizer:" "$out"; then
        cls=ASAN; res="ASAN"; n_asan=$((n_asan+1))
    else
        cls=OK; res="OK"; n_ok=$((n_ok+1))
    fi
    printf '%s\t%s\t%s\t%s\n' "$name" "$group" "$length" "$cls" | tee -a "$RAW/summary.txt"
    printf '%s %s\n' "$name" "$res" >> "$CASESLOG"
done < "$MANIFEST"
printf '%s: %d OK, %d ASAN, %d INV, %d TIMEOUT of %d\n' \
    "$LABEL" "$n_ok" "$n_asan" "$n_inv" "$n_to" "$total" | tee -a "$RAW/summary.txt"
