#!/bin/bash
# Run the faad2.cve-2018-20358 case corpus in one already-built container and
# classify each case OK / ASAN / LTPRED-INVARIANT.
# Usage: ltpred20358_run_variant.sh CONTAINER VARIANT CASEDIR LOGDIR
# Writes LOGDIR/variants/<variant>.cases.log  (one line "<case> <CLASS>"),
#        LOGDIR/variants/<variant>.msgs.log   (case, class, frontend message),
#        LOGDIR/variants/<variant>.raw/<case>.log (full output per case).
set -u
C="$1"; V="$2"; CASEDIR="$3"; LOGDIR="$4"
FAAD=/src/faad2/frontend/faad
mkdir -p "$LOGDIR/variants/$V.raw"
CL="$LOGDIR/variants/$V.cases.log"; ML="$LOGDIR/variants/$V.msgs.log"
: > "$CL"; : > "$ML"
docker exec "$C" bash -lc 'mkdir -p /tmp/ltpred_cases'
docker cp "$CASEDIR/." "$C:/tmp/ltpred_cases/" >/dev/null 2>&1
for f in $(ls "$CASEDIR" | sed 's/\.aac$//' | sort); do
    out=$(docker exec "$C" bash -lc "ASAN_OPTIONS=abort_on_error=0:exitcode=0 $FAAD /tmp/ltpred_cases/$f.aac -o /dev/null 2>&1")
    echo "$out" > "$LOGDIR/variants/$V.raw/$f.log"
    if echo "$out" | grep -q "LTPRED-INVARIANT"; then cls="LTPRED-INVARIANT"
    elif echo "$out" | grep -q "AddressSanitizer"; then cls="ASAN"
    else cls="OK"; fi
    msg=$(echo "$out" | grep -oE "Error: .*" | head -1 | tr -d '\r')
    echo "$f $cls" >> "$CL"
    echo "$f $cls | ${msg:-(no frontend error line)}" >> "$ML"
done
echo "=== $V ==="; cat "$ML"
