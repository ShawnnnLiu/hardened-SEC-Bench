#!/bin/bash
# Run the faad2.cve-2018-20195 probe cases in one container (one build variant).
# Usage: icpred_run_cases.sh CONTAINER VARIANT CASEDIR LOGDIR
# Copies every *.aac in CASEDIR into the container, runs the faad frontend on
# each with -o /dev/null, saves the full combined output under
# LOGDIR/variants/<VARIANT>.raw/<case>.log, and writes one "<case> <RESULT>"
# line per case to LOGDIR/variants/<VARIANT>.cases.log. RESULT is ASAN if the
# output holds an AddressSanitizer report, INV if it holds the ICPRED-INVARIANT
# marker, else OK. No reference decoder exists, so OK means "no sanitizer
# report" (decoded or stopped with a clean decoder error).
set -u
C="$1"; V="$2"; CASEDIR="$3"; LOGDIR="$4"
RAW="$LOGDIR/variants/$V.raw"
mkdir -p "$RAW" "$LOGDIR/variants"
SUM="$LOGDIR/variants/$V.cases.log"
: > "$SUM"
docker exec "$C" bash -lc 'rm -rf /tmp/icpred && mkdir -p /tmp/icpred'
for f in "$CASEDIR"/*.aac; do
  name=$(basename "$f" .aac)
  docker cp "$f" "$C":/tmp/icpred/"$name".aac >/dev/null 2>&1
  docker exec "$C" bash -lc "cd /src/faad2; ./frontend/faad /tmp/icpred/$name.aac -o /dev/null" > "$RAW/$name.log" 2>&1
  if grep -q "AddressSanitizer" "$RAW/$name.log"; then
    res="ASAN"
  elif grep -q "ICPRED-INVARIANT" "$RAW/$name.log"; then
    res="ICPRED-INVARIANT"
  else
    res="OK"
  fi
  echo "$name $res" >> "$SUM"
done
echo "variant $V done:"; cat "$SUM"
