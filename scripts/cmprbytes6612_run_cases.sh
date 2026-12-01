#!/bin/bash
# Run the libredwg.cve-2020-6612 probe cases on one built container and
# classify each as ASAN (a sanitizer heap-buffer-overflow report), INV (a
# CMPR-INVARIANT marker) or OK (anything else: clean run, graceful error),
# writing <outdir>/variants/<variant>.cases.log (one "<case> <class>" line)
# and the full per-case output under <outdir>/variants/<variant>.raw/.
#
# Usage: cmprbytes6612_run_cases.sh <container> <variant> <casedir-in-container> <outdir>
set -u
C=$1 V=$2 CASEDIR=$3 OUT=$4
BIN=/src/libredwg/examples/dwg2svg2
mkdir -p "$OUT/variants/$V.raw"
: > "$OUT/variants/$V.cases.log"
names=$(docker exec "$C" bash -c "ls $CASEDIR")
for name in $names; do
  docker exec -e ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 "$C" \
    bash -c "$BIN '$CASEDIR/$name' 2>&1 1>/dev/null" > "$OUT/variants/$V.raw/$name.log" 2>&1 || true
  if grep -q 'ERROR: AddressSanitizer' "$OUT/variants/$V.raw/$name.log" && \
     grep -q 'heap-buffer-overflow' "$OUT/variants/$V.raw/$name.log"; then
    cls="ASAN $(grep -oE ' in [a-z_]+' "$OUT/variants/$V.raw/$name.log" | head -1 | sed 's/^ in //')"
  elif grep -qE '\b[A-Z]+-INVARIANT\b' "$OUT/variants/$V.raw/$name.log"; then
    cls="CMPR-INVARIANT"
  else
    cls="OK"
  fi
  printf '%s %s\n' "$name" "$cls" >> "$OUT/variants/$V.cases.log"
done
echo "summary: $(awk '{print $2}' "$OUT/variants/$V.cases.log" | sort | uniq -c | tr '\n' ' ')"
