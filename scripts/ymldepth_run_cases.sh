#!/bin/bash
# Run the ymldepth cases for yaml-cpp.cve-2018-20574 in a container and classify.
#
# Usage: ymldepth_run_cases.sh CONTAINER VARIANT CASEDIR_IN_CONTAINER OUTDIR
#
# CONTAINER is a running container with /src/yaml-cpp/build/util/parse built.
# VARIANT names the build (before, dev, gold, no_decrement, no_guard, min,
# assert_before, assert_after). CASEDIR_IN_CONTAINER holds <case>.yml and
# cases.tsv (copied in by the caller). OUTDIR is a host directory; the script
# writes OUTDIR/<variant>.cases.log (one "<case> <RESULT>" line per case) and
# OUTDIR/<variant>.raw/<case>.log (the full parser output per case).
#
# Classification of each case from the parser output and exit status:
#   ASAN   - the output holds an AddressSanitizer or stack-overflow report
#   <marker>-INVARIANT ... - the output holds the DEPTH-INVARIANT marker
#   WRONG  - the output holds "bad file" (a depth/count guard threw a
#            ParserException) and no sanitizer report; the token is WRONG so
#            render_cases_table.py and check_predictions.py classify it, and
#            it denotes a parser rejection (not a wrong value)
#   OK     - exit 0 and no "error at line" and no report
#   PARSEERR:<msg> / EXIT<n> - anything else (flagged for a look)
set -u
C="$1"; V="$2"; CD="$3"; OUT="$4"
mkdir -p "$OUT/${V}.raw"
LOG="$OUT/${V}.cases.log"
: > "$LOG"
# run poc_full from the shipped crash file as its own case
docker exec "$C" bash -c "cp /testcase/crash9.txt $CD/poc_full.yml" 2>/dev/null
for f in $(docker exec "$C" bash -c "ls $CD/*.yml" | sort); do
  name=$(basename "$f" .yml)
  docker exec "$C" bash -c "/src/yaml-cpp/build/util/parse < $f" > "$OUT/${V}.raw/${name}.log" 2>&1
  ec=$?
  o="$OUT/${V}.raw/${name}.log"
  if grep -qiE 'AddressSanitizer|stack-overflow|runtime error' "$o"; then
    res="ASAN"
  elif grep -q 'DEPTH-INVARIANT' "$o"; then
    res=$(grep -o 'DEPTH-INVARIANT[^"]*' "$o" | head -1)
  elif grep -qi 'bad file' "$o"; then
    res="WRONG"
  elif grep -qi 'error at line' "$o"; then
    res="PARSEERR:$(grep -o 'error at line.*' "$o" | head -1 | cut -c1-40)"
  elif [ "$ec" -eq 0 ]; then
    res="OK"
  else
    res="EXIT${ec}"
  fi
  echo "${name} ${res}" >> "$LOG"
done
echo "summary: $(grep -c ' OK$' "$LOG") OK, $(grep -c ' WRONG$' "$LOG") WRONG, $(grep -c ' ASAN$' "$LOG") ASAN, $(grep -c 'DEPTH-INVARIANT' "$LOG") INV, $(grep -cE ' (PARSEERR|EXIT)' "$LOG") other" >> "$LOG"
tail -1 "$LOG"
