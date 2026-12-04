#!/bin/bash
# Runs the SBR header-sweep case corpus of faad2.cve-2018-20196 with one faad
# binary and classifies every case. The corpus is a directory of AAC input files
# (scripts/sbrm_cases/, each a mutation of the dataset PoC that drives sbr->M to a
# chosen value); scripts/sbrm_cases.tsv names each case and its expected class.
#
# Usage (inside the instance container):
#   sbrm_run_cases.sh <faad binary> <cases dir> <variant name>
#
# Prints one line per case `<name> <CLASS> [detail]` and a summary line. CLASS:
# ASAN (an AddressSanitizer report), INV (an SMIDX-INVARIANT abort from the
# assertion variant), OK (decoded with no sanitizer report and no marker). The
# full per-case decoder output is kept under /tmp/caseraw/ and is the oracle for
# the before-vs-after regression comparison (these raw AAC streams error out and
# produce no PCM, so there is no wav to hash). A crash is judged by the sanitizer
# report, never by exit status.
set -u
BIN=$1 DIR=$2 VAR=$3
LIMIT=${CASE_TIMEOUT:-30}
raw=/tmp/caseraw; mkdir -p "$raw"
ok=0; asan=0; inv=0; total=0
for f in "$DIR"/*.bin; do
  name=$(basename "$f" .bin)
  wav=/tmp/$name.$VAR.wav
  out=$(ASAN_OPTIONS=detect_leaks=0 timeout "$LIMIT" "$BIN" "$f" -o "$wav" 2>&1)
  printf '%s\n' "$out" > "$raw/$name.log"
  total=$((total+1))
  if grep -q 'ERROR: AddressSanitizer' "$raw/$name.log"; then
    asan=$((asan+1))
    sig=$(sed -n 's/.*ERROR: AddressSanitizer: \([a-z-]*\).*/\1/p' "$raw/$name.log" | head -1)
    printf '%-16s ASAN %s\n' "$name" "$sig"
  elif grep -q 'SMIDX-INVARIANT' "$raw/$name.log"; then
    inv=$((inv+1))
    printf '%-16s %s\n' "$name" "$(grep -m1 -o 'SMIDX-INVARIANT[^"]*' "$raw/$name.log")"
  else
    ok=$((ok+1))
    printf '%-16s OK\n' "$name"
  fi
done
echo "summary: $ok OK, $asan ASAN, $inv INV of $total"
