#!/bin/bash
# piconalpha_run_cases.sh CONTAINER VARIANT LOGDIR
#
# Run the generated cases of scripts/piconalpha_cases.tsv inside CONTAINER
# (one built variant of imagemagick.cve-2022-0284) and classify each case
# by the sanitizer / instrument output. Writes:
#   LOGDIR/variants/<VARIANT>.cases.log : one "<name> <class>" line per case
#       and a trailing "summary: a OK, b ASAN, c INV" line.
#   LOGDIR/variants/<VARIANT>.raw/<name>.log : the full output of each case.
# Class: INV if the output contains a PICONALPHA-INVARIANT marker (an
# instrumented build), else ASAN if it contains an AddressSanitizer
# heap-buffer-overflow report, else OK. detect_leaks is off: this CVE is a
# heap over-read in WritePICONImage, not a leak.
# Each case command is the argument string passed to the magick binary; it
# must create its own output file under /tmp so no case depends on another.
set -u
CONTAINER="$1"; VARIANT="$2"; LOGDIR="$3"
TSV="$(dirname "$0")/piconalpha_cases.tsv"
OUT="$LOGDIR/variants/${VARIANT}.cases.log"
RAW="$LOGDIR/variants/${VARIANT}.raw"
mkdir -p "$RAW"
: > "$OUT"
nok=0; nasan=0; ninv=0
while IFS=$'\t' read -r name cmd; do
  case "$name" in ''|'#'*) continue;; esac
  out=$(docker exec "$CONTAINER" bash -lc "cd /tmp; rm -f /tmp/pa_out_${name}.*; export ASAN_OPTIONS=detect_leaks=0:exitcode=1; /src/imagemagick/utilities/magick ${cmd} 2>&1")
  printf '%s\n' "$out" > "$RAW/${name}.log"
  if printf '%s' "$out" | grep -q "PICONALPHA-INVARIANT"; then
    marker=$(printf '%s' "$out" | grep -o "PICONALPHA-INVARIANT[^\"]*" | head -1)
    echo "$name INV $marker" >> "$OUT"; ninv=$((ninv+1))
  elif printf '%s' "$out" | grep -q "AddressSanitizer: heap-buffer-overflow"; then
    echo "$name ASAN" >> "$OUT"; nasan=$((nasan+1))
  else
    echo "$name OK" >> "$OUT"; nok=$((nok+1))
  fi
done < "$TSV"
echo "summary: $nok OK, $nasan ASAN, $ninv INV" >> "$OUT"
cat "$OUT"
