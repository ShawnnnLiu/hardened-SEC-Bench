#!/bin/bash
# Runs the PNM header probe cases of openjpeg.cve-2016-7445 against one
# opj_compress binary and classifies every case.
#
# Usage (inside the instance container):
#   pnmhdr_run_cases.sh <opj_compress binary> <casedir>
# where <casedir> holds the files written by
#   python3 scripts/pnmhdr_cases.py --emit <casedir>
# (its cases.tsv has columns name, family, expected, filename).
#
# Each case runs opj_compress -i <file> -o <tmp>.j2k in its own process.
# Result class, judged from the output, never from exit status:
#   ASAN   an AddressSanitizer report (the NULL-deref crash)
#   INV    a PNMHDR-INVARIANT abort from the assertion variant
#   OK     the observed disposition equals the expected one
#   WRONG  the observed disposition differs (got=accept|reject)
# Observed disposition: `reject` when the output contains
# "Unable to load pnm file", else `accept` (the image was loaded; a later
# encoder error does not change that read_pnm_header accepted it).
set -u
BIN=$1 CASEDIR=$2
TSV=$CASEDIR/cases.tsv
D=$(mktemp -d)
ok=0; wrong=0; asan=0; inv=0; total=0

while IFS=$'\t' read -r name family expected file; do
  [ -z "$name" ] && continue
  if [ "${file:0:1}" = "@" ]; then inp=${file:1}
  else inp=$CASEDIR/$file; fi
  out=$("$BIN" -i "$inp" -o "$D/$name.j2k" 2>&1)
  total=$((total+1))
  if grep -q 'ERROR: AddressSanitizer' <<<"$out"; then
    asan=$((asan+1))
    printf '%-14s ASAN %s in %s\n' "$name" \
      "$(sed -n 's/.*SUMMARY: AddressSanitizer: \([A-Za-z-]*\).*/\1/p' <<<"$out" | head -1)" \
      "$(sed -n 's/^ *#0 0x[0-9a-f]* in \([^ ]*\).*/\1/p' <<<"$out" | head -1)"
    continue
  fi
  if grep -q 'PNMHDR-INVARIANT' <<<"$out"; then
    inv=$((inv+1)); printf '%-14s %s\n' "$name" "$(grep -m1 -o 'PNMHDR-INVARIANT[^"]*' <<<"$out")"
    continue
  fi
  if grep -q 'Unable to load pnm file' <<<"$out"; then obs=reject; else obs=accept; fi
  if [ "$obs" = "$expected" ]; then ok=$((ok+1)); printf '%-14s OK\n' "$name"
  else wrong=$((wrong+1)); printf '%-14s WRONG got=%s\n' "$name" "$obs"; fi
done < "$TSV"

echo "summary: $ok OK, $wrong WRONG, $asan ASAN, $inv INV of $total"
rm -rf "$D"
