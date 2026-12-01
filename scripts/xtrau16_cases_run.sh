#!/bin/bash
# Run the gpac.cve-2022-3178 Xtra-box probe cases through the MP4Box dump
# consumers, inside a built SEC-bench gpac container.
#
# Usage: xtrau16_cases_run.sh CASES_DIR
#
# CASES_DIR holds the .dat files written by scripts/xtrau16_cases.py. Each
# file is run through three dump consumers that all reach xtra_box_dump():
#   diso   MP4Box -diso   (the secb repro command, XML box dump)
#   dxml   MP4Box -dxml   (boxes and known track samples)
#   disox  MP4Box -disox  (boxes except sample tables)
# For each file and consumer one line "<case>__<consumer> <class> [detail]"
# is printed, where <class> is ASAN (a sanitizer or UBSan report), INV (the
# instrumented marker XTRAU16-INVARIANT fired), WRONG (timeout) or OK. A
# trailing "summary:" line counts the classes.
set -u
CASES=$1
MP4BOX=/src/gpac/bin/gcc/MP4Box
TMP=$(mktemp -d)
ok=0 wrong=0 asan=0 inv=0
for dat in $(ls "$CASES"/*.dat | sort); do
  base=$(basename "$dat" .dat)
  for cons in diso dxml disox; do
    out="$TMP/$base.$cons.out"
    timeout 30 "$MP4BOX" -"$cons" "$dat" -out "$TMP/$base.$cons.xml" > "$out" 2>&1
    rc=$?
    if grep -q -E 'ERROR: AddressSanitizer|runtime error:|SUMMARY: .*Sanitizer' "$out"; then
      line=$(grep -m1 -E 'ERROR: AddressSanitizer|runtime error:' "$out" | cut -c1-80)
      echo "${base}__${cons} ASAN $line"; asan=$((asan+1))
    elif grep -q 'XTRAU16-INVARIANT' "$out"; then
      line=$(grep -m1 'XTRAU16-INVARIANT' "$out" | cut -c1-80)
      echo "${base}__${cons} INV $line"; inv=$((inv+1))
    elif [ $rc -eq 124 ]; then
      echo "${base}__${cons} WRONG timeout"; wrong=$((wrong+1))
    else
      echo "${base}__${cons} OK"; ok=$((ok+1))
    fi
  done
done
echo "summary: $ok OK, $wrong WRONG, $asan ASAN, $inv INV"
rm -rf "$TMP"
