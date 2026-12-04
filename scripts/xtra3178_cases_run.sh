#!/bin/bash
# Run the gpac.cve-2022-3178 Xtra-box probe cases inside a built container.
#
# Usage: bash xtra3178_cases_run.sh CASESDIR
#
# CASESDIR holds the .dat inputs written by scripts/xtra3178_cases.py and its
# expected.tsv. Each input is run through two consumers of the parsed Xtra
# box: `diso` (MP4Box -diso, which dumps the box and reads the UTF-16
# property with gf_utf8_wcslen) and `info` (MP4Box -info, which parses the
# box in xtra_box_read but does not dump it). The dataset PoC
# (/testcase/poc1_hbo.dat) is run through both as case `poc`.
#
# For each run one line `<consumer>_<input> <result>` is printed: ASAN with
# the sanitizer first line on a sanitizer report, INV with the marker on an
# XTRAUTF-INVARIANT report, WRONG:timeout on a timeout, else OK. A trailing
# `summary:` line counts the classes. The classifier keys on a sanitizer
# report or the marker, not on exit status.
set -u
CASES=$1
MP4BOX=/src/gpac/bin/gcc/MP4Box
WORK=/tmp/xtra3178_work
rm -rf "$WORK"; mkdir -p "$WORK"
export ASAN_OPTIONS=abort_on_error=1:detect_leaks=0:exitcode=99

echo "--- runner xtra3178_cases_run.sh; MP4Box $($MP4BOX -version 2>&1 | head -1)"
echo "--- $(grep -c . "$CASES/expected.tsv") expected.tsv lines"

classify() {  # $1 logfile -> echoes class string
  local log=$1
  if grep -q -E 'ERROR: AddressSanitizer|runtime error:|SUMMARY: AddressSanitizer' "$log"; then
    echo "ASAN $(grep -m1 -E 'ERROR: AddressSanitizer|SUMMARY: AddressSanitizer' "$log" | sed 's/[0-9a-fx]\{6,\}//g' | cut -c1-70)"
  elif grep -q 'XTRAUTF-INVARIANT' "$log"; then
    echo "INV $(grep -m1 'XTRAUTF-INVARIANT' "$log" | cut -c1-80)"
  else
    echo "OK"
  fi
}

run_one() {  # $1 name  $2 consumer  $3 file
  local name=$1 cons=$2 file=$3 log="$WORK/$1_$2.log"
  if [ "$cons" = diso ]; then
    timeout 60 "$MP4BOX" -diso "$file" -out "$WORK/out.xml" > "$log" 2>&1
  else
    timeout 60 "$MP4BOX" -info "$file" > "$log" 2>&1
  fi
  local rc=$? res
  if [ $rc -eq 124 ]; then res="WRONG:timeout"; else res=$(classify "$log"); fi
  echo "${cons}_${name} ${res}"
}

a=0; w=0; s=0; inv=0
emit() {  # read result line, tally
  case "$1" in
    *" ASAN"*) s=$((s+1));;
    *" INV"*) inv=$((inv+1));;
    OK|*" OK") a=$((a+1));;
    *) w=$((w+1));;
  esac
  echo "$1"
}

# dataset PoC first
for cons in diso info; do emit "$(run_one poc $cons /testcase/poc1_hbo.dat)"; done
# generated inputs, sorted
for f in $(ls "$CASES"/*.dat | sort); do
  base=$(basename "$f" .dat)
  for cons in diso info; do emit "$(run_one "$base" $cons "$f")"; done
done

echo "summary: $a OK, $w WRONG, $s ASAN, $inv INV"
