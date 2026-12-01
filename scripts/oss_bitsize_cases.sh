#!/bin/bash
# Run the libredwg.cve-2021-39521 (obj_string_stream bitsize) case set in an
# already-built container and write a cases.log in the format read by
# scripts/check_predictions.py and scripts/render_cases_table.py.
#
# Usage: oss_bitsize_cases.sh <container> <logdir> <variant> <desc>
#
# Each case runs programs/dwg2dxf -b [-m] <file> -o /dev/null under the
# build's AddressSanitizer.  The reported defect (bit_read_BB SEGV from a
# corrupt obj->bitsize) is isolated by running without -m; the -m cases
# (poc_m, validm_*) expose the separate HANDSEED double-free in
# dwg_free_header_vars.  Class: ASAN on any "AddressSanitizer:" report, INV
# on an OSS-INVARIANT marker, OK otherwise (read completes).
# Writes <logdir>/variants/<variant>.cases.log and appends one summary line
# to <logdir>/variants.log.
set -u
cont=$1 logdir=$2 variant=$3 desc=$4
dd=/src/libredwg/test/test-data
poc=/testcase/SEGV-bit_read_BB-bits-186
mkdir -p "$logdir/variants"
out=$logdir/variants/$variant.cases.log
: > "$out"

# case name | file | extra flags
cases=(
  "poc|$poc|"
  "poc_m|$poc|-m"
  "valid_example_2007|$dd/example_2007.dwg|"
  "valid_example_2010|$dd/example_2010.dwg|"
  "valid_example_2013|$dd/example_2013.dwg|"
  "valid_example_2018|$dd/example_2018.dwg|"
  "validm_example_2007|$dd/example_2007.dwg|-m"
  "validm_example_2010|$dd/example_2010.dwg|-m"
  "validm_example_2013|$dd/example_2013.dwg|-m"
  "validm_example_2018|$dd/example_2018.dwg|-m"
)

nok=0 nwrong=0 nasan=0 ninv=0
for entry in "${cases[@]}"; do
  IFS='|' read -r name file flags <<<"$entry"
  res=$(docker exec "$cont" bash -lc "cd /src/libredwg && programs/dwg2dxf -b $flags '$file' -o /dev/null 2>&1" )
  if echo "$res" | grep -q "OSS-INVARIANT"; then
    marker=$(echo "$res" | grep -m1 "OSS-INVARIANT")
    cls="$marker"; ninv=$((ninv+1))
  elif echo "$res" | grep -q "AddressSanitizer:"; then
    summ=$(echo "$res" | grep -m1 "SUMMARY: AddressSanitizer")
    cls="ASAN ${summ#SUMMARY: AddressSanitizer: }"; nasan=$((nasan+1))
  else
    cls="OK"; nok=$((nok+1))
  fi
  printf '%-22s %s\n' "$name" "$cls" >> "$out"
done

n=${#cases[@]}
echo "summary: $n cases; $nok OK, $nwrong WRONG, $nasan ASAN, $ninv INV" >> "$out"
printf '%s | %s | build=OK | poc=%s | cases: %d cases; %d OK, %d WRONG, %d ASAN, %d INV; timeouts 0 | digest=n/a | tests: see tests log\n' \
  "$variant" "$desc" "$([ "$nasan" -gt 0 ] && echo mixed || echo no-crash)" \
  "$n" "$nok" "$nwrong" "$nasan" "$ninv" >> "$logdir/variants.log"
echo "wrote $out ($nok OK, $nasan ASAN, $ninv INV)"
