#!/bin/bash
# Run the gpac.cve-2023-4721 case files through MP4Box -dash in a container.
#
# Usage: scripts/mpseq_run_cases.sh <container> <variant> <outdir>
#
# <container> is a built SEC-bench gpac container whose /cases holds the
# files written by scripts/mpseq_make_cases.py.  For each case the script
# runs "MP4Box -dash 1000 <case>" and classifies the output by sanitizer
# report, not exit status: ASAN on an AddressSanitizer report, the marker
# line on an MPSEQ-INVARIANT report (instrumented build), WRONG on a
# timeout, else OK.  Writes <outdir>/variants/<variant>.cases.log with one
# "<case> <result>" line per case and appends one summary line to
# <outdir>/variants.log.
set -u
c=$1 variant=$2 outdir=$3
mkdir -p "$outdir/variants"
log="$outdir/variants/$variant.cases.log"
: > "$log"
cases=$(docker exec "$c" bash -c 'ls /cases/*.mpg | sed "s#/cases/##;s#\.mpg##" | sort')
n_ok=0; n_asan=0; n_inv=0; n_wrong=0
for f in $cases; do
  out=$(docker exec "$c" bash -c "cd /tmp && rm -rf w_$f && mkdir w_$f && cd w_$f && ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 timeout 90 /src/gpac/bin/gcc/MP4Box -dash 1000 /cases/$f.mpg 2>&1; echo RC=\$?")
  if echo "$out" | grep -q "ERROR: AddressSanitizer"; then
    sm=$(echo "$out" | grep -m1 "SUMMARY: AddressSanitizer" | sed 's/^.*SUMMARY: //')
    echo "$f ASAN ${sm:-AddressSanitizer}" >> "$log"; n_asan=$((n_asan+1))
  elif echo "$out" | grep -q "MPSEQ-INVARIANT"; then
    ml=$(echo "$out" | grep -m1 "MPSEQ-INVARIANT")
    echo "$f $ml" >> "$log"; n_inv=$((n_inv+1))
  elif echo "$out" | grep -q "RC=124"; then
    echo "$f WRONG timeout" >> "$log"; n_wrong=$((n_wrong+1))
  else
    echo "$f OK" >> "$log"; n_ok=$((n_ok+1))
  fi
done
# the PoC itself
pout=$(docker exec "$c" bash -c "cd /tmp && rm -rf w_poc0 && mkdir w_poc0 && cd w_poc0 && ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 timeout 90 /src/gpac/bin/gcc/MP4Box -dash 1000 /testcase/crash000086 2>&1; echo RC=\$?")
if echo "$pout" | grep -q "ERROR: AddressSanitizer"; then poc=crash
elif echo "$pout" | grep -q "MPSEQ-INVARIANT"; then poc=invariant
elif echo "$pout" | grep -q "RC=124"; then poc=timeout
else poc=no-crash; fi
summary="cases: $n_ok OK, $n_wrong WRONG, $n_asan ASAN, $n_inv INV"
echo "summary: $variant $summary poc=$poc" >> "$log"
echo "$variant | build=OK | poc=$poc | $summary | digest=- | tests: not run" >> "$outdir/variants.log"
echo "$variant: $summary poc=$poc"
