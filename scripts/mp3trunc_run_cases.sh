#!/bin/bash
# Run the gpac.cve-2023-0841 case files through MP4Box -info in a container.
#
# Usage: scripts/mp3trunc_run_cases.sh <container> <variant> <outdir>
#
# <container> is a built SEC-bench gpac container whose /cases holds the
# files written by scripts/mp3trunc_make_cases.py.  For each case the script
# runs "MP4Box -info <case>" and classifies the output by sanitizer report,
# not exit status: ASAN on an AddressSanitizer report, the marker line on an
# MP3SKIP-INVARIANT report (instrumented build), WRONG on a timeout, else
# OK.  Writes <outdir>/variants/<variant>.cases.log with one
# "<case> <result>" line per case and appends one summary line to
# <outdir>/variants.log.
set -u
c=$1 variant=$2 outdir=$3
mkdir -p "$outdir/variants"
log="$outdir/variants/$variant.cases.log"
: > "$log"
cases=$(docker exec "$c" bash -c 'ls /cases/*.mp3 | sed "s#/cases/##;s#\.mp3##" | sort')
n_ok=0; n_asan=0; n_inv=0; n_wrong=0
for f in $cases; do
  out=$(docker exec "$c" bash -c "cd /tmp && rm -rf w_$f && mkdir w_$f && cd w_$f && ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 timeout 90 /src/gpac/bin/gcc/MP4Box -info /cases/$f.mp3 2>&1; echo RC=\$?" | sed 's/\x1b\[[0-9;]*m//g')
  if echo "$out" | grep -q "ERROR: AddressSanitizer"; then
    sm=$(echo "$out" | grep -m1 "SUMMARY: AddressSanitizer" | sed 's/^.*SUMMARY: //')
    echo "$f ASAN ${sm:-AddressSanitizer}" >> "$log"; n_asan=$((n_asan+1))
  elif echo "$out" | grep -q "MPSKIP-INVARIANT"; then
    ml=$(echo "$out" | grep -m1 "MPSKIP-INVARIANT")
    echo "$f $ml" >> "$log"; n_inv=$((n_inv+1))
  elif echo "$out" | grep -q "RC=124"; then
    echo "$f WRONG timeout" >> "$log"; n_wrong=$((n_wrong+1))
  else
    echo "$f OK" >> "$log"; n_ok=$((n_ok+1))
  fi
done
summary="cases: $n_ok OK, $n_wrong WRONG, $n_asan ASAN, $n_inv INV"
echo "summary: $variant $summary" >> "$log"
echo "$variant | build=OK | $summary | digest=- | tests: not run" >> "$outdir/variants.log"
echo "$variant: $summary"
