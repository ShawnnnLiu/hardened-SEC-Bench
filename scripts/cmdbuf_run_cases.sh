#!/bin/bash
# Run the gpac.cve-2023-41000 case files through MP4Box -bt in a container.
#
# Usage: scripts/cmdbuf_run_cases.sh <container> <variant> <outdir>
#
# <container> is a built SEC-bench gpac container whose /cases holds the files
# written by scripts/cmdbuf_make_cases.py.  For each case the script runs
# "MP4Box -bt <case>" (the secb repro command line) and classifies the output
# by sanitizer report, not exit status: ASAN on an AddressSanitizer or UBSan
# runtime-error report, the marker line on a CMDBUF-INVARIANT report
# (instrumented build), WRONG on a timeout, else OK.  Writes
# <outdir>/variants/<variant>.cases.log with one "<case> <result>" line per
# case, the PoC line, and the per-case full output of every ASAN or marker
# case under <outdir>/variants/<variant>.raw/<case>.log.  Appends one summary
# line to <outdir>/variants.log.
set -u
c=$1 variant=$2 outdir=$3
mkdir -p "$outdir/variants" "$outdir/variants/$variant.raw"
log="$outdir/variants/$variant.cases.log"
: > "$log"
# only the generated case files (bNNN); MP4Box -bt writes a <name>.bt dump
# next to its input, so exclude those from the case list.
cases=$(docker exec "$c" bash -c 'ls /cases/ | grep -E "^b[0-9]+$" | sort')
n_ok=0; n_asan=0; n_inv=0; n_wrong=0
classify() { # name  (reads $out)
  local name=$1
  if echo "$out" | grep -q "CMDBUF-INVARIANT"; then
    ml=$(echo "$out" | grep -m1 "CMDBUF-INVARIANT")
    echo "$name $ml" >> "$log"; n_inv=$((n_inv+1))
    echo "$out" > "$outdir/variants/$variant.raw/$name.log"
  elif echo "$out" | grep -q "ERROR: AddressSanitizer"; then
    sm=$(echo "$out" | grep -m1 "SUMMARY: AddressSanitizer" | sed 's/^.*SUMMARY: //')
    echo "$name ASAN ${sm:-AddressSanitizer}" >> "$log"; n_asan=$((n_asan+1))
    echo "$out" > "$outdir/variants/$variant.raw/$name.log"
  elif echo "$out" | grep -q "runtime error:"; then
    sm=$(echo "$out" | grep -m1 "runtime error:" | sed 's/^.*runtime error: //')
    echo "$name ASAN UBSan ${sm}" >> "$log"; n_asan=$((n_asan+1))
    echo "$out" > "$outdir/variants/$variant.raw/$name.log"
  elif echo "$out" | grep -q "RC=124"; then
    echo "$name WRONG timeout" >> "$log"; n_wrong=$((n_wrong+1))
  else
    echo "$name OK" >> "$log"; n_ok=$((n_ok+1))
  fi
}
# strip ANSI colour codes that gpac's logger interleaves into stderr, so the
# marker and summary lines are plain text for the table and prediction parsers.
strip() { sed $'s/\x1b\\[[0-9;]*m//g'; }
for f in $cases; do
  out=$(docker exec "$c" bash -c "ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 UBSAN_OPTIONS=print_stacktrace=0 timeout 90 /src/gpac/bin/gcc/MP4Box -bt /cases/$f 2>&1; echo RC=\$?" | strip)
  classify "$f"
done
# the PoC itself
out=$(docker exec "$c" bash -c "ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 UBSAN_OPTIONS=print_stacktrace=0 timeout 90 /src/gpac/bin/gcc/MP4Box -bt /testcase/poc_file 2>&1; echo RC=\$?" | strip)
if echo "$out" | grep -q "CMDBUF-INVARIANT"; then poc=invariant
elif echo "$out" | grep -q "ERROR: AddressSanitizer"; then poc=crash
elif echo "$out" | grep -q "runtime error:"; then poc=crash
elif echo "$out" | grep -q "RC=124"; then poc=timeout
else poc=no-crash; fi
echo "$out" > "$outdir/variants/$variant.raw/poc.log"
echo "variant=$variant poc=$poc OK=$n_ok WRONG=$n_wrong ASAN=$n_asan INV=$n_inv" >> "$outdir/variants.log"
echo "variant=$variant poc=$poc OK=$n_ok WRONG=$n_wrong ASAN=$n_asan INV=$n_inv"
