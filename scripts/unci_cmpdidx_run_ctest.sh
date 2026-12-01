#!/bin/bash
# Run the libheif Catch2 regression suite (the 4 ctest tests built by
# secb build: encode, region, uncompressed_decode, uncompressed_encode) in a
# container and print one result line per test with its Catch2 case/assertion
# tally and any AddressSanitizer summary.
# Instance: libheif.cve-2023-49464 (prefix unci_cmpdidx_).
# Usage: unci_cmpdidx_run_ctest.sh CONTAINER PHASE OUTDIR
# OUTDIR gets <PHASE>/<test>.log (full output) and <PHASE>.log (per-test lines).
set -u
cont="$1"; phase="$2"; outdir="$3"
mkdir -p "$outdir/$phase"
summary="$outdir/$phase.log"
: > "$summary"
tests="encode region uncompressed_decode uncompressed_encode"
for t in $tests; do
  out=$(docker exec "$cont" bash -lc \
    "cd /src/libheif/build/tests && ASAN_OPTIONS=detect_leaks=1:abort_on_error=0:exitcode=1 ./$t 2>&1")
  rc=$?
  echo "$out" > "$outdir/$phase/$t.log"
  catch=$(echo "$out" | grep -E "All tests passed|test cases:|assertion" | tail -1)
  asan=$(echo "$out" | grep -E "SUMMARY: AddressSanitizer" | tail -1)
  # count failed Catch2 assertions deterministically from the tally line
  failed=$(echo "$out" | grep -oE "[0-9]+ failed" | head -1)
  printf '%s | rc=%s | %s | %s | %s\n' "$t" "$rc" "${catch:-no-catch-line}" "${failed:-0 failed}" "${asan:-no-asan-summary}" >> "$summary"
done
cat "$summary"
