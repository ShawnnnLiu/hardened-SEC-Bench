#!/bin/bash
# Runs libarchive's own test suite in a built tree of the SEC-bench
# libarchive.cve-2017-14503 image and prints per-test results.
#
# Usage: lhaentry_run_tests.sh [<tree>]      (default /src/libarchive)
#
# The four automake TESTS are single binaries (libarchive_test, bsdtar_test,
# bsdcpio_test, bsdcat_test); each runs many named sub-tests and prints one
# "<num>: <name> ... ok|FAIL" line per sub-test and a Totals block. This
# script builds the four test binaries if needed, runs each with the
# reference-file environment that `make check` sets (the *_TESTS_ENVIRONMENT
# variables of the Makefile), and lists every sub-test prefixed with its
# binary, then the Totals block of each binary. The last line is
# "SUMMARY total=<n> ok=<n> fail=<n> failed_tests=<comma list or ->".
# Run with the same environment on every build that is compared.
set -u
tree=${1:-/src/libarchive}
cd "$tree" || exit 1
# The repro of this instance runs bsdtar with ASAN_OPTIONS=detect_leaks=0; use
# the same on every build so a pre-existing leak in a helper binary does not
# abort the suite early and the two builds are compared on the same footing.
export ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=0}
echo "--- ASAN_OPTIONS=$ASAN_OPTIONS"
echo "--- HEAD $(git rev-parse HEAD)"
echo "--- git diff --stat"
git diff --stat
echo "--- CC/CFLAGS"
grep -m1 '^CC ' Makefile; grep -m1 '^CFLAGS' Makefile
src=$(pwd); bld=$(pwd)
echo "--- build the four test binaries (make -k) nproc=$(nproc)"
make -k -j"$(nproc)" libarchive_test bsdtar_test bsdcpio_test bsdcat_test >/tmp/lhaentry_test_build.log 2>&1
echo "--- test-binary build exit=$? (log /tmp/lhaentry_test_build.log tail)"
tail -n 2 /tmp/lhaentry_test_build.log

run_one() {
  local bin=$1; shift
  local label=$1; shift
  echo "=== $label ($bin) ==="
  if [ ! -x "./$bin" ]; then echo "$label MISSING BINARY"; return; fi
  local out=/tmp/lhaentry_$label.out
  env "$@" timeout -k 5 1800 "./$bin" > "$out" 2>&1
  local rc=$?
  echo "--- $label exit=$rc"
  # per-test lines: "<spaces><num>: <name> ... ok|FAIL|skip"
  grep -nE '^[[:space:]]*[0-9]+: ' "$out" | sed -E 's/^[0-9]+://; s/^[[:space:]]+//' \
     | sed -E "s/^/$label /" | sed -E 's/[[:space:]]+(ok|FAIL|skip|SKIP)$/ \1/'
  echo "--- $label Totals"
  awk '/^Totals:/{p=1} p{print "  "$0} /passed, no failures|tests? failed|FAILURES/{if(p)print "  "$0}' "$out" | sed -n '1,12p'
  grep -E 'tests passed|tests failed|FAILURES|FAILED' "$out" | tail -2 | sed 's/^/  /'
}

run_one libarchive_test libarchive LIBARCHIVE_TEST_FILES="$src/libarchive/test" LRZIP=NOCONFIG
run_one bsdtar_test bsdtar BSDTAR="$bld/bsdtar" BSDTAR_TEST_FILES="$src/tar/test"
run_one bsdcpio_test bsdcpio BSDCPIO="$bld/bsdcpio" BSDCPIO_TEST_FILES="$src/cpio/test"
run_one bsdcat_test bsdcat BSDCAT="$bld/bsdcat" BSDCAT_TEST_FILES="$src/cat/test"

# Aggregate per-test result lines (binary + test name + status) for comparison.
# The libarchive harness reports only Tests run / Tests failed (a test runs and
# either passes or FAILs) plus "Skips reported", an assertion-level count of
# skipping() calls (not a count of skipped tests); a test that reported a skip
# but passed still prints "<name> ... ok (S)". A per-test line here is FAIL only
# when its status token is FAIL; every other test line passed. The pass, fail
# and skips-reported totals are read from the per-binary Totals blocks, the
# authoritative numbers; a name that merely contains "skip" (e.g.
# test_read_format_rar_multivolume_skip) is a passing test, not a skipped one.
allout="/tmp/lhaentry_all.out"
: > "$allout"
outs=""
for label in libarchive bsdtar bsdcpio bsdcat; do
  o=/tmp/lhaentry_$label.out
  [ -f "$o" ] || continue
  outs="$outs $o"
  grep -E '^[[:space:]]*[0-9]+: ' "$o" | sed -E 's/^[[:space:]]*[0-9]+: //' \
    | awk -v L="$label" '{name=$1; st=($0 ~ / FAIL$/)?"FAIL":"pass"; print L"/"name" "st}' >> "$allout"
done
lines=$(grep -c . "$allout")
runs=$(awk '/Tests run:/{s+=$NF} END{print s+0}' $outs)
fails=$(awk '/Tests failed:/{s+=$NF} END{print s+0}' $outs)
skips=$(awk '/Skips reported:/{s+=$NF} END{print s+0}' $outs)
failc=$(grep -c ' FAIL$' "$allout")
passc=$((runs - fails))
failed=$(awk '$2=="FAIL"{printf "%s,",$1}' "$allout" | sed 's/,$//')
[ -z "$failed" ] && failed="-"
echo "--- aggregated per-test results: $allout ($lines per-test lines)"
echo "SUMMARY tests_run=$runs passed=$passc failed=$fails skips_reported=$skips per_test_lines=$lines failed_tests=$failed"
