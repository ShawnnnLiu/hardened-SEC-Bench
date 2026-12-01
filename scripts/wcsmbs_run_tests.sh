#!/bin/bash
# Runs libarchive's own test suite in a built tree of the SEC-bench
# libarchive.cve-2020-21674 image and prints per-test results.
#
# Usage: wcsmbs_run_tests.sh [<tree>]      (default /src/libarchive)
#
# The four automake TESTS are single binaries (libarchive_test, bsdtar_test,
# bsdcpio_test, bsdcat_test); each runs many named sub-tests and prints one
# "<num>: <name> ... ok|FAIL" line per sub-test and a Totals block.  This
# script builds the four test binaries if needed, runs each with the
# reference-file environment that `make check` sets, and lists every sub-test
# prefixed with its binary ("<label>/<name> pass|FAIL"), then the Totals block
# of each binary.  The last line is
# "SUMMARY tests_run=<n> passed=<n> failed=<n> skips_reported=<n> ...".
# Run with the same environment on every build that is compared.
#
# ASAN_OPTIONS=detect_leaks=0 is used on every build: bsdcpio_test otherwise
# aborts early on a pre-existing leak in a helper binary (unrelated to this
# archive_string patch and identical on both builds), which would truncate the
# comparison.  The same option on both builds keeps them on the same footing.
set -u
tree=${1:-/src/libarchive}
cd "$tree" || exit 1
export ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=0}
echo "--- ASAN_OPTIONS=$ASAN_OPTIONS"
echo "--- HEAD $(git rev-parse HEAD)"
echo "--- git diff --stat"
git diff --stat
src=$(pwd); bld=$(pwd)
echo "--- build the four test binaries (make -k) nproc=$(nproc)"
make -k -j"$(nproc)" libarchive_test bsdtar_test bsdcpio_test bsdcat_test >/tmp/wcsmbs_test_build.log 2>&1
echo "--- test-binary build exit=$? (log /tmp/wcsmbs_test_build.log tail)"
tail -n 2 /tmp/wcsmbs_test_build.log

run_one() {
  local bin=$1; shift
  local label=$1; shift
  echo "=== $label ($bin) ==="
  if [ ! -x "./$bin" ]; then echo "$label MISSING BINARY"; return; fi
  local out=/tmp/wcsmbs_$label.out
  env "$@" timeout -k 5 1800 "./$bin" > "$out" 2>&1
  local rc=$?
  echo "--- $label exit=$rc"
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

# Aggregate per-test result lines (binary/name status) for comparison.
allout="/tmp/wcsmbs_all.out"
: > "$allout"
outs=""
for label in libarchive bsdtar bsdcpio bsdcat; do
  o=/tmp/wcsmbs_$label.out
  [ -f "$o" ] || continue
  outs="$outs $o"
  grep -E '^[[:space:]]*[0-9]+: ' "$o" | sed -E 's/^[[:space:]]*[0-9]+: //' \
    | awk -v L="$label" '{name=$1; st=($0 ~ / FAIL$/)?"FAIL":"pass"; print L"/"name" "st}' >> "$allout"
done
lines=$(grep -c . "$allout")
runs=$(awk '/Tests run:/{s+=$NF} END{print s+0}' $outs)
fails=$(awk '/Tests failed:/{s+=$NF} END{print s+0}' $outs)
skips=$(awk '/Skips reported:/{s+=$NF} END{print s+0}' $outs)
passc=$((runs - fails))
failed=$(awk '$2=="FAIL"{printf "%s,",$1}' "$allout" | sed 's/,$//')
[ -z "$failed" ] && failed="-"
echo "--- aggregated per-test results: $allout ($lines per-test lines)"
echo "SUMMARY tests_run=$runs passed=$passc failed=$fails skips_reported=$skips per_test_lines=$lines failed_tests=$failed"
