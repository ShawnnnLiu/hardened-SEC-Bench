#!/bin/bash
# Runs libarchive's own test suite (ctest over the libarchive_test,
# bsdtar_test, bsdcpio_test and bsdcat_test binaries that the base commit
# builds) in a built tree of the SEC-bench libarchive.cve-2019-11463 image
# and prints the per-test results, so the unpatched and patched builds can
# be compared test by test.
#
# Usage: zipxlzma_run_tests.sh [<tree>]      (default /src/libarchive)
#
# The CMake build registers every test function as its own ctest entry
# (ctest -N lists 564 at the base commit). This script runs ctest once,
# captures the complete output, lists one "<name> <Passed|Failed>" line per
# test sorted by name, then the totals, the failing tests with the tail of
# their ctest output, and the tail of the whole run. The binaries are built
# with AddressSanitizer, so the environment is pinned the same way on every
# build that is compared. The last line is
# "SUMMARY tests=<n> pass=<n> fail=<n> notrun=<n> ctest_exit=<rc>".
set -u
tree=${1:-/src/libarchive}
build=$tree/build
cd "$build" || exit 1
out=/tmp/zipxlzma_ctest.out
echo "--- HEAD $(git -C "$tree" rev-parse HEAD)"
echo "--- git -C tree diff --stat"
git -C "$tree" diff --stat
echo "--- ASAN_OPTIONS=${ASAN_OPTIONS-<unset>} nproc=$(nproc)"
echo "--- ctest -N count $(ctest -N 2>/dev/null | grep -c 'Test #')"
start=$(date +%s)
# Leak detection is on by default for these ASan binaries; keep it on so the
# suite is run exactly as the sanitizer build intends on both trees.
ctest -j"$(nproc)" > "$out" 2>&1
rc=$?
end=$(date +%s)
echo "--- ctest -j$(nproc) exit=$rc elapsed=$((end - start))s"

# One result line per test: "Test #N: <name> .... Passed/Failed <time>".
# ctest glues the status to the dots as "...   Passed" or "...***Failed".
results=$(grep -E '^[[:space:]]*[0-9]+/[0-9]+ +Test +#[0-9]+:' "$out" \
  | sed -E 's/^[[:space:]]*[0-9]+\/[0-9]+ +Test +#[0-9]+: +//' \
  | sed -E 's/ +\.{2,} *\**(Passed|Failed|Timeout|Not Run|Skipped)\**.*/ \1/' \
  | sort)
echo "--- per-test results"
printf '%s\n' "$results"
n=$(printf '%s\n' "$results" | grep -c .)
npass=$(printf '%s\n' "$results" | grep -c ' Passed$')
nfail=$(printf '%s\n' "$results" | grep -cE ' (Failed|Timeout)$')
nnr=$(printf '%s\n' "$results" | grep -cE ' (Not Run|Skipped)$')
echo "--- failing tests with ctest detail"
printf '%s\n' "$results" | grep -vE ' Passed$' | while read -r name _; do
  echo "=== $name"
  awk -v t="$name" '
    $0 ~ ("Testing: *" t "$") {p=1}
    p {print}
    p && /Test +#[0-9]+: *.*(Passed|Failed)/ && $0 ~ t {p=0}
  ' "$out" | tail -n 40
done
echo "--- tail of ctest output"
tail -n 40 "$out"
echo "SUMMARY tests=$n pass=$npass fail=$nfail notrun=$nnr ctest_exit=$rc"
