#!/bin/bash
# Reruns the libarchive_test_fuzz_zip regression test K times in a built tree
# and records, per run, whether it passed and whether a LeakSanitizer report
# appeared. The test seeds its random mutator with time(NULL) (test_fuzz.c
# line 153), so it is nondeterministic; this harness spaces the runs so each
# gets a distinct seed, to measure how often the lzma error-path leak that
# the HAVA_LZMA_H typo causes is hit on the unpatched build and to show it is
# never hit on the patched build.
#
# Usage: zipxlzma_fuzz_reruns.sh <tree> <K>
#
# Prints one "run <i> <Passed|Failed> leak=<0|1>" line per run and a final
# "SUMMARY runs=<K> passed=<n> failed=<n> leaks=<n>" line. Each run also
# dumps its leak summary line when a leak is seen.
set -u
tree=${1:-/src/libarchive}
K=${2:-10}
build=$tree/build
cd "$build" || exit 1
echo "--- HEAD $(git -C "$tree" rev-parse HEAD)"
git -C "$tree" diff --stat
echo "--- fuzz_zip reruns K=$K (seed = time(NULL), so runs are spaced by >1 s)"
passed=0; failed=0; leaks=0
for i in $(seq 1 "$K"); do
  log=/tmp/zipxlzma_fuzz_$i.out
  if ctest -R '^libarchive_test_fuzz_zip$' --output-on-failure > "$log" 2>&1; then
    res=Passed
  else
    res=Failed
  fi
  if grep -q 'LeakSanitizer: detected memory leaks' "$log"; then leak=1; else leak=0; fi
  [ "$res" = Passed ] && passed=$((passed+1)) || failed=$((failed+1))
  [ "$leak" = 1 ] && leaks=$((leaks+1))
  line=$(grep -m1 'SUMMARY: AddressSanitizer' "$log" || true)
  echo "run $i $res leak=$leak ${line:+| $line}"
  sleep 1.2
done
echo "SUMMARY runs=$K passed=$passed failed=$failed leaks=$leaks"
