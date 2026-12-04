#!/bin/bash
# dilv19432_run_tests.sh : run the libsndfile own test suite for
# libsndfile.cve-2018-19432, one result line per test invocation.
#
# Usage (inside a built secb container): dilv19432_run_tests.sh
# Writes one line per test to stdout: "<name> <RESULT>" where RESULT is
# OK, FAIL or ASAN. Builds the check programs first (make checkprograms /
# make test_main), then runs each invocation from tests/test_wrapper.sh
# (and src/test_main, src/G72x/g72x_test, pedantic-header-test.sh)
# individually, so that a failure does not halt the rest (test_wrapper.sh
# itself runs under `set -e`). The patched program sndfile-deinterleave is
# not part of this suite; this script does not touch it.
set -u
ROOT=/src/libsndfile
cd "$ROOT"

# 1. Build the check programs (not built by the default `make` target).
{
  make -C src test_main G72x/g72x_test
  make -C tests checkprograms
} >/tmp/dilv19432_build.log 2>&1
echo "# checkprograms build exit $?"

run () {
  # $1 = test name, rest = command run from its directory
  local name="$1" ; shift
  local out
  out=$("$@" 2>&1)
  local rc=$?
  if printf '%s' "$out" | grep -qE 'AddressSanitizer|LeakSanitizer|runtime error:|SUMMARY: '; then
    echo "$name ASAN"
  elif [ $rc -eq 0 ]; then
    echo "$name OK"
  else
    echo "$name FAIL(rc=$rc)"
  fi
  # keep full output for ASAN/FAIL cases
  if [ $rc -ne 0 ] || printf '%s' "$out" | grep -qE 'AddressSanitizer|LeakSanitizer|runtime error:'; then
    printf '%s\n' "$out" > "/tmp/dilv19432_raw/$(echo "$name" | tr ' /' '__').log"
  fi
}

mkdir -p /tmp/dilv19432_raw

# 2. src unit tests
( cd src && run "src:test_main" ./test_main )
( cd src && run "src:g72x_test" ./G72x/g72x_test all )

# 3. tests/ : header sanity then each invocation from test_wrapper.sh
cd "$ROOT/tests"
run "tests:pedantic-header-test.sh" sh pedantic-header-test.sh

# Extract the './prog args' invocation lines from the generated wrapper.
grep -E '^\./' "$ROOT/tests/test_wrapper.sh" | while read -r line ; do
  # line looks like: ./command_test ver   (EXEEXT is empty on linux)
  set -- $line
  prog="${1#./}"
  shift
  name="tests:${prog}"
  [ $# -gt 0 ] && name="tests:${prog}:$*"
  run "$name" "./$prog" "$@"
done
