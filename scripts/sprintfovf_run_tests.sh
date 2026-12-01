#!/bin/bash
# Runs the mruby 1.4.1 (mruby.cve-2018-14337, base 023070a6) regression tests
# with the secb build flags of this image (SANITIZER=undefined, i.e. UBSan;
# the exact CFLAGS are the ones /usr/local/bin/compile exports and are passed
# in via the environment by the caller). It runs ./minirake test (the 2018
# test target, which rebuilds the instrumented core and the test gems and runs
# build/test/bin/mrbtest), then the library tests again with the verbose driver
# (build/test/bin/mrbtest -v), one line per test, so two builds can be compared
# per test. If mrbtest aborts under the fatal UBSan configuration the point of
# the abort is the same on both builds and is recorded.
# Usage (inside the instance container): CFLAGS/LDFLAGS/CC/LD exported, then
#   sprintfovf_run_tests.sh
set +e
cd /src/mruby
echo "HEAD $(git rev-parse HEAD)"
echo "--- git diff --stat"; git diff --stat
echo "CC=${CC:-<unset>} LD=${LD:-<unset>}"
echo "CFLAGS=${CFLAGS:-<unset>}"
echo "--- ./minirake test"
./minirake test 2>&1; echo "minirake test exit=$?"
echo "--- build/test/bin/mrbtest -v"
build/test/bin/mrbtest -v 2>&1; echo "mrbtest -v exit=$?"
