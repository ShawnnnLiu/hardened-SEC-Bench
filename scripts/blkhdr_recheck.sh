#!/bin/bash
# Recheck of the alive.test regression of libredwg.cve-2020-6615, run inside
# a fresh container of the instance image (2026-11-28).
#
# Usage: blkhdr_recheck.sh base|dev
#
# Copy this script and the developer patch into the container as
# /recheck/recheck.sh and /recheck/dev.diff, then run it once per variant in
# its own container. For each variant it applies the patch (dev only), runs
# `secb build` and `secb repro`, runs `make check` in examples/ three times,
# and runs dwg2svg2 on the eight drawings alive.test uses. It then repeats
# the test runs on a copy of the tree built without sanitizer flags.
set -u
v=$1
cd /src/libredwg
echo "### variant=$v HEAD=$(git rev-parse HEAD)"
if [ "$v" = dev ]; then
  git apply --verbose /recheck/dev.diff; echo "apply rc=$?"
fi
git diff --stat
git diff | sha256sum
# pristine copy for the plain (no sanitizer) build, taken before any build
cp -a /src/libredwg /tmp/plain
secb build > /tmp/build.log 2>&1; echo "### secb build rc=$? $(tail -n1 /tmp/build.log)"
echo "### secb repro"
secb repro > /tmp/repro.log 2>&1; echo "repro rc=$?"; grep -E "ERROR|SUMMARY" /tmp/repro.log | head -5
suite() { # $1 tree  $2 label
  cd "$1/examples"
  echo "### [$2] PROGS under test: $(make -s -pn check 2>/dev/null | sed -n 's/^check_PROGRAMS = //p' | head -1)"
  for i in 1 2 3; do
    make check > /tmp/check_$2_$i.log 2>&1; rc=$?
    echo "[$2] pass $i: make check rc=$rc | $(grep -E '^(PASS|FAIL): ' /tmp/check_$2_$i.log | tr '\n' ' ') | $(grep -E 'tests? (passed|failed)|alive.test: [0-9]+ failures' /tmp/check_$2_$i.log | tr '\n' ' ')"
  done
  echo "### [$2] failure lines of pass 1"
  grep -E ' failure [0-9]+$' /tmp/check_$2_1.log
  echo "### [$2] direct dwg2svg2 exit codes (same args as alive.test)"
  for d in sample_2000 example_2000 example_2004 example_2007 example_2010 example_2013 example_2018 example_r14; do
    ./dwg2svg2 -v2 ../test/test-data/$d.dwg > /tmp/o.svg 2> /tmp/e.txt; rc=$?
    echo "$d rc=$rc svg_bytes=$(stat -c %s /tmp/o.svg) last_stderr=$(tail -n1 /tmp/e.txt | cut -c1-80)"
  done
}
suite /src/libredwg asan
echo "### plain build (no sanitizer flags, same compiler)"
cd /tmp/plain
( sh ./autogen.sh && CFLAGS="-w -Wno-incompatible-pointer-types" ./configure --disable-shared && make -j32 ) > /tmp/plain_build.log 2>&1; echo "plain build rc=$?"
grep -c fsanitize /tmp/plain/examples/Makefile
suite /tmp/plain plain
echo "### done $v"
