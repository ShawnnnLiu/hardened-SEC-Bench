#!/bin/bash
# Recheck of the alive.test regression of libredwg.cve-2020-6615 on the
# upstream trees themselves (2026-11-28): the parent of the developer commit
# (c2ba0828), the developer commit (757b87f2) and the follow-up (2590534a).
#
# Usage: blkhdr_recheck_upstream.sh
#
# Run inside a container of the instance image with `git archive` tarballs
# of the three commits (prefix <commit>/) copied to /recheck/<commit>.tar.
# Each tree gets a build without sanitizer flags, two runs of `make check`
# in examples/, and a run of dwg2svg2 on the eight drawings alive.test uses.
set -u
for c in c2ba0828 757b87f2 2590534a; do
 (
  mkdir -p /up && cd /up && tar xf /recheck/$c.tar && cd $c
  ( sh ./autogen.sh && CFLAGS="-w -Wno-incompatible-pointer-types" ./configure --disable-shared && make -j32 ) > /tmp/up_$c.build.log 2>&1; b=$?
  cd examples
  for i in 1 2; do
    make check > /tmp/up_$c.check$i.log 2>&1; rc=$?
    echo "[$c] build rc=$b pass $i: make check rc=$rc | $(grep -E '^(PASS|FAIL): ' /tmp/up_$c.check$i.log | tr '\n' ' ') | $(grep -E 'alive.test: [0-9]+ failures' /tmp/up_$c.check$i.log | tr '\n' ' ')"
  done
  grep -E ' failure [0-9]+$' /tmp/up_$c.check1.log | sed "s/^/[$c] /"
  for d in sample_2000 example_2000 example_2004 example_2007 example_2010 example_2013 example_2018 example_r14; do
    ./dwg2svg2 -v2 ../test/test-data/$d.dwg > /tmp/o_$c.svg 2> /tmp/e_$c.txt; echo "[$c] $d rc=$?"
  done
 ) > /tmp/up_$c.out 2>&1 &
done
wait
cat /tmp/up_c2ba0828.out /tmp/up_757b87f2.out /tmp/up_2590534a.out
echo "### done up"
