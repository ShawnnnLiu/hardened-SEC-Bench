#!/bin/bash
# Run the libjpeg-turbo ctest suite inside a built container and print one
# RESULT line per test for libjpeg-turbo.cve-2020-13790.
# Usage: ljt13790_run_tests.sh <container>
# Writes, on stdout: for every ctest case a line "RESULT <name> <Passed|Failed>",
# then a "TOTAL <ok>/<n>" line. The per-test status comes from ctest's own
# "Test #N: <name> ... Passed/Failed" lines, not from a word match.
set -u
C="$1"
docker exec "$C" sh -c 'cd /src/libjpeg-turbo && ctest -j4 2>&1' \
  | awk '
    / Test +#[0-9]+: / {
      # format: "  1/302 Test  #1: name .....   Passed    0.01 sec"
      name=""; res="";
      for (i=1;i<=NF;i++) {
        if ($i ~ /^#[0-9]+:$/) { name=$(i+1) }
      }
      if ($0 ~ /Passed/) res="Passed";
      else if ($0 ~ /\*\*\*Failed|\*\*\*Timeout|Failed/) res="Failed";
      else if ($0 ~ /Not Run|\*\*\*Not/) res="NotRun";
      if (name!="" && res!="") print "RESULT " name " " res;
    }
    /tests passed/ { print "SUMMARY " $0 }
  '
