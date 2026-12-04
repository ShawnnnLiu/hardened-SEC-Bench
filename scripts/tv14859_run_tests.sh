#!/bin/bash
# Per-test runner for the exiv2 0.26 classic shell test suite (test/Makefile
# TESTS list), used for exiv2.cve-2017-14859.
# Runs each test driver script individually from /src/exiv2/test with
# EXIV2_BINDIR pointing at the secb build output, captures each script's full
# stdout+stderr to <OUTDIR>/<test>.out, and records one TSV line per test
# (test, exit code, "clean" if the output reports all testcases passed with no
# diff, else "diff") to <OUTDIR>/results.tsv.
# Usage: tv14859_run_tests.sh OUTDIR
set -u
OUT="$1"
mkdir -p "$OUT"
cd /src/exiv2/test || exit 2
export EXIV2_BINDIR=/src/exiv2/build/bin
export LC_ALL=C
export TZ=BST-1
mkdir -p tmp
TESTS="addmoddel.sh bugfixes-test.sh conversions.sh exifdata-test.sh exiv2-test.sh geotag-test.sh imagetest.sh icc-test.sh iotest.sh iptctest.sh iso65k-test.sh modify-test.sh path-test.sh preview-test.sh stringto-test.sh tiff-test.sh webp-test.sh write-test.sh write2-test.sh xmpparser-test.sh version-test.sh"
: > "$OUT/results.tsv"
for t in $TESTS; do
    name="${t%.sh}"
    of="$OUT/$name.out"
    timeout 300 bash "./$t" > "$of" 2>&1
    rc=$?
    # classify: a test driver prints "all testcases passed." for each clean
    # reportTest and prints a unified diff (lines starting with < or >) on a
    # mismatch. "clean" = at least one "passed" line and no diff hunk lines.
    passed=$(grep -c "all testcases passed." "$of")
    difflines=$(grep -cE "^[<>] |^[0-9]+[acd][0-9]+" "$of")
    if [ "$rc" -eq 124 ]; then
        cls="timeout"
    elif [ "$difflines" -gt 0 ]; then
        cls="diff"
    elif [ "$passed" -gt 0 ]; then
        cls="clean"
    else
        cls="noref"
    fi
    echo -e "$name\t$rc\t$cls\tpassed=$passed\tdifflines=$difflines" >> "$OUT/results.tsv"
    echo "ran $name rc=$rc cls=$cls"
done
echo "DONE"
