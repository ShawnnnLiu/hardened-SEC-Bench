#!/bin/bash
# Run the exiv2 legacy shell test suite (the test/ directory TESTS list of the
# base commit fa449a4d, v0.26) inside a secb container against a cmake build,
# one test per invocation, recording the exit code and full output per test.
# Used for the before/after per-test regression comparison of
# exiv2.cve-2017-17723. Mirrors scripts/pngkey_run_tests.sh but runs inside the
# container (the built binaries live there) and takes the test directory as an
# argument rather than deriving it from the script path.
#
# Usage: tiffbyteswap_run_tests.sh BINDIR OUTDIR TESTDIR
#   BINDIR   directory of the built binaries (e.g. /src/exiv2/build/bin)
#   OUTDIR   directory for <test>.out files and the summary file
#   TESTDIR  the exiv2 test directory (e.g. /src/exiv2/test)
# Writes OUTDIR/summary.txt with one line "<test> rc=<code>" per test.
# ASAN leak detection is left at the secb default; both builds get the same
# reports, so the per-test comparison is of equal builds.
set -u
BINDIR="$1"
OUTDIR="$2"
TESTDIR="$3"
TESTS="addmoddel.sh bugfixes-test.sh conversions.sh exifdata-test.sh \
exiv2-test.sh geotag-test.sh imagetest.sh icc-test.sh iotest.sh iptctest.sh \
iso65k-test.sh modify-test.sh path-test.sh preview-test.sh stringto-test.sh \
tiff-test.sh webp-test.sh write-test.sh write2-test.sh xmpparser-test.sh"
mkdir -p "$OUTDIR"
cd "$TESTDIR" || exit 2
export EXIV2_BINDIR="$BINDIR"
mkdir -p tmp
: > "$OUTDIR/summary.txt"
for t in $TESTS; do
    name="${t%.sh}"
    if [ ! -f "$t" ]; then
        echo "$name rc=MISSING" >> "$OUTDIR/summary.txt"
        continue
    fi
    bash ./"$t" > "$OUTDIR/$name.out" 2>&1
    rc=$?
    echo "$name rc=$rc" >> "$OUTDIR/summary.txt"
done
echo "DONE"
