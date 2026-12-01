#!/bin/bash
# Run the exiv2 v0.26 bash regression suite (test/Makefile TESTS list) one
# script at a time, saving each script's combined stdout+stderr to
# OUTDIR/<script>.log, for the exiv2.cve-2018-17230 review.
# Usage (inside the container): iccprof_run_tests.sh OUTDIR
# EXIV2_BINDIR is set to the secb build's bin directory so the suite uses
# the ASan binaries that `secb build` produced. The network suites (TESTX),
# the video and eps suites are not in the TESTS list and are not run.
set -u
OUTDIR="$1"
mkdir -p "$OUTDIR"
cd /src/exiv2/test
mkdir -p tmp
export EXIV2_BINDIR=/src/exiv2/build/bin
TESTS="addmoddel.sh bugfixes-test.sh conversions.sh exifdata-test.sh exiv2-test.sh \
geotag-test.sh imagetest.sh icc-test.sh iotest.sh iptctest.sh iso65k-test.sh \
modify-test.sh path-test.sh preview-test.sh stringto-test.sh tiff-test.sh \
webp-test.sh write-test.sh write2-test.sh xmpparser-test.sh"
for p in $TESTS; do
    echo "=== running $p ==="
    # Run with bash explicitly: a few scripts in the v0.26 tree lack the
    # execute bit, which ./ would reject (tiff-test.sh).
    bash "$p" > "$OUTDIR/$p.log" 2>&1
    rc=$?
    echo "$p EXIT $rc" >> "$OUTDIR/$p.log"
    echo "$p rc=$rc"
done
echo "ALL DONE"
