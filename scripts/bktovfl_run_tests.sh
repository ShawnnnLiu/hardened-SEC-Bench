#!/bin/bash
# Run the exiv2 legacy shell test suite (the test/Makefile TESTS list of the
# base commit d8ae4484, v0.26 era) against a cmake build, one script per
# invocation, saving each script's combined stdout+stderr to OUTDIR/<script>.log
# ending in a line "<script> EXIT <rc>". Used for the before/after per-test
# regression comparison of exiv2.cve-2017-14857.
#
# Usage (inside the container): bktovfl_run_tests.sh OUTDIR
# EXIV2_BINDIR points at the secb ASan build's bin directory so the suite uses
# the binaries that `secb build` produced. ASan leak detection is left at the
# secb default (on); both builds get the same leak reports, so the comparison
# is of equal builds. The network suites (TESTX), the video and eps suites are
# not in the TESTS list and are not run.
set -u
OUTDIR="$1"
mkdir -p "$OUTDIR"
cd /src/exiv2/test
mkdir -p tmp
export EXIV2_BINDIR=/src/exiv2/build/bin
TESTS="addmoddel.sh bugfixes-test.sh conversions.sh exifdata-test.sh exiv2-test.sh \
geotag-test.sh imagetest.sh icc-test.sh iotest.sh iptctest.sh iso65k-test.sh \
modify-test.sh path-test.sh preview-test.sh stringto-test.sh tiff-test.sh \
webp-test.sh write-test.sh write2-test.sh xmpparser-test.sh version-test.sh"
for p in $TESTS; do
    echo "=== running $p ==="
    # Run with bash explicitly: a few scripts in the v0.26 tree lack the
    # execute bit, which ./ would reject.
    bash "$p" > "$OUTDIR/$p.log" 2>&1
    rc=$?
    echo "$p EXIT $rc" >> "$OUTDIR/$p.log"
    echo "$p rc=$rc"
done
echo "ALL DONE"
