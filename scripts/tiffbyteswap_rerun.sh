#!/bin/bash
# Rerun a fixed list of exiv2 legacy shell tests several times inside a secb
# container, saving each pass's full output, to classify a before/after output
# difference as persistent or run-to-run noise for exiv2.cve-2017-17723.
#
# Usage: tiffbyteswap_rerun.sh BINDIR TESTDIR OUTDIR NPASSES
# Writes OUTDIR/pass<N>/<test>.out for N in 1..NPASSES.
set -u
BINDIR="$1"; TESTDIR="$2"; OUTDIR="$3"; NP="$4"
TESTS="bugfixes-test conversions exiv2-test geotag-test icc-test webp-test xmpparser-test"
cd "$TESTDIR" || exit 2
export EXIV2_BINDIR="$BINDIR"
mkdir -p tmp
for p in $(seq 1 "$NP"); do
    mkdir -p "$OUTDIR/pass$p"
    for t in $TESTS; do
        bash ./"$t.sh" > "$OUTDIR/pass$p/$t.out" 2>&1
    done
done
echo "DONE"
