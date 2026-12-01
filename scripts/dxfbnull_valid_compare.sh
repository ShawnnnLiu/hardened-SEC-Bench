#!/bin/bash
# Compare dwg2dxf -b (binary DXF) output of a built libredwg tree on every
# tracked example/sample DWG, to check the developer patch of
# libredwg.cve-2021-28236 for a patch-introduced regression on valid input.
# Usage: dxfbnull_valid_compare.sh CONTAINER OUTDIR_IN_CONTAINER
# Prints one line per file: <name> rc=<exit> sha=<sha of dxf> bytes=<n>
set -u
C="$1"
OUT="$2"
docker exec "$C" bash -c "mkdir -p $OUT; cd /src/libredwg
for f in test/test-data/example_2000.dwg test/test-data/example_2004.dwg \
         test/test-data/example_2007.dwg test/test-data/example_2010.dwg \
         test/test-data/example_2013.dwg test/test-data/example_2018.dwg \
         test/test-data/example_r13.dwg test/test-data/example_r14.dwg \
         test/test-data/sample_2000.dwg test/test-data/sample_2018.dwg; do
  b=\$(basename \$f .dwg)
  programs/dwg2dxf -o $OUT/\$b.dxf -b -y \$f >$OUT/\$b.err 2>&1
  rc=\$?
  s=\$(sha256sum $OUT/\$b.dxf 2>/dev/null | cut -c1-16)
  n=\$(stat -c%s $OUT/\$b.dxf 2>/dev/null || echo NA)
  asan=\$(grep -c 'AddressSanitizer' $OUT/\$b.err)
  echo \"\$b rc=\$rc sha=\$s bytes=\$n asan=\$asan\"
done"
