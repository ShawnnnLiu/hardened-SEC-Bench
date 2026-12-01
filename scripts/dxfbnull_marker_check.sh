#!/bin/bash
# Light check that the dxfbnull assertion marker does not fire on valid input.
# Runs dwg2dxf -b on every tracked example/sample DWG in CONTAINER, writing
# the DXF to a single reused path (small disk footprint), and reports per file
# the exit code and whether a DXFBNULL-INVARIANT marker appeared on stderr.
# Usage: dxfbnull_marker_check.sh CONTAINER
set -u
C="$1"
docker exec "$C" bash -c 'cd /src/libredwg
m=0
for f in test/test-data/example_2000.dwg test/test-data/example_2004.dwg \
         test/test-data/example_2007.dwg test/test-data/example_2010.dwg \
         test/test-data/example_2013.dwg test/test-data/example_2018.dwg \
         test/test-data/example_r13.dwg test/test-data/example_r14.dwg \
         test/test-data/sample_2000.dwg test/test-data/sample_2018.dwg; do
  err=$(programs/dwg2dxf -o /tmp/o.dxf -b -y "$f" 2>&1 >/dev/null); rc=$?
  if echo "$err" | grep -q DXFBNULL-INVARIANT; then mk=FIRED; m=$((m+1)); else mk=none; fi
  echo "$(basename "$f") rc=$rc marker=$mk"
  rm -f /tmp/o.dxf
done
echo "TOTAL markers fired on valid files: $m"'
