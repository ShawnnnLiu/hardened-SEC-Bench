#!/bin/bash
# Build a gpac.cve-2023-4681 assertion variant (base or developer patch, plus
# the four invariant markers) and run the four PoC crash files.
#
# Usage: scripts/dashavi_assert_variant.sh <variant> <base|dev> <logdir>
#
# Inserts the markers with scripts/dashavi_insert_invariant.py, builds, and
# records <logdir>/variants/<variant>.cases.log (one "<case> <class>" line)
# and the raw output of each run under <logdir>/variants/<variant>.raw/.
# A run is INV (with the marker name) if a <NAME>-INVARIANT marker printed,
# ASAN on a sanitizer report, else OK. The container is removed at the end.
set -u
variant=$1; which=$2; logdir=$3
img=hwiwonlee/secb.eval.x86_64.gpac.cve-2023-4681:latest
c=secb-gpac-4681-v-$variant
cases="crash000004 crash000007 crash000014 crash000069"
out="$logdir/variants"; raw="$out/$variant.raw"
mkdir -p "$raw"
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --platform linux/amd64 --name "$c" "$img" sleep infinity >/dev/null
if [ "$which" = dev ]; then
  docker cp patches/gpac.cve-2023-4681.diff "$c:/tmp/v.diff"
  docker exec "$c" bash -c 'cd /src/gpac && git apply /tmp/v.diff' || { echo "APPLY-FAILED" > "$out/$variant.cases.log"; docker rm -f "$c" >/dev/null 2>&1; exit 0; }
fi
docker cp scripts/dashavi_insert_invariant.py "$c:/tmp/ins.py"
docker exec "$c" bash -c 'cd /src/gpac && python3 -I /tmp/ins.py /src/gpac' > "$raw/insert.log" 2>&1
docker exec "$c" bash -c 'cd /src/gpac && secb build' > "$raw/build.log" 2>&1
if ! grep -q 'BUILD COMPLETED SUCCESSFULLY' "$raw/build.log"; then
  echo "BUILD-FAILED" > "$out/$variant.cases.log"; docker rm -f "$c" >/dev/null 2>&1; exit 0
fi
: > "$out/$variant.cases.log"
for f in $cases; do
  docker exec "$c" bash -c "cd /src/gpac && ./bin/gcc/MP4Box -dash 1000 /testcase/$f" > "$raw/$f.log" 2>&1
  if grep -qE '[A-Z]+-INVARIANT' "$raw/$f.log"; then
    cls=$(grep -oE '[A-Z]+-INVARIANT' "$raw/$f.log" | head -1)
  elif grep -q 'ERROR: AddressSanitizer' "$raw/$f.log"; then
    cls=ASAN
  else
    cls=OK
  fi
  echo "$f $cls" >> "$out/$variant.cases.log"
done
docker rm -f "$c" >/dev/null 2>&1 || true
