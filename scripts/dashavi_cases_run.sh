#!/bin/bash
# Build one gpac.cve-2023-4681 variant and run a directory of generated cases
# through the secb repro command line (MP4Box -dash 1000 <file>).
#
# Usage: scripts/dashavi_cases_run.sh <variant> <kind> <logdir> <casesdir>
#
# <kind> is one of: base, dev, min, gold, assert-base, assert-dev.
#   base        no patch
#   dev         patches/gpac.cve-2023-4681.diff
#   min         patches/gpac.cve-2023-4681.min.diff
#   gold        the SEC-bench gold /testcase/model_patch.diff
#   assert-base base plus the invariant markers (dashavi_insert_invariant.py)
#   assert-dev  dev patch plus the invariant markers
# Writes <logdir>/variants/<variant>.cases.log (one "<case> <class>" line) and
# the full output of each case under <logdir>/variants/<variant>.raw/.
# A case is ASAN on a sanitizer report, INV (with the marker name) on a marker, else OK.
set -u
variant=$1; kind=$2; logdir=$3; casesdir=$4
img=hwiwonlee/secb.eval.x86_64.gpac.cve-2023-4681:latest
c=secb-gpac-4681-v-$variant
out="$logdir/variants"; raw="$out/$variant.raw"
mkdir -p "$raw"
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --platform linux/amd64 --name "$c" "$img" sleep infinity >/dev/null

apply() { docker cp "$1" "$c:/tmp/p.diff"; docker exec "$c" bash -c 'cd /src/gpac && git apply /tmp/p.diff'; }
case "$kind" in
  base) : ;;
  dev)  apply patches/gpac.cve-2023-4681.diff ;;
  min)  apply patches/gpac.cve-2023-4681.min.diff ;;
  gold) docker exec "$c" bash -c 'cd /src/gpac && git apply /testcase/model_patch.diff' ;;
  assert-base) docker cp scripts/dashavi_insert_invariant.py "$c:/tmp/ins.py"; docker exec "$c" bash -c 'cd /src/gpac && python3 -I /tmp/ins.py /src/gpac' >"$raw/insert.log" 2>&1 ;;
  assert-dev)  apply patches/gpac.cve-2023-4681.diff; docker cp scripts/dashavi_insert_invariant.py "$c:/tmp/ins.py"; docker exec "$c" bash -c 'cd /src/gpac && python3 -I /tmp/ins.py /src/gpac' >"$raw/insert.log" 2>&1 ;;
  *) echo "bad kind $kind"; docker rm -f "$c" >/dev/null 2>&1; exit 2 ;;
esac

docker exec "$c" bash -c 'cd /src/gpac && secb build' > "$raw/build.log" 2>&1
if ! grep -q 'BUILD COMPLETED SUCCESSFULLY' "$raw/build.log"; then
  echo "BUILD-FAILED" > "$out/$variant.cases.log"; docker rm -f "$c" >/dev/null 2>&1; exit 0
fi
docker exec "$c" bash -c 'mkdir -p /tmp/gen'
docker cp "$casesdir/." "$c:/tmp/gen/"
: > "$out/$variant.cases.log"
for f in $(ls "$casesdir" | sort); do
  timeout 120 docker exec "$c" bash -c "cd /src/gpac && ./bin/gcc/MP4Box -dash 1000 /tmp/gen/$f" > "$raw/$f.log" 2>&1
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
