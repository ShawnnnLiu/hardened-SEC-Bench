#!/bin/bash
# Build a gpac.cve-2023-4681 variant in a fresh container and run the four
# PoC crash files, classifying each by its sanitizer report.
#
# Usage: scripts/dashavi_run_variant.sh <variant> <diff|none|dev> <logdir> <subdir>
#
# <variant> names the container (secb-gpac-4681-v-<variant>) and the output
# files. <diff> is a unified diff applied with "git apply" before building;
# "none" builds the base unchanged; "dev" applies patches/gpac.cve-2023-4681.diff.
# <logdir> is logs/gpac.cve-2023-4681; <subdir> is "ablation" or "variants".
# Writes <logdir>/<subdir>/<variant>.cases.log (one "<case> <class>" line per
# crash file) and the full output of each run to <logdir>/<subdir>/<variant>.raw/.
# A run is ASAN if it prints an AddressSanitizer error, INV if it prints a
# <NAME>-INVARIANT marker, else OK. The container is removed at the end.
set -u
variant=$1; diff=$2; logdir=$3; subdir=$4
img=hwiwonlee/secb.eval.x86_64.gpac.cve-2023-4681:latest
c=secb-gpac-4681-v-$variant
cases="crash000004 crash000007 crash000014 crash000069"
out="$logdir/$subdir"
raw="$out/$variant.raw"
mkdir -p "$raw"
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --platform linux/amd64 --name "$c" "$img" sleep infinity >/dev/null

case "$diff" in
  none) : ;;
  dev)  docker cp patches/gpac.cve-2023-4681.diff "$c:/tmp/v.diff"
        docker exec "$c" bash -c 'cd /src/gpac && git apply /tmp/v.diff' ;;
  *)    docker cp "$diff" "$c:/tmp/v.diff"
        docker exec "$c" bash -c 'cd /src/gpac && git apply /tmp/v.diff' ;;
esac
ap=$?
if [ "$ap" -ne 0 ]; then
  echo "APPLY-FAILED" > "$out/$variant.cases.log"
  docker rm -f "$c" >/dev/null 2>&1 || true
  exit 0
fi

docker exec "$c" bash -c 'cd /src/gpac && secb build' > "$raw/build.log" 2>&1
if ! grep -q 'BUILD COMPLETED SUCCESSFULLY' "$raw/build.log"; then
  echo "BUILD-FAILED" > "$out/$variant.cases.log"
  docker rm -f "$c" >/dev/null 2>&1 || true
  exit 0
fi

: > "$out/$variant.cases.log"
for f in $cases; do
  docker exec "$c" bash -c "cd /src/gpac && ./bin/gcc/MP4Box -dash 1000 /testcase/$f" > "$raw/$f.log" 2>&1
  if grep -q 'ERROR: AddressSanitizer' "$raw/$f.log"; then
    cls=ASAN
  elif grep -qE '[A-Z]+-INVARIANT' "$raw/$f.log"; then
    cls=$(grep -oE '[A-Z]+-INVARIANT' "$raw/$f.log" | head -1)
  else
    cls=OK
  fi
  echo "$f $cls" >> "$out/$variant.cases.log"
done
docker rm -f "$c" >/dev/null 2>&1 || true
