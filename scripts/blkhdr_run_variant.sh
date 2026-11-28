#!/bin/bash
# Run examples/dwg2svg2 over the generated cases of libredwg.cve-2020-6615
# in a container started from a pre-built image and classify each case.
#
# Usage: blkhdr_run_variant.sh <image> <variant> <logdir> <cases-host-dir> [--instrument]
#
#   <image>         a local built image (…:base or …:after)
#   <variant>       name for the log (before, after, assert_before, assert_after)
#   <logdir>        receives <logdir>/variants/<variant>.cases.log
#   <cases-host-dir> directory of .dwg case files and manifest.tsv on the host
#   --instrument    insert the BLKHDR-INVARIANT check and rebuild examples
#
# Each case runs as `dwg2svg2 -v2 <file>` with ASAN_OPTIONS=detect_leaks=0
# (leaks are not the reported fault and would confound the exit status).
# One result line per case is written: `<case> <class> exit=<rc>`, where
# class is ASAN (a sanitizer report), INV (a BLKHDR-INVARIANT marker), OK
# (exit 0) or WRONG (clean non-zero exit, e.g. a log_error abort). The
# container is secb-libredwg-6615-<variant> and is removed on exit.
set -u
image=$1 variant=$2 logdir=$3 cases=$4
instrument=${5:-}
c=secb-libredwg-6615-$variant
mkdir -p "$logdir/variants"
log="$logdir/variants/$variant.cases.log"
docker rm -f "$c" >/dev/null 2>&1
docker run -d --name "$c" --platform linux/amd64 "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1' EXIT
docker cp "$cases" "$c":/cases >/dev/null
{
  echo "--- variant $variant image $image"
  echo "--- image id $(docker inspect --format '{{.Id}}' "$image")"
  echo "--- HEAD $(docker exec "$c" git -C /src/libredwg rev-parse HEAD)"
  echo "--- git diff --stat"; docker exec "$c" git -C /src/libredwg diff --stat
  if [ "$instrument" = "--instrument" ]; then
    docker cp scripts/blkhdr_instrument.py "$c":/tmp/blkhdr_instrument.py >/dev/null
    echo "--- instrument: $(docker exec "$c" python3 /tmp/blkhdr_instrument.py /src/libredwg/examples/dwg2svg2.c)"
    echo "--- rebuild examples"
    docker exec "$c" bash -lc 'cd /src/libredwg && make -C examples dwg2svg2 >/tmp/mk.out 2>&1; echo rebuild_exit=$?'
  fi
  echo "--- started $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$log" 2>&1
# run the cases
docker exec "$c" bash -lc '
cd /src/libredwg
while IFS=$'"'"'\t'"'"' read -r case file note; do
  [ "$case" = "case" ] && continue
  out=$(ASAN_OPTIONS=detect_leaks=0 timeout 60 ./examples/dwg2svg2 -v2 /cases/"$file" 2>&1)
  rc=$?
  if printf "%s" "$out" | grep -q "AddressSanitizer"; then
    summ=$(printf "%s" "$out" | grep -m1 "SUMMARY: AddressSanitizer")
    echo "$case ASAN exit=$rc $summ"
  elif printf "%s" "$out" | grep -qE "[A-Z]+-INVARIANT"; then
    mark=$(printf "%s" "$out" | grep -m1 -oE "[A-Z]+-INVARIANT[^\"]*")
    echo "$case INV exit=$rc $mark"
  elif [ "$rc" = "0" ]; then
    echo "$case OK"
  elif [ "$rc" = "124" ]; then
    echo "$case WRONG exit=timeout"
  else
    echo "$case WRONG exit=$rc"
  fi
done < /cases/manifest.tsv
' >> "$log" 2>&1
echo "--- finished $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$log"
# summary counts
awk 'NF && $1!~"^---" {c[$2]++} END{printf "summary:"; for(k in c) printf " %s=%d", k, c[k]; print ""}' \
  <(grep -E '^(stock_|poc|sweep_)' "$log") >> "$log"
echo "wrote $log"
tail -1 "$log"
