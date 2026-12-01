#!/bin/bash
# Run the generated Modbus frames of libmodbus.cve-2022-0367 against a built
# tests/unit-test-server in a container started from a pre-built image, and
# classify each case.
#
# Usage: warr_run_variant.sh <image> <variant> <logdir> <cases-host-dir> [--instrument]
#
#   <image>          a local built image (:base or :after)
#   <variant>        name for the log (before, after, assert_before, assert_after)
#   <logdir>         receives <logdir>/variants/<variant>.cases.log
#   <cases-host-dir> directory of <case>.bin files and manifest.tsv on the host
#   --instrument     insert the WARR-INVARIANT check and rebuild libmodbus
#
# Each case runs one fresh unit-test-server, waits, sends the frame with nc,
# reads the server's combined output and classifies: ASAN (a sanitizer
# report), INV (a WARR-INVARIANT marker), or OK (no report).  The full
# per-case server output is kept under <logdir>/variants/<variant>.raw/.
# The container is secb-libmodbus-0367-<variant> and is removed on exit.
set -u
image=$1 variant=$2 logdir=$3 cases=$4
instrument=${5:-}
c=secb-libmodbus-0367-$variant
mkdir -p "$logdir/variants"
log="$logdir/variants/$variant.cases.log"
raw="$logdir/variants/$variant.raw"
rm -rf "$raw"; mkdir -p "$raw"
docker rm -f "$c" >/dev/null 2>&1
docker run -d --name "$c" --platform linux/amd64 "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1' EXIT
docker cp "$cases" "$c":/cases >/dev/null
build_status=OK
{
  echo "--- variant $variant image $image"
  echo "--- image id $(docker inspect --format '{{.Id}}' "$image")"
  echo "--- HEAD $(docker exec "$c" git -C /src/libmodbus rev-parse HEAD)"
  echo "--- git diff --stat"; docker exec "$c" git -C /src/libmodbus diff --stat
  if [ "$instrument" = "--instrument" ]; then
    docker cp scripts/warr_instrument.py "$c":/tmp/warr_instrument.py >/dev/null
    echo "--- instrument: $(docker exec "$c" python3 /tmp/warr_instrument.py /src/libmodbus/src/modbus.c)"
    echo "--- rebuild libmodbus"
    docker exec "$c" bash -lc 'cd /src/libmodbus && make -j"$(nproc)" >/tmp/mk.out 2>&1; echo rebuild_exit=$?'
  fi
  echo "--- started $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$log" 2>&1

# The per-case loop writes one result line per case to stdout (appended to
# the cases log); its stderr (shell job-control notices for the aborting
# server) is routed to a separate noise file so the cases log stays clean.
docker exec "$c" bash -c '
cd /src/libmodbus/tests
rm -rf /tmp/warr_raw; mkdir -p /tmp/warr_raw
while IFS=$'"'"'\t'"'"' read -r case file note; do
  [ "$case" = "case" ] && continue
  srv=/tmp/warr_raw/$case.log
  ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 ./unit-test-server > "$srv" 2>&1 &
  pid=$!
  sleep 0.7
  timeout 4 nc -w2 -N 127.0.0.1 1502 < /cases/"$file" > /dev/null 2>&1
  sleep 0.4
  if grep -q "AddressSanitizer" "$srv"; then
    summ=$(grep -m1 "SUMMARY: AddressSanitizer" "$srv")
    echo "$case ASAN $summ"
  elif grep -q "WARR-INVARIANT" "$srv"; then
    mark=$(grep -m1 -oE "WARR-INVARIANT[^\"]*" "$srv")
    echo "$case INV $mark"
  else
    echo "$case OK"
  fi
  kill "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
done < /cases/manifest.tsv
' >> "$log" 2>>"$raw/_loop.stderr"
echo "--- finished $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$log"
# copy the per-case raw server output out
docker cp "$c":/tmp/warr_raw/. "$raw" >/dev/null 2>&1
# summary counts over the result lines only (field 2 is a result class)
summary=$(awk '$2=="OK"||$2=="ASAN"||$2=="INV"{c[$2]++} END{s="summary:"; for(k in c) s=s" "k"="c[k]; print s}' "$log")
echo "$summary" >> "$log"
# one line for variants.log
cases_summ=$(echo "$summary" | sed 's/^summary: //')
echo "$variant | image $image | build=$build_status | poc=- | digest=- | cases: $cases_summ | tests: -" >> "$logdir/variants.log"
echo "wrote $log"
tail -2 "$log"
