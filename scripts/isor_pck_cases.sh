#!/bin/bash
# Run the gpac.cve-2023-4679 case matrix inside a built SEC-bench gpac
# container and print one classified line per (input, consumer) run.
#
# Usage: OUTDIR=<dir> isor_pck_cases.sh <container> <build-tag>
#
# Inputs probe the two discard-and-recurse branches of
# isor_reader_get_sample:
#   poc    /testcase/crash000119           RAP_REDUNDANT branch (branch A)
#   svc    svc.264  svcmode=split          scalable-track-change (branch B)
#   shvc   shvc.265 svcmode=split          scalable-track-change (branch B)
#   hockey hockeymatch_test.265 split      scalable (unrelated import crash)
# Consumers: dash (the secb repro command), deca (decode/aggregate to yuv),
# inspect (inspect:deep), dnal (MP4Box -dnal 2).  Scalable layer
# aggregation, which sets ch->next_track, is reached by deca/inspect/dnal.
#
# Each run is classified OK, ASAN:df, ASAN:other(<kind>), MARK:<branch>,
# TIMEOUT or ERR<rc>.  ASAN:df = double-free in gf_filterpacket_del (the
# reported failure class).  MARK:<branch> means the instrumented build's
# ISOR-PCK-ALIAS check fired (faulty state created at that branch).
# Per-run container logs are copied to OUTDIR.
set -u
C=$1
TAG=$2
OUTDIR=${OUTDIR:-/tmp}
MP4=/src/gpac/bin/gcc/MP4Box
GPAC=/src/gpac/bin/gcc/gpac
SCAL=/external_media/scalable
TO=120
mkdir -p "$OUTDIR"

docker exec "$C" bash -c '
set -u
MP4=/src/gpac/bin/gcc/MP4Box
SCAL=/external_media/scalable
mkdir -p /tmp/cases
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1
for pair in svc:svc.264 shvc:shvc.265 hockey:hockeymatch_test.265; do
  n=${pair%%:*}; f=${pair##*:}
  if [ ! -s /tmp/cases/${n}_split.mp4 ]; then
    $MP4 -add $SCAL/$f:svcmode=split -new /tmp/cases/${n}_split.mp4 \
      >/tmp/cases/${n}_add.log 2>&1 || true
  fi
done
'

classify() { # hostlog rc
  local log=$1 rc=$2
  if grep -q "ISOR-PCK-ALIAS" "$log" 2>/dev/null; then
    echo "MARK:$(grep -m1 -o 'branch=[a-z]*' "$log" | head -1 | cut -d= -f2)"
  elif grep -q "ERROR: AddressSanitizer" "$log" 2>/dev/null; then
    if grep -q "double-free" "$log" && grep -q "gf_filterpacket_del" "$log"; then
      echo "ASAN:df"
    else
      echo "ASAN:other($(grep -m1 -oE 'AddressSanitizer: [a-z-]+' "$log" | awk '{print $2}'))"
    fi
  elif [ "$rc" = 124 ]; then echo "TIMEOUT"
  elif [ "$rc" = 0 ]; then echo "OK"
  else echo "ERR$rc"; fi
}

run() { # name consumer cmd...
  local name=$1 cons=$2; shift 2
  local clog=/tmp/cases/${name}_${cons}_${TAG}.log
  local hlog=$OUTDIR/${name}_${cons}_${TAG}.log
  docker exec "$C" bash -c "export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1; timeout $TO $* >'$clog' 2>&1"
  local rc=$?
  docker exec "$C" cat "$clog" > "$hlog" 2>/dev/null
  printf '%-8s %-8s %s\n' "$name" "$cons" "$(classify "$hlog" "$rc")"
}

echo "# cases tag=$TAG container=$C  $(date -u +%FT%TZ)"
run poc dash "$MP4 -dash 1000 -out /dev/null /testcase/crash000119"
for n in svc shvc hockey; do
  f=/tmp/cases/${n}_split.mp4
  run $n dash    "$MP4 -dash 1000 -out /dev/null $f"
  run $n deca    "$GPAC -i $f -o /tmp/cases/${n}_${TAG}.yuv"
  run $n inspect "$GPAC -i $f inspect:deep:allp"
  run $n dnal    "$MP4 -dnal 2 $f -out /tmp/cases/${n}_${TAG}_dnal.mp4"
done
