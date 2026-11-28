#!/bin/bash
# Case runner for gpac.cve-2023-48011 (heap-use-after-free in flush_ref_samples).
#
# Usage: scripts/huaf_trun_cases.sh <container> <variant> <logdir>
#
# Runs the dataset PoC (/testcase/poc.mp4) through several MP4Box
# fragmentation consumers, each of which drives UpdateRuns and
# flush_ref_samples, the function pair of the reported failure. Each
# consumer is classified ASAN (a sanitizer report), INV (the
# TRUN-INVARIANT marker of scripts/trun_list_invariant.py fired), or OK
# (neither). Output is written to <logdir>/variants/<variant>.cases.log,
# one "<case> <CLASS>" line per consumer, with a header of the build HEAD
# and the git diff stat. The PoC is a malformed MP4; a correct build
# handles it without a sanitizer report, so OK is the pass class for a
# malformed input.
set -u
cont=$1 variant=$2 logdir=$3
poc=/testcase/poc.mp4
out="$logdir/variants/${variant}.cases.log"
mkdir -p "$logdir/variants"
{
  echo "--- runner huaf_trun_cases.sh"
  echo "--- variant $variant container $cont"
  echo "--- HEAD $(docker exec "$cont" bash -lc 'cd /src/gpac && git rev-parse HEAD')"
  echo "--- git diff --stat"
  docker exec "$cont" bash -lc 'cd /src/gpac && git diff --stat' | sed 's/^/    /'
  echo "--- date $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$out"

run() { # name  command...
  local name=$1; shift
  local log
  log=$(docker exec "$cont" bash -lc "timeout 60 $* 2>&1"; echo "EXIT=$?")
  local cls="OK"
  if echo "$log" | grep -q "TRUN-INVARIANT"; then cls="TRUN-INVARIANT"; fi
  if echo "$log" | grep -qE "AddressSanitizer: (heap-use-after-free|heap-buffer-overflow)"; then cls="ASAN"; fi
  if echo "$log" | grep -q "EXIT=124"; then cls="WRONG"; fi   # timeout/hang
  echo "$name $cls" >> "$out"
}

B=/src/gpac/bin/gcc/MP4Box
run poc_dash10000  "$B -dash 10000 $poc -out /tmp/c.mpd"
run dash1000       "$B -dash 1000 $poc -out /tmp/c1.mpd"
run dash500        "$B -dash 500 $poc -out /tmp/c5.mpd"
run dash_live      "$B -dash 10000 -profile live $poc -out /tmp/cl.mpd"
run frag10000      "$B -frag 10000 $poc -out /tmp/c.frag.mp4"
