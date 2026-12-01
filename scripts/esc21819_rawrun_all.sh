#!/bin/bash
# Capture the complete per-case output of the scripts/escape_cases.py case
# set on each build of libredwg.cve-2020-21819, so that every ASAN, marker
# and WRONG cell keeps its full sanitizer/stdout/stderr text (brief point 3).
# For each build it starts a fresh container from the built base image,
# applies the build's diffs, recompiles with make -j, runs
# scripts/esc21819_rawrun.py (which calls scripts/escape_cases.py unchanged),
# and copies RAW_DIR out to logs/libredwg.cve-2020-21819/variants/<build>.raw.
#
# Usage: esc21819_rawrun_all.sh <cpuset> <issue182 dir> [build...]
#   build: before after gold assert_before assert_after (default: all)
set -eu
cpu=$1 inputs=$2; shift 2
img=secb.built.x86_64.libredwg.cve-2020-21819:base
out=logs/libredwg.cve-2020-21819/variants
dev=patches/libredwg.cve-2020-21819.diff
gold=patches/libredwg.cve-2020-21819.gold.diff
inv=scripts/escape_invariant.diff
here=$(cd "$(dirname "$0")" && pwd)
opts="--cpuset-cpus $cpu --memory 4g --memory-swap 4g"
builds=("$@"); [ ${#builds[@]} -gt 0 ] || builds=(before after gold assert_before assert_after)
for b in "${builds[@]}"; do
  case $b in
    before) diffs=() ;;
    after) diffs=("$dev") ;;
    gold) diffs=("$gold") ;;
    assert_before) diffs=("$inv") ;;
    assert_after) diffs=("$dev" "$inv") ;;
    *) echo "unknown build $b" >&2; exit 2 ;;
  esac
  c=secb-libredwg-21819-raw_$b
  docker rm -f "$c" >/dev/null 2>&1 || true
  # shellcheck disable=SC2086
  docker run -d --name "$c" --platform linux/amd64 $opts "$img" sleep infinity >/dev/null
  docker exec "$c" bash -c 'test -f /testcase/poc.dwg || cp /testcase/poc /testcase/poc.dwg' >/dev/null 2>&1 || true
  docker exec "$c" mkdir -p /tmp/scripts/inputs
  docker cp "$here/escape_cases.py" "$c:/tmp/scripts/escape_cases.py"
  docker cp "$here/esc21819_rawrun.py" "$c:/tmp/scripts/esc21819_rawrun.py"
  docker cp "$here/escape_driver.c" "$c:/tmp/scripts/escape_driver.c"
  docker cp "$inputs/." "$c:/tmp/scripts/inputs"
  i=0
  for d in ${diffs[@]+"${diffs[@]}"}; do
    i=$((i+1)); docker cp "$d" "$c:/tmp/v$i.diff"
    docker exec "$c" bash -c "cd /src/libredwg && git apply /tmp/v$i.diff"
  done
  docker exec "$c" bash -c 'cd /src/libredwg && make -j$(nproc)' >/dev/null 2>&1 || { echo "$b: build FAIL"; docker rm -f "$c" >/dev/null; continue; }
  docker exec -e RAW_DIR=/tmp/raw -e INPUTS=/tmp/scripts/inputs -e RAW_SAVE=nonok "$c" \
    bash -c 'python3 -B /tmp/scripts/esc21819_rawrun.py' > "$out/$b.raw.summary.log" 2>&1 || true
  rm -rf "$out/$b.raw"; mkdir -p "$out/$b.raw"
  docker cp "$c:/tmp/raw/." "$out/$b.raw/" 2>/dev/null || true
  echo "$b: $(tail -1 "$out/$b.raw.summary.log") ; raw files $(ls "$out/$b.raw" | wc -l)"
  docker rm -f "$c" >/dev/null
done
