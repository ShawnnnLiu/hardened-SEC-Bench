#!/bin/bash
# Run the gpac.cve-2023-4755 case matrix in one built container and classify
# each run for the ctx->ref_tkw use-after-free invariant.
#
# Usage: scripts/reftkw_cases_run.sh <container> <variant> <logdir>
#
# <container> a running SEC-bench gpac.cve-2023-4755 container after a build,
#   with /testcase/crash000024 (the PoC) and /testcase/clean.mp4 (a valid
#   fragmentable media file) present.
# <variant>   the build name used in the log file names (before, after, gold,
#   assert_before, assert_after, upstream_master).
# <logdir>    logs/gpac.cve-2023-4755
#
# Each case runs MP4Box on one input with one command line, under a 90s
# timeout. The result class per case is:
#   REFTKW-INVARIANT  the instrumented check fired (classified INV)
#   ASAN              an AddressSanitizer report was printed
#   WRONG             the run timed out
#   OK                otherwise (a clean run or a benign MP4Box error)
# Full stderr of every case is saved under <logdir>/variants/<variant>.raw/.
# The per-case classes are written to <logdir>/variants/<variant>.cases.log.
set -u
C=$1 V=$2 LOGDIR=$3
MP4=/src/gpac/bin/gcc/MP4Box
POC=/testcase/crash000024
CLEAN=/testcase/clean.mp4
raw="$LOGDIR/variants/$V.raw"
out="$LOGDIR/variants/$V.cases.log"
mkdir -p "$raw"
: > "$out"
echo "--- oracle: 10 cases, PoC $POC, clean $CLEAN; variant $V" >> "$out"

# case name | input | MP4Box args (an -out in a writable tmp dir is added for muxing cases)
cases=(
  "poc_dash1000|$POC|-dash 1000"
  "poc_dash500|$POC|-dash 500"
  "poc_dash2000|$POC|-dash 2000"
  "poc_dash100|$POC|-dash 100"
  "poc_dash1000_frag500|$POC|-dash 1000 -frag 500"
  "poc_dash1000_live|$POC|-dash 1000 -profile live"
  "poc_dash1000_single|$POC|-dash 1000 -single-file"
  "poc_info|$POC|-info"
  "poc_add|$POC|-add"
  "clean_dash1000|$CLEAN|-dash 1000"
)

for entry in "${cases[@]}"; do
  name=${entry%%|*}; rest=${entry#*|}
  input=${rest%%|*}; args=${rest#*|}
  if [ "$args" = "-info" ]; then
    cmd="$MP4 $args $input"
  else
    cmd="$MP4 $args $input -out out_$name"
  fi
  # fresh writable work dir per case
  docker exec "$C" bash -lc "d=\$(mktemp -d); cd \"\$d\"; timeout 90 $cmd >/dev/null 2>stderr.txt; rc=\$?; echo \"EXIT=\$rc\" >> stderr.txt; cat stderr.txt; rm -rf \"\$d\"/out_* 2>/dev/null" > "$raw/$name.log" 2>&1
  rc_line=$(grep -a '^EXIT=' "$raw/$name.log" | tail -1)
  if grep -aq 'REFTKW-INVARIANT' "$raw/$name.log"; then
    marker=$(grep -a 'REFTKW-INVARIANT' "$raw/$name.log" | head -1)
    echo "$name REFTKW-INVARIANT ${marker}" >> "$out"
  elif grep -aq 'AddressSanitizer' "$raw/$name.log"; then
    asl=$(grep -a 'AddressSanitizer' "$raw/$name.log" | head -1)
    echo "$name ASAN ${asl}" >> "$out"
  elif echo "$rc_line" | grep -aq 'EXIT=124'; then
    echo "$name WRONG timeout" >> "$out"
  else
    echo "$name OK" >> "$out"
  fi
done
echo "summary: $(grep -ac ' OK$' "$out") OK, $(grep -ac ' WRONG' "$out") WRONG, $(grep -ac ' ASAN' "$out") ASAN, $(grep -ac 'REFTKW-INVARIANT' "$out") INV" >> "$out"
cat "$out"
