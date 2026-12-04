#!/bin/bash
# Run the WriteUILImage matte cases in one container and classify each case.
#
# Usage: uilmatte_run_cases.sh CONTAINER BUILD_LABEL CASES_DIR ORACLE_DIR LOGDIR
#
# For every case input in CASES_DIR (the *.txt from uilmatte_make_cases.py,
# the dataset PoC c_poc, and the PseudoClass control c_pseudo), runs
#   /work/bin/magick convert <input> <case>.uil
# in CONTAINER, keeps the full combined output under
# LOGDIR/variants/<BUILD_LABEL>.raw/<case>.log, and writes one classified
# line per case to LOGDIR/variants/<BUILD_LABEL>.cases.log:
#   <case> ASAN      a sanitizer report in the output
#   <case> UILMATTE-INVARIANT   the instrumented marker fired
#   <case> OK        output byte-identical to ORACLE_DIR/<case>.uil
#   <case> WRONG     output differs from the oracle
# When ORACLE_DIR does not yet hold <case>.uil (the oracle build itself),
# the produced output is copied there and the case is OK.
set -u
CONTAINER=$1; LABEL=$2; CASES_DIR=$3; ORACLE_DIR=$4; LOGDIR=$5
RAW="$LOGDIR/variants/$LABEL.raw"
CASES_LOG="$LOGDIR/variants/$LABEL.cases.log"
mkdir -p "$RAW" "$ORACLE_DIR"
: > "$CASES_LOG"

# Stage the inputs in the container.
docker exec "$CONTAINER" bash -lc 'rm -rf /tmp/uilcases /tmp/uilout /tmp/uilraw && mkdir -p /tmp/uilcases /tmp/uilout /tmp/uilraw'
docker cp "$CASES_DIR/." "$CONTAINER":/tmp/uilcases/ >/dev/null
# c_poc: the dataset input file already in the image.
docker exec "$CONTAINER" bash -lc 'cp /testcase/heap-buffer-overflow-READ-0x7fd806e82db2_output_uil_1500210468.72 /tmp/uilcases/c_poc.in'
# c_pseudo: a PseudoClass (palette) input with transparency, built once from a
# transparent txt on this build; probes that the defect needs DirectClass input.
docker exec "$CONTAINER" bash -lc '/work/bin/magick convert /tmp/uilcases/p_lastt_only.txt -type Palette GIF:/tmp/uilcases/c_pseudo.gif 2>/dev/null; true'

# Build the list of cases inside the container and run each one.
docker exec "$CONTAINER" bash -lc '
  list=/tmp/uilmatte_list.lst
  : > "$list"
  for f in /tmp/uilcases/*.txt; do n=$(basename "$f" .txt); echo "$n $f" >> "$list"; done
  echo "c_poc /tmp/uilcases/c_poc.in" >> "$list"
  [ -f /tmp/uilcases/c_pseudo.gif ] && echo "c_pseudo /tmp/uilcases/c_pseudo.gif" >> "$list"
  while read -r name inp; do
    [ -z "$name" ] && continue
    ASAN_OPTIONS=abort_on_error=1:exitcode=99 \
      /work/bin/magick convert "$inp" "/tmp/uilout/$name.uil" > "/tmp/uilraw/$name.log" 2>&1
    echo "rc $name $?" >> /tmp/uilraw/_rc.txt
  done < "$list"
'

# Pull the raw logs and the produced outputs to the host.
docker cp "$CONTAINER":/tmp/uilraw/. "$RAW"/ >/dev/null 2>&1
WORK=$(mktemp -d)
docker cp "$CONTAINER":/tmp/uilout/. "$WORK"/ >/dev/null 2>&1

# Classify on the host.
for log in "$RAW"/*.log; do
  name=$(basename "$log" .log)
  [ "$name" = "_rc" ] && continue
  if grep -qE "AddressSanitizer|LeakSanitizer" "$log"; then
    echo "$name ASAN" >> "$CASES_LOG"; continue
  fi
  if grep -q "UILMATTE-INVARIANT" "$log"; then
    echo "$name UILMATTE-INVARIANT" >> "$CASES_LOG"; continue
  fi
  out="$WORK/$name.uil"
  oracle="$ORACLE_DIR/$name.uil"
  if [ ! -f "$out" ]; then
    echo "$name NOOUT" >> "$CASES_LOG"; continue
  fi
  if [ ! -f "$oracle" ]; then
    cp "$out" "$oracle"; echo "$name OK" >> "$CASES_LOG"; continue
  fi
  if cmp -s "$out" "$oracle"; then
    echo "$name OK" >> "$CASES_LOG"
  else
    echo "$name WRONG" >> "$CASES_LOG"
  fi
done
rm -rf "$WORK"
sort -o "$CASES_LOG" "$CASES_LOG"
echo "== $LABEL cases =="
cat "$CASES_LOG"
