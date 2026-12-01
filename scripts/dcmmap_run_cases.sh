#!/bin/bash
# Run a magick binary over the dcmmap cases and classify each as OK or ASAN.
#
# Usage: dcmmap_run_cases.sh CONTAINER MAGICK CASEDIR OUTLOG RAWDIR [MODE]
#
# CONTAINER  docker container to exec in
# MAGICK     path to the magick binary inside the container
# CASEDIR    directory inside the container holding the .dcm case files
# OUTLOG     path on the host for the one-line-per-case classification
# RAWDIR     directory on the host for each case's full output
# MODE       "assert" to classify a fired DCMMAP-INVARIANT marker as INV
#
# A case leaks iff its output contains "LeakSanitizer: detected memory
# leaks"; that is the oracle (LeakSanitizer is part of AddressSanitizer).
# Each case runs `magick convert CASE out.png` except identify_* which runs
# `magick identify CASE`.  The full output of every case is saved under
# RAWDIR for the memory-safety cells (BRIEF point 3).
set -u
C="$1"; MAGICK="$2"; CASEDIR="$3"; OUTLOG="$4"; RAWDIR="$5"; MODE="${6:-}"
mkdir -p "$RAWDIR"
: > "$OUTLOG"

# case name -> dcm file and command
declare -A FILE=(
  [provided_n1]=leak1.dcm [provided_n2]=leak2.dcm [provided_n3]=leak3.dcm
  [repeat_red]=repeat_red.dcm [repeat_green]=repeat_green.dcm
  [repeat_blue]=repeat_blue.dcm [repeat_gray]=repeat_gray.dcm
  [count1_blue]=count1_blue.dcm [identify_blue]=repeat_blue.dcm
)
ORDER=(provided_n1 provided_n2 provided_n3 repeat_red repeat_green repeat_blue repeat_gray count1_blue identify_blue)

for name in "${ORDER[@]}"; do
  f="${FILE[$name]}"
  if [[ "$name" == identify_* ]]; then
    cmd="$MAGICK identify $CASEDIR/$f"
  else
    cmd="$MAGICK convert $CASEDIR/$f /tmp/${name}.png"
  fi
  out=$(docker exec "$C" bash -lc "$cmd" 2>&1)
  echo "$out" > "$RAWDIR/${name}.log"
  leak=0; marker=0
  grep -q "LeakSanitizer: detected memory leaks" "$RAWDIR/${name}.log" && leak=1
  grep -q "DCMMAP-INVARIANT" "$RAWDIR/${name}.log" && marker=1
  if [[ "$MODE" == assert && $marker -eq 1 ]]; then
    bytes=$(grep -oE "[0-9]+ byte\(s\) leaked" "$RAWDIR/${name}.log" | head -1)
    echo "$name INV DCMMAP-INVARIANT ${bytes}" >> "$OUTLOG"
  elif [[ $leak -eq 1 ]]; then
    bytes=$(grep -oE "[0-9]+ byte\(s\) leaked in [0-9]+ allocation" "$RAWDIR/${name}.log" | head -1)
    echo "$name ASAN ${bytes}" >> "$OUTLOG"
  else
    echo "$name OK" >> "$OUTLOG"
  fi
done
cat "$OUTLOG"
