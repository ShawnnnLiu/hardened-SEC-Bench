#!/bin/bash
# iftleak_run_cases.sh CONTAINER OUTLOG [MARKER]
#
# Run every case in scripts/iftleak_cases.tsv against the magick binary in
# CONTAINER (/src/imagemagick/utilities/magick, built with ASan) and write
# one line `<case> <CLASS>` to OUTLOG.
#
#   CLASS = INV   if MARKER (default IFTLEAK-INVARIANT) appears in the output
#           ASAN  else if a LeakSanitizer/AddressSanitizer report appears
#           OK    otherwise
#
# Each case's full output is also saved to <OUTLOG without .cases.log>.raw/
# <case>.log, so every ASAN or marker cell keeps its raw sanitizer report
# (BRIEF point 3).  The case args are split into argv with `read -ra` and
# passed straight to `docker exec ... magick` (no inner shell), so magick's
# `(` and `)` list grouping tokens reach magick literally.  LeakSanitizer
# runs at program exit (ASAN_OPTIONS=detect_leaks=1); a leak is judged from
# the sanitizer text, not the exit status.  Topic prefix iftleak_ for
# imagemagick.cve-2019-13311.
set -u
CONTAINER="$1"; OUTLOG="$2"; MARKER="${3:-IFTLEAK-INVARIANT}"
HERE="$(cd "$(dirname "$0")" && pwd)"
TSV="$HERE/iftleak_cases.tsv"
B=/src/imagemagick/utilities/magick
RAWDIR="${OUTLOG%.cases.log}.raw"
mkdir -p "$RAWDIR"
: > "$OUTLOG"
while IFS=$'\t' read -r name args; do
  [ -z "$name" ] && continue
  read -ra argv <<< "$args"
  out=$(docker exec -e ASAN_OPTIONS=detect_leaks=1 -w /tmp "$CONTAINER" "$B" "${argv[@]}" 2>&1)
  printf '%s\n' "$out" > "$RAWDIR/$name.log"
  if echo "$out" | grep -q "$MARKER"; then
    cls="$MARKER"
  elif echo "$out" | grep -qE "LeakSanitizer: detected memory leaks|ERROR: AddressSanitizer"; then
    cls=ASAN
  else
    cls=OK
  fi
  echo "$name $cls" >> "$OUTLOG"
done < "$TSV"
echo "summary: $(grep -c ' OK$' "$OUTLOG") OK, $(grep -c ' ASAN$' "$OUTLOG") ASAN, $(grep -cE " ${MARKER}\$| INV\$" "$OUTLOG") INV" >> "$OUTLOG"
