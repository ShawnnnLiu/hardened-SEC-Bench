#!/bin/bash
# latread_run_cases.sh CONTAINER OUTLOG [MARKER]
#
# Run every case in scripts/latread_cases.tsv against the magick binary in
# CONTAINER (/src/imagemagick/utilities/magick, built with ASan) and write
# one line `<case> <CLASS>` to OUTLOG.
#
#   CLASS = INV   if MARKER (default LATREAD-INVARIANT) appears in the output
#           ASAN  else if an AddressSanitizer report appears
#           OK    otherwise
#
# The case args are split into argv with `read -ra` and passed straight to
# `docker exec ... magick` (no inner shell), so magick's `(` and `)` list
# grouping tokens reach magick literally instead of being read as shell
# syntax.  The reported defect is a heap-buffer-overflow read in
# AdaptiveThresholdImage, so a case crashes iff the output contains an
# AddressSanitizer report; it is judged from the sanitizer text, not the
# exit status (ASAN_OPTIONS=detect_leaks=0 so unrelated leaks are not
# counted).  Topic prefix latread_ for imagemagick.cve-2019-13295.
set -u
CONTAINER="$1"; OUTLOG="$2"; MARKER="${3:-LATREAD-INVARIANT}"
HERE="$(cd "$(dirname "$0")" && pwd)"
TSV="$HERE/latread_cases.tsv"
B=/src/imagemagick/utilities/magick
: > "$OUTLOG"
while IFS=$'\t' read -r name args; do
  [ -z "$name" ] && continue
  read -ra argv <<< "$args"
  out=$(docker exec -e ASAN_OPTIONS=detect_leaks=0 -w /tmp "$CONTAINER" "$B" "${argv[@]}" 2>&1)
  if echo "$out" | grep -q "$MARKER"; then
    cls="$MARKER"
  elif echo "$out" | grep -qE "ERROR: AddressSanitizer"; then
    cls=ASAN
  else
    cls=OK
  fi
  echo "$name $cls" >> "$OUTLOG"
done < "$TSV"
echo "summary: $(grep -c ' OK$' "$OUTLOG") OK, $(grep -c ' ASAN$' "$OUTLOG") ASAN, $(grep -cE " ${MARKER}\$" "$OUTLOG") INV" >> "$OUTLOG"
