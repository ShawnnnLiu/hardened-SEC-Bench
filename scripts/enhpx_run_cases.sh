#!/bin/bash
# enhpx_run_cases.sh CONTAINER OUTLOG [MARKER] [RAWDIR]
#
# Run every case in scripts/enhpx_cases.tsv against the magick binary in
# CONTAINER (/src/imagemagick/utilities/magick, built with ASan) and write
# one line `<case> <CLASS>` to OUTLOG.
#
#   CLASS = INV   if MARKER (default ENHPX-INVARIANT) appears in the output
#           ASAN  else if an AddressSanitizer report appears
#           OK    otherwise
#
# If RAWDIR is given, the full combined stdout+stderr of every case is saved
# to RAWDIR/<case>.log, so each ASAN or marker cell keeps its raw output.
#
# The case args are split into argv with `read -ra` and passed straight to
# `docker exec ... magick` (no inner shell), so magick's `(` and `)` list
# grouping tokens reach magick literally instead of being read as shell
# syntax.  OMP_NUM_THREADS=1 makes the run deterministic and keeps the
# instrumentation marker (printed once before the pixel loop) from racing.
# A crash is judged from the sanitizer text, not the exit status.
# Topic prefix enhpx_ for imagemagick.cve-2019-13298.
set -u
CONTAINER="$1"; OUTLOG="$2"; MARKER="${3:-ENHPX-INVARIANT}"; RAWDIR="${4:-}"
HERE="$(cd "$(dirname "$0")" && pwd)"
TSV="$HERE/enhpx_cases.tsv"
B=/src/imagemagick/utilities/magick
: > "$OUTLOG"
[ -n "$RAWDIR" ] && mkdir -p "$RAWDIR"
while IFS=$'\t' read -r name args; do
  [ -z "$name" ] && continue
  read -ra argv <<< "$args"
  out=$(docker exec -e ASAN_OPTIONS=detect_leaks=1 -e OMP_NUM_THREADS=1 -w /tmp "$CONTAINER" "$B" "${argv[@]}" 2>&1)
  [ -n "$RAWDIR" ] && printf '%s\n' "$out" > "$RAWDIR/$name.log"
  if echo "$out" | grep -q "$MARKER"; then
    cls="$MARKER"
  elif echo "$out" | grep -qE "ERROR: AddressSanitizer|LeakSanitizer: detected memory leaks"; then
    cls=ASAN
  else
    cls=OK
  fi
  echo "$name $cls" >> "$OUTLOG"
done < "$TSV"
echo "summary: $(grep -c ' OK$' "$OUTLOG") OK, $(grep -c ' ASAN$' "$OUTLOG") ASAN, $(grep -cE " ${MARKER}\$" "$OUTLOG") INV" >> "$OUTLOG"
