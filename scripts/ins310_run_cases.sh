#!/bin/bash
# ins310_run_cases.sh CONTAINER OUTLOG [MARKER]
#
# Run every case in scripts/ins310_cases.tsv against the magick binary in
# CONTAINER (/src/imagemagick/utilities/magick, built with ASan) and write
# one line `<case> <CLASS>` to OUTLOG.
#
#   CLASS = INV   if MARKER (default IMLEAK-INVARIANT) appears in the output
#           ASAN  else if a LeakSanitizer/AddressSanitizer report appears
#           OK    otherwise
#
# The case args are split into argv with `read -ra` and passed straight to
# `docker exec ... magick` (no inner shell), so magick's `(` and `)` list
# grouping tokens reach magick literally instead of being read as shell
# syntax.  LeakSanitizer runs at program exit (ASAN_OPTIONS=detect_leaks=1);
# a crash or a leak is judged from the sanitizer text, not the exit status.
# A per-case raw log is written under <OUTLOG dir>/<variant>.raw/<case>.log
# when CASE_RAW is set (variant name from the OUTLOG basename).
# Topic prefix ins310_ for imagemagick.cve-2019-13310.
set -u
CONTAINER="$1"; OUTLOG="$2"; MARKER="${3:-IMLEAK-INVARIANT}"
HERE="$(cd "$(dirname "$0")" && pwd)"
TSV="$HERE/ins310_cases.tsv"
B=/src/imagemagick/utilities/magick
RAWDIR=""
if [ "${CASE_RAW:-0}" = "1" ]; then
  base=$(basename "$OUTLOG"); base=${base%.cases.log}
  RAWDIR="$(dirname "$OUTLOG")/${base}.raw"
  mkdir -p "$RAWDIR"
fi
: > "$OUTLOG"
while IFS=$'\t' read -r name args; do
  [ -z "$name" ] && continue
  read -ra argv <<< "$args"
  out=$(docker exec -e ASAN_OPTIONS=detect_leaks=1 -w /tmp "$CONTAINER" "$B" "${argv[@]}" 2>&1)
  [ -n "$RAWDIR" ] && printf '%s\n' "$out" > "$RAWDIR/$name.log"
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
