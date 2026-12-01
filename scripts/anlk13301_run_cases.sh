#!/bin/bash
# anlk13301_run_cases.sh CONTAINER OUTLOG [MARKER] [RAWDIR]
#
# Run every case in scripts/anlk13301_cases.tsv against the magick binary in
# CONTAINER (/src/imagemagick/utilities/magick, built with ASan) and write
# one line `<case> <CLASS>` to OUTLOG.
#
#   CLASS = INV   if MARKER (default ANLK-INVARIANT) appears in the output
#           ASAN  else if a LeakSanitizer/AddressSanitizer report appears
#           OK    otherwise
#
# Case fields are tab-separated: `<name>\t<arg1>\t<arg2>...`, so a single
# argv token may contain spaces or quotes.  Tokens are passed straight to
# `docker exec ... magick` (no inner shell), so magick's `(` and `)` list
# grouping tokens and quoted MVG text reach magick literally.  LeakSanitizer
# runs at program exit (ASAN_OPTIONS=detect_leaks=1); a crash or a leak is
# judged from the sanitizer text, not the exit status.  If RAWDIR is given,
# each case's full combined output is saved to RAWDIR/<case>.log.
# Topic prefix anlk13301_ for imagemagick.cve-2019-13301.
set -u
CONTAINER="$1"; OUTLOG="$2"; MARKER="${3:-ANLK-INVARIANT}"; RAWDIR="${4:-}"
HERE="$(cd "$(dirname "$0")" && pwd)"
TSV="$HERE/anlk13301_cases.tsv"
B=/src/imagemagick/utilities/magick
: > "$OUTLOG"
[ -n "$RAWDIR" ] && mkdir -p "$RAWDIR"
while IFS=$'\t' read -r name rest; do
  [ -z "$name" ] && continue
  IFS=$'\t' read -ra argv <<< "$rest"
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
echo "summary: $(grep -c ' OK$' "$OUTLOG") OK, $(grep -c ' ASAN$' "$OUTLOG") ASAN, $(grep -cE " ${MARKER}\$" "$OUTLOG") INV" >> "$OUTLOG"
