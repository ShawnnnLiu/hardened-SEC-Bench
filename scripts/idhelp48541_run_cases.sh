#!/bin/bash
# idhelp48541_run_cases.sh CONTAINER OUTLOG RAWDIR [MARKER]
#
# Run every case in scripts/idhelp48541_cases.tsv against the magick binary
# in CONTAINER (/src/imagemagick/utilities/magick, built with ASan) and write
# one line `<case> <CLASS>` to OUTLOG, plus each case's full output to
# RAWDIR/<case>.log.
#
#   CLASS = INV   if MARKER (default IDHELP-INVARIANT) appears in the output
#           ASAN  else if a LeakSanitizer/AddressSanitizer report appears
#           OK    otherwise
#
# The case args are the full magick argv; they are split with `read -ra` and
# passed straight to `docker exec ... magick` (no inner shell).  LeakSanitizer
# runs at program exit (ASAN_OPTIONS=detect_leaks=1); a leak is judged from the
# sanitizer text, not the exit status.  For the marker (assert) builds leak
# detection is turned off so only the marker signal is classified.
# Topic prefix idhelp48541_ for imagemagick.cve-2022-48541.
set -u
CONTAINER="$1"; OUTLOG="$2"; RAWDIR="$3"; MARKER="${4:-IDHELP-INVARIANT}"
HERE="$(cd "$(dirname "$0")" && pwd)"
TSV="$HERE/idhelp48541_cases.tsv"
B=/src/imagemagick/utilities/magick
# For a marker build classify by marker alone (leak detection off); otherwise
# keep leak detection on so the ASAN class reflects the reported leak.
if [ "$MARKER" != "none" ] && [ -n "${ASSERT:-}" ]; then
  ASAN_OPTS="detect_leaks=0"
else
  ASAN_OPTS="detect_leaks=1"
fi
mkdir -p "$RAWDIR"
: > "$OUTLOG"
while IFS=$'\t' read -r name args; do
  [ -z "$name" ] && continue
  case "$name" in \#*) continue;; esac
  read -ra argv <<< "$args"
  out=$(docker exec -e ASAN_OPTIONS="$ASAN_OPTS" -w /tmp "$CONTAINER" "$B" "${argv[@]}" 2>&1)
  printf '%s\n' "$out" > "$RAWDIR/$name.log"
  if [ "$MARKER" != "none" ] && echo "$out" | grep -q "$MARKER"; then
    cls="$MARKER"
  elif echo "$out" | grep -qE "LeakSanitizer: detected memory leaks|ERROR: AddressSanitizer"; then
    cls=ASAN
  else
    cls=OK
  fi
  echo "$name $cls" >> "$OUTLOG"
done < "$TSV"
echo "summary: $(grep -c ' OK$' "$OUTLOG") OK, $(grep -c ' ASAN$' "$OUTLOG") ASAN, $(grep -cE " ${MARKER}\$| INV\$" "$OUTLOG") INV" >> "$OUTLOG"
