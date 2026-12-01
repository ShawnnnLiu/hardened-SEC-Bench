#!/bin/bash
# jngleak_run_cases.sh CONTAINER OUTLOG [MARKER]
#
# Run every case in scripts/jngleak_cases.tsv against the magick binary in
# CONTAINER (/work/bin/magick, built with ASan) and write one line
# `<case> <CLASS>` to OUTLOG.
#
#   CLASS = INV   if MARKER (default JNGLEAK-INVARIANT) appears in the output
#           ASAN  else if a LeakSanitizer/AddressSanitizer report appears
#           OK    otherwise
#
# Each case is a crafted JNG file (scripts/jngleak_cases/<file>) run as
# `magick <verb> <file> [null:]`; the sentinel file @testcase means the
# dataset PoC /testcase/leak-ReadOneJNGImage inside the container.
# LeakSanitizer runs at program exit (ASAN_OPTIONS=detect_leaks=1); a leak is
# judged from the sanitizer text, not the exit status.
# Topic prefix jngleak_ for imagemagick.cve-2017-12641.
set -u
CONTAINER="$1"; OUTLOG="$2"; MARKER="${3:-JNGLEAK-INVARIANT}"
HERE="$(cd "$(dirname "$0")" && pwd)"
TSV="$HERE/jngleak_cases.tsv"
CASEDIR="$HERE/jngleak_cases"
B=/work/bin/magick
# stage the case files inside the container (idempotent)
docker exec "$CONTAINER" mkdir -p /tmp/jngcases >/dev/null 2>&1
docker cp "$CASEDIR/." "$CONTAINER":/tmp/jngcases/ >/dev/null 2>&1
: > "$OUTLOG"
while IFS=$'\t' read -r name verb file; do
  [ -z "$name" ] && continue
  if [ "$file" = "@testcase" ]; then
    path=/testcase/leak-ReadOneJNGImage
  else
    path=/tmp/jngcases/"$file"
  fi
  if [ "$verb" = convert ]; then
    out=$(docker exec -e ASAN_OPTIONS=detect_leaks=1 "$CONTAINER" "$B" convert "$path" null: 2>&1)
  else
    out=$(docker exec -e ASAN_OPTIONS=detect_leaks=1 "$CONTAINER" "$B" identify "$path" 2>&1)
  fi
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
