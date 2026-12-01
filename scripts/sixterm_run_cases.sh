#!/bin/bash
# Run the SIXEL terminator cases of imagemagick.cve-2018-5248 against one
# magick binary inside a container and classify each case.
#
# Usage: sixterm_run_cases.sh CONTAINER MAGICK CASEDIR OUTFILE
#
#   CONTAINER  docker container name
#   MAGICK     path to the magick binary inside the container
#   CASEDIR    directory inside the container holding <name>.sixel files
#   OUTFILE    host path for the <name> <RESULT> case log
#
# A case is classified from the combined stdout/stderr of
# `MAGICK sixel:<file> null:` (the ReadSIXELImage path the PoC reaches):
#   ASAN  if the output contains an AddressSanitizer heap-buffer-overflow
#   INV   if the output contains the marker SIXTERM-INVARIANT
#   OK    otherwise (a clean decode or a CorruptImage/other reader error)
# The oracle is memory safety: only a sanitizer report or the invariant
# marker is a failure; a CorruptImage rejection of junk input is OK.
set -u
CONTAINER="$1"; MAGICK="$2"; CASEDIR="$3"; OUTFILE="$4"
: > "$OUTFILE"
names=$(docker exec "$CONTAINER" bash -lc "ls $CASEDIR/*.sixel 2>/dev/null | xargs -n1 basename | sed 's/\.sixel\$//' | sort")
for name in $names; do
  out=$(docker exec "$CONTAINER" bash -lc \
    "export ASAN_OPTIONS=detect_leaks=0:abort_on_error=0:exitcode=0; \
     $MAGICK sixel:$CASEDIR/$name.sixel null: 2>&1")
  if printf '%s' "$out" | grep -q "SIXTERM-INVARIANT"; then
    res="SIXTERM-INVARIANT"
  elif printf '%s' "$out" | grep -q "AddressSanitizer: heap-buffer-overflow"; then
    res="ASAN heap-buffer-overflow sixel_decode"
  else
    res="OK"
  fi
  printf '%s\t%s\n' "$name" "$res" >> "$OUTFILE"
done
echo "wrote $OUTFILE"
