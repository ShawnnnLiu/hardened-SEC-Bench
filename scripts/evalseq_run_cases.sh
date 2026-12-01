#!/bin/bash
# evalseq_run_cases.sh CONTAINER OUTLOG ORACLE [MARKER]
#
# Run every case in scripts/evalseq_cases.tsv against the magick binary in
# CONTAINER (/src/imagemagick/utilities/magick, built with ASan) and write
# one line `<case> <CLASS>` to OUTLOG.
#
#   CLASS = INV   if MARKER (default EVALSEQ-INVARIANT) appears in the output
#           ASAN  else if an AddressSanitizer report appears
#           OK    else if the output pixel signature equals the ORACLE signature
#           WRONG otherwise (output present but differs from the oracle, or absent)
#
# The pixel signature is `identify -format %#` (a SHA-256 of the pixel
# stream only), so it ignores MIFF creation timestamps and is stable across
# runs; a wrong value therefore shows as a different signature.
#
# ORACLE is a file of `<case> <signature>` lines (the developer-patched
# build's output per case).  When ORACLE is the string "none" the signature
# step is skipped and any non-ASAN/non-INV run is reported OK and its
# signature written to OUTLOG.md5 (used only when generating the oracle).
#
# Case args are split with `read -ra` and passed straight to docker exec
# (no inner shell) so magick's `(` `)` list-grouping tokens reach magick
# literally.  A crash is judged from the sanitizer text, not the exit status.
# Topic prefix evalseq_ for imagemagick.cve-2019-13299.
set -u
CONTAINER="$1"; OUTLOG="$2"; ORACLE="${3:-none}"; MARKER="${4:-EVALSEQ-INVARIANT}"
HERE="$(cd "$(dirname "$0")" && pwd)"
TSV="$HERE/evalseq_cases.tsv"
B=/src/imagemagick/utilities/magick
: > "$OUTLOG"
# Per-case raw output (the full magick output, the pixel signature and a
# pixel dump of the deciding value) goes under <OUTLOG without .cases.log>.raw/.
RAWDIR="${OUTLOG%.cases.log}.raw"
mkdir -p "$RAWDIR"
declare -A OMD5
if [ "$ORACLE" != "none" ] && [ -f "$ORACLE" ]; then
  while read -r k v; do OMD5["$k"]="$v"; done < "$ORACLE"
fi
while IFS=$'\t' read -r name args outp; do
  [ -z "$name" ] && continue
  read -ra argv <<< "$args"
  out=$(docker exec -e ASAN_OPTIONS=detect_leaks=0 -w /tmp "$CONTAINER" "$B" "${argv[@]}" 2>&1)
  md5=$(docker exec "$CONTAINER" /src/imagemagick/utilities/magick identify -quiet -format '%#' "$outp" 2>/dev/null)
  if echo "$out" | grep -q "$MARKER"; then
    cls="$MARKER"
  elif echo "$out" | grep -qE "ERROR: AddressSanitizer|AddressSanitizer:"; then
    cls=ASAN
  else
    if [ "$ORACLE" = "none" ]; then
      cls=OK
      echo "$name $md5" >> "${OUTLOG}.md5"
    elif [ -n "$md5" ] && [ "$md5" = "${OMD5[$name]:-}" ]; then
      cls=OK
    else
      cls=WRONG
    fi
  fi
  # pixel dump of the top-left 2x2 (the deciding value for OK vs WRONG);
  # empty for a crash case (no output file).
  dump=$(docker exec "$CONTAINER" /src/imagemagick/utilities/magick "$outp" -depth 16 -crop 2x2+0+0 +repage txt:- 2>/dev/null)
  {
    echo "case: $name"
    echo "args: $args"
    echo "class: $cls"
    echo "signature: ${md5:-none}   oracle: ${OMD5[$name]:-na}"
    echo "--- pixel dump (top-left 2x2, 16-bit) ---"
    echo "$dump"
    echo "--- full magick output ---"
    echo "$out"
  } > "$RAWDIR/$name.log"
  echo "$name $cls" >> "$OUTLOG"
done < "$TSV"
echo "summary: $(grep -c ' OK$' "$OUTLOG") OK, $(grep -c ' WRONG$' "$OUTLOG") WRONG, $(grep -c ' ASAN$' "$OUTLOG") ASAN, $(grep -cE " ${MARKER}\$" "$OUTLOG") INV" >> "$OUTLOG"
