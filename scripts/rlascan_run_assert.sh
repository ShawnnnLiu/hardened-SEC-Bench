#!/bin/bash
# Run the generated RLA cases against an instrumented (marker) build and
# classify each case marker-first: INV if the RLASCAN-INVARIANT marker
# fired, else ASAN if a sanitizer error, else OK.  Run inside a container.
#
# Usage: rlascan_run_assert.sh CASEDIR MAGICK
set -u
CASEDIR="$1"; MAGICK="$2"
manifest="$CASEDIR/manifest.tsv"
ninv=0; nok=0; nasan=0
while IFS=$'\t' read -r case mode argfile; do
  [ "$case" = "case" ] && continue
  f="$CASEDIR/$argfile"
  case "$mode" in
    montage)       out=$("$MAGICK" montage "$f" /dev/null 2>&1) ;;
    convert)       out=$("$MAGICK" convert "$f" /dev/null 2>&1) ;;
    identify)      out=$("$MAGICK" identify "$f" 2>&1) ;;
    identify-ping) out=$("$MAGICK" identify -ping "$f" 2>&1) ;;
    *)             out="UNKNOWN MODE $mode" ;;
  esac
  if echo "$out" | grep -q "RLASCAN-INVARIANT"; then
    echo "$case INV RLASCAN-INVARIANT"
    ninv=$((ninv+1))
  elif echo "$out" | grep -qE "LeakSanitizer: detected memory leaks|AddressSanitizer:"; then
    echo "$case ASAN sanitizer"
    nasan=$((nasan+1))
  else
    echo "$case OK"
    nok=$((nok+1))
  fi
done < "$manifest"
echo "summary: INV=$ninv OK=$nok ASAN=$nasan"
