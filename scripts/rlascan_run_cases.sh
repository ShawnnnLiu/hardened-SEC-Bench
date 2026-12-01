#!/bin/bash
# Run the generated RLA cases through magick and classify each by the
# LeakSanitizer oracle.  Intended to run inside an instance container.
#
# Usage: rlascan_run_cases.sh CASEDIR MAGICK
#   CASEDIR  directory holding manifest.tsv and the .rla files
#   MAGICK   path to the magick binary to test (e.g. /work/bin/magick)
#
# Prints one line "<case> OK" or "<case> ASAN <summary>" per case, then a
# summary line.  A case is ASAN iff the combined output contains
# "LeakSanitizer: detected memory leaks" (or any AddressSanitizer error).
set -u
CASEDIR="$1"
MAGICK="$2"
manifest="$CASEDIR/manifest.tsv"
nok=0; nasan=0
while IFS=$'\t' read -r case mode argfile; do
  [ "$case" = "case" ] && continue
  f="$CASEDIR/$argfile"
  case "$mode" in
    montage)      out=$("$MAGICK" montage "$f" /dev/null 2>&1) ;;
    convert)      out=$("$MAGICK" convert "$f" /dev/null 2>&1) ;;
    identify)     out=$("$MAGICK" identify "$f" 2>&1) ;;
    identify-ping) out=$("$MAGICK" identify -ping "$f" 2>&1) ;;
    *)            out="UNKNOWN MODE $mode" ;;
  esac
  if echo "$out" | grep -qE "LeakSanitizer: detected memory leaks|AddressSanitizer:|SUMMARY: AddressSanitizer"; then
    sum=$(echo "$out" | grep -E "SUMMARY: AddressSanitizer|leaked in" | head -1 | sed 's/[[:space:]]\+/ /g')
    echo "$case ASAN ${sum:-asan}"
    nasan=$((nasan+1))
  else
    echo "$case OK"
    nok=$((nok+1))
  fi
done < "$manifest"
echo "summary: OK=$nok ASAN=$nasan"
