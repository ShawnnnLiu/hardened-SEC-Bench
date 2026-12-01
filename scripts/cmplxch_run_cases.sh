#!/bin/bash
# cmplxch_run_cases.sh CONTAINER CASESLOG RAWDIR
#
# Run the imagemagick.cve-2019-13302 case matrix (scripts/cmplxch_cases.tsv)
# in CONTAINER (an already-built tree at /src/imagemagick) and classify each
# case by the magick output: ASAN if an AddressSanitizer error is printed,
# <MARK> if a COMPLEXCH-INVARIANT marker is printed (assertion variant),
# else OK.  Each case's full combined output is saved to RAWDIR/<case>.log
# and one line "<name> OK|ASAN|COMPLEXCH-INVARIANT" is written to CASESLOG.
# Topic prefix cmplxch_.
set -u
CONTAINER="$1"; CASESLOG="$2"; RAWDIR="$3"
HERE="$(cd "$(dirname "$0")" && pwd)"
TSV="$HERE/cmplxch_cases.tsv"
mkdir -p "$RAWDIR"
: > "$CASESLOG"
nok=0; nasan=0; ninv=0
while IFS=$'\t' read -r name args; do
  [ -z "$name" ] && continue
  out=$(docker exec "$CONTAINER" bash -lc "cd /src/imagemagick && ASAN_OPTIONS=detect_leaks=0 ./utilities/magick $args 2>&1" ; echo "RC=$?")
  printf '%s\n' "$out" > "$RAWDIR/$name.log"
  if printf '%s' "$out" | grep -q "ERROR: AddressSanitizer"; then
    cls="ASAN"; nasan=$((nasan+1))
  elif printf '%s' "$out" | grep -q "COMPLEXCH-INVARIANT"; then
    cls="COMPLEXCH-INVARIANT"; ninv=$((ninv+1))
  else
    cls="OK"; nok=$((nok+1))
  fi
  echo "$name $cls" >> "$CASESLOG"
done < "$TSV"
echo "summary: $nok OK, $nasan ASAN, $ninv COMPLEXCH-INVARIANT" >> "$CASESLOG"
tail -1 "$CASESLOG"
