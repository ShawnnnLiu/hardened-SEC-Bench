#!/bin/bash
# Run the exiv2 build on each crafted TIFF case of exiv2.cve-2017-17723 and
# classify the result. Used for the before/gold/after/root case comparison.
#
# Usage: tiffbyteswap_run_cases.sh BIN CASEDIR OUTFILE RAWDIR
#   BIN      path to the exiv2 binary (e.g. /src/exiv2/build/bin/exiv2)
#   CASEDIR  directory of <name>.tiff case files
#   OUTFILE  one line "<name> <class>" per case; class is OK, or
#            "ASAN:<top-frame>", or "INV:<marker>" when an instrumented build
#            prints a *-INVARIANT marker.
#   RAWDIR   directory to save each case's full combined output as <name>.log
# A crash is judged by a sanitizer report or an invariant marker in the output,
# not by exit status (an uncaught C++ exception aborts without either).
set -u
BIN="$1"; CASEDIR="$2"; OUT="$3"; RAW="$4"
mkdir -p "$RAW"
: > "$OUT"
for f in "$CASEDIR"/*.tiff; do
    name="$(basename "$f" .tiff)"
    out="$("$BIN" "$f" 2>&1)"
    echo "$out" > "$RAW/$name.log"
    if echo "$out" | grep -q "AddressSanitizer"; then
        frame="$(echo "$out" | grep -m1 -E "#0 .* in " | sed -E 's/.* in ([^ (]+).*/\1/')"
        echo "$name ASAN:${frame:-unknown}" >> "$OUT"
    elif echo "$out" | grep -qE "[A-Z]+-INVARIANT"; then
        mark="$(echo "$out" | grep -m1 -oE "[A-Z]+-INVARIANT")"
        echo "$name INV:$mark" >> "$OUT"
    else
        echo "$name OK" >> "$OUT"
    fi
done
echo "DONE"
