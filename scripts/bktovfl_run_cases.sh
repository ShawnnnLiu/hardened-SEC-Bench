#!/bin/bash
# Run an exiv2 build over the exiv2.cve-2017-14857 generated cases, one file
# per invocation, and classify each as OK / ASAN / INV. Runs inside the
# container.
#
# Usage: bktovfl_run_cases.sh BIN CASEDIR OUTFILE RAWDIR
#   BIN      the exiv2 binary (e.g. /src/exiv2/build/bin/exiv2)
#   CASEDIR  directory with <name>.tif and MANIFEST
#   OUTFILE  one line "<name> <class...>" per case (class: OK, ASAN<first
#            sanitizer line>, or the ALLOC-INVARIANT marker line)
#   RAWDIR   per-case full combined stdout+stderr (<name>.log)
# A case is ASAN when the output contains "AddressSanitizer", INV when it
# contains "ALLOC-INVARIANT" (the instrumented marker), else OK. Error 57
# ("invalid memory allocation request") carries no sanitizer line and is OK.
set -u
BIN="$1"; CASEDIR="$2"; OUTFILE="$3"; RAWDIR="$4"
mkdir -p "$RAWDIR"
: > "$OUTFILE"
while read -r name _rest; do
    [ -z "$name" ] && continue
    f="$CASEDIR/$name.tif"
    if [ ! -f "$f" ]; then
        echo "$name MISSING" >> "$OUTFILE"
        continue
    fi
    out="$("$BIN" "$f" 2>&1)"
    echo "$out" > "$RAWDIR/$name.log"
    if echo "$out" | grep -q "AddressSanitizer"; then
        first="$(echo "$out" | grep -m1 "AddressSanitizer")"
        echo "$name ASAN $first" >> "$OUTFILE"
    elif echo "$out" | grep -q "ALLOC-INVARIANT"; then
        first="$(echo "$out" | grep -m1 "ALLOC-INVARIANT")"
        echo "$name $first" >> "$OUTFILE"
    else
        echo "$name OK" >> "$OUTFILE"
    fi
done < "$CASEDIR/MANIFEST"
echo "CASES DONE"
