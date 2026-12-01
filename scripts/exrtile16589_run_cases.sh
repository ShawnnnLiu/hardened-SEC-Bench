#!/bin/bash
# Run exrmakepreview over a directory of tiled-EXR cases and classify each.
#
# Usage: exrtile16589_run_cases.sh BIN CASEDIR OUTLOG RAWDIR
#
# BIN      path to the exrmakepreview binary in the container
# CASEDIR  directory of case files (and a MANIFEST that is skipped)
# OUTLOG   cases log: one "<name> <result>" line per case
# RAWDIR   directory to hold each case's full combined output
#
# Result class (memory-safety oracle: a fault is a sanitizer report):
#   ASAN <summary>        an AddressSanitizer report was printed
#   TILECOORD-INVARIANT.. the instrumented invariant marker fired (INV)
#   OK                    no sanitizer report and no marker (the program
#                         completed, or cleanly rejected the invalid file
#                         through an OpenEXR exception; both are non-crash)
# The full per-case output in RAWDIR distinguishes completion ("done.") from
# a clean rejection ("Error reading pixel data"/"invalid tile"), which the
# control-vs-regression check reads.
set -u
BIN="$1"; CASEDIR="$2"; OUTLOG="$3"; RAWDIR="$4"
mkdir -p "$RAWDIR"
: > "$OUTLOG"
for f in "$CASEDIR"/*; do
    name=$(basename "$f")
    [ "$name" = "MANIFEST" ] && continue
    out=$("$BIN" -v "$f" /dev/null 2>&1)
    echo "$out" > "$RAWDIR/$name.log"
    if echo "$out" | grep -q "AddressSanitizer"; then
        sm=$(echo "$out" | grep -m1 "SUMMARY: AddressSanitizer" | sed 's/^[^:]*: //')
        echo "$name ASAN ${sm}" >> "$OUTLOG"
    elif echo "$out" | grep -q "TILECOORD-INVARIANT"; then
        mk=$(echo "$out" | grep -m1 "TILECOORD-INVARIANT")
        echo "$name $mk" >> "$OUTLOG"
    else
        echo "$name OK" >> "$OUTLOG"
    fi
done
sort -o "$OUTLOG" "$OUTLOG"
