#!/bin/bash
# Run the gpac.cve-2023-46927 stsz cases through MP4Box in a container and
# classify each by its MP4Box output.
#
# Usage: cstz_run_cases.sh CONTAINER CASEDIR OUTLOG RAWDIR
#
# For each file cstz_* in CASEDIR, copies it into CONTAINER and runs the PoC
# command (-add self:moovts=-1:noedit:stz2:profile=high:level=7).  The full
# output is saved to RAWDIR/<case>.log and the case is classified:
#   ASAN   output holds an AddressSanitizer report
#   STSZ-INVARIANT  the instrumented assertion marker fired
#   OK     neither (no memory fault; MP4Box may still reject the file)
# OUTLOG holds one "<case> <CLASS>" line per case (the form check_predictions.py
# and render_cases_table.py read).  A COMPACT-ENTRY line (instrumented builds
# only) is written to OUTLOG with the .entry suffix for the reachability map.
set -u
CONTAINER="$1"; CASEDIR="$2"; OUTLOG="$3"; RAWDIR="$4"
mkdir -p "$RAWDIR"
: > "$OUTLOG"
: > "$OUTLOG.entry"
for f in "$CASEDIR"/cstz_*; do
    name=$(basename "$f")
    docker cp "$f" "$CONTAINER:/tmp/$name" >/dev/null
    docker exec "$CONTAINER" bash -c \
        "cd /src/gpac && ASAN_OPTIONS=abort_on_error=0 ./bin/gcc/MP4Box -add self:moovts=-1:noedit:stz2:profile=high:level=7 /tmp/$name -out /tmp/${name}.out 2>&1" \
        > "$RAWDIR/$name.log" 2>&1
    entry=$(grep -m1 -a 'COMPACT-ENTRY' "$RAWDIR/$name.log" | tr -d '\033' | sed 's/\[0m//g' | tr -s ' ' || true)
    if grep -q 'AddressSanitizer' "$RAWDIR/$name.log"; then
        cls="ASAN"
    elif grep -q 'STSZ-INVARIANT' "$RAWDIR/$name.log"; then
        cls="STSZ-INVARIANT"
    else
        cls="OK"
    fi
    printf '%s %s\n' "$name" "$cls" >> "$OUTLOG"
    printf '%s %s\n' "$name" "$entry" >> "$OUTLOG.entry"
done
echo "== $OUTLOG =="; cat "$OUTLOG"
echo "== reachability =="; cat "$OUTLOG.entry"
