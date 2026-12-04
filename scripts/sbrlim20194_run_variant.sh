#!/bin/bash
# Run the faad2.cve-2018-20194 case corpus against one built container and
# classify each case (OK / ASAN / INV) from the decoder output.
#
# Usage: sbrlim20194_run_variant.sh CONTAINER VARIANT LOGDIR CORPUS_DIR_IN_CONTAINER
#   CONTAINER   a running container whose /src/faad2 is already built.
#   VARIANT     label, e.g. before / after / assert_before / assert_after.
#   LOGDIR      host logs/<instance> dir; writes LOGDIR/variants/<v>.cases.log
#               and LOGDIR/variants/<v>.raw/<case>.log (full output per case).
#   CORPUS      directory inside the container holding the case files and
#               cases.list.
#
# A case is ASAN if the output holds "AddressSanitizer", INV if it holds
# "SBRLIM-INVARIANT", else OK (the decoder either decoded or reported a
# graceful bitstream error; neither is a fault).
set -u
C="$1"; V="$2"; LOGDIR="$3"; CORPUS="$4"
OUT="$LOGDIR/variants"
RAW="$OUT/$V.raw"
mkdir -p "$RAW"
: > "$OUT/$V.cases.log"
FAAD=/src/faad2/frontend/faad
for case in $(docker exec "$C" cat "$CORPUS/cases.list"); do
    docker exec "$C" bash -c "ASAN_OPTIONS=abort_on_error=0:exitcode=0 $FAAD $CORPUS/$case -o /dev/null" > "$RAW/$case.log" 2>&1
    if grep -q "SBRLIM-INVARIANT" "$RAW/$case.log"; then
        cls="INV SBRLIM-INVARIANT"
    elif grep -q "AddressSanitizer" "$RAW/$case.log"; then
        cls="ASAN $(grep -m1 'ERROR: AddressSanitizer' "$RAW/$case.log" | sed 's/.*ERROR: AddressSanitizer: //')"
    else
        cls="OK"
    fi
    echo "$case $cls" >> "$OUT/$V.cases.log"
done
echo "done $V: $(wc -l < "$OUT/$V.cases.log") cases"
grep -c " ASAN" "$OUT/$V.cases.log" | sed 's/^/ASAN cases: /'
grep -c " INV" "$OUT/$V.cases.log" | sed 's/^/INV cases: /'
