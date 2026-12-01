#!/bin/bash
# Run one opj_compress binary over the bmpovf case BMP files and classify
# each case against its expected disposition from the manifest.
# Usage: bmpovf_run_cases.sh BINDIR CASEDIR MANIFEST OUTLOG RAWDIR
# Emits to OUTLOG: name <TAB> CLASS, where CLASS is ASAN (AddressSanitizer
#   report), BMPALLOC-INVARIANT (the assertion marker fired), OK (observed
#   disposition equals the expected one) or WRONG (otherwise), so that
#   check_predictions.py and render_cases_table.py read it.
# Emits to OUTLOG.detail: name <TAB> CLASS <TAB> disposition <TAB> rc, where
#   disposition is asan, inv, hang (timeout), reject ("Unable to load bmp
#   file") or accept (image loaded).
set -u
BIN="$1/opj_compress"
CASEDIR="$2"
MANIFEST="$3"
OUT="$4"
RAW="$5"
DETAIL="$OUT.detail"
mkdir -p "$RAW"
: > "$OUT"
: > "$DETAIL"
for bmp in "$CASEDIR"/*.bmp; do
    name=$(basename "$bmp" .bmp)
    log="$RAW/$name.log"
    exp=$(awk -F'\t' -v n="$name" '$1==n{print $7}' "$MANIFEST")
    timeout 30 "$BIN" -i "$bmp" -o "/tmp/bmpovf_$name.j2k" > "$log" 2>&1
    rc=$?
    if grep -q "AddressSanitizer" "$log"; then
        cls=ASAN; disp=asan
    elif grep -q "BMPALLOC-INVARIANT" "$log"; then
        cls=BMPALLOC-INVARIANT; disp=inv
    else
        if [ "$rc" -eq 124 ]; then
            disp=hang
        elif grep -q "Unable to load bmp file" "$log"; then
            disp=reject
        else
            disp=accept
        fi
        if [ "$disp" = "$exp" ]; then cls=OK; else cls=WRONG; fi
    fi
    echo -e "$name\t$cls" >> "$OUT"
    echo -e "$name\t$cls\t$disp\t$rc" >> "$DETAIL"
done
echo "--- $OUT ---"; cat "$OUT"
echo "--- $DETAIL ---"; cat "$DETAIL"
