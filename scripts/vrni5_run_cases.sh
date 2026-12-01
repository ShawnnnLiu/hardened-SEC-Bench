#!/bin/bash
# Run the matio.cve-2020-19497 probe cases in CONTAINER and classify each.
# Usage: vrni5_run_cases.sh CONTAINER CASES_DIR OUT_CASES_LOG RAW_DIR
#   CONTAINER   a running container with a built /src/matio
#   CASES_DIR   host directory of case files (scripts/vrni5_make_cases.py)
#   OUT_CASES_LOG  host path for the "<case> <CLASS>" lines
#   RAW_DIR     host directory for each case's full matdump output
# A case is ASAN if matdump prints an AddressSanitizer error, INV if it
# prints a *-INVARIANT marker, else OK.  detect_leaks=0 because matio leaks
# the partial variable on these early-exit paths on every build.
set -u
C="$1"; CASES="$2"; OUT="$3"; RAW="$4"
mkdir -p "$RAW"
: > "$OUT"
docker exec "$C" rm -rf /tmp/vrni5in >/dev/null 2>&1
docker exec "$C" mkdir -p /tmp/vrni5in
for f in "$CASES"/*; do
    name=$(basename "$f")
    docker cp "$f" "$C":/tmp/vrni5in/"$name" >/dev/null
    docker exec "$C" bash -lc "cd /src/matio && ASAN_OPTIONS=abort_on_error=0:detect_leaks=0:exitcode=0 tools/matdump /tmp/vrni5in/$name" \
        > "$RAW/$name.log" 2>&1
    if grep -q "ERROR: AddressSanitizer" "$RAW/$name.log"; then
        cls="ASAN"
        extra=$(grep -m1 "SUMMARY: AddressSanitizer" "$RAW/$name.log" | sed 's/^SUMMARY: //')
    elif grep -q -- "-INVARIANT" "$RAW/$name.log"; then
        cls="INV $(grep -m1 -- '-INVARIANT' "$RAW/$name.log")"
        extra=""
    else
        cls="OK"
        extra=""
    fi
    echo "$name $cls" >> "$OUT"
done
sort -o "$OUT" "$OUT"
echo "wrote $OUT"
cat "$OUT"
