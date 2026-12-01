#!/bin/bash
# Run the libdwarf.cve-2022-34299 probe cases on one built variant.
#
# Usage: sig8_len_run.sh CONTAINER VARIANT DWARFDUMP HOST_CASES_DIR OUTDIR
#
#   CONTAINER       docker container with the variant already built
#   VARIANT         variant name (before/after/assert_before/assert_after/min)
#   DWARFDUMP       path to dwarfdump inside the container
#   HOST_CASES_DIR  host directory holding the case files and cases.list
#   OUTDIR          host logs/<instance> directory
#
# Writes OUTDIR/variants/<VARIANT>.cases.log with one `<case> <CLASS>` line
# (CLASS is ASAN, REFSIG-INVARIANT or OK) and OUTDIR/variants/<VARIANT>.raw/
# with the raw dwarfdump output per case.  A crash is judged by a sanitizer
# report or the invariant marker in the output, not by exit status.
set -u
CONTAINER="$1"; VARIANT="$2"; DWARFDUMP="$3"; CASES="$4"; OUT="$5"
mkdir -p "$OUT/variants/${VARIANT}.raw"
LOG="$OUT/variants/${VARIANT}.cases.log"
: > "$LOG"
docker exec "$CONTAINER" bash -lc 'mkdir -p /tmp/sig8cases'
while read -r c; do
    [ -z "$c" ] && continue
    docker cp "$CASES/$c" "$CONTAINER:/tmp/sig8cases/$c" >/dev/null 2>&1
    raw="$OUT/variants/${VARIANT}.raw/$c.txt"
    docker exec "$CONTAINER" bash -lc "ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 '$DWARFDUMP' -vv -a /tmp/sig8cases/$c" > "$raw" 2>&1
    if grep -q "REFSIG-INVARIANT" "$raw"; then
        cls="REFSIG-INVARIANT"
    elif grep -q "ERROR: AddressSanitizer" "$raw"; then
        cls="ASAN"
    else
        cls="OK"
    fi
    echo "$c $cls" >> "$LOG"
done < "$CASES/cases.list"
echo "wrote $LOG"
cat "$LOG"
