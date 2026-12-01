#!/bin/bash
# Run the finish_nested_data probe cases in one container and classify each.
# Usage: unserial_fnd_run_variant.sh <container> <variant> <logdir>
#
# For each case in the manifest (scripts/unserial_fnd_cases.py) the raw
# serialized payload is written into the container and fed to
# scripts/unserial_fnd_driver.php under the secb repro environment
# (USE_ZEND_ALLOC=0, so AddressSanitizer sees the heap over-read). The full
# per-case output is kept under <logdir>/variants/<variant>.raw/<name>.log and
# one classified line per case is written to
# <logdir>/variants/<variant>.cases.log. Classes: INV (invariant marker
# fired), ASAN (sanitizer report), OK (observed behaviour matches the oracle
# expected class), WRONG (it does not).
set -u
C="$1"; V="$2"; LOGDIR="$3"
HERE="$(cd "$(dirname "$0")" && pwd)"
RAWDIR="$LOGDIR/variants/${V}.raw"
CASES="$LOGDIR/variants/${V}.cases.log"
DETAIL="$LOGDIR/variants/${V}.detail.log"
mkdir -p "$RAWDIR"
: > "$CASES"
: > "$DETAIL"
MAN="$(python3 "$HERE/unserial_fnd_cases.py")"
docker cp "$HERE/unserial_fnd_driver.php" "$C:/tmp/unserial_fnd_driver.php" >/dev/null
printf '%s\n' "$MAN" | tail -n +2 | while IFS=$'\t' read -r name expected group b64; do
    [ -z "$name" ] && continue
    out=$(docker exec \
        -e USE_ZEND_ALLOC=0 -e ZEND_DONT_UNLOAD_MODULES=1 -e ASAN_OPTIONS=detect_leaks=0 \
        "$C" bash -c "printf '%s' '$b64' | base64 -d > /tmp/case.bin; \
            /src/php-src/sapi/cli/php -n /tmp/unserial_fnd_driver.php /tmp/case.bin 2>&1" )
    printf '%s\n' "$out" > "$RAWDIR/${name}.log"
    rline=$(printf '%s\n' "$out" | grep -m1 '^R=' || true)
    if printf '%s' "$out" | grep -q 'UNSERIALIZE-INVARIANT'; then
        cls="INV"; detail=$(printf '%s' "$out" | grep -m1 'UNSERIALIZE-INVARIANT')
    elif printf '%s' "$out" | grep -qE 'AddressSanitizer|heap-buffer-overflow'; then
        cls="ASAN"; detail=$(printf '%s' "$out" | grep -m1 -E 'heap-buffer-overflow|AddressSanitizer')
    else
        if printf '%s' "$rline" | grep -q 'R=false'; then beh="false";
        elif printf '%s' "$rline" | grep -q 'R=value'; then beh="value";
        else beh="unknown"; fi
        if [ "$beh" = "$expected" ]; then cls="OK"; else cls="WRONG"; fi
        detail="$rline"
    fi
    # cases.log is the check_predictions / render_cases_table format: the class
    # must stand alone for OK; the full detail is kept in detail.log and raw/.
    if [ "$cls" = "OK" ]; then
        printf '%s\tOK\n' "$name" >> "$CASES"
    else
        printf '%s\t%s\t%s\n' "$name" "$cls" "$detail" >> "$CASES"
    fi
    printf '%s\t%s\t%s\n' "$name" "$cls" "$detail" >> "$DETAIL"
done
echo "variant $V done: $(wc -l < "$CASES") cases -> $CASES"
