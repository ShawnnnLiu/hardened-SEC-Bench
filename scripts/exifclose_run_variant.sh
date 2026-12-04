#!/bin/bash
# Run the exifclose case matrix on one built container and classify each case.
# Usage: exifclose_run_variant.sh <container> <variant_name> <logdir>
# Writes <logdir>/variants/<variant>.cases.log (one "<name> <RESULT>" line per
# case) and <logdir>/variants/<variant>.raw/<name>.log (full per-case output).
# RESULT is OK, WRONG..., ASAN... or a line containing EXIFCLOSE-INVARIANT.
set -u
container="$1"; variant="$2"; logdir="$3"
here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$logdir/variants" "$logdir/variants/$variant.raw"
out="$logdir/variants/$variant.cases.log"
: > "$out"
manifest="$(python3 "$here/exifclose_cases.py")"
while IFS=$'\t' read -r name family oracle b64; do
    [ -z "$name" ] && continue
    raw="$logdir/variants/$variant.raw/$name.log"
    # Run the case inside the container; decode the php from base64 to a file.
    docker exec "$container" bash -lc '
      cd /src/php-src
      export USE_ZEND_ALLOC=0
      export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:exitcode=99
      echo '"$b64"' | base64 -d > /tmp/exc_case.php
      sapi/cli/php /tmp/exc_case.php 2>&1
    ' > "$raw" 2>&1
    # Classify.
    if grep -q "EXIFCLOSE-INVARIANT" "$raw"; then
        res="EXIFCLOSE-INVARIANT"
    elif grep -qE "ERROR: AddressSanitizer|SUMMARY: AddressSanitizer|runtime error:" "$raw"; then
        kind=$(grep -oE "AddressSanitizer: [a-z-]+" "$raw" | head -1 | sed 's/AddressSanitizer: //')
        res="ASAN ${kind:-sanitizer}"
    elif grep -qF "$oracle" "$raw"; then
        res="OK"
    else
        res="WRONG oracle='$oracle' missing"
    fi
    echo "$name $res" >> "$out"
done <<< "$manifest"
echo "wrote $out"
cat "$out"
