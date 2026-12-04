#!/bin/bash
# Run the libredwg.cve-2022-45332 probe cases in one already-built container
# and record the per-case classification plus the full raw output of every
# case.  The container is left running (the caller manages its lifecycle).
#
# Usage: r11sechdr_run_cases.sh <container> <variant> <casesdir> <outdir> [--corpus]
#
# Writes <outdir>/variants/<variant>.cases.log (one line per case, final
# `summary:` line) and <outdir>/variants/<variant>.raw/<case>.log (full
# captured output).  With --corpus also writes <variant>.digest.log over the
# tracked DWG files.  A one-line summary is appended to <outdir>/variants.log.
set -eu
c=$1 variant=$2 casesdir=$3 outdir=$4; corpus=0
[ "${5:-}" = "--corpus" ] && corpus=1
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$outdir/variants/$variant.raw"
docker exec "$c" rm -rf /tmp/r11cases /tmp/r11raw
docker exec "$c" mkdir -p /tmp/r11cases /tmp/r11raw
docker cp "$here/r11sechdr_cases.py" "$c:/tmp/r11sechdr_cases.py"
docker cp "$casesdir/." "$c:/tmp/r11cases/"

docker exec "$c" bash -c 'cd /src/libredwg && secb repro' \
  > "$outdir/variants/$variant.poc.log" 2>&1 || true

docker exec "$c" python3 -B /tmp/r11sechdr_cases.py run --inputs /tmp/r11cases --raw /tmp/r11raw \
  > "$outdir/variants/$variant.cases.log" 2>&1 || true
docker cp "$c:/tmp/r11raw/." "$outdir/variants/$variant.raw/" 2>/dev/null || true

digest=$(sed -n 's/.*valid outputs \([0-9a-f]*\).*/\1/p' "$outdir/variants/$variant.cases.log" | tail -1)
cases_sum=$(grep '^summary:' "$outdir/variants/$variant.cases.log" | sed 's/^summary: //')
if grep -q -E 'ERROR: AddressSanitizer|runtime error:' "$outdir/variants/$variant.poc.log"; then poc=crash
elif grep -q -E '\b[A-Z]+-INVARIANT\b' "$outdir/variants/$variant.poc.log"; then poc=invariant
else poc=no-crash; fi

cdigest=""
if [ $corpus = 1 ]; then
  docker exec "$c" rm -rf /tmp/r11craw; docker exec "$c" mkdir -p /tmp/r11craw
  docker exec "$c" python3 -B /tmp/r11sechdr_cases.py corpus --raw /tmp/r11craw \
    > "$outdir/variants/$variant.digest.log" 2>&1 || true
  cdigest=$(sed -n 's/^corpus: .*digest \([0-9a-f]*\).*/\1/p' "$outdir/variants/$variant.digest.log" | tail -1)
  digest="$digest/$cdigest"
fi

printf '%s | %s | build=OK | poc=%s | cases: %s | digest=%s | tests: %s\n' \
  "$variant" "$variant" "$poc" "$cases_sum" "$digest" "${TESTS_NOTE:-not run}" >> "$outdir/variants.log"
echo "done $variant: poc=$poc cases=[$cases_sum] digest=$digest"
