#!/bin/bash
# Run the PHP ext/exif regression suite in a container and emit per-test
# RESULT lines. Unique to php.cve-2018-12882 (prefix exifclose_).
# Usage: exifclose_run_tests.sh <container> <raw_log> <parsed_results>
set -u
container="$1"; raw="$2"; parsed="$3"
docker exec "$container" bash -lc '
cd /src/php-src
export NO_INTERACTION=1
export TEST_PHP_EXECUTABLE=$(pwd)/sapi/cli/php
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:exitcode=99
sapi/cli/php run-tests.php -q -p $(pwd)/sapi/cli/php ext/exif/tests 2>&1
' > "$raw" 2>&1
# Parse: each test emits "<STATUS> <description> [<path>]"; take the trailing
# [path] as the key and the status word that immediately follows the first ].
grep -oE '\]\s*(PASS|FAIL|SKIP|WARN|XFAIL|XLEAK|LEAK|BORK|ERROR)\b.*\[ext/exif/tests/[^]]+\.phpt\]' "$raw" \
  | sed -E 's#^\]\s*([A-Z]+)\b.*\[(ext/exif/tests/[^]]+\.phpt)\]$#\2 \1#' \
  | sort > "$parsed"
echo "parsed $(wc -l < "$parsed") test result lines into $parsed"
