#!/bin/bash
# Regression runner for php.cve-2017-12933.
# Runs the project's own run-tests.php over ext/standard/tests (which holds the
# serialize/unserialize tests) with the secb build flags, printing a per-test
# status line for every test group, and writes a DONE marker to a status file.
#
# Usage: unserial_fnd_run_tests.sh <container> <subdir> <outlog> <statusfile> <NAME>
#   subdir is relative to /src/php-src, e.g. ext/standard/tests
set -u
C="$1"; SUBDIR="$2"; OUT="$3"; STAT="$4"; NAME="$5"
docker exec "$C" bash -c "cd /src/php-src && find '$SUBDIR' -name '*.phpt' | sort > /tmp/${NAME}.list"
N=$(docker exec "$C" bash -c "wc -l < /tmp/${NAME}.list")
echo "$NAME list has $N phpt files in $SUBDIR" >> "$STAT"
docker exec \
  -e USE_ZEND_ALLOC=0 -e ASAN_OPTIONS=detect_leaks=0 -e NO_INTERACTION=1 \
  -e SKIP_ONLINE_TESTS=1 -e SKIP_SLOW_TESTS=1 \
  -e TEST_PHP_EXECUTABLE=/src/php-src/sapi/cli/php \
  "$C" bash -c "cd /src/php-src && sapi/cli/php -n run-tests.php -q --offline -x --set-timeout 60 \
      -g PASS,FAIL,XFAIL,SKIP,WARN,BORK,LEAK,REDIRECT -r /tmp/${NAME}.list" > "$OUT" 2>&1
echo "$NAME DONE $(date -u +%FT%TZ)" >> "$STAT"
