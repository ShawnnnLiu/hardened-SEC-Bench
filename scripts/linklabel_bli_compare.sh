#!/bin/bash
# Emit per-example PASS/FAIL/ERROR lines for every md4c spec example on one
# build, using scripts/linklabel_bli_per_example.py staged at
# /tmp/base_test in the container.  The base (unmodified) test files are used
# so the inputs are identical on both builds.
# Usage: linklabel_bli_compare.sh CONTAINER  > per_example_lines
set -u
C="$1"
TD="/tmp/base_test"
P="md2html/md2html"
run() { docker exec -w /src/md4c/build "$C" bash -lc "python3 -I $TD/linklabel_bli_per_example.py $1 $TD/$2 '$3'"; }
run spec           spec.txt                        "$P"
run coverage       coverage.txt                    "$P"
run email_autolink permissive-email-autolinks.txt  "$P --fpermissive-email-autolinks"
run url_autolink   permissive-url-autolinks.txt    "$P --fpermissive-url-autolinks"
run www_autolink   permissive-www-autolinks.txt    "$P --fpermissive-www-autolinks"
run tables         tables.txt                      "$P --ftables"
run strikethrough  strikethrough.txt               "$P --fstrikethrough"
