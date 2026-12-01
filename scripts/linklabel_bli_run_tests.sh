#!/bin/bash
# Run md4c 0.2.5's own test suite against the secb-built md2html inside a
# container, using a pristine base copy of the test files (staged at
# /tmp/base_test in the container) so the inputs are identical on the
# unpatched and the patched build.  One result block per suite is printed,
# each ending in the spec_tests.py summary line "N passed, M failed, K
# errored, S skipped", and each failing/erroring example prints a header
# "Example N (lines a-b) <section>", so the two builds can be compared per
# example.  The added coverage.txt example of the developer patch is NOT
# part of this comparison: this runner uses the base coverage.txt.
#
# Usage: linklabel_bli_run_tests.sh CONTAINER
# Writes its blocks to stdout; the caller redirects to a log.
set -u
C="$1"
TD="/tmp/base_test"
run_one() {
    label="$1"; shift
    echo "===== SUITE $label ====="
    docker exec -w /src/md4c/build "$C" bash -lc "python3 $TD/spec_tests.py $*"
    echo "===== END $label rc=$? ====="
}
P="md2html/md2html"
run_one "spec"           -s "$TD/spec.txt" -p "'$P'"
run_one "coverage"       -s "$TD/coverage.txt" -p "'$P'"
run_one "email_autolink" -s "$TD/permissive-email-autolinks.txt" -p "'$P --fpermissive-email-autolinks'"
run_one "url_autolink"   -s "$TD/permissive-url-autolinks.txt" -p "'$P --fpermissive-url-autolinks'"
run_one "www_autolink"   -s "$TD/permissive-www-autolinks.txt" -p "'$P --fpermissive-www-autolinks'"
run_one "tables"         -s "$TD/tables.txt" -p "'$P --ftables'"
run_one "strikethrough"  -s "$TD/strikethrough.txt" -p "'$P --fstrikethrough'"
echo "===== SUITE pathological ====="
docker exec -w /src/md4c/build "$C" bash -lc "timeout 600 python3 $TD/pathological_tests.py -p '$P'"
echo "===== END pathological rc=$? ====="
