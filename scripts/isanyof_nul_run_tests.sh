#!/bin/bash
# Run md4c's own test suite (test/spec_tests.py over spec.txt and the
# extension spec files, via scripts/run-tests.sh) against the md2html that
# the secb build produced, inside a container, and print one result block
# per suite so two builds can be compared per failing example.
# Usage (inside the container): isanyof_nul_run_tests.sh
# The pathological stress suite is run separately with a timeout so a
# single hang does not block the comparison.
set -u
cd /src/md4c/build || exit 2
PROG="md2html/md2html"
TESTDIR="/src/md4c/test"
PY=python3

run_one() {
    # $1 = label, $2.. = program args (spec file via -s is in the call)
    label="$1"; shift
    echo "===== SUITE $label ====="
    "$@"
    echo "===== END $label rc=$? ====="
}

run_one "spec"           $PY "$TESTDIR/spec_tests.py" -s "$TESTDIR/spec.txt" -p "$PROG"
run_one "coverage"       $PY "$TESTDIR/spec_tests.py" -s "$TESTDIR/coverage.txt" -p "$PROG"
run_one "email_autolink" $PY "$TESTDIR/spec_tests.py" -s "$TESTDIR/permissive-email-autolinks.txt" -p "$PROG --fpermissive-email-autolinks"
run_one "url_autolink"   $PY "$TESTDIR/spec_tests.py" -s "$TESTDIR/permissive-url-autolinks.txt" -p "$PROG --fpermissive-url-autolinks"
run_one "www_autolink"   $PY "$TESTDIR/spec_tests.py" -s "$TESTDIR/permissive-www-autolinks.txt" -p "$PROG --fpermissive-www-autolinks"
run_one "tables"         $PY "$TESTDIR/spec_tests.py" -s "$TESTDIR/tables.txt" -p "$PROG --ftables"
run_one "strikethrough"  $PY "$TESTDIR/spec_tests.py" -s "$TESTDIR/strikethrough.txt" -p "$PROG --fstrikethrough"
run_one "tasklists"      $PY "$TESTDIR/spec_tests.py" -s "$TESTDIR/tasklists.txt" -p "$PROG --ftasklists"
run_one "latex_math"     $PY "$TESTDIR/spec_tests.py" -s "$TESTDIR/latex-math.txt" -p "$PROG --flatex-math"
run_one "wiki_links"     $PY "$TESTDIR/spec_tests.py" -s "$TESTDIR/wiki-links.txt" -p "$PROG --fwiki-links --ftables"
run_one "underline"      $PY "$TESTDIR/spec_tests.py" -s "$TESTDIR/underline.txt" -p "$PROG --funderline"
echo "===== SUITE pathological ====="
timeout 600 $PY "$TESTDIR/pathological_tests.py" -p "$PROG"
echo "===== END pathological rc=$? ====="
