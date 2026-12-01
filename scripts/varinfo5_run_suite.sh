#!/bin/bash
# Run matio 'make check' autotest suite in CONTAINER, copy the autotest
# testsuite.log out, write the full make-check log to LOGFILE, then append
# "<NAME> DONE <timestamp>" to STATUSFILE.  Usage:
# varinfo5_run_suite.sh CONTAINER LOGFILE TESTSUITELOG STATUSFILE NAME
set -u
C="$1"; LOGFILE="$2"; TSLOG="$3"; STATUSFILE="$4"; NAME="$5"
docker exec "$C" bash -lc 'cd /src/matio && make check' > "$LOGFILE" 2>&1
docker cp "$C":/src/matio/test/testsuite.log "$TSLOG" 2>/dev/null || echo "no testsuite.log" >> "$LOGFILE"
echo "$NAME DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUSFILE"
