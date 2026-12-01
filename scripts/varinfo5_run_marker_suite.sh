#!/bin/bash
# Run matio 'make check' on the marker-instrumented CONTAINER, then grep the
# autotest per-test logs for the VARINFO5-ENTRY and VARINFO5-REJECT markers.
# Writes counts and the make-check log to LOGFILE, appends DONE to STATUSFILE.
set -u
C="$1"; LOGFILE="$2"; STATUSFILE="$3"; NAME="$4"
docker exec "$C" bash -lc 'cd /src/matio && make check' > "$LOGFILE" 2>&1
entry=$(docker exec "$C" bash -lc 'grep -rho "VARINFO5-ENTRY" /src/matio/test/testsuite.dir 2>/dev/null | wc -l')
reject=$(docker exec "$C" bash -lc 'grep -rho "VARINFO5-REJECT" /src/matio/test/testsuite.dir 2>/dev/null | wc -l')
{
  echo "VARINFO5-ENTRY count over suite per-test logs: $entry"
  echo "VARINFO5-REJECT count over suite per-test logs: $reject"
} >> "$LOGFILE"
echo "$NAME DONE $(date -u +%Y-%m-%dT%H:%M:%SZ) entry=$entry reject=$reject" >> "$STATUSFILE"
