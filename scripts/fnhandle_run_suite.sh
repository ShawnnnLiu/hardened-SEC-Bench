#!/bin/bash
# Run matio 'make check' in CONTAINER, write the full log to LOGFILE, then
# append "<NAME> DONE <timestamp>" to STATUSFILE.  Usage:
# fnhandle_run_suite.sh CONTAINER LOGFILE STATUSFILE NAME
set -u
C="$1"; LOGFILE="$2"; STATUSFILE="$3"; NAME="$4"
docker exec "$C" bash -lc 'cd /src/matio && make check 2>&1' > "$LOGFILE" 2>&1
echo "$NAME DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUSFILE"
