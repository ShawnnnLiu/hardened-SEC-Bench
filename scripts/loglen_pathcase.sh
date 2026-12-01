#!/bin/bash
# loglen_pathcase.sh CONTAINER LABEL
# Demonstrates the developer patch's behaviour change on a VALID long path.
# Builds a nested directory whose full path to log.txt is >= 256 bytes but each
# component <= 255 (valid under PATH_MAX 4096). Calls lou_logFile first with a
# short valid path (sets initialLogFileName), then with the long valid path (a
# non-first call). On the base the second call skips the strcpy and fopen()s the
# long path, creating the log file; a length-guard patch returns early and does
# not. The driver uses the input file CONTENT as the filename.
set -u
C="$1"; LABEL="$2"
DRIVER=/testcase/driver-API-6223f21-lou_logFile-BO
docker exec "$C" bash -lc '
set -u
base="/tmp/pl"
long="$base"
for i in 1 2 3 4 5 6; do long="$long/$(printf "d%.0s" {1..40})"; done
mkdir -p "$long"
LOGLONG="$long/log.txt"
LOGSHORT="/tmp/lshort.log"
rm -f "$LOGLONG" "$LOGSHORT"
printf "%s" "$LOGSHORT" > /tmp/short.in
printf "%s" "$LOGLONG"  > /tmp/long.in
echo "short path strlen: $(printf "%s" "$LOGSHORT" | wc -c)"
echo "long path strlen:  $(printf "%s" "$LOGLONG" | wc -c)  (PATH_MAX is 4096; longest single component: 40)"
echo "--- run: driver short.in long.in (first call short, second call long) ---"
'"$DRIVER"' /tmp/short.in /tmp/long.in 2>&1 | grep -iE "AddressSanitizer|Executed|Running:" | head
echo "--- after the run ---"
if [ -e "$LOGSHORT" ]; then echo "short log file EXISTS (opened by the first call)"; else echo "short log file MISSING"; fi
if [ -e "$LOGLONG" ]; then echo "LONG log file EXISTS: the long valid path WAS logged to (fopen created it)"; else echo "LONG log file MISSING: the long valid path was NOT opened"; fi
'
