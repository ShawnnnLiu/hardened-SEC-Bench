#!/bin/bash
# Bound the AC3/E-AC3-reframer spin that hangs decoders.sh, inspect_analyze.sh
# and rtp.sh outside make_tests.sh's per-test timeout (gpac.cve-2023-0841).
# Each pass, kills every live (State R) MP4Box or gpac leaf process older than
# LIMIT seconds in the gpac-tests-secb-gpac-0841-* worker containers, using the
# SAME limit on the before and the after suite.  LIMIT is set above
# make_tests.sh's -timeout=120 so only the unbounded setup steps are caught.
# Defunct (zombie) children are skipped.  Exits when the status file ends with
# "MP3SUITE DONE" or after MAXWALL seconds.
# Usage: scripts/mpseq_test_watchdog.sh <status_file> <killlog> [LIMIT] [MAXWALL]
set -u
status=$1
killlog=$2
LIMIT=${3:-180}
MAXWALL=${4:-14400}
t0=$(date +%s)
echo "watchdog start $(date -u +%Y-%m-%dT%H:%M:%SZ) LIMIT=${LIMIT}s" >> "$killlog"
while :; do
  for c in $(docker ps --format '{{.Names}}' | grep '^gpac-tests-secb-gpac-0841-'); do
    docker exec "$c" bash -c "ps -eo pid,etimes,stat,comm 2>/dev/null | awk -v L=$LIMIT '(\$4==\"MP4Box\"||\$4==\"gpac\") && \$3 ~ /^R/ && \$2>L {print \$1,\$2}'" 2>/dev/null | \
    while read -r pid et; do
      docker exec "$c" bash -c "kill -9 $pid 2>/dev/null" \
        && echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) killed $c pid=$pid age=${et}s" >> "$killlog"
    done
  done
  if tail -1 "$status" 2>/dev/null | grep -q "MP3SUITE DONE"; then
    echo "watchdog done $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$killlog"
    break
  fi
  if [ $(( $(date +%s) - t0 )) -gt "$MAXWALL" ]; then
    echo "watchdog maxwall $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$killlog"
    break
  fi
  sleep 15
done
