#!/bin/bash
# Safety net for gpac.cve-2021-32438 test workers: remove a worker whose
# testsuite temp exceeds 30 GB, to protect the shared /local0 disk.
# Only touches containers named for this instance.
LOG=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2021-32438/disk_watchdog.log
echo "watchdog start $(date -u +%FT%TZ)" >> $LOG
while :; do
  for w in $(docker ps --filter "name=gpac-tests-secb-gpac-32438" --format '{{.Names}}'); do
    kb=$(docker exec "$w" bash -lc 'du -sk /tmp/testsuite/results/temp 2>/dev/null | cut -f1' 2>/dev/null)
    if [ -n "$kb" ] && [ "$kb" -gt 31457280 ]; then
      echo "KILL $w temp=${kb}KB $(date -u +%FT%TZ)" >> $LOG
      docker rm -f "$w" >> $LOG 2>&1
    fi
  done
  sleep 20
done
