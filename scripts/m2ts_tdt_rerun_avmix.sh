#!/bin/bash
# Rerun avmix.sh (holds the differing test avmix-live_port_abort) 3 paired passes
# on the before and after builds, before and after concurrently, passes sequential.
set -u
REPO=/local0/rcs/xl3704/hardened-SEC-Bench
LD="$REPO/logs/gpac.cve-2023-0819/tests_reruns"
STATUS="$1"
run() { # role pass
  local role=$1 p=$2 c=secb-gpac-0819-$1
  docker exec "$c" bash /tools/gpac_run_tests.sh /src/gpac/testsuite /external_media /external_media.sha256 \
    -p=0 -timeout=120 scripts/avmix.sh > "$LD/$role.avmix.sh.p$p.log" 2>&1
}
echo "RERUN START $(date -u +%FT%TZ)" > "$STATUS"
for p in 1 2 3; do
  run before "$p" & pb=$!
  run after "$p" & pa=$!
  wait $pb; wait $pa
  echo "pass $p done $(date -u +%FT%TZ): before=$(grep -c 'RESULT avmix-live_port_abort' "$LD/before.avmix.sh.p$p.log") after=$(grep -c 'RESULT avmix-live_port_abort' "$LD/after.avmix.sh.p$p.log")" >> "$STATUS"
done
echo "RERUN DONE $(date -u +%FT%TZ)" >> "$STATUS"
