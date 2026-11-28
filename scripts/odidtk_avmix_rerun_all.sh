#!/bin/bash
# odidtk_avmix_rerun_all.sh - 3 paired avmix.sh reruns of the before and
# after builds for gpac.cve-2023-46930, run concurrently (6 containers).
#
# Usage: odidtk_avmix_rerun_all.sh
#
# Commits the two running build containers to images (keeping their
# ENTRYPOINT ["sleep"] CMD ["infinity"], so a worker started from them with
# no command runs "sleep infinity"), then launches 3 passes of each build with
# scripts/odidtk_avmix_rerun.sh, writing
#   logs/gpac.cve-2023-46930/tests_reruns/<build>.p<N>.log
# The last line of the status file is "RERUN DONE <timestamp>".
set -u
cd /local0/rcs/xl3704/hardened-SEC-Bench
repo=/local0/rcs/xl3704/hardened-SEC-Bench
logdir=$repo/logs/gpac.cve-2023-46930/tests_reruns
status=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2023-46930/rerun.status
mkdir -p "$logdir"
echo "=== rerun start $(date -u +%Y-%m-%dT%H:%M:%SZ) ===" > "$status"

before_img=odidtk-rr-before-img
after_img=odidtk-rr-after-img
docker commit secb-gpac-46930-before "$before_img" >/dev/null 2>>"$status"
docker commit secb-gpac-46930-after  "$after_img"  >/dev/null 2>>"$status"
echo "=== images committed $(date -u +%Y-%m-%dT%H:%M:%SZ) ===" >> "$status"

pids=()
for n in 1 2 3; do
  bash "$repo/scripts/odidtk_avmix_rerun.sh" "$before_img" "secb-gpac-46930-rr-before-p$n" \
    "$logdir/before.p$n.log" 120 &
  pids+=($!)
  bash "$repo/scripts/odidtk_avmix_rerun.sh" "$after_img" "secb-gpac-46930-rr-after-p$n" \
    "$logdir/after.p$n.log" 120 &
  pids+=($!)
done
echo "=== 6 passes launched $(date -u +%Y-%m-%dT%H:%M:%SZ) pids=${pids[*]} ===" >> "$status"
for p in "${pids[@]}"; do wait "$p"; echo "pass pid $p rc=$?" >> "$status"; done

docker rmi "$before_img" "$after_img" >/dev/null 2>>"$status" || true
echo "RERUN DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$status"
