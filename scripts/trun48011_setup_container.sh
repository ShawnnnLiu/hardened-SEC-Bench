#!/bin/bash
# Set up one SEC-bench gpac container for the gpac.cve-2023-48011 regression
# rerun correction. A copy of the shared setup: builds the tree with
# "secb build", checks out the pinned testsuite submodule, installs the
# pass-through GNU-time shim (scripts/odfref_gtime_shim.sh) at /usr/bin/time
# on every build (no package install), copies the external-media mirror and
# its manifest, and places scripts/gpac_run_tests.sh at /tools. Unique to
# this instance (prefix trun48011_); does not modify any shared script.
#
# Usage: scripts/trun48011_setup_container.sh <container> <role> <logfile>
# <role> is before|dev|gold; before is left unpatched, dev applies
# patches/gpac.cve-2023-48011.diff, gold applies the gold patch.
set -eu
repo=/local0/rcs/xl3704/hardened-SEC-Bench
media=/local0/rcs/xl3704/gpac_media
name=$1 role=$2 log=$3
img=hwiwonlee/secb.eval.x86_64.gpac.cve-2023-48011:latest

docker rm -f "$name" >/dev/null 2>&1 || true
docker run -d --platform linux/amd64 --name "$name" "$img" sleep infinity >/dev/null

{
  echo "=== setup $name role=$role $(date -u +%FT%TZ) ==="
  # apply the patch for dev/gold before building
  case "$role" in
    before) echo "role before: no patch" ;;
    dev)  docker cp "$repo/patches/gpac.cve-2023-48011.diff" "$name:/tmp/p.diff"
          docker exec "$name" bash -c 'cd /src/gpac && git apply /tmp/p.diff && echo "dev patch applied"' ;;
    gold) docker cp "$repo/patches/gpac.cve-2023-48011.gold.diff" "$name:/tmp/p.diff"
          docker exec "$name" bash -c 'cd /src/gpac && git apply /tmp/p.diff && echo "gold patch applied"' ;;
  esac
  docker exec "$name" bash -c 'cd /src/gpac && git diff --stat'
  echo "--- secb build ---"
  docker exec "$name" bash -c 'cd /src/gpac && secb build' 2>&1 | tail -5
  docker exec "$name" bash -c 'ls -la /src/gpac/bin/gcc/MP4Box'
  echo "--- testsuite submodule ---"
  docker exec "$name" bash -c 'cd /src/gpac && git submodule update --init testsuite 2>&1 | tail -2 && git -C testsuite rev-parse HEAD'
  echo "--- gnu time shim ---"
  docker cp "$repo/scripts/odfref_gtime_shim.sh" "$name:/usr/bin/time"
  docker exec "$name" bash -c 'chmod +x /usr/bin/time && /usr/bin/time -o /tmp/t -f %x true && echo "shim ok status=$(cat /tmp/t)"'
  echo "--- external media ---"
  docker exec "$name" bash -c 'mkdir -p /external_media'
  docker cp "$media/external_media/." "$name:/external_media/"
  docker cp "$media/external_media.sha256" "$name:/external_media.sha256"
  docker exec "$name" bash -c 'echo "media files $(find /external_media -type f | wc -l), manifest lines $(wc -l < /external_media.sha256)"'
  echo "--- tools helper ---"
  docker exec "$name" bash -c 'mkdir -p /tools'
  docker cp "$repo/scripts/gpac_run_tests.sh" "$name:/tools/gpac_run_tests.sh"
  docker exec "$name" bash -c 'ls -la /tools/gpac_run_tests.sh'
  echo "=== setup $name DONE $(date -u +%FT%TZ) ==="
} > "$log" 2>&1
