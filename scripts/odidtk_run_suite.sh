#!/bin/bash
# Launch the GPAC test suite for gpac.cve-2023-46930 on one built container,
# detached, and write a DONE marker when finished.
#
# Usage: scripts/odidtk_run_suite.sh CONTAINER WORKERS OUTLOG MARKERFILE [args...]
#
# CONTAINER is a running SEC-bench gpac container after "secb build".
# The script installs GNU time, copies the recorded external-media manifest
# (scripts/gpac_external_media.sha256), the media mirror
# (GPAC_MEDIA/external_media, default /local0/rcs/xl3704/gpac_media) and
# scripts/gpac_run_tests.sh into the container, then runs
# scripts/gpac_run_tests_parallel.sh with WORKERS workers and the given
# make_tests.sh args (e.g. -timeout=120). The last line of MARKERFILE is
# "<basename OUTLOG> DONE <timestamp>" when the run has finished.
set -u
REPO=/local0/rcs/xl3704/hardened-SEC-Bench
MEDIA=${GPAC_MEDIA:-/local0/rcs/xl3704/gpac_media}
cont=$1 workers=$2 outlog=$3 marker=$4
shift 4
cd "$REPO"
{
  echo "=== prep $cont $(date -u +%FT%TZ) ==="
  docker exec "$cont" bash -lc 'export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq time' 2>&1 | tail -2
  docker exec "$cont" bash -lc 'rm -rf /external_media /tools; mkdir -p /tools'
  docker cp "$REPO/scripts/gpac_run_tests.sh" "$cont:/tools/gpac_run_tests.sh"
  docker cp "$REPO/scripts/gpac_external_media.sha256" "$cont:/external_media.sha256"
  docker cp "$MEDIA/external_media" "$cont:/external_media"
  echo "=== media copied, files on disk: $(docker exec "$cont" bash -lc 'find /external_media -type f | wc -l') ==="
  echo "=== run suite $(date -u +%FT%TZ) ==="
  bash "$REPO/scripts/gpac_run_tests_parallel.sh" "$cont" "$workers" "$outlog" "$@"
  echo "=== suite done $(date -u +%FT%TZ) rc=$? ==="
} >> "${outlog}.run" 2>&1
echo "$(basename "$outlog") DONE $(date -u +%FT%TZ)" >> "$marker"
