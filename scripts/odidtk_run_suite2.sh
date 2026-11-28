#!/bin/bash
# Run the GPAC test suite for gpac.cve-2023-46930 from an already prepared and
# built SEC-bench container, detached, writing a DONE marker when finished.
#
# Usage: scripts/odidtk_run_suite2.sh PREPPED TSNAME WORKERS OUTLOG MARKER [args...]
#
# PREPPED is a built container that already has GNU time, /external_media,
# /external_media.sha256 and /tools/gpac_run_tests.sh. Its entrypoint is reset
# with a Dockerfile layer (the SEC-bench containers here were started with
# --entrypoint sleep, which otherwise survives the commit and breaks the
# worker launch "docker run IMAGE sleep infinity"). A fresh container TSNAME
# is started from the reset image and scripts/gpac_run_tests_parallel.sh runs
# WORKERS workers against it with the given make_tests.sh args. The temporary
# images and TSNAME are removed at the end; the last line of MARKER is
# "<basename OUTLOG> DONE <timestamp>".
set -u
REPO=/local0/rcs/xl3704/hardened-SEC-Bench
prepped=$1 tsname=$2 workers=$3 outlog=$4 marker=$5
shift 5
cd "$REPO"
baseimg="secb-46930-$tsname-base"
resetimg="secb-46930-$tsname-img"
{
  echo "=== commit + entrypoint reset $(date -u +%FT%TZ) ==="
  docker commit "$prepped" "$baseimg"
  printf 'FROM %s\nENTRYPOINT []\nCMD ["sleep","infinity"]\n' "$baseimg" | docker build -t "$resetimg" -
  docker rm -f "$tsname" >/dev/null 2>&1 || true
  docker run -d --name "$tsname" "$resetimg" >/dev/null
  echo "=== run suite $(date -u +%FT%TZ) ==="
  bash "$REPO/scripts/gpac_run_tests_parallel.sh" "$tsname" "$workers" "$outlog" "$@"
  echo "=== suite rc=$? $(date -u +%FT%TZ) ==="
  docker rm -f "$tsname" >/dev/null 2>&1 || true
  docker rmi "$resetimg" "$baseimg" >/dev/null 2>&1 || true
  echo "=== cleaned $(date -u +%FT%TZ) ==="
} >> "${outlog}.run2" 2>&1
echo "$(basename "$outlog") DONE $(date -u +%FT%TZ)" >> "$marker"
