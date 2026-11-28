#!/bin/bash
# odidtk_avmix_rerun.sh - one avmix.sh rerun pass for gpac.cve-2023-46930.
#
# Usage: odidtk_avmix_rerun.sh <image> <container_name> <outlog> [timeout]
#
# Reruns only the avmix.sh suite script against the build already in <image>
# (an entrypoint-reset commit of a built SEC-bench gpac container), in a
# fresh container of its own so the live-port tests get their own network
# namespace, as the full parallel run gives each worker. The pass uses
# /tools/gpac_run_tests.sh, which prints the same header, SUMMARY and
# RESULT lines as the full suite logs, so the output is comparable with
# scripts/gpac_compare_tests.py and scripts/gpac_rerun_verdict.py.
# <timeout> is the make_tests.sh -timeout value, default 120 (the value
# used by the full runs for this instance). The container is removed after.
set -u
img=$1
name=$2
out=$3
timeout=${4:-120}
docker rm -f "$name" >/dev/null 2>&1 || true
# the image inherits ENTRYPOINT ["sleep"] CMD ["infinity"] from the built
# container, so no command is passed here (passing one would prepend "sleep")
docker run -d --platform linux/amd64 --name "$name" "$img" >/dev/null
docker exec -e RESULTS_TGZ=/tmp/avmix_results.tgz "$name" \
  bash /tools/gpac_run_tests.sh /src/gpac/testsuite /external_media /external_media.sha256 \
  -timeout="$timeout" scripts/avmix.sh > "$out" 2>&1
rc=$?
docker rm -f "$name" >/dev/null 2>&1 || true
exit "$rc"
