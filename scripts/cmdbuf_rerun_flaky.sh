#!/bin/bash
# cmdbuf_rerun_flaky.sh - one rerun pass of the scripts that hold the tests
# whose result differed between the full before and after runs of
# gpac.cve-2023-41000: avmix.sh (avmix-live_port_abort_ka,
# avmix-live_port_deadlock) and dash-read.sh (dash-read-abort).
#
# Usage: cmdbuf_rerun_flaky.sh <image> <container_name> <outlog> [timeout] [wallcap]
#
# <image> is a commit of a built SEC-bench gpac container for one build.
# Each pass runs in a fresh container of its own so the live-port and HTTP
# tests get their own network namespace, as a full-run worker does. The pass
# uses /tools/gpac_run_tests.sh, so the output carries the same SUMMARY and
# RESULT lines as the full logs and is comparable with
# scripts/gpac_compare_tests.py and scripts/gpac_rerun_verdict.py.
# <timeout> is the make_tests.sh -timeout value (default 120, as the full
# runs used). <wallcap> bounds the whole pass in seconds (default 5400) so a
# setup hang cannot run forever; the bound used is recorded in the note.
set -u
img=$1
name=$2
out=$3
timeout=${4:-120}
wallcap=${5:-5400}
docker rm -f "$name" >/dev/null 2>&1 || true
docker run -d --platform linux/amd64 --name "$name" "$img" >/dev/null
: > "$out"
for s in avmix.sh dash-read.sh; do
  echo "########## rerun script $s ##########" >> "$out"
  timeout "$wallcap" docker exec -e RESULTS_TGZ="/tmp/${s}_results.tgz" "$name" \
    bash /tools/gpac_run_tests.sh /src/gpac/testsuite /external_media /external_media.sha256 \
    -timeout="$timeout" "scripts/$s" >> "$out" 2>&1 || echo "pass $s exit=$? (may be wallcap $wallcap)" >> "$out"
done
docker rm -f "$name" >/dev/null 2>&1 || true
