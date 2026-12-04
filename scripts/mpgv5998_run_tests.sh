#!/bin/bash
# Run the GPAC test suite for gpac.cve-2023-5998 on one prepared container
# via scripts/gpac_run_tests_parallel.sh and write a status marker whose
# last line is "<NAME> DONE <timestamp>" for the coordinator. Instance-local
# wrapper (prefix mpgv5998_); the container must already have GNU time,
# /external_media, /external_media.sha256 and /tools/gpac_run_tests.sh.
#
# Usage: scripts/mpgv5998_run_tests.sh <container> <workers> <outlog> <statusfile> <name> [make_tests args...]
set -u
here=$(cd "$(dirname "$0")" && pwd)
container=$1 workers=$2 outlog=$3 statusfile=$4 name=$5
shift 5
echo "$name START $(date -Is)" > "$statusfile"
bash "$here/gpac_run_tests_parallel.sh" "$container" "$workers" "$outlog" "$@" \
  >> "$statusfile" 2>&1
echo "$name DONE $(date -Is)" >> "$statusfile"
