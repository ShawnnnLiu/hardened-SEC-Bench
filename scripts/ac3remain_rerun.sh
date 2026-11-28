#!/bin/bash
# ac3remain_rerun.sh: rerun the gpac.cve-2024-0322 differing test scripts on one
# build container for one pass, then write a DONE marker. Unique-prefixed wrapper
# around gpac_run_tests_parallel.sh with SCRIPTS limited to the differing scripts.
# Usage: ac3remain_rerun.sh <container> <outlog> <statusfile> <name>
set -u
C=$1 OUT=$2 STATUS=$3 NAME=$4
cd /local0/rcs/xl3704/hardened-SEC-Bench
SCRIPTS="avmix.sh dash.sh gpac-units.sh route.sh socket.sh" \
  scripts/gpac_run_tests_parallel.sh "$C" 1 "$OUT" -timeout=120 >> "${STATUS%.status}.console" 2>&1
echo "$NAME DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUS"
