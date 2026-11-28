#!/bin/bash
# ac3remain_suite.sh: run the GPAC test suite for gpac.cve-2024-0322 on one
# build container and write a DONE marker to a status file when finished.
# Unique-prefixed wrapper around scripts/gpac_run_tests_parallel.sh so the
# suite can run detached (setsid nohup) past the end of an agent turn.
#
# Usage: ac3remain_suite.sh <container> <workers> <outlog> <statusfile> <name>
set -u
C=$1 N=$2 OUTLOG=$3 STATUS=$4 NAME=$5
cd /local0/rcs/xl3704/hardened-SEC-Bench
scripts/gpac_run_tests_parallel.sh "$C" "$N" "$OUTLOG" -timeout=120 \
    >> "${STATUS%.status}.console" 2>&1
echo "$NAME DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUS"
