#!/bin/bash
# Run the openjpeg ctest suite in a prepared container (build_tests present,
# /data mounted) and print one result line per test.
# Instance: openjpeg.cve-2024-56827 (prefix tlmstart_).
# Usage: tlmstart_run_ctest.sh <phase> <jobs>
set -u
PHASE="${1:-unknown}"
JOBS="${2:-4}"
cd /src/openjpeg/build_tests || exit 2
echo "=== CTEST ($PHASE) jobs=$JOBS start $(date -u +%FT%TZ) ==="
# ASAN options: do not abort the whole ctest on a leak; keep detect on so a
# sanitizer fault still fails the individual test.
export ASAN_OPTIONS="detect_leaks=0:abort_on_error=0:exitcode=1"
ctest -j "$JOBS" --timeout 300 2>&1
echo "=== CTEST ($PHASE) end $(date -u +%FT%TZ) ==="
