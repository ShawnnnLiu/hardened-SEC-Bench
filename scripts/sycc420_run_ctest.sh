#!/bin/bash
# Run the openjpeg ctest suite in a prepared container (build_tests present,
# /data mounted) and print one result line per test.
# Instance: openjpeg.cve-2021-3575 (prefix sycc420_).
# Usage: sycc420_run_ctest.sh <phase> <jobs>
set -u
PHASE="${1:-unknown}"
JOBS="${2:-6}"
cd /src/openjpeg/build_tests || exit 2
echo "=== CTEST ($PHASE) jobs=$JOBS start $(date -u +%FT%TZ) ==="
# Keep leak detection off so a leak does not fail the whole run; a genuine
# memory-safety fault still fails the individual test (exitcode=1).
export ASAN_OPTIONS="detect_leaks=0:abort_on_error=0:exitcode=1"
ctest -j "$JOBS" --timeout 300 2>&1
echo "=== CTEST ($PHASE) end $(date -u +%FT%TZ) ==="
