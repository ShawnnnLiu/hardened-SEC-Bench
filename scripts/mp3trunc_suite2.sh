#!/bin/bash
# Two-phase regression-suite driver for gpac.cve-2023-0841 (before, after).
#
# Runs scripts/gpac_run_tests_parallel.sh on the clean-base and the
# developer-patch source containers sequentially with N workers each, stopping
# the idle source during each phase so the running-container count stays within
# the per-examiner limit.  A watchdog bounds any AC3-reframer setup hang.  Each
# phase writes its log under logs/gpac.cve-2023-0841/ and the status file's last
# line is "MP3SUITE DONE <timestamp>".
#
# Usage: scripts/mp3trunc_suite2.sh <status_file> [N] [timeout]
set -u
ROOT=/local0/rcs/xl3704/hardened-SEC-Bench
L=$ROOT/logs/gpac.cve-2023-0841
status=$1
N=${2:-6}
TMO=${3:-120}
say() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" >> "$status"; }

say "MP3SUITE START N=$N timeout=$TMO"
setsid nohup bash "$ROOT/scripts/mp3trunc_test_watchdog.sh" "$status" "$L/tests_watchdog.log" 180 28800 >/dev/null 2>&1 &

phase() { # role container outlog idle1 idle2
  local role=$1 c=$2 outlog=$3 i1=$4 i2=$5
  docker stop "$i1" >/dev/null 2>&1 || true
  docker stop "$i2" >/dev/null 2>&1 || true
  docker start "$c" >/dev/null 2>&1 || true
  say "PHASE $role START ($c, N=$N)"
  bash "$ROOT/scripts/gpac_run_tests_parallel.sh" "$c" "$N" "$outlog" -p=0 -timeout=$TMO \
    >> "$status" 2>&1 || say "PHASE $role runner exit $?"
  say "PHASE $role DONE $(grep -m1 '^wall time' "$outlog" 2>/dev/null)"
}

phase before secb-gpac-0841-before "$L/tests_before.log" secb-gpac-0841-after secb-gpac-0841-assertb
phase after  secb-gpac-0841-after  "$L/tests_after.log"  secb-gpac-0841-before secb-gpac-0841-assertb

say "MP3SUITE DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)"
