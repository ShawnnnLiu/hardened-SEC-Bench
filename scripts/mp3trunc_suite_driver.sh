#!/bin/bash
# Detached driver for the gpac.cve-2023-0841 regression suite.
#
# Runs the GPAC test suite sequentially on three prepared source containers
# with scripts/gpac_run_tests_parallel.sh (N workers each, committed from the
# source): the clean base, the developer-patch build, and the base plus the
# invariant check (scripts/mp3trunc_invariant.diff) with MARKER set, so the
# third pass counts how many suite subtests reach the faulty state the memcpy
# guard protects.  A watchdog (scripts/mp3trunc_test_watchdog.sh) bounds any
# AC3-reframer setup hang with the same limit on every pass.  Each pass writes
# its log under logs/gpac.cve-2023-0841/ and a status line to the status file,
# whose last line is "MP3SUITE DONE <timestamp>" when all passes are done.
#
# Usage: scripts/mp3trunc_suite_driver.sh <status_file> [N] [timeout]
set -u
ROOT=/local0/rcs/xl3704/hardened-SEC-Bench
L=$ROOT/logs/gpac.cve-2023-0841
status=$1
N=${2:-4}
TMO=${3:-120}
say() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" >> "$status"; }

say "MP3SUITE START N=$N timeout=$TMO"
# watchdog for the whole driver (stops when status ends with MP3SUITE DONE)
setsid nohup bash "$ROOT/scripts/mp3trunc_test_watchdog.sh" "$status" "$L/tests_watchdog.log" 180 28800 >/dev/null 2>&1 &

phase() { # role container outlog marker
  local role=$1 c=$2 outlog=$3 marker=${4:-}
  say "PHASE $role START ($c)"
  if [ -n "$marker" ]; then
    MARKER="$marker" bash "$ROOT/scripts/gpac_run_tests_parallel.sh" "$c" "$N" "$outlog" -p=0 -timeout=$TMO \
      >> "$status" 2>&1 || say "PHASE $role runner exit $?"
  else
    bash "$ROOT/scripts/gpac_run_tests_parallel.sh" "$c" "$N" "$outlog" -p=0 -timeout=$TMO \
      >> "$status" 2>&1 || say "PHASE $role runner exit $?"
  fi
  say "PHASE $role DONE wall=$(grep -m1 '^wall time' "$outlog" 2>/dev/null)"
}

phase before   secb-gpac-0841-before  "$L/tests_before.log"
phase after    secb-gpac-0841-after   "$L/tests_after.log"
phase assertb  secb-gpac-0841-assertb "$L/tests_assertb_marker.log" MPSKIP-INVARIANT

say "MP3SUITE DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)"
