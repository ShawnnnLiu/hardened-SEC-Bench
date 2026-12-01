#!/bin/bash
# Drive the GPAC regression suite for gpac.cve-2023-0770 over the base,
# developer-patch and root builds, one after another, writing a status file
# whose last line is a DONE marker so a detached run can be handed back.
#
# Usage: protorecur_run_suite.sh N STATUSFILE
#   N          worker containers per stage (3 source containers stay alive,
#              so N<=5 keeps the examiner within 8 containers)
#   STATUSFILE scratch file; its last line becomes "SUITE DONE <timestamp>"
#
# Each stage uses scripts/gpac_run_tests_parallel.sh against a prepared
# source container (media at /external_media, /tools/gpac_run_tests.sh, GNU
# time installed). Logs go to logs/gpac.cve-2023-0770/tests_<stage>.log.
set -u
cd /local0/rcs/xl3704/hardened-SEC-Bench
N="$1"; STATUS="$2"
LOG=logs/gpac.cve-2023-0770
: > "$STATUS"
run() { # stage container
  local stage="$1" c="$2"
  echo "STAGE $stage start $(date -u +%H:%M:%S)" >> "$STATUS"
  scripts/protorecur_run_tests_parallel.sh "$c" "$N" "$LOG/tests_$stage.log" -timeout=120 \
      >> "$STATUS" 2>&1
  echo "STAGE $stage end $(date -u +%H:%M:%S) summary: $(grep -m1 '^SUMMARY ' "$LOG/tests_$stage.log")" >> "$STATUS"
}
run before secb-gpac-0770-before
run after  secb-gpac-0770-after
run root   secb-gpac-0770-root
# coverage pass: the reach build (base + a PROTOSFT-REACH entry marker) over the
# whole suite, to log which tests reach gf_sg_proto_field_is_sftime_offset.
MARKER=PROTOSFT-REACH run reach secb-gpac-0770-reach
echo "SUITE DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$STATUS"
