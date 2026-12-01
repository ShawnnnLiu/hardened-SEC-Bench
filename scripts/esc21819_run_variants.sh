#!/bin/bash
# Runs the case-matrix variants of libredwg.cve-2020-21819 (htmlescape
# heap-buffer-overflow, GH #182 item 3) one after another in one lane,
# writing logs/libredwg.cve-2020-21819/variants*. Modeled on
# scripts/escape_run_variants.sh (libredwg.cve-2020-21816), with this
# instance's image, logs, developer patch and gold patch, and the
# poc-path shim of scripts/esc21819_run_variant.sh.
#
# Usage: esc21819_run_variants.sh <cpuset> <issue182 dir> [variant...]
#   <cpuset>        CPUs of the container, e.g. 4-7 (memory cap 4g)
#   <issue182 dir>  output of scripts/libredwg_fetch_issue182.py
#   variant         any of before after gold assert_before assert_after
#                   upstream_master (default: all, in this order)
#
# Needs the local image secb.built.x86_64.libredwg.cve-2020-21819:base from
# scripts/libredwg_make_built_image.sh. Run from the repository root.
set -eu
cpu=$1 inputs=$2; shift 2
img=secb.built.x86_64.libredwg.cve-2020-21819:base
out=logs/libredwg.cve-2020-21819/variants
dev=patches/libredwg.cve-2020-21819.diff
gold=patches/libredwg.cve-2020-21819.gold.diff
inv=scripts/escape_invariant.diff
export SECB_DOCKER_OPTS="--cpuset-cpus $cpu --memory 4g --memory-swap 4g"
run() {  # run [--no-tests] [--ref ...] <name> <description> [diff...]
  local pre=()
  while [ "$1" = "--no-tests" ] || [ "$1" = "--ref" ]; do
    if [ "$1" = "--ref" ]; then pre+=("$1" "$2" "$3"); shift 3; else pre+=("$1"); shift; fi
  done
  scripts/esc21819_run_variant.sh ${pre[@]+"${pre[@]}"} --inputs "$inputs" --copy scripts/escape_driver.c \
    --cases scripts/escape_cases.py "$img" "$out" "$@"
}
variants=("$@")
[ ${#variants[@]} -gt 0 ] || variants=(before after gold assert_before assert_after upstream_master)
for v in "${variants[@]}"; do
  case $v in
    before) run --no-tests before "base commit 5f998146, no diff" ;;
    after) run --no-tests after "developer patch (examiner-identified upstream 7e4c59b6, patches/libredwg.cve-2020-21819.diff)" "$dev" ;;
    gold) run --no-tests gold "SEC-bench gold patch /testcase/model_patch.diff (7e4c59b6 + e8c3edb9)" "$gold" ;;
    assert_before) run assert_before "base commit 5f998146 + scripts/escape_invariant.diff" "$inv" ;;
    assert_after) run assert_after "developer patch 7e4c59b6 + scripts/escape_invariant.diff" "$dev" "$inv" ;;
    upstream_master) run --no-tests --ref master "programs/escape.c programs/escape.h" upstream_master "upstream master, whole tree" ;;
    *) echo "unknown variant $v" >&2; exit 2 ;;
  esac
done
