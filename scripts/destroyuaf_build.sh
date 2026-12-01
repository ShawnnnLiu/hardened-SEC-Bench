#!/bin/bash
# Build one yara.cve-2017-5924 variant in a fresh container, run the PoC, and
# (optionally) run the generated case set.
# Usage: destroyuaf_build.sh SUFFIX MODE
#
# Background: the reported use-after-free in yr_compiler_destroy is a
# consequence of the unguarded `compiler->loop_depth--` in the bison
# production `_FOR_ for_expression error` (grammar reduction case 62) at base
# 890c3f8. The image ships a bison-3.0 libyara/grammar.c; secb build would
# replace it with a bison-3.5.1 regeneration via /testcase/repo_changes.diff,
# but secb build only applies repo_changes.diff when `git apply --check`
# succeeds. So:
#   - a grammar.c edit makes that check fail, repo_changes.diff is skipped,
#     and the edited (3.0) grammar.c is compiled (the dataset developer patch
#     relies on this);
#   - the canonical `secb patch` flow applies repo_changes.diff first and then
#     model_patch.diff (a grammar.y patch), leaving grammar.y newest, so the
#     following secb build regenerates grammar.c from grammar.y with bison
#     3.5.1 and the grammar.y change takes effect.
# The guard and YYERROR are pure reduction action code and change no parse
# table, so editing case 62 in grammar.c is faithful to a grammar.y change.
#
# MODE:
#   base         no change (canonical base build)
#   dev          git apply the dataset developer patch (grammar.c+exec.c+exec.h)
#   gold         secb patch (applies repo_changes.diff then the gold grammar.y
#                guard = upstream 7f02eca), then build
#   root         git apply patches/<inst>.root.diff (the guard at grammar.c level)
#   assert_base  base action plus the LOOPDEPTH-INVARIANT underflow check
#   assert_dev   dev patch plus the LOOPDEPTH-INVARIANT underflow check in case 62
#   assert_gold  guard action with the underflow check inside the guard
set -u
INST=yara.cve-2017-5924
ROOT=/local0/rcs/xl3704/hardened-SEC-Bench
SC=/local0/rcs/xl3704/secb_examiner_work/scratch/$INST
LOG=$ROOT/logs/$INST
SUFFIX="$1"; MODE="$2"
CONT=secb-yara-5924-$SUFFIX
IMG=hwiwonlee/secb.eval.x86_64.$INST
docker rm -f "$CONT" >/dev/null 2>&1
docker run -d --name "$CONT" "$IMG" sleep infinity >/dev/null

edit_gc() {  # edit case 62 in the shipped grammar.c to mode $1
  docker cp "$ROOT/scripts/destroyuaf_edit_case62.py" "$CONT":/tmp/edit_case62.py
  docker exec "$CONT" bash -lc "python3 -I /tmp/edit_case62.py $1"
}

case "$MODE" in
  base) : ;;
  dev)
    docker cp "$ROOT/patches/$INST.diff" "$CONT":/tmp/dev.diff
    docker exec "$CONT" bash -lc 'cd /src/yara && git apply /tmp/dev.diff && echo applied-dev' ;;
  gold)
    docker exec "$CONT" bash -lc 'cd /src/yara && secb patch' > "$LOG/apply_gold.log" 2>&1
    echo "secb patch rc=$?"; tail -1 "$LOG/apply_gold.log" ;;
  root)
    docker cp "$ROOT/patches/$INST.root.diff" "$CONT":/tmp/root.diff
    docker exec "$CONT" bash -lc 'cd /src/yara && git apply /tmp/root.diff && echo applied-root' > "$LOG/apply_root.log" 2>&1
    cat "$LOG/apply_root.log" ;;
  min)
    docker cp "$ROOT/patches/$INST.min.diff" "$CONT":/tmp/min.diff
    docker exec "$CONT" bash -lc 'cd /src/yara && git apply /tmp/min.diff && echo applied-min' > "$LOG/apply_min.log" 2>&1
    cat "$LOG/apply_min.log" ;;
  assert_base) edit_gc assert_base ;;
  assert_gold) edit_gc assert_gold ;;
  assert_dev)
    docker cp "$ROOT/patches/$INST.diff" "$CONT":/tmp/dev.diff
    docker exec "$CONT" bash -lc 'cd /src/yara && git apply /tmp/dev.diff && echo applied-dev'
    edit_gc assert_base ;;
  *) echo "unknown MODE $MODE"; exit 2 ;;
esac

docker exec "$CONT" bash -lc 'secb build' > "$LOG/build_$SUFFIX.log" 2>&1
bok=$?
echo "build_$SUFFIX exit $bok"; tail -1 "$LOG/build_$SUFFIX.log"
docker exec "$CONT" bash -lc 'secb repro' > "$LOG/poc_$SUFFIX.log" 2>&1
poc=no-crash
grep -qE "AddressSanitizer|LeakSanitizer" "$LOG/poc_$SUFFIX.log" && poc=crash
grep -qE "[A-Z]+-INVARIANT" "$LOG/poc_$SUFFIX.log" && poc=invariant
docker exec "$CONT" bash -lc 'test -x /src/yara/yara' || poc="NO-BINARY"
echo "poc_$SUFFIX: $poc"
