#!/bin/bash
# ins310_ablate_run.sh CONTAINER REPO STATUSFILE
#
# Build and probe every ablation variant of the developer patch for
# imagemagick.cve-2019-13310 (scripts/ablate_patch.py output under
# logs/.../ablation/), on CONTAINER (a full base build).  op_only and
# mog_only also run the PoC; every variant runs the 30-case matrix.  The
# case logs land in logs/.../ablation/<v>.cases.log so that
# render_cases_table.py and check_predictions.py can read them from the
# ablation/ directory.  Writes STATUSFILE's last line "ABLATE DONE <ts>".
# Topic prefix ins310_.
set -u
C="$1"; REPO="$2"; STATUS="$3"
cd "$REPO"
A=logs/imagemagick.cve-2019-13310/ablation
R="bash scripts/ins310_run_variant.sh $C"

# op_only / mog_only get the PoC stage too; L1..L8 just the cases.
for v in op_only mog_only; do
  $R "$v" "$A" poc,cases "$A/$v.diff" ; echo "== $v done"
done
# L5 and L8 drop an added brace and are expected to fail to build; build
# them only (empty stages) so a stale binary is never probed.  The rest run
# the 30-case matrix.
for i in 1 2 3 4 6 7; do
  $R "L$i" "$A" cases "$A/L$i.diff" ; echo "== L$i done"
done
for i in 5 8; do
  $R "L$i" "$A" none "$A/L$i.diff" ; echo "== L$i build-only done"
done
echo "ABLATE DONE $(date -u +%FT%TZ)" >> "$STATUS"
