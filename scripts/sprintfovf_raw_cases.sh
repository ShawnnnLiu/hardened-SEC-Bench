#!/bin/bash
# Captures the full raw output of each case of scripts/sprintfovf_cases.tsv for
# one interpreter, one file per case, so the raw sanitizer report / marker /
# exception of every ASAN, INV and residual cell is kept (brief point 3), not
# only the OK/ASAN/INV class that scripts/sprintfovf_run_cases.sh records.
# Usage (inside the instance container): sprintfovf_raw_cases.sh <mruby binary> <cases.tsv> <outdir>
set -u
BIN=$1 CASES=$2 OUT=$3
mkdir -p "$OUT"
D=$(mktemp -d)
while IFS=$'\t' read -r name family program; do
  [ -z "$name" ] && continue
  f=$D/$name.rb; printf '%s\n' "$program" > "$f"
  { echo "# case $name ($family)"; echo "# program: $program"; echo "# ---- output ----";
    timeout 60 "$BIN" "$f" 2>&1; echo "[exit $?]"; } > "$OUT/$name.log"
done < "$CASES"
rm -rf "$D"
echo "wrote raw logs to $OUT"
