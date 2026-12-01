#!/bin/bash
# Build each ablation variant of the md4c.cve-2018-11545 source-only patch in
# the given container and run the dataset PoC, recording build success and
# whether the PoC still produces an AddressSanitizer report.
# Usage: linklabel_bli_ablate_run.sh CONTAINER LOGDIR
#   The container holds the ablation diffs staged at /tmp/ablation/<V>.diff.
set -u
C="$1"; LOGDIR="$2"
AB="$LOGDIR/ablation"
for V in L1 L2 L3 L4; do
  docker exec -w /src/md4c "$C" bash -lc 'git checkout -q -- md4c/md4c.c test/coverage.txt 2>/dev/null'
  if ! docker exec -w /src/md4c "$C" bash -lc "git apply /tmp/ablation/$V.diff" 2>>"$AB/$V.log"; then
    echo "$V apply=FAIL" | tee -a "$AB/$V.log"; continue
  fi
  docker exec -w /src/md4c "$C" bash -lc 'secb build' > "$AB/$V.log" 2>&1
  if grep -q "BUILD COMPLETED SUCCESSFULLY" "$AB/$V.log"; then
    docker exec -w /src/md4c "$C" bash -lc '/src/md4c/build/md2html/md2html /testcase/crash_md_merge_lines >/tmp/ab.out 2>/tmp/ab.err; grep -qiE "Sanitizer|runtime error" /tmp/ab.err && echo "POC=CRASH" || echo "POC=NOCRASH"' | tee -a "$AB/$V.log" > "$AB/$V.poc"
    echo "$V build=OK poc=$(cat "$AB/$V.poc")"
  else
    echo "$V build=FAIL" | tee -a "$AB/$V.poc"
    echo "$V build=FAIL"
  fi
done
docker exec -w /src/md4c "$C" bash -lc 'git checkout -q -- md4c/md4c.c test/coverage.txt 2>/dev/null'
