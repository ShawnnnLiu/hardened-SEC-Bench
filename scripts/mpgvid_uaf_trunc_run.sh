#!/bin/bash
# Truncate a stream at each given byte offset and run MP4Box -info, classifying.
#
# Usage: mpgvid_uaf_trunc_run.sh MP4BOX_BIN SRC TAG OFF1 [OFF2 ...]
#
# For each offset k, head -c k SRC > /tmp/t and run MP4Box -info /tmp/t. One
# line "<TAG>_<k> <result>" is printed: a result starting with ASAN for a
# sanitizer report, containing MPGVID-ALIAS-M2V or MPGVID-ALIAS-M4V for the
# patched-branch coverage marker, exactly OK for a clean run, else WRONG.
# The marker and a sanitizer report can both appear; ASAN wins the class so a
# crash is never hidden, and the marker is appended for the record.
set -u
BIN=$1; SRC=$2; TAG=$3; shift 3
for k in "$@"; do
  head -c "$k" "$SRC" > /tmp/trunc_in 2>/dev/null
  out=$("$BIN" -info /tmp/trunc_in 2>&1); rc=$?
  mark=$(echo "$out" | grep -o 'MPGVID-ALIAS-M[24]V' | head -1)
  if echo "$out" | grep -q "AddressSanitizer"; then
    kind=$(echo "$out" | grep -o 'heap-use-after-free\|heap-buffer-overflow\|SEGV' | head -1)
    echo "${TAG}_${k} ASAN ${kind} ${mark}"
  elif [ -n "$mark" ]; then
    echo "${TAG}_${k} ${mark}"
  elif [ "$rc" -eq 0 ]; then
    echo "${TAG}_${k} OK"
  else
    echo "${TAG}_${k} WRONG exit=$rc"
  fi
done
