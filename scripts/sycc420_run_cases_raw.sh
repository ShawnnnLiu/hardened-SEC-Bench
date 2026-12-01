#!/bin/bash
# Like sycc420_run_cases.sh but also save each case's full output under RAWDIR,
# so the raw sanitizer / marker text behind every classified cell is kept
# (rigor check 3).  Instance openjpeg.cve-2021-3575.
# Usage: sycc420_run_cases_raw.sh <cases_dir> <binary> <rawdir>
# Prints one line per case: <name> <class>
set -u
CASES="$1"
BIN="$2"
RAWDIR="$3"
mkdir -p "$RAWDIR"
export ASAN_OPTIONS="abort_on_error=1:exitcode=1:detect_leaks=0"
while IFS=$'\t' read -r name rest; do
    [ "$name" = "name" ] && continue
    [ -z "$name" ] && continue
    out=$("$BIN" -i "$CASES/$name.j2k" -o /tmp/sycc_out.png 2>&1)
    printf '%s\n' "$out" > "$RAWDIR/$name.log"
    if echo "$out" | grep -q "SYCCCHROMA-INVARIANT"; then
        printf '%s\tSYCCCHROMA-INVARIANT read_chroma\n' "$name"
    elif echo "$out" | grep -qE "AddressSanitizer|heap-buffer-overflow"; then
        frame=$(echo "$out" | grep -oE "in sycc420_to_rgb|in sycc[0-9]+_to_rgb" | head -1)
        printf '%s\tASAN %s\n' "$name" "${frame:-unknown}"
    else
        printf '%s\tOK\n' "$name"
    fi
done < "$CASES/index.tsv"
