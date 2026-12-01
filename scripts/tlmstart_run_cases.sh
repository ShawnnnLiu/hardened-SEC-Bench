#!/bin/bash
# Run every generated case through opj_decompress -t 1 (the PoC invocation)
# on one build and classify each result.  Instance openjpeg.cve-2024-56827.
# Usage: tlmstart_run_cases.sh <cases_dir> <binary>
# Prints one line per case: <name> <class> <detail>
#   ASAN  a sanitizer heap-buffer-overflow report
#   INV   the TLMSTART-OOB instrumentation fired (detail names the site)
#   OK    no sanitizer report and no marker (graceful handling)
set -u
CASES="$1"
BIN="$2"
export ASAN_OPTIONS="abort_on_error=1:exitcode=1:detect_leaks=0"
while IFS=$'\t' read -r name tpsot tnsot path; do
    [ "$name" = "name" ] && continue
    out=$("$BIN" -i "$CASES/$name.j2k" -o /tmp/tlm_out.pnm -t 1 2>&1)
    if echo "$out" | grep -q "TLMSTART-INVARIANT"; then
        site=$(echo "$out" | grep -o "TLMSTART-INVARIANT [a-z_]*" | head -1 | awk '{print $2}')
        printf '%s\tTLMSTART-INVARIANT %s\n' "$name" "$site"
    elif echo "$out" | grep -qE "AddressSanitizer|heap-buffer-overflow|SUMMARY: AddressSanitizer"; then
        frame=$(echo "$out" | grep -oE "in opj_j2k_[a-z_]+" | head -1 | awk '{print $2}')
        printf '%s\tASAN %s\n' "$name" "$frame"
    else
        printf '%s\tOK\n' "$name"
    fi
done < "$CASES/index.tsv"
