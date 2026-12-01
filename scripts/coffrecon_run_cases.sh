#!/bin/bash
# Run exrheader from a given container over every case in a case directory and
# classify each case for openexr.cve-2020-16587.
#
# Usage: coffrecon_run_cases.sh CONTAINER CASEDIR_IN_CONTAINER RAWDIR_HOST
#
# CONTAINER is a running secb-openexr-16587-* container with exrheader built at
# /src/openexr/bin/exrheader. CASEDIR_IN_CONTAINER holds the case files and a
# MANIFEST (name partNumber per line). RAWDIR_HOST receives one <case>.log per
# case with the full combined output. A one-line-per-case summary is printed to
# stdout as `<name> <CLASS> [extra]`, the format check_predictions.py and
# render_cases_table.py read, where CLASS is:
#   ASAN               - AddressSanitizer report (the reported heap overflow),
#                        followed by the SUMMARY line
#   PARTNUM-INVARIANT  - the instrumented invariant marker (builds that _Exit
#                        123), followed by its partNumber=/size= text
#   OK                 - exrheader exits without either (a suppressed
#                        "part number out of range" throw also lands here,
#                        because the reconstruction loop catches all exceptions)
# detect_leaks is disabled so only the reported fault shows as ASAN. The
# partNumber of each case is encoded in its name (case_pn<N>, case_pnm<N>) and
# listed in the MANIFEST.
set -u
CONT="$1"; CDIR="$2"; RAW="$3"
mkdir -p "$RAW"
while read -r name pn; do
    [ -z "$name" ] && continue
    out=$(docker exec -e ASAN_OPTIONS=detect_leaks=0 "$CONT" \
          /src/openexr/bin/exrheader "$CDIR/$name" 2>&1)
    printf '%s\n' "$out" > "$RAW/$name.log"
    if printf '%s' "$out" | grep -q "PARTNUM-INVARIANT"; then
        extra=$(printf '%s' "$out" | grep -m1 "PARTNUM-INVARIANT")
        echo "$name $extra"
    elif printf '%s' "$out" | grep -q "AddressSanitizer"; then
        extra=$(printf '%s' "$out" | grep -m1 "SUMMARY: AddressSanitizer")
        echo "$name ASAN $extra"
    else
        echo "$name OK"
    fi
done < <(docker exec "$CONT" cat "$CDIR/MANIFEST")
