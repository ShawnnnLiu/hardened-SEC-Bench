#!/bin/bash
# Run the gpac.cve-2023-3012 XML entity cases through MP4Box -bin and print a
# normalized result class per case, for scripts/check_predictions.py.
#
# Usage: xmlent_cases.sh MP4BOX CASEDIR POC
#   MP4BOX   path to the MP4Box binary under test
#   CASEDIR  directory holding the generated cases and their oracle file
#            (written by xmlent_make_cases.py, run first by the caller)
#   POC      path to the dataset PoC file (classified with oracle malformed)
#
# Classes (oracle-aware): the dataset PoC and the unterm_* cases are malformed
# and a correct parser must reject them (GF_CORRUPTED_DATA); the v_* cases are
# valid and a correct parser accepts them. For each case:
#   ASAN  the run produced an AddressSanitizer report
#   INV   the run printed the XMLENT-INVARIANT marker (instrumented build)
#   OK    the observed behaviour matches the oracle
#   WRONG the observed behaviour contradicts the oracle (and no crash/marker)
set -u
MP4BOX="$1"; CASEDIR="$2"; POC="$3"
ORACLE="$CASEDIR/oracle.txt"

classify() {
    local file="$1" oracle="$2"
    local out
    out="$("$MP4BOX" -bin "$file" 2>&1)"
    if echo "$out" | grep -q "AddressSanitizer"; then echo "ASAN"; return; fi
    if echo "$out" | grep -q "XMLENT-INVARIANT"; then echo "XMLENT-INVARIANT"; return; fi
    local observed
    if echo "$out" | grep -q "Failed to parse XML file: Corrupted Data"; then
        observed="reject"
    else
        observed="accept"
    fi
    if [ "$oracle" = "malformed" ]; then
        [ "$observed" = "reject" ] && echo "OK" || echo "WRONG(accept malformed)"
    else
        [ "$observed" = "accept" ] && echo "OK" || echo "WRONG($observed valid)"
    fi
}

# the dataset PoC, oracle malformed
echo "poc $(classify "$POC" malformed)"
# generated cases
while read -r name oracle; do
    [ -z "$name" ] && continue
    echo "$name $(classify "$CASEDIR/$name.xml" "$oracle")"
done < "$ORACLE"
