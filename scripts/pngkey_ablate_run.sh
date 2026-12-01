#!/bin/bash
# Build and reproduce each ablation variant of the keyTXTChunk source fix.
# Used for exiv2.cve-2017-17669. Runs inside the container.
#
# Usage: pngkey_ablate_run.sh ABLDIR OUTLOG
#   ABLDIR  directory with L1.diff..L10.diff (ablate_patch.py output), in the container
#   OUTLOG  path for the result log (one line per variant)
# Assumes /src/exiv2 is built once already (incremental make reuses the
# cmake cache and the secb ASan flags). For each variant it resets
# src/pngchunk.cpp to the base, applies the variant, rebuilds incrementally,
# and runs the PoC with a 40s timeout. A sanitizer report in the PoC output
# is a crash; a timeout is a hang.
set -u
ABL="$1"
OUT="$2"
cd /src/exiv2
: > "$OUT"
for v in L1 L2 L3 L4 L5 L6 L7 L8 L9 L10; do
    git checkout -- src/pngchunk.cpp
    if git apply "$ABL/$v.diff" 2>/dev/null; then
        applied=applied
    else
        echo "$v apply=FAIL build=n/a poc=n/a" >> "$OUT"
        continue
    fi
    if ( cd build && make -j "$(nproc)" ) > "/tmp/ablbuild_$v.log" 2>&1; then
        bres=OK
    else
        echo "$v apply=$applied build=FAIL poc=no-binary" >> "$OUT"
        continue
    fi
    pout="/tmp/ablpoc_$v.log"
    if timeout 40 /src/exiv2/build/bin/exiv2 /testcase/issue_187 > "$pout" 2>&1; then
        rc=0
    else
        rc=$?
    fi
    if [ "$rc" = "124" ]; then
        poc=hang
    elif grep -q "ERROR: AddressSanitizer" "$pout"; then
        poc=crash
    else
        poc=no-crash
    fi
    echo "$v apply=$applied build=$bres poc=$poc" >> "$OUT"
done
git checkout -- src/pngchunk.cpp
echo "DONE"
