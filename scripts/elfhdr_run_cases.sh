#!/bin/bash
# Run the upx.cve-2017-15056 invariant cases through a built upx.out and
# classify each: ASAN (sanitizer report), the ELFHDR-INVARIANT marker line
# (assertion build), or OK (no out-of-bounds read: UPX rejected or processed
# the input with no sanitizer report).
# Usage (inside a container): elfhdr_run_cases.sh <cases_dir> <variant_label> <out_dir>
# Writes <out_dir>/<variant>.cases.log (one line per case) and the full raw
# output of each case under <out_dir>/<variant>.raw/<case>.log.
set -u
cases_dir="$1"; variant="$2"; out_dir="$3"
upx=/src/upx/src/upx.out
mkdir -p "$out_dir" "$out_dir/${variant}.raw"
export ASAN_OPTIONS="abort_on_error=1:handle_segv=1:detect_leaks=0"
log="$out_dir/${variant}.cases.log"
: > "$log"
for f in "$cases_dir"/*; do
    name=$(basename "$f")
    raw="$out_dir/${variant}.raw/${name}.log"
    rm -f /tmp/elfhdr_out
    "$upx" -d -f -o /tmp/elfhdr_out "$f" --info > "$raw" 2>&1
    rc=$?
    echo "### case=$name exit=$rc" >> "$raw"
    if grep -q "ELFHDR-INVARIANT" "$raw"; then
        site=$(grep -o "ELFHDR-INVARIANT[^\"]*" "$raw" | head -1)
        echo "$name $site" >> "$log"
    elif grep -q "AddressSanitizer" "$raw"; then
        sm=$(grep -m1 "SUMMARY: AddressSanitizer" "$raw" | sed 's/[[:space:]]*$//')
        echo "$name ASAN ${sm:-report}" >> "$log"
    else
        echo "$name OK" >> "$log"
    fi
done
echo "### elfhdr cases variant=$variant done"
cat "$log"
