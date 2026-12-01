#!/bin/bash
# Run the matio.cve-2019-9032 complex-char probe cases through matdump inside a
# given container and classify each as OK, ASAN (sanitizer report) or INV
# (assertion marker CHARCPLX-INVARIANT).  Raw per-case output is kept.
#
# Usage: charcplx_run_cases.sh CONTAINER LABEL OUTDIR
#   CONTAINER  docker container with a built matio and /tmp/cases present
#   LABEL      build label (before, after, gold, assert_before, assert_after)
#   OUTDIR     logs/matio.cve-2019-9032/variants
set -u
CONTAINER="$1"; LABEL="$2"; OUTDIR="$3"
RAW="$OUTDIR/${LABEL}.raw"
mkdir -p "$RAW"
CASES="cc_cell_bad cc_cell_null cc_top_bad ctl_cell_char ctl_cell_dbl_cplx ctl_cell_dbl_real"
MATDUMP=/src/matio/tools/matdump
summary="$OUTDIR/${LABEL}.cases.log"
: > "$summary"
# poc first (the dataset testcase)
run_one() {
  local name="$1" path="$2"
  docker exec "$CONTAINER" bash -c "ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 $MATDUMP '$path'" > "$RAW/${name}.log" 2>&1
  if grep -q "CHARCPLX-INVARIANT" "$RAW/${name}.log"; then
    echo "$name CHARCPLX-INVARIANT" >> "$summary"
  elif grep -qE "AddressSanitizer|LeakSanitizer|runtime error" "$RAW/${name}.log"; then
    echo "$name ASAN" >> "$summary"
  else
    echo "$name OK" >> "$summary"
  fi
}
run_one poc "/testcase/Mat_VarFree@mat.c_1473-17___out-of-bounds-write"
for c in $CASES; do
  run_one "$c" "/tmp/cases/$c"
done
echo "--- $LABEL ---"
cat "$summary"
