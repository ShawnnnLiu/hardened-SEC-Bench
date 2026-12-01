#!/bin/bash
# Run the gpac.cve-2023-42298 case set through one build and classify each.
#
# Usage: qbits_run_cases.sh CONTAINER VARIANT CASES_DIR LOGDIR
#
# CONTAINER  a running secb gpac container with MP4Box built at
#            /src/gpac/bin/gcc/MP4Box (the build under test)
# VARIANT    label for the build (before, dev, gold, root, assert_before,
#            assert_dev, assert_root); logs go to LOGDIR/variants/<VARIANT>*
# CASES_DIR  directory holding the crafted/encoded case .mp4 files
# LOGDIR     logs/<instance> directory
#
# Each case is decoded with "MP4Box -xmt <file>" (the secb repro consumer).
# A case is ASAN if the output holds a sanitizer report (UndefinedBehavior
# or AddressSanitizer "runtime error"/"SUMMARY"), INV if it holds the
# QBITS-INVARIANT marker, else OK. The per-case line goes to
# LOGDIR/variants/<VARIANT>.cases.log and the full raw output to
# LOGDIR/variants/<VARIANT>.raw/<case>.log.
set -u
container=$1
variant=$2
cases=$3
logdir=$4
outdir="$logdir/variants"
raw="$outdir/$variant.raw"
mkdir -p "$raw"
cl="$outdir/$variant.cases.log"
: > "$cl"
echo "variant $variant container $container" >> "$cl"

# case name -> file in container (c_poc uses the shipped /testcase/poc)
declare -A map=(
  [c_poc]=/testcase/poc
  [c_norm_1]=case_normal_1.mp4
  [c_norm_8]=case_normal_8.mp4
  [c_norm_31]=case_normal_31.mp4
  [c_norm_32]=craft_normal_32.mp4
  [c_norm_33]=craft_normal_33.mp4
  [c_norm_big]=craft_normal_big.mp4
  [c_rot_1]=case_rotation_1.mp4
  [c_rot_8]=case_rotation_8.mp4
  [c_rot_31]=case_rotation_31.mp4
  [c_rot_32]=craft_rotation_32.mp4
  [c_rot_33]=craft_rotation_33.mp4
)
order=(c_poc c_norm_1 c_norm_8 c_norm_31 c_norm_32 c_norm_33 c_norm_big c_rot_1 c_rot_8 c_rot_31 c_rot_32 c_rot_33)

for name in "${order[@]}"; do
  f=${map[$name]}
  if [ "$f" = /testcase/poc ]; then
    inpath=/testcase/poc
  else
    docker cp "$cases/$f" "$container:/tmp/case.mp4" >/dev/null 2>&1
    inpath=/tmp/case.mp4
  fi
  out=$(docker exec "$container" bash -lc "/src/gpac/bin/gcc/MP4Box -xmt '$inpath' 2>&1")
  printf '%s\n' "$out" > "$raw/$name.log"
  if printf '%s' "$out" | grep -q "QBITS-INVARIANT"; then
    marker=$(printf '%s' "$out" | grep -o "QBITS-INVARIANT[^\"]*" | head -1)
    echo "$name INV $marker" >> "$cl"
  elif printf '%s' "$out" | grep -qE "runtime error|UndefinedBehaviorSanitizer|AddressSanitizer|SUMMARY:"; then
    sm=$(printf '%s' "$out" | grep -oE "unquantize\\.c:[0-9]+:[0-9]+: runtime error: [a-z 0-9]+" | head -1)
    echo "$name ASAN ${sm:-sanitizer-report}" >> "$cl"
  else
    echo "$name OK" >> "$cl"
  fi
done
echo "wrote $cl"
