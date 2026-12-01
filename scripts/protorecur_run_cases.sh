#!/bin/bash
# Run the gpac.cve-2023-0770 proto-recursion case set in one build container
# and classify each run by the crashing function.
#
# Usage: protorecur_run_cases.sh CONTAINER VARIANT LOGDIR
#
# Cases (each fed to `MP4Box -bt`, the secb repro consumer):
#   poc_selfloop  /testcase/sbo2            the reported self-loop (length-1 cycle)
#   legit         /tmp/cases/legit.mp4      a valid single-proto SFTime scene (depth 1)
#   chain_over    /tmp/cases/chain300.mp4   a 300-deep acyclic proto chain
#   chain_deep    /tmp/cases/chain60000.mp4 a 60000-deep acyclic proto chain
#
# Result class per case, written to LOGDIR/variants/VARIANT.cases.log:
#   PROTORECUR-INVARIANT depth=N  the instrumented depth marker fired (INV)
#   ASAN stack-overflow(is_sftime) stack overflow in the recursive function (target)
#   WRONG dumper(gf_sm_dump)       SEGV in the scene dumper (unrelated residual)
#   ASAN other(<fn>)               any other sanitizer report
#   OK                             no sanitizer report and no marker
set -u
C="$1"; V="$2"; LOGDIR="$3"
mkdir -p "$LOGDIR/variants" "$LOGDIR/raw"
OUT="$LOGDIR/variants/$V.cases.log"
: > "$OUT"
declare -A INPUT=(
  [poc_selfloop]="/testcase/sbo2"
  [legit]="/tmp/cases/legit.mp4"
  [chain_over]="/tmp/cases/chain300.mp4"
  [chain_deep]="/tmp/cases/chain60000.mp4"
)
for case in poc_selfloop legit chain_over chain_deep; do
  f="${INPUT[$case]}"
  raw="$LOGDIR/raw/$V.$case.log"
  docker exec "$C" bash -lc "cd /tmp && /src/gpac/bin/gcc/MP4Box -bt '$f' >/dev/null 2>/tmp/r.err; cat /tmp/r.err" > "$raw" 2>&1
  if grep -q 'PROTORECUR-INVARIANT' "$raw"; then
    d=$(grep -o 'PROTORECUR-INVARIANT depth=[0-9]*' "$raw" | head -1)
    echo "$case $d" >> "$OUT"
  elif grep -q 'stack-overflow' "$raw" && grep -q 'gf_sg_proto_field_is_sftime_offset' "$raw"; then
    echo "$case ASAN stack-overflow(is_sftime)" >> "$OUT"
  elif grep -q 'gf_sm_dump' "$raw" && grep -q 'AddressSanitizer' "$raw"; then
    echo "$case WRONG dumper(gf_sm_dump)" >> "$OUT"
  elif grep -q 'ERROR: AddressSanitizer' "$raw"; then
    fn=$(grep -m1 'SUMMARY: AddressSanitizer' "$raw" | sed 's/.* in //')
    echo "$case ASAN other($fn)" >> "$OUT"
  else
    echo "$case OK" >> "$OUT"
  fi
done
echo "wrote $OUT:"; cat "$OUT"
