#!/bin/bash
# pnmp1_run_cases.sh CONTAINER VARIANT LOGDIR [MAGICK]
# Run every case of scripts/pnmp1_cases.tsv in CONTAINER (working dir /tmp)
# and write LOGDIR/variants/VARIANT.cases.log with lines `<case> <class>`:
#   ASAN                -> output contains an AddressSanitizer error
#   PNMP1-INVARIANT ... -> the instrumented marker fired (classed INV)
#   OK                  -> neither; the command completed
# Args are passed as a real argv so the PoC's `(` / `)` are literal.
set -u
C="$1"; V="$2"; LOG="$3"; M="${4:-/src/imagemagick/utilities/magick}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$LOG/variants/${V}.cases.log"
mkdir -p "$LOG/variants"
: > "$OUT"
while IFS=$'\t' read -r name args; do
  [ -z "$name" ] && continue
  read -ra ARGV <<< "$args"
  out=$(docker exec -w /tmp "$C" "$M" "${ARGV[@]}" 2>&1)
  if echo "$out" | grep -q "AddressSanitizer"; then
    echo "$name ASAN" >> "$OUT"
  elif echo "$out" | grep -q -- "-INVARIANT"; then
    mark=$(echo "$out" | grep -oE "[A-Z]+-INVARIANT[^\"]*" | head -1)
    echo "$name $mark" >> "$OUT"
  else
    echo "$name OK" >> "$OUT"
  fi
done < "$HERE/scripts/pnmp1_cases.tsv"
echo "wrote $OUT"
