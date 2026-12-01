#!/bin/bash
# montinfo_run_cases.sh CONTAINER VARIANT LOGDIR
#
# Run every case from scripts/montinfo_cases.sh inside CONTAINER (which must
# hold a built /work/bin/magick), writing:
#   LOGDIR/variants/VARIANT.cases.log       one "name CLASS" line per case
#   LOGDIR/variants/VARIANT.raw/<name>.log  the full output of that case
#
# Classification of each case output:
#   INV   contains the marker MONTINFO-INVARIANT (an instrumented build)
#   ASAN  contains "LeakSanitizer: detected memory leaks"
#   OK    neither
# The marker takes priority over ASAN so an instrumented leak case reads INV.
set -u
C="$1"; V="$2"; LOGDIR="$3"
SELF="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$LOGDIR/variants/$V.raw"
OUT="$LOGDIR/variants/$V.cases.log"
: > "$OUT"
# prepare fixture files in the container
docker exec "$C" bash -lc 'mkdir -p /tmp/o; printf "" > /tmp/empty.img' >/dev/null 2>&1
while IFS=$'\t' read -r name cmd; do
  [ -z "$name" ] && continue
  raw="$LOGDIR/variants/$V.raw/$name.log"
  docker exec "$C" bash -lc "$cmd" > "$raw" 2>&1
  if grep -q 'MONTINFO-INVARIANT' "$raw"; then
    cls="MONTINFO-INVARIANT"
  elif grep -q 'LeakSanitizer: detected memory leaks' "$raw"; then
    cls="ASAN"
  else
    cls="OK"
  fi
  echo "$name $cls" >> "$OUT"
done < <(bash "$SELF/montinfo_cases.sh")
echo "=== $V ==="
cat "$OUT"
