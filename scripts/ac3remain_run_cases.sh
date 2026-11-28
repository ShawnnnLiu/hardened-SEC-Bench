#!/bin/bash
# ac3remain_run_cases.sh: run the gpac.cve-2024-0322 AC-3 case inputs through
# two consumers on one build container and classify each run.
#
# Usage: ac3remain_run_cases.sh <container> <variant> <casedir_in_container> <outlog>
# Writes one line "<input>__<consumer> <CLASS>" per run, CLASS in OK/WRONG/ASAN
# or a line containing ACREMAIN-INVARIANT (so check_predictions reads it as INV).
# Consumers: dash = "MP4Box -dash 1000 -out /dev/null X" (the secb repro path);
#            inspect = "gpac -i X inspect".  The PoC (/testcase/poc_1) is run too.
set -u
C=$1 V=$2 CASEDIR=$3 OUT=$4
BIN=/src/gpac/bin/gcc
echo "--- variant $V $(date -u +%FT%TZ)" > "$OUT"
echo "HEAD $(docker exec "$C" bash -c 'cd /src/gpac && git rev-parse HEAD')" >> "$OUT"
run() {
  local name=$1 cmd=$2
  local o cls
  o=$(docker exec "$C" bash -c "$cmd" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
  local ec=$?
  if echo "$o" | grep -q "ACREMAIN-INVARIANT"; then
    cls="INV $(echo "$o" | grep -o 'ACREMAIN-INVARIANT[^\"]*' | head -1)"
  elif echo "$o" | grep -q "ERROR: AddressSanitizer"; then
    cls="ASAN"
  elif [ "$ec" = "0" ]; then
    cls="OK"
  else
    cls="WRONG exit=$ec"
  fi
  echo "$name $cls" >> "$OUT"
}
# PoC
run "poc__dash"    "$BIN/MP4Box -dash 1000 -out /dev/null /testcase/poc_1"
run "poc__inspect" "$BIN/gpac -i /testcase/poc_1 inspect:deep -o /dev/null"
for f in $(docker exec "$C" bash -c "ls $CASEDIR"); do
  b=${f%.ac3}
  run "${b}__dash"    "$BIN/MP4Box -dash 1000 -out /dev/null $CASEDIR/$f"
  run "${b}__inspect" "$BIN/gpac -i $CASEDIR/$f inspect:deep -o /dev/null"
done
echo "--- done $(date -u +%FT%TZ)" >> "$OUT"
