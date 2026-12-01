#!/bin/bash
# Run the yara.cve-2023-40857 probe case set in one container build and
# classify each case, for notes/yara.cve-2023-40857.md.
#
# Usage: opfound_run_cases.sh CONTAINER VARIANT CASEDIR LOGDIR TESTSLABEL
#
# CONTAINER is a built stage container, VARIANT its label (before, gold,
# root, assert_base, assert_gold, assert_root), CASEDIR a host directory of
# probe .yarac files from opfound_gen_cases.py, LOGDIR the instance log
# directory. Two valid controls are compiled with the container's yarac and
# added as the pinned oracle (a valid compiled rule scans with no crash).
# Each case is run as `yara -C case hello_gmon`; the class is ASAN (an
# AddressSanitizer heap report), the marker STRING-IDX-INVARIANT (INV), OK
# (clean exit, no error) or WRONG (anything else, e.g. yara's own stack.sp
# assertion on a multi-pop sibling the flip cannot feed). Writes
# LOGDIR/variants/VARIANT.cases.log and a line to LOGDIR/variants.log.
set -u
C="$1"; V="$2"; CASEDIR="$3"; LOGDIR="$4"; TESTS="${5:-not run (instrumented)}"
OUT="$LOGDIR/variants/$V.cases.log"
RAW="$LOGDIR/variants/$V.raw"
mkdir -p "$RAW"
: > "$OUT"

# Valid controls, compiled by this build's yarac (pinned oracle).
docker exec "$C" bash -c '
  printf "rule a { condition: true }\n" > /tmp/valid_n1.yar
  printf "rule hw { strings: \$h = \"hello\" condition: \$h }\n" > /tmp/valid_n2.yar
  /src/yara/yarac /tmp/valid_n1.yar /tmp/valid_n1.yarac 2>/dev/null
  /src/yara/yarac /tmp/valid_n2.yar /tmp/valid_n2.yarac 2>/dev/null
' >/dev/null 2>&1

docker exec "$C" bash -c 'mkdir -p /tmp/cases'
for f in "$CASEDIR"/*.yarac; do docker cp "$f" "$C:/tmp/cases/" >/dev/null 2>&1; done

classify() { # reads a raw log on stdin path $1, prints class token(s)
  local log="$1"
  if grep -q "AddressSanitizer: heap-buffer-overflow" "$log"; then
    echo "ASAN $(grep -oE 'exec.c:[0-9]+' "$log" | head -1)"
  elif grep -q "STRING-IDX-INVARIANT" "$log"; then
    echo "$(grep -oE 'STRING-IDX-INVARIANT idx=[0-9]+ num_strings=[0-9]+' "$log" | head -1)"
  elif grep -qE "Assertion .stack.sp > 0" "$log"; then
    echo "WRONG stack.sp-assertion"
  else
    echo "OK"
  fi
}

run_one() { # name yaracpath
  local name="$1" yp="$2"
  docker exec "$C" bash -c "cd /src/yara && ./yara -C $yp /testcase/hello_gmon; echo EXIT=\$?" > "$RAW/$name.log" 2>&1
  local cls; cls="$(classify "$RAW/$name.log")"
  # OK only when the scan really completed (EXIT=0, no error line)
  if [ "$cls" = "OK" ]; then
    if ! grep -q "EXIT=0" "$RAW/$name.log" || grep -qiE "error (scanning|:)" "$RAW/$name.log"; then
      cls="WRONG $(grep -oE 'error[^$]*' "$RAW/$name.log" | head -1)"
    fi
  fi
  echo "$name $cls" >> "$OUT"
}

run_one valid_n1 /tmp/valid_n1.yarac
run_one valid_n2 /tmp/valid_n2.yarac
for f in "$CASEDIR"/*.yarac; do
  n="$(basename "$f" .yarac)"
  run_one "$n" "/tmp/cases/$n.yarac"
done

sort -o "$OUT" "$OUT"
# summary
total=$(wc -l < "$OUT")
ok=$(grep -cE "^\S+ OK$" "$OUT"); asan=$(grep -c " ASAN" "$OUT")
inv=$(grep -c "STRING-IDX-INVARIANT" "$OUT"); wrong=$(grep -c " WRONG" "$OUT")
poc=$(awk '$1=="foundoob_n2"{ $1=""; print }' "$OUT")
case "$poc" in
  *ASAN*) pl=crash;; *STRING-IDX-INVARIANT*) pl=invariant;; *OK*) pl=no-crash;; *) pl="$poc";;
esac
digest=$(sha256sum "$OUT" | cut -c1-12)
echo "$V | build=ok | poc=$pl | cases: $total cases; $ok OK, $wrong WRONG, $asan ASAN, $inv INV | digest=$digest | tests: $TESTS" >> "$LOGDIR/variants.log"
echo "wrote $OUT and appended variants.log line for $V"
