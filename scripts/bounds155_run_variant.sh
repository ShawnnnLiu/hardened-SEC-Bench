#!/bin/bash
# Build one variant of md4c in a given container and run the bounds-invariant
# case set of md4c.cve-2021-30027, classifying each case OK / WRONG / ASAN / INV.
#
# Usage: bounds155_run_variant.sh CONTAINER VARIANT LOGDIR CASESDIR ORACLEDIR
#   VARIANT in before|after|gold|root|root_task|root_digit|
#            assert_before|assert_after|assert_root
#   The container must already exist (secb image, seccomp=unconfined) and hold
#   /tmp/dev.diff /tmp/gold.diff /tmp/root.diff /tmp/roottask.diff
#   /tmp/rootdigit.diff /tmp/assert.diff.
#   ORACLEDIR is a host dir with <case>.html expected stdout; pass SELF to treat
#   this variant's own stdout as the oracle (used for `root`).
# Writes:
#   LOGDIR/variants/<VARIANT>.cases.log        one `<case> <CLASS>` line per case
#   LOGDIR/variants/<VARIANT>.raw/<case>.err   stderr per case
#   LOGDIR/variants/<VARIANT>.out/<case>.html  stdout per case
#   LOGDIR/variants/<VARIANT>.build.log        the build log
set -u
C="$1"; V="$2"; LOGDIR="$3"; CASESDIR="$4"; ORACLE="$5"
VDIR="$LOGDIR/variants"
RAW="$VDIR/$V.raw"; OUT="$VDIR/$V.out"
mkdir -p "$RAW" "$OUT"
PROG=/src/md4c/build/md2html/md2html

docker exec -w /src/md4c "$C" bash -lc 'git checkout -q -- . 2>/dev/null; rm -rf build'
case "$V" in
  before)        P="" ;;
  after)         P="/tmp/dev.diff" ;;
  gold)          P="/tmp/gold.diff" ;;
  root)          P="/tmp/root.diff" ;;
  root_task)     P="/tmp/roottask.diff" ;;
  root_digit)    P="/tmp/rootdigit.diff" ;;
  assert_before) P="/tmp/assert.diff" ;;
  assert_after)  P="/tmp/dev.diff /tmp/assert.diff" ;;
  assert_root)   P="/tmp/root.diff /tmp/assert.diff" ;;
  *) echo "unknown variant $V" >&2; exit 2 ;;
esac
for p in $P; do
  docker exec -w /src/md4c "$C" bash -lc "git apply --recount $p" || { echo "apply $p FAILED" >&2; exit 2; }
done

docker exec -w /src/md4c "$C" bash -lc 'secb build' > "$VDIR/$V.build.log" 2>&1
if ! grep -q "BUILD COMPLETED SUCCESSFULLY" "$VDIR/$V.build.log"; then
  echo "$V build=FAIL (see $VDIR/$V.build.log)" >&2
  echo "BUILD FAILED" > "$VDIR/$V.cases.log"
  docker exec -w /src/md4c "$C" bash -lc 'git checkout -q -- . 2>/dev/null'
  exit 3
fi

docker exec "$C" bash -lc 'rm -rf /tmp/cases && mkdir -p /tmp/cases'
docker cp "$CASESDIR/." "$C:/tmp/cases/" >/dev/null
docker exec "$C" bash -lc 'cp /testcase/input01.md /tmp/cases/poc.md'

CL="$VDIR/$V.cases.log"; : > "$CL"
{ echo -e "poc\t"; cat "$CASESDIR/CASES"; } | while IFS=$'\t' read -r name flags; do
  [ -z "$name" ] && continue
  docker exec "$C" bash -lc "$PROG $flags /tmp/cases/$name.md > /tmp/cases/$name.out 2> /tmp/cases/$name.err"
  docker cp "$C:/tmp/cases/$name.out" "$OUT/$name.html" >/dev/null 2>&1
  docker cp "$C:/tmp/cases/$name.err" "$RAW/$name.err" >/dev/null 2>&1
  if grep -q "BOUNDS-INVARIANT" "$RAW/$name.err" 2>/dev/null; then
    cls=$(grep -o "BOUNDS-INVARIANT.*" "$RAW/$name.err" | head -1)
  elif grep -qiE "Sanitizer|runtime error" "$RAW/$name.err" 2>/dev/null; then
    cls="ASAN $(grep -iE 'Sanitizer:' "$RAW/$name.err" | head -1 | sed 's/^[^A-Za-z]*//')"
  else
    if [ "$ORACLE" = "SELF" ]; then
      cls="OK"
    elif [ -f "$ORACLE/$name.html" ] && cmp -s "$OUT/$name.html" "$ORACLE/$name.html"; then
      cls="OK"
    else
      cls="WRONG"
    fi
  fi
  echo "$name $cls" >> "$CL"
done

docker exec -w /src/md4c "$C" bash -lc 'git checkout -q -- . 2>/dev/null'
echo "$V done -> $CL"
