#!/bin/bash
# Build one variant of md4c in a given container and run the ISANYOF_ NUL
# case set, classifying each case OK / WRONG / ASAN / INV against an oracle.
#
# Usage: isanyof_nul_run_variant.sh CONTAINER VARIANT LOGDIR CASESDIR ORACLEDIR
#   VARIANT in before|after|gold|assert_before|assert_after
#   The container must already exist (secb image, seccomp=unconfined) and hold
#   /tmp/dev.diff /tmp/gold.diff /tmp/assert.diff.
#   ORACLEDIR is a host dir with <case>.html expected stdout; pass the string
#   SELF to treat this variant's own stdout as the oracle (used for `after`).
# Writes:
#   LOGDIR/variants/<VARIANT>.cases.log   one `<case> <CLASS>` line per case
#   LOGDIR/variants/<VARIANT>.raw/<case>.log   combined stdout+stderr per case
#   LOGDIR/variants/<VARIANT>.out/<case>.html  stdout per case (the HTML)
#   LOGDIR/variants/<VARIANT>.build.log   the build log
set -u
C="$1"; V="$2"; LOGDIR="$3"; CASESDIR="$4"; ORACLE="$5"
VDIR="$LOGDIR/variants"
RAW="$VDIR/$V.raw"; OUT="$VDIR/$V.out"
mkdir -p "$RAW" "$OUT"

# 1. reset tree and apply the variant's patches
docker exec -w /src/md4c "$C" bash -lc 'git checkout -q -- src/md4c.c CHANGELOG.md 2>/dev/null; rm -rf build'
case "$V" in
  before)        P="" ;;
  after)         P="/tmp/dev.diff" ;;
  gold)          P="/tmp/gold.diff" ;;
  assert_before) P="/tmp/assert.diff" ;;
  assert_after)  P="/tmp/dev.diff /tmp/assert.diff" ;;
  *) echo "unknown variant $V" >&2; exit 2 ;;
esac
for p in $P; do
  docker exec -w /src/md4c "$C" bash -lc "git apply --recount $p" || { echo "apply $p FAILED" >&2; exit 2; }
done

# 2. build
docker exec -w /src/md4c "$C" bash -lc 'secb build' > "$VDIR/$V.build.log" 2>&1
if ! grep -q "BUILD COMPLETED SUCCESSFULLY" "$VDIR/$V.build.log"; then
  echo "$V build=FAIL (see $VDIR/$V.build.log)" >&2
  echo "BUILD FAILED" > "$VDIR/$V.cases.log"
  docker exec -w /src/md4c "$C" bash -lc 'git checkout -q -- src/md4c.c CHANGELOG.md 2>/dev/null'
  exit 3
fi

# 3. stage cases into the container (+ the dataset poc)
docker exec "$C" bash -lc 'rm -rf /tmp/cases && mkdir -p /tmp/cases'
docker cp "$CASESDIR/." "$C:/tmp/cases/" >/dev/null
docker exec "$C" bash -lc 'cp /testcase/test01.md /tmp/cases/poc.md'

# 4. run each case
CL="$VDIR/$V.cases.log"; : > "$CL"
# poc first, then the CASES list
{ echo -e "poc\t"; cat "$CASESDIR/CASES"; } | while IFS=$'\t' read -r name flags; do
  [ -z "$name" ] && continue
  docker exec "$C" bash -lc "cd /tmp/cases && ./_run.sh '$name' $flags" >/dev/null 2>&1
  # _run.sh writes /tmp/cases/<name>.out and /tmp/cases/<name>.err
  docker cp "$C:/tmp/cases/$name.out" "$OUT/$name.html" >/dev/null 2>&1
  docker cp "$C:/tmp/cases/$name.err" "$RAW/$name.err" >/dev/null 2>&1
  cat "$OUT/$name.html" "$RAW/$name.err" > "$RAW/$name.log" 2>/dev/null
  if grep -q "ISANYOF-INVARIANT" "$RAW/$name.err" 2>/dev/null; then
    cls=$(grep -o "ISANYOF-INVARIANT.*" "$RAW/$name.err" | head -1)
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

docker exec -w /src/md4c "$C" bash -lc 'git checkout -q -- src/md4c.c CHANGELOG.md 2>/dev/null'
echo "$V done -> $CL"
