#!/bin/bash
# Build one yara.cve-2016-10211 variant in a fresh container and run the case set.
# Usage: loopvar_build_variant.sh SUFFIX [patch:HOSTFILE | guard | instr:MODE:FILE]...
#   patch:HOSTFILE  git apply the host patch file in /src/yara
#   guard           wrap the error-production decrement in if(loop_depth>0) (7f02eca)
#   instr:MODE:FILE run scripts/loopvar_instrument.py MODE on /src/yara/FILE
# Builds with `secb build`, runs the case set, writes:
#   logs/<inst>/build_<SUFFIX>.log, variants/<SUFFIX>.cases.log, variants/<SUFFIX>.raw/
# and appends a summary line to variants.log. The container is left running
# for inspection; remove it with `docker rm -f secb-yara-10211-<SUFFIX>`.
set -u
INST=yara.cve-2016-10211
ROOT=/local0/rcs/xl3704/hardened-SEC-Bench
SC=/local0/rcs/xl3704/secb_examiner_work/scratch/$INST
LOG=$ROOT/logs/$INST
SUFFIX="$1"; shift
CONT=secb-yara-10211-$SUFFIX
IMG=hwiwonlee/secb.eval.x86_64.$INST
docker rm -f "$CONT" >/dev/null 2>&1
docker run -d --name "$CONT" "$IMG" sleep infinity >/dev/null
docker cp "$ROOT/scripts/loopvar_instrument.py" "$CONT":/tmp/loopvar_instrument.py
for arg in "$@"; do
  case "$arg" in
    patch:*)
      f=${arg#patch:}; docker cp "$f" "$CONT":/tmp/p.diff
      docker exec "$CONT" bash -lc 'cd /src/yara && git apply /tmp/p.diff && echo "applied p"' ;;
    guard)
      docker exec "$CONT" bash -lc 'cd /src/yara && python3 - <<PY
p="libyara/grammar.y"; t=open(p).read()
old="""    | _FOR_ for_expression error
      {
        compiler->loop_depth--;
        compiler->loop_identifier[compiler->loop_depth] = NULL;
      }"""
new="""    | _FOR_ for_expression error
      {
        if (compiler->loop_depth > 0)
        {
          compiler->loop_depth--;
          compiler->loop_identifier[compiler->loop_depth] = NULL;
        }
      }"""
assert old in t; open(p,"w").write(t.replace(old,new,1)); print("guard applied")
PY' ;;
    instr:*)
      mode=$(echo "$arg" | cut -d: -f2); file=$(echo "$arg" | cut -d: -f3)
      docker exec "$CONT" bash -lc "cd /src/yara && python3 /tmp/loopvar_instrument.py $mode libyara/$file" ;;
  esac
done
# ensure grammar.y is newer than grammar.c so the build regenerates it
docker exec "$CONT" bash -lc 'cd /src/yara && touch libyara/grammar.y'
docker exec "$CONT" bash -lc 'secb build' > "$LOG/build_$SUFFIX.log" 2>&1
bok=$?
echo "build_$SUFFIX exit $bok (tail:)"; tail -2 "$LOG/build_$SUFFIX.log"
# copy cases and run
docker exec "$CONT" bash -lc 'rm -rf /tmp/cases && mkdir -p /tmp/cases'
for f in "$SC"/cases/*.yar; do docker cp "$f" "$CONT":/tmp/cases/ >/dev/null; done
bash "$ROOT/scripts/loopvar_run_cases.sh" "$CONT" "$SC/cases" /tmp/cases "$LOG/variants/$SUFFIX.raw" > "$LOG/variants/$SUFFIX.cases.log"
# run the poc through secb repro as well for a canonical poc_<suffix>.log
docker exec "$CONT" bash -lc 'secb repro' > "$LOG/poc_$SUFFIX.log" 2>&1
poc=no-crash; grep -qE "AddressSanitizer|LeakSanitizer" "$LOG/poc_$SUFFIX.log" && poc=crash
grep -qE "[A-Z]+-INVARIANT" "$LOG/poc_$SUFFIX.log" && poc=invariant
asan=$(grep -c "ASAN" "$LOG/variants/$SUFFIX.cases.log")
inv=$(grep -c "INVARIANT" "$LOG/variants/$SUFFIX.cases.log")
ok=$(grep -c " OK" "$LOG/variants/$SUFFIX.cases.log")
wrong=$(grep -c "WRONG" "$LOG/variants/$SUFFIX.cases.log")
n=$(wc -l < "$LOG/variants/$SUFFIX.cases.log")
dig=$(sort "$LOG/variants/$SUFFIX.cases.log" | sha256sum | cut -c1-12)
bstr=ok; [ $bok -ne 0 ] && bstr=FAIL
echo "$SUFFIX | build=$bstr | poc=$poc | cases: $n cases; $ok OK, $wrong WRONG, $asan ASAN, $inv INV | digest=$dig | tests: see tests_$SUFFIX.log" >> "$LOG/variants.log"
echo "CASES ($SUFFIX):"; cat "$LOG/variants/$SUFFIX.cases.log"
