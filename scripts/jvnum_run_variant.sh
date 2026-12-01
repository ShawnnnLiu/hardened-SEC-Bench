#!/bin/bash
# Run the jq.cve-2023-50246 literal-number cases in a built container.
#
# Usage: jvnum_run_variant.sh CONTAINER VARIANT OUTDIR [ORACLE]
#
# For each case from jvnum_cases.py the script feeds the literal to
#   jq <filter>   (filter: tostring / "\(.)" / . by case name)
# inside CONTAINER, capturing stdout and stderr separately.  It writes
#   OUTDIR/variants/<VARIANT>.cases.log     one line: <name> <CLASS>[ detail]
#   OUTDIR/variants/<VARIANT>.raw/<name>.log  full stdout+stderr per case
# CLASS is ASAN (sanitizer report or abort in stderr), INV (JVNUM-INVARIANT
# marker), OK (stdout equals the ORACLE value) or WRONG (differs).  With no
# ORACLE the value check is skipped and a non-ASAN/INV result is OK.
set -u
CONTAINER=$1
VARIANT=$2
OUTDIR=$3
ORACLE=${4:-}
SCRIPTDIR=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUTDIR/variants/$VARIANT.raw"
CASES_LOG="$OUTDIR/variants/$VARIANT.cases.log"
: > "$CASES_LOG"

filter_for() {
  case "$1" in
    caller_tostr)  printf 'tostring' ;;
    caller_interp) printf '"\\(.)"' ;;
    *)             printf '.' ;;
  esac
}

oracle_value() {
  [ -n "$ORACLE" ] || return 1
  awk -F'\t' -v n="$1" '$1==n{sub(/^[^\t]*\t/,""); print; found=1} END{exit !found}' "$ORACLE"
}

python3 "$SCRIPTDIR/jvnum_cases.py" | while IFS=$'\t' read -r name fam lit note; do
  raw="$OUTDIR/variants/$VARIANT.raw/$name.log"
  out="$OUTDIR/variants/$VARIANT.raw/$name.out"
  err="$OUTDIR/variants/$VARIANT.raw/$name.err"
  flt=$(filter_for "$name")
  if [ "$lit" = "@POC" ]; then
    docker exec "$CONTAINER" bash -lc 'cd /src/jq && ./jq . /testcase/poc' >"$out" 2>"$err"
  else
    printf '%s\n' "$lit" | docker exec -i "$CONTAINER" bash -lc "cd /src/jq && ./jq '$flt'" >"$out" 2>"$err"
  fi
  { echo "### $name  filter=$flt  lit=$lit"; echo "--- stdout ---"; cat "$out"; echo "--- stderr ---"; cat "$err"; } > "$raw"
  rm -f "$out.keep"
  if grep -qE 'AddressSanitizer|runtime error|ABORTING|Sanitizer' "$err"; then
    cls="ASAN"
    detail=$(grep -m1 -oE 'heap-buffer-overflow|stack-buffer-overflow|SEGV|runtime error[^\n]*' "$err" | head -1)
  elif grep -q 'JVNUM-INVARIANT' "$err"; then
    cls="INV"
    detail=$(grep -m1 -oE 'JVNUM-INVARIANT[^\n]*' "$err")
  else
    if exp=$(oracle_value "$name"); then
      got=$(cat "$out")
      if [ "$got" = "$exp" ]; then cls="OK"; detail=""; else cls="WRONG"; detail="got=[$got] exp=[$exp]"; fi
    else
      cls="OK"; detail=""     # no single-line oracle entry (e.g. poc): value not checked
    fi
  fi
  if [ -n "$detail" ]; then echo "$name $cls $detail" >> "$CASES_LOG"; else echo "$name $cls" >> "$CASES_LOG"; fi
done

echo "summary: $(awk '{print $2}' "$CASES_LOG" | sort | uniq -c | tr '\n' ' ')" >> "$CASES_LOG"
cat "$CASES_LOG"
