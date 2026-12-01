#!/bin/bash
# Runs the case table of mruby.cve-2018-14337 (scripts/sprintfovf_cases.tsv,
# printed by scripts/sprintfovf_cases.py) with one interpreter and classifies
# every case. This instance's image builds with SANITIZER=undefined (UBSan), so
# a "crash" is a UBSan runtime-error report, detected here alongside ASan/Leak.
#
# Usage (inside the instance container):
#   sprintfovf_run_cases.sh ruby <cases.tsv>                     # reference values
#   sprintfovf_run_cases.sh <mruby binary> <cases.tsv> <expected.tsv>
#
# With `ruby` (the image's CRuby 2.7.0) it prints `<name><TAB><value>`, the
# expected values of scripts/sprintfovf_expected.tsv.
#
# Otherwise it prints one line per case and a summary line. Result class: ASAN
# (any sanitizer report: a UBSan "runtime error"/"UndefinedBehaviorSanitizer"
# line, or an AddressSanitizer/LeakSanitizer report), INV (a SPRINTF-INVARIANT
# abort from the assertion variant), OK (the printed value equals the CRuby
# value) or WRONG (got=<value>). The class name ASAN is kept because the shared
# checker scripts/check_predictions.py and scripts/render_cases_table.py read a
# leading "ASAN" as the sanitizer-report class. A crash is judged by the
# sanitizer report, never by exit status. Each case runs in its own process.
#
# Adapted from scripts/fiberargs_run_cases.sh: UBSan detection added, the
# FIBERARGS-INVARIANT marker replaced by SPRINTF-INVARIANT, the per-case timeout
# kept, and this header.
set -u
BIN=$1 CASES=$2 EXP=${3:-}
LIMIT=${CASE_TIMEOUT:-60}
D=$(mktemp -d)
ok=0; wrong=0; asan=0; inv=0; total=0

value() { sed -n 's/.*<<\(.*\)>>.*/\1/p' <<<"$1" | tail -1; }
is_san() { grep -qiE 'runtime error:|UndefinedBehaviorSanitizer|ERROR: AddressSanitizer|ERROR: LeakSanitizer' <<<"$1"; }
san_kind() {
  if grep -qiE 'runtime error:.*signed integer overflow' <<<"$1"; then
    sed -n 's#.*\(sprintf.c:[0-9]*\).*signed integer overflow.*#UBSan signed-overflow \1#p' <<<"$1" | head -1
  elif grep -qi 'UndefinedBehaviorSanitizer' <<<"$1"; then echo "UBSan"
  elif grep -qi 'AddressSanitizer' <<<"$1"; then echo "AddressSanitizer"
  else echo "LeakSanitizer"; fi
}

while IFS=$'\t' read -r name family program; do
  [ -z "$name" ] && continue
  f=$D/$name.rb; printf '%s\n' "$program" > "$f"
  if [ "$BIN" = ruby ]; then
    printf '%s\t%s\n' "$name" "$(value "$(timeout "$LIMIT" ruby "$f" 2>/dev/null)")"
    continue
  fi
  out=$(timeout "$LIMIT" "$BIN" "$f" 2>&1); rc=$?
  total=$((total+1))
  exp=$(awk -F'\t' -v n="$name" '$1 == n {print $2; exit}' "$EXP")
  if grep -q 'SPRINTF-INVARIANT' <<<"$out"; then
    inv=$((inv+1)); printf '%-14s %s\n' "$name" "$(grep -m1 -o 'SPRINTF-INVARIANT[^"]*' <<<"$out")"
  elif is_san "$out"; then
    asan=$((asan+1)); printf '%-14s ASAN %s\n' "$name" "$(san_kind "$out")"
  else
    got=$(value "$out")
    if [ -n "$exp" ] && [ "$got" = "$exp" ]; then ok=$((ok+1)); printf '%-14s OK\n' "$name"
    else wrong=$((wrong+1)); printf '%-14s WRONG got=%s\n' "$name" "${got:-<none>}"; fi
  fi
done < "$CASES"

[ "$BIN" = ruby ] || echo "summary: $ok OK, $wrong WRONG, $asan ASAN, $inv INV of $total"
rm -rf "$D"
