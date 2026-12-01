#!/bin/bash
# Run every wabtrci case .wasm through a wasm-interp binary and classify it.
#
# Usage: wabtrci_run_cases.sh <wasm-interp> <casedir>
#
# <casedir> holds the case .wasm files and cases.tsv (name<TAB>expect<TAB>desc)
# written by scripts/wabtrci_cases.py. For each case the binary is run as
# `<wasm-interp> --enable-all <case>.wasm` and the combined output classified:
#   ASAN  a sanitizer report (AddressSanitizer / SEGV / runtime error)
#   WABTRCI-INVARIANT  the assertion-variant marker (left verbatim so the
#                      prediction checker reads it as INV)
#   OK    the observed accept/reject matches the case oracle (expect column)
#   WRONG the observed accept/reject disagrees with the oracle
# accept is observed when the tool exits 0 or traps at run time with no
# wabt `error:` diagnostic; reject is observed when the tool prints an
# `error:` diagnostic and does not crash. One line per case `name<TAB>class`
# is printed, then a `summary:` line.
set -u
interp=$1
casedir=$2
ok=0 wrong=0 asan=0 inv=0
while IFS=$'\t' read -r name expect desc; do
  [ -z "$name" ] && continue
  out=$("$interp" --enable-all "$casedir/$name.wasm" 2>&1)
  rc=$?
  if printf '%s' "$out" | grep -q 'WABTRCI-INVARIANT'; then
    cls="WABTRCI-INVARIANT"; inv=$((inv+1))
  elif printf '%s' "$out" | grep -qE 'AddressSanitizer|SEGV on unknown|runtime error:|LeakSanitizer'; then
    cls="ASAN"; asan=$((asan+1))
  else
    # a wabt diagnostic "error:" means the module was rejected
    if printf '%s' "$out" | grep -q 'error:'; then
      obs=reject
    else
      obs=accept
    fi
    if [ "$obs" = "$expect" ]; then
      cls="OK"; ok=$((ok+1))
    else
      cls="WRONG obs=$obs exp=$expect"; wrong=$((wrong+1))
    fi
  fi
  printf '%s\t%s\n' "$name" "$cls"
done < "$casedir/cases.tsv"
printf 'summary: %d OK, %d wrong, %d ASan, %d inv\n' "$ok" "$wrong" "$asan" "$inv"
