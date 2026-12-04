#!/bin/bash
# Run a list of faad2 input cases in a given container and classify each.
# Usage: ftlim_run_cases.sh CONTAINER LABEL CASELIST RAWDIR CASESLOG
# CASELIST: one case basename per line; the cases are expected under
#   /tmp/cases_sel/<case> inside the container.
# For each case: runs /src/faad2/frontend/faad <case> -o /dev/null, saves the
# full output to RAWDIR/LABEL.<case>.log, and appends "<case> <CLASS>" to
# CASESLOG.  CLASS is ASAN (a sanitizer report), INV:<marker> (an assertion
# marker), or OK (neither; a normal decode or a bitstream error).
set -u
container="$1"; label="$2"; caselist="$3"; rawdir="$4"; caseslog="$5"
mkdir -p "$rawdir"
: > "$caseslog"
while read -r c; do
  [ -z "$c" ] && continue
  out=$(docker exec "$container" bash -c "cd /src/faad2 && ASAN_OPTIONS=abort_on_error=0:exitcode=0:halt_on_error=0:detect_leaks=0 ./frontend/faad /tmp/cases_sel/$c -o /dev/null 2>&1")
  printf '%s\n' "$out" > "$rawdir/$label.$c.log"
  if printf '%s' "$out" | grep -q 'FTABLE-INVARIANT'; then
    mk=$(printf '%s' "$out" | grep -o 'FTABLE-INVARIANT [a-z-]*' | head -1 | awk '{print $2}')
    cls="FTLIM-INVARIANT:$mk"
  elif printf '%s' "$out" | grep -q 'AddressSanitizer'; then
    cls="ASAN"
  else
    cls="OK"
  fi
  printf '%s %s\n' "$c" "$cls" >> "$caseslog"
done < "$caselist"
