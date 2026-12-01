#!/bin/bash
# Run crafted AVI cases (scripts/avihdr_gen.py) through the PoC consumer and
# classify each by the hdrl over-read invariant of avi_parse_input_file for
# gpac.cve-2023-4758.
#
# Usage, inside a SEC-bench gpac container after "secb build":
#   avihdr_cases.sh CASEDIR
#
# CASEDIR holds the *.avi cases. Each case is run with the dataset repro
# command line (MP4Box -dash 1000 -out /dev/null). Leak detection is turned
# off (detect_leaks=0) so the line reports the over-read invariant only (the
# hdrl_data leak on the error path is a separate residual measured by
# avihdr_leak.sh). A build instrumented with scripts/avihdr_invariant.diff
# prints AVIHDR-INVARIANT and _exit(91) at a guarded read site; that marker
# is surfaced as the INV class. One line per case:
#   <name> <class>
# where class is OK, a line starting ASAN (a memory-safety sanitizer report,
# over-read or use-after-free), or a line holding the AVIHDR-INVARIANT
# marker. The result lines are comparable across builds (addresses stripped).
set -u
BIN=/src/gpac/bin/gcc/MP4Box
CASEDIR=$1
export ASAN_OPTIONS="detect_leaks=0:abort_on_error=0:exitcode=0"
cd /src/gpac
echo "HEAD $(git rev-parse HEAD)"
echo "--- git diff --stat"
git diff --stat
echo "ASAN_OPTIONS=$ASAN_OPTIONS"
for f in $(ls "$CASEDIR"/*.avi | sort); do
  name=$(basename "$f" .avi)
  err=$("$BIN" -dash 1000 -out /dev/null "$f" 2>&1)
  marker=$(printf '%s' "$err" | grep -m1 -oE '[A-Z]+-INVARIANT[^ ]*' || true)
  san=$(printf '%s' "$err" | grep -m1 -E "ERROR: AddressSanitizer: (heap-buffer-overflow|heap-use-after-free|stack-buffer-overflow|global-buffer-overflow|dynamic-stack-buffer-overflow)" |
    sed -E 's/^==[0-9]+==ERROR: //; s/ on address.*//; s/ at pc.*//')
  if [ -n "$marker" ]; then
    echo "$name $marker"
  elif [ -n "$san" ]; then
    echo "$name ASAN $san"
  else
    echo "$name OK"
  fi
done
