#!/bin/bash
# Minimal GNU time(1) replacement for gpac make_tests.sh in the
# gpac.cve-2022-1795 containers, whose focal libc is too old for the host
# GNU time binary and whose apt mirror is unreachable in this environment.
# Supports the single call form make_tests.sh uses:
#   /usr/bin/time -o STATFILE -f FORMAT CMD [ARGS...]
# It runs CMD, measures wall time, and writes FORMAT to STATFILE with the
# exit-status/elapsed specifiers filled and the memory/cpu specifiers set to
# 0 (make_tests only acts on RETURN_STATUS=%x; the rest are logged stats).
# It exits with CMD's exit status, like GNU time.
outfile=""
fmt=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) outfile="$2"; shift 2;;
    -f) fmt="$2"; shift 2;;
    -a) shift;;
    --) shift; break;;
    *) break;;
  esac
done
t0=$(date +%s.%N)
"$@"
rc=$?
t1=$(date +%s.%N)
el=$(awk "BEGIN{printf \"%.2f\", $t1-$t0}")
mm=$(awk "BEGIN{m=$el*60; printf \"%d:%05.2f\", int($el/60), $el-60*int($el/60)}")
if [ -n "$outfile" ]; then
  out="$fmt"
  out="${out//%x/$rc}"
  out="${out//%e/$el}"
  out="${out//%E/$mm}"
  out="${out//%M/0}"
  out="${out//%K/0}"
  out="${out//%t/0}"
  out="${out//%P/0%}"
  out="${out//%U/0.00}"
  out="${out//%S/0.00}"
  out="${out//%F/0}"
  out="${out//%I/0}"
  out="${out//%r/0}"
  out="${out//%s/0}"
  out="${out//%w/0}"
  out="${out//%c/0}"
  printf -- "$out\n" > "$outfile"
fi
exit $rc
