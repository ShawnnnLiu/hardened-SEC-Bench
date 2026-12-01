#!/bin/bash
# Minimal GNU time replacement for gpac make_tests.sh.
# Workaround for gpac.cve-2021-32437: /usr/bin/time is absent in the SEC-bench
# image and cannot be installed (batch rule 41), but make_tests.sh exits unless
# GNU time is found.  make_tests.sh invokes it as
#   /usr/bin/time -o STATFILE -f FORMAT  CMD ARGS...
# and uses the pipeline exit status (the command's own exit code) for pass/fail;
# the STATFILE is sourced, so it must hold valid shell assignments.  This shim
# runs the command, forwards its exit code, and writes a sourceable STATFILE with
# the real RETURN_STATUS and dummy resource figures.  It is installed identically
# at /usr/bin/time in every test container of both the base and the patched build.
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2;;
    -o*) out="${1#-o}"; shift;;
    -f) shift 2;;
    -f*) shift;;
    -a|-p|-v) shift;;
    --) shift; break;;
    -*) shift;;
    *) break;;
  esac
done
"$@"
rv=$?
if [ -n "$out" ]; then
  {
    echo " EXECUTION_STATUS=\"OK\""
    echo " RETURN_STATUS=$rv"
    echo " MEM_TOTAL_AVG=0"
    echo " MEM_RESIDENT_AVG=0"
    echo " MEM_RESIDENT_MAX=0"
    echo " CPU_PERCENT=0"
    echo " CPU_ELAPSED_TIME=0:00.00"
    echo " CPU_USER_TIME=0.00"
    echo " CPU_KERNEL_TIME=0.00"
    echo " PAGE_FAULTS=0"
    echo " FILE_INPUTS=0"
    echo " SOCKET_MSG_REC=0"
    echo " SOCKET_MSG_SENT=0"
  } > "$out"
fi
exit $rv
