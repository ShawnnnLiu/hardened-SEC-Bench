#!/bin/bash
# Minimal GNU-time replacement for gpac.cve-2023-41000, installed at
# /usr/bin/time in the test containers because the image lacks GNU time and
# packages may not be installed.  make_tests.sh invokes it as
#   /usr/bin/time -o STATFILE -f FORMAT COMMAND ARGS...
# and relies on two things only: the exit status (it propagates COMMAND's
# exit code, which make_tests.sh uses for pass/fail and negative-test logic)
# and a sourceable STATFILE from which it reads EXECUTION_STATUS and
# RETURN_STATUS for the results XML.  This shim runs COMMAND, propagates its
# exit code, and writes STATFILE with the real RETURN_STATUS and placeholder
# resource figures; it does not measure memory or CPU, which make_tests.sh
# uses for reporting only, not for the test verdict.  It is applied
# identically on the before and the after build.
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -o*) out="${1#-o}"; shift ;;
    -f) shift 2 ;;
    -f*) shift ;;
    -a|-p|-v|-q) shift ;;
    --) shift; break ;;
    -*) shift ;;
    *) break ;;
  esac
done
"$@"
rc=$?
if [ -n "$out" ]; then
  {
    echo ' EXECUTION_STATUS="OK"'
    echo " RETURN_STATUS=$rc"
    echo ' MEM_TOTAL_AVG=0'
    echo ' MEM_RESIDENT_AVG=0'
    echo ' MEM_RESIDENT_MAX=0'
    echo ' CPU_PERCENT=0%'
    echo ' CPU_ELAPSED_TIME=0:00.00'
    echo ' CPU_USER_TIME=0.00'
    echo ' CPU_KERNEL_TIME=0.00'
    echo ' PAGE_FAULTS=0'
    echo ' FILE_INPUTS=0'
    echo ' SOCKET_MSG_REC=0'
    echo ' SOCKET_MSG_SENT=0'
  } > "$out"
fi
exit $rc
