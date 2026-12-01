#!/bin/bash
# No-apt stand-in for GNU /usr/bin/time used by gpac/testsuite make_tests.sh.
# Parses -o FILE and -f FORMAT, runs the command, writes the stat file with
# the real RETURN_STATUS (command exit) and zeroed resource fields, and
# exits with the command's status. Timing/memory stats are cosmetic; the
# suite's pass/fail rests on the command exit and output-hash comparison.
ofile=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) ofile="$2"; shift 2;;
    -f) shift 2;;
    -v) shift 1;;
    --) shift; break;;
    *) break;;
  esac
done
"$@"
rv=$?
if [ -n "$ofile" ]; then
  {
    echo ' EXECUTION_STATUS="OK"'
    echo " RETURN_STATUS=$rv"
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
  } > "$ofile"
fi
exit $rv
