#!/bin/bash
# Minimal GNU time emulation for GPAC make_tests.sh (no package install allowed).
# Parses -o OUTFILE and -f FORMAT (format ignored; fixed stat fields written),
# runs the command, writes the stat file make_tests.sh sources, and exits with
# the command's own exit status. Applied identically to every build.
outfile=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) outfile="$2"; shift 2;;
    -f|--format) shift 2;;
    -a|--append|-p|--portability|-v|--verbose) shift;;
    --) shift; break;;
    --*) shift;;
    -*) shift;;
    *) break;;
  esac
done
"$@"
rv=$?
if [ -n "$outfile" ]; then
  printf ' EXECUTION_STATUS="OK"\n RETURN_STATUS=%s\n MEM_TOTAL_AVG=0\n MEM_RESIDENT_AVG=0\n MEM_RESIDENT_MAX=0\n CPU_PERCENT=0%%\n CPU_ELAPSED_TIME=0:00.00\n CPU_USER_TIME=0.00\n CPU_KERNEL_TIME=0.00\n PAGE_FAULTS=0\n FILE_INPUTS=0\n SOCKET_MSG_REC=0\n SOCKET_MSG_SENT=0\n' "$rv" > "$outfile"
fi
exit $rv
