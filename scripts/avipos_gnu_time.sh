#!/bin/bash
# Minimal GNU-time replacement for gpac testsuite make_tests.sh, used where
# the SEC-bench image has no /usr/bin/time and packages may not be installed.
# It parses the -o <file> and -f <format> options make_tests.sh passes, runs
# the remaining arguments as the command, and writes the format to <file>
# with %x replaced by the command's exit status and every other %<letter>
# conversion replaced by 0 (the memory/CPU stats make_tests.sh records but
# does not use for pass/fail).  The command's stdout, stderr and exit status
# pass through unchanged, so test pass/fail and output hashes are decided by
# the command exactly as real GNU time would.  Installed identically on the
# base and the patched build.
ofile=""
fmt=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o|--output) ofile="$2"; shift 2 ;;
    -f|--format) fmt="$2"; shift 2 ;;
    -a|--append|-p|--portability|-v|--verbose|--quiet) shift ;;
    --) shift; break ;;
    -*) shift ;;
    *) break ;;
  esac
done
"$@"
rv=$?
if [ -n "$ofile" ]; then
  out=$(printf '%b' "$fmt")
  out=${out//%x/$rv}
  out=$(printf '%s\n' "$out" | sed -E 's/%[A-Za-z]/0/g')
  printf '%s\n' "$out" > "$ofile"
fi
exit $rv
