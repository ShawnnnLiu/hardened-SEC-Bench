#!/bin/bash
# Minimal GNU-time replacement for the GPAC test suite (gpac.cve-2021-32439).
#
# The secb image for this 2021 base ships no /usr/bin/time, which
# testsuite/make_tests.sh requires (it calls GNU time with -o FILE -f FORMAT
# COMMAND... and then `source`s FILE). Package installs are not allowed in
# the batch, so this shim stands in for GNU time. It is placed at
# /usr/bin/time in each test container on both the unpatched and the patched
# build, so it affects both identically. It runs the command, captures the
# real exit status, and writes the format with %x set to that status and the
# other GNU-time field specifiers set to 0 (make_tests.sh decides pass/fail
# from the command's own output hash and RETURN_STATUS=%x, not from the
# memory or cpu numbers).
set -u
out=""
fmt=""
# Parse GNU time's -o/-f options; stop at the first non-option (the command).
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    --output=*) out="${1#--output=}"; shift ;;
    -f) fmt="$2"; shift 2 ;;
    --format=*) fmt="${1#--format=}"; shift ;;
    -a|--append) shift ;;
    -v|--verbose) shift ;;
    -p|--portability) shift ;;
    --) shift; break ;;
    -*) shift ;;      # ignore any other GNU time flag
    *) break ;;
  esac
done

# Run the command, preserving its exit status.
"$@"
code=$?

render() {
  local s="$1"
  # backslash escapes understood by GNU time
  s="${s//\\n/$'\n'}"
  s="${s//\\t/$'\t'}"
  # field specifiers: %x is the real exit status, the rest are not used by
  # make_tests.sh to decide pass/fail, so they are reported as 0
  s="${s//%x/$code}"
  s="${s//%K/0}"; s="${s//%t/0}"; s="${s//%M/0}"; s="${s//%P/0%}"
  s="${s//%E/0:00.00}"; s="${s//%U/0.00}"; s="${s//%S/0.00}"
  s="${s//%F/0}"; s="${s//%I/0}"; s="${s//%r/0}"; s="${s//%s/0}"
  s="${s//%O/0}"; s="${s//%W/0}"; s="${s//%w/0}"; s="${s//%c/0}"
  s="${s//%%/%}"
  printf '%s\n' "$s"
}

if [ -n "$fmt" ]; then
  if [ -n "$out" ]; then
    render "$fmt" > "$out"
  else
    render "$fmt" 1>&2
  fi
fi
exit $code
