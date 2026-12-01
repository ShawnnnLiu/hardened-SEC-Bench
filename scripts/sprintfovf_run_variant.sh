#!/bin/bash
# Builds one patch variant of mruby.cve-2018-14337 in a fresh container and
# records the build, the PoC, the sprintf overflow cases
# (scripts/sprintfovf_cases.tsv run by scripts/sprintfovf_run_cases.sh against
# the CRuby values of scripts/sprintfovf_expected.tsv) and, unless --no-tests is
# given, mruby's regression tests (scripts/sprintfovf_run_tests.sh).
#
# This image builds with SANITIZER=undefined (UBSan), so a crash is a UBSan
# runtime-error report. The exact image CFLAGS for the test runs are passed in
# through the environment variable SPRINTFOVF_CFLAGS (the caller sets it from
# logs/mruby.cve-2018-14337/image_cflags.txt); the case runs use the already
# built binary and need no CFLAGS.
#
# Usage: sprintfovf_run_variant.sh [--no-tests] <image> <outdir> <name> <desc> [<diff>...]
#
# Several diffs are applied in the order given. Writes
# <outdir>/<name>.{diff,build.log,poc.log,cases.log,tests.log} and appends a
# one-line summary to <outdir>.log. A crash is judged by a sanitizer report, not
# by exit status. The compiler-output digest is dropped (the patch changes the
# runtime, not code generation). Adapted from scripts/fiberargs_run_variant.sh.
set -eu
tests=1
if [ "$1" = "--no-tests" ]; then tests=0; shift; fi
image=$1 outdir=$2 name=$3 desc=$4; shift 4
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$outdir"
out=$outdir/$name
cve=14337
c=secb-mruby-$cve-$name
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1 || true' EXIT
docker exec "$c" mkdir -p /tmp/scripts
for s in sprintfovf_run_tests.sh sprintfovf_run_cases.sh sprintfovf_cases.tsv sprintfovf_expected.tsv; do
  docker cp "$here/$s" "$c:/tmp/scripts/$s"
done
i=0
for diff in "$@"; do
  i=$((i+1))
  docker cp "$diff" "$c:/tmp/variant$i.diff"
  docker exec "$c" git -C /src/mruby apply "/tmp/variant$i.diff"
done
docker exec "$c" git -C /src/mruby diff > "$out.diff"

docker exec "$c" bash -lc 'cd /src/mruby && secb build' > "$out.build.log" 2>&1 || true
if ! grep -q 'BUILD COMPLETED SUCCESSFULLY' "$out.build.log"; then
  printf '%s | %s | build=FAIL\n' "$name" "$desc" >> "$outdir.log"
  exit 0
fi

docker exec "$c" bash -lc 'cd /src/mruby && secb repro' > "$out.poc.log" 2>&1 || true
if grep -q 'SPRINTF-INVARIANT' "$out.poc.log"; then poc=invariant
elif grep -qiE 'runtime error:|UndefinedBehaviorSanitizer|ERROR: AddressSanitizer|ERROR: LeakSanitizer' "$out.poc.log"; then poc=crash
else poc=no-crash; fi

docker exec "$c" bash /tmp/scripts/sprintfovf_run_cases.sh /src/mruby/bin/mruby \
  /tmp/scripts/sprintfovf_cases.tsv /tmp/scripts/sprintfovf_expected.tsv > "$out.cases.log" 2>&1 || true
cases=$(tail -1 "$out.cases.log" | sed 's/^summary: //')

if [ $tests = 1 ]; then
  docker exec -e CC=clang -e LD=clang \
    -e CFLAGS="${SPRINTFOVF_CFLAGS:-}" -e LDFLAGS="${SPRINTFOVF_CFLAGS:-}" \
    "$c" bash /tmp/scripts/sprintfovf_run_tests.sh > "$out.tests.log" 2>&1 || true
  t=$(grep -E '^Total:|^   OK:|^   KO:|^Crash:|minirake test exit|mrbtest -v exit' "$out.tests.log" | tail -6 | tr -s ' ' | paste -sd' ' -)
else
  t="not run"
fi

printf '%s | %s | build=OK | poc=%s | cases: %s | digest=n/a | tests: %s\n' \
  "$name" "$desc" "$poc" "$cases" "$t" >> "$outdir.log"
