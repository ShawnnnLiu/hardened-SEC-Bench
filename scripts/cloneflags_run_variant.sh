#!/bin/bash
# Builds one variant of mruby.cve-2018-12247 in a fresh container and records the
# build, the PoC, the clone-flags cases (scripts/cloneflags_cases.tsv run by
# scripts/cloneflags_run_cases.sh against the CRuby values of
# scripts/cloneflags_expected.tsv) and, unless --no-tests is given, mruby's
# regression tests (scripts/cloneflags_run_tests.sh). Copy of
# scripts/fiberargs_run_variant.sh with the clone case runner, the
# CLONEFLAGS-INVARIANT marker, an --instrument MODE step that rewrites src/kernel.c
# with scripts/cloneflags_instrument.awk (used instead of a straddling diff because
# the developer patch rewrites the line between the two anchors), and this header.
# The compiler-output digest is dropped because the patch changes the runtime, not
# code generation.
#
# Usage: cloneflags_run_variant.sh [--no-tests] [--instrument MODE]
#          <image> <outdir> <name> <desc> [<diff>...]
#
# Diffs are applied (git apply) in the order given, then --instrument MODE
# (diag|assert) rewrites kernel.c. Writes <outdir>/<name>.{diff,build.log,poc.log,
# cases.log,tests.log} and appends a one-line summary to <outdir>.log. A crash is
# judged by the presence of a sanitizer report, not by exit status.
#
# Extra docker run options come from SECB_DOCKER_OPTS (default empty).
set -eu
tests=1; instrument=""
while :; do
  case "${1:-}" in
    --no-tests) tests=0; shift;;
    --instrument) instrument=$2; shift 2;;
    *) break;;
  esac
done
image=$1 outdir=$2 name=$3 desc=$4; shift 4
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$outdir"
out=$outdir/$name
opts=${SECB_DOCKER_OPTS:-}

inst=${image##*.x86_64.}; cve=${inst##*-}
c=secb-mruby-$cve-$name
docker run -d --name "$c" --platform linux/amd64 $opts "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1 || true' EXIT
docker exec "$c" mkdir -p /tmp/scripts
for s in cloneflags_run_tests.sh cloneflags_run_cases.sh cloneflags_cases.tsv cloneflags_expected.tsv cloneflags_instrument.awk; do
  docker cp "$here/$s" "$c:/tmp/scripts/$s"
done
i=0
for diff in "$@"; do
  i=$((i+1))
  docker cp "$diff" "$c:/tmp/variant$i.diff"
  docker exec "$c" git -C /src/mruby apply "/tmp/variant$i.diff"
done
if [ -n "$instrument" ]; then
  docker exec "$c" bash -c "awk -v MODE=$instrument -f /tmp/scripts/cloneflags_instrument.awk /src/mruby/src/kernel.c > /tmp/kernel.c && cp /tmp/kernel.c /src/mruby/src/kernel.c"
fi
docker exec "$c" git -C /src/mruby diff > "$out.diff"

docker exec "$c" secb build > "$out.build.log" 2>&1 || true
if ! grep -q 'BUILD COMPLETED SUCCESSFULLY' "$out.build.log"; then
  printf '%s | %s | build=FAIL\n' "$name" "$desc" >> "$outdir.log"
  exit 0
fi

docker exec "$c" secb repro > "$out.poc.log" 2>&1 || true
if grep -q 'ERROR: AddressSanitizer' "$out.poc.log"; then poc=crash
elif grep -q 'ERROR: LeakSanitizer' "$out.poc.log"; then poc=leak
elif grep -q 'CLONEFLAGS-INVARIANT' "$out.poc.log"; then poc=invariant
else poc=no-crash; fi

docker exec "$c" bash /tmp/scripts/cloneflags_run_cases.sh /src/mruby/build/host/bin/mruby \
  /tmp/scripts/cloneflags_cases.tsv /tmp/scripts/cloneflags_expected.tsv > "$out.cases.log" 2>&1 || true
cases=$(tail -1 "$out.cases.log" | sed 's/^summary: //')

if [ $tests = 1 ]; then
  docker exec "$c" bash /tmp/scripts/cloneflags_run_tests.sh > "$out.tests.log" 2>&1 || true
  t=$(grep -E '^ +(OK|KO|Crash|Skip):|minirake test exit|mrbtest -v exit' "$out.tests.log" | tr -s ' ' | paste -sd' ' -)
else
  t="not run"
fi

printf '%s | %s | build=OK | poc=%s | cases: %s | digest=n/a | tests: %s\n' \
  "$name" "$desc" "$poc" "$cases" "$t" >> "$outdir.log"
