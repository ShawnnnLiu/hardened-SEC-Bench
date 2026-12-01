#!/bin/bash
# Build one patch variant of wabt.cve-2022-43282 in a fresh container and record
# the build, the PoC, and the return-call index cases (scripts/wabtrci_cases.py
# run by scripts/wabtrci_run_cases.sh). A crash is judged by a sanitizer report
# or the WABTRCI-INVARIANT marker, not by exit status. Modeled on
# scripts/fiberargs_run_variant.sh; the compiler-output digest is dropped
# because the patch changes the reader logic, not code generation, and the
# tests run separately (scripts/wabtrci_run_tests.sh).
#
# Usage: wabtrci_run_variant.sh [--instrument] <image> <logdir> <name> <desc> [<diff>...]
#
# With --instrument the WABTRCI-INVARIANT assertion is inserted into
# src/interp/binary-reader-interp.cc after the diffs are applied. Writes
# <logdir>/variants/<name>.{diff,build.log,poc.log,cases.log} and appends a
# one-line summary to <logdir>/variants.log.
#
# Extra `docker run` options come from SECB_DOCKER_OPTS (default empty).
set -u
instrument=0
if [ "$1" = "--instrument" ]; then instrument=1; shift; fi
image=$1 logdir=$2 name=$3 desc=$4; shift 4
here=$(cd "$(dirname "$0")" && pwd)
subdir=${SUBDIR:-variants}
vdir="$logdir/$subdir"
mkdir -p "$vdir"
out="$vdir/$name"
opts=${SECB_DOCKER_OPTS:-}

cve=43282
c=secb-wabt-$cve-$name
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 $opts "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1 || true' EXIT

docker exec "$c" mkdir -p /tmp/wrci
docker cp "$here/wabtrci_run_cases.sh" "$c:/tmp/wrci_run.sh" >/dev/null
docker cp "$here/wabtrci_make_invariant.py" "$c:/tmp/wrci_make_invariant.py" >/dev/null
# case files are regenerated into the container-local dir by the caller's copy
docker cp "$CASEDIR/." "$c:/tmp/wrci/" >/dev/null

i=0
for diff in "$@"; do
  i=$((i+1))
  docker cp "$diff" "$c:/tmp/variant$i.diff" >/dev/null
  docker exec "$c" git -C /src/wabt apply "/tmp/variant$i.diff" || echo "APPLY FAILED: $diff"
done
if [ "$instrument" = 1 ]; then
  docker exec "$c" python3 -I /tmp/wrci_make_invariant.py /src/wabt/src/interp/binary-reader-interp.cc
fi
docker exec "$c" sh -c 'cd /src/wabt && git --no-pager diff' > "$out.diff" 2>/dev/null

docker exec "$c" secb build > "$out.build.log" 2>&1 || true
if ! grep -q 'BUILD COMPLETED SUCCESSFULLY' "$out.build.log"; then
  printf '%s | %s | build=FAIL\n' "$name" "$desc" >> "$logdir/$subdir.log"
  echo "$name build=FAIL"
  exit 0
fi

docker exec "$c" secb repro > "$out.poc.log" 2>&1 || true
if grep -q 'WABTRCI-INVARIANT' "$out.poc.log"; then poc=invariant
elif grep -qE 'AddressSanitizer|SEGV on unknown|runtime error:' "$out.poc.log"; then poc=crash
else poc=no-crash; fi

docker exec "$c" bash /tmp/wrci_run.sh /src/wabt/build/wasm-interp /tmp/wrci > "$out.cases.log" 2>&1 || true
cases=$(tail -1 "$out.cases.log" | sed 's/^summary: //')

printf '%s | %s | build=OK | poc=%s | cases: %s | digest=n/a | tests: n/a\n' \
  "$name" "$desc" "$poc" "$cases" >> "$logdir/$subdir.log"
echo "$name build=OK poc=$poc cases: $cases"
