#!/bin/bash
# Builds one patch variant of openjpeg.cve-2016-7445 in a fresh container and
# records the build, the PoC (secb repro), and the PNM header probe cases
# (scripts/pnmhdr_cases.py emitted in the container, run by
# scripts/pnmhdr_run_cases.sh). Modelled on scripts/fiberargs_run_variant.sh;
# openjpeg's regression suite is run separately (scripts/pnmhdr_run_tests.sh),
# so this runner does not run it. No compiler-output digest is taken (the patch
# changes the opj_compress tool, not generated code).
#
# Usage: pnmhdr_run_variant.sh <image> <outdir> <name> <description> [<diff>...]
#
# Several diffs are applied in the order given (e.g. the developer patch then the
# assertion diff). Writes <outdir>/<name>.{diff,build.log,poc.log,cases.log} and
# appends a one-line summary to <outdir>.log. A crash is judged by a sanitizer
# report, an invariant stop by the PNMHDR-INVARIANT marker, never by exit status.
#
# Extra docker run options come from SECB_DOCKER_OPTS (default empty).
set -eu
image=$1 outdir=$2 name=$3 desc=$4; shift 4
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$outdir"
out=$outdir/$name
opts=${SECB_DOCKER_OPTS:-}

inst=${image##*.x86_64.}; cve=${inst##*-}
c=secb-openjpeg-$cve-$name
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 $opts "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1 || true' EXIT
docker exec "$c" mkdir -p /tmp/scripts
docker cp "$here/pnmhdr_cases.py" "$c:/tmp/scripts/pnmhdr_cases.py"
docker cp "$here/pnmhdr_run_cases.sh" "$c:/tmp/scripts/pnmhdr_run_cases.sh"
i=0
for diff in "$@"; do
  i=$((i+1))
  docker cp "$diff" "$c:/tmp/variant$i.diff"
  docker exec "$c" git -C /src/openjpeg apply "/tmp/variant$i.diff"
done
docker exec "$c" git -C /src/openjpeg diff > "$out.diff"

docker exec "$c" secb build > "$out.build.log" 2>&1 || true
if ! grep -q 'BUILD COMPLETED SUCCESSFULLY' "$out.build.log"; then
  printf '%s | %s | build=FAIL\n' "$name" "$desc" >> "$outdir.log"
  exit 0
fi

docker exec "$c" secb repro > "$out.poc.log" 2>&1 || true
if grep -q 'ERROR: AddressSanitizer' "$out.poc.log"; then poc=crash
elif grep -q 'PNMHDR-INVARIANT' "$out.poc.log"; then poc=invariant
else poc=no-crash; fi

docker exec "$c" bash -lc 'python3 /tmp/scripts/pnmhdr_cases.py --emit /tmp/cases >/dev/null'
docker exec "$c" bash /tmp/scripts/pnmhdr_run_cases.sh \
  /src/openjpeg/build/bin/opj_compress /tmp/cases > "$out.cases.log" 2>&1 || true
cases=$(tail -1 "$out.cases.log" | sed 's/^summary: //')

printf '%s | %s | build=OK | poc=%s | cases: %s | digest=n/a | tests: not run\n' \
  "$name" "$desc" "$poc" "$cases" >> "$outdir.log"
