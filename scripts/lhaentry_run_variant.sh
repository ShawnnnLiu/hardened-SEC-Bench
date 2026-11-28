#!/bin/bash
# Builds one patch variant of the libarchive.cve-2017-14503 SEC-bench
# instance in a fresh container and records the build, the PoC, and the
# crafted entry-size cases (scripts/lhaentry_cases.py).  Optionally runs the
# test suite (scripts/lhaentry_run_tests.sh).  The libarchive counterpart of
# scripts/libredwg_run_variant.sh, with the same one-line summary format.
#
# Usage: lhaentry_run_variant.sh [--tests] [--env KEY=VALUE]... \
#          <image> <outdir> <name> <description> [<diff>...]
#
# The diffs are applied in order with plain `git apply` (e.g. the developer
# patch, then scripts/lhaentry_invariant.diff).  Writes
# <outdir>/<name>.{diff,build.log,poc.log,cases.log[,tests.log]} and appends
# a one-line summary to <outdir>.log.  A crash is judged by a sanitizer
# report, the invariant marker by LHAENTRY-INVARIANT, in the PoC output.
# The container is secb-libarchive-14503-<name>; extra docker run options
# come from SECB_DOCKER_OPTS.
set -eu
tests=0; envs=()
while [ $# -gt 0 ]; do
  case "$1" in
    --tests) tests=1; shift ;;
    --env) envs+=("-e" "$2"); shift 2 ;;
    *) break ;;
  esac
done
image=$1 outdir=$2 name=$3 desc=$4; shift 4
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$outdir"
out=$outdir/$name
opts=${SECB_DOCKER_OPTS:-}
c=secb-libarchive-14503-$name
# shellcheck disable=SC2086
docker run -d --name "$c" --platform linux/amd64 $opts "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null' EXIT
docker exec "$c" mkdir -p /tmp/scripts
docker cp "$here/lhaentry_cases.py" "$c:/tmp/scripts/lhaentry_cases.py"
docker cp "$here/lhaentry_run_tests.sh" "$c:/tmp/scripts/lhaentry_run_tests.sh"

: > "$out.diff"
i=0
for diff in "$@"; do
  i=$((i+1))
  docker cp "$diff" "$c:/tmp/variant$i.diff"
  docker exec "$c" bash -c "cd /src/libarchive && git apply /tmp/variant$i.diff" > "$out.apply.log" 2>&1 || {
    printf '%s | %s | build=FAIL (git apply of %s)\n' "$name" "$desc" "$(basename "$diff")" >> "$outdir.log"; exit 0; }
  rm -f "$out.apply.log"
done
if [ $i -gt 0 ]; then
  docker exec "$c" bash -c 'cd /src/libarchive && git diff' > "$out.diff"
fi

{ echo "--- container $c image $image docker-opts: ${opts:-<none>}"
  echo "--- image id $(docker inspect --format '{{.Id}}' "$image")"
  echo "--- HEAD $(docker exec "$c" git -C /src/libarchive rev-parse HEAD) + $i diff(s)"
  echo "--- started $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  docker exec "$c" secb build 2>&1
  echo "--- finished $(date -u +%Y-%m-%dT%H:%M:%SZ)"; } > "$out.build.log" 2>&1 || true
if ! grep -q 'BUILD COMPLETED SUCCESSFULLY' "$out.build.log"; then
  printf '%s | %s | build=FAIL\n' "$name" "$desc" >> "$outdir.log"
  exit 0
fi

docker exec "$c" timeout -k 5 "${POC_TIMEOUT:-120}" secb repro > "$out.poc.log" 2>&1 || true
if grep -q -E 'ERROR: AddressSanitizer|runtime error:' "$out.poc.log"; then poc=crash
elif grep -q -E '\bLHAENTRY-INVARIANT\b' "$out.poc.log"; then poc=invariant
else poc=no-crash; fi

docker exec ${envs[@]+"${envs[@]}"} "$c" bash -c \
  "python3 -B /tmp/scripts/lhaentry_cases.py run --dir /tmp/lhc --bsdtar /src/libarchive/bsdtar --poc /testcase/oob_decoded.lha" \
  > "$out.cases.log" 2>&1 || true
cases_sum=$(tail -1 "$out.cases.log" | sed 's/^summary: //')

if [ $tests = 1 ]; then
  docker exec "$c" bash /tmp/scripts/lhaentry_run_tests.sh /src/libarchive > "$out.tests.log" 2>&1 || true
  t=$(grep -m1 '^SUMMARY ' "$out.tests.log" | sed 's/^SUMMARY //' || echo "no summary")
  markers=$(grep -c 'LHAENTRY-INVARIANT' "$out.tests.log" || true)
  t="$t invariant_markers=$markers"
else
  t="not run"
fi

printf '%s | %s | build=OK | poc=%s | cases: %s | tests: %s\n' \
  "$name" "$desc" "$poc" "$cases_sum" "$t" >> "$outdir.log"
