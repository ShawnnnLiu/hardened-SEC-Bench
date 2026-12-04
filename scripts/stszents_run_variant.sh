#!/bin/bash
# Build one patch variant of the faad2.cve-2021-32272 SEC-bench instance in a
# fresh container and record the build, the PoC, and the stsz entry-count
# cases (scripts/stszents_cases.py). The faad2 counterpart of
# scripts/gpac_run_variant.sh. faad2 has no own test suite at this base
# commit, so the entry-count cases are the behavioural comparison.
#
# Usage:
#   scripts/stszents_run_variant.sh [--make-oracle] <image> <outdir> <name> <desc> [<diff>...]
#
# Several diffs are applied in the order given (e.g. the developer patch then
# the instrumentation). Writes <outdir>/<name>.{diff,build.log,poc.log,cases.log}
# and appends one summary line to <outdir>.log. With --make-oracle the cases
# run writes /tmp/oracle.tsv in the container and copies it to <outdir>/oracle.tsv;
# without it, <outdir>/oracle.tsv is copied into the container and used to
# classify. A crash is judged by a sanitizer report, not by exit status.
# The container is secb-faad2-32272-<name>; it is removed on exit.
set -eu
make=0
if [ "$1" = "--make-oracle" ]; then make=1; shift; fi
image=$1 outdir=$2 name=$3 desc=$4; shift 4
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$outdir"
out=$outdir/$name
c=secb-faad2-32272-$name

docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1 || true' EXIT
docker cp "$here/stszents_cases.py" "$c:/tmp/stszents_cases.py"

i=0
for diff in "$@"; do
  i=$((i+1))
  docker cp "$diff" "$c:/tmp/variant$i.diff"
  docker exec "$c" bash -c "cd /src/faad2 && git apply /tmp/variant$i.diff"
done
docker exec "$c" bash -c 'cd /src/faad2 && git diff' > "$out.diff"

docker exec "$c" secb build > "$out.build.log" 2>&1 || true
if ! grep -q 'BUILD COMPLETED SUCCESSFULLY' "$out.build.log"; then
  printf '%s | %s | build=FAIL\n' "$name" "$desc" >> "$outdir.log"
  exit 0
fi

docker exec "$c" secb repro > "$out.poc.log" 2>&1 || true
if grep -q -E 'ERROR: AddressSanitizer|runtime error:' "$out.poc.log"; then poc=crash; else poc=no-crash; fi

POC=/testcase/heap-overflow-stszin-mp4read-355
if [ "$make" = 1 ]; then
  docker exec "$c" python3 /tmp/stszents_cases.py --make-oracle "$POC" /tmp/oracle.tsv > "$out.cases.log" 2>&1 || true
  docker cp "$c:/tmp/oracle.tsv" "$outdir/oracle.tsv"
else
  docker cp "$outdir/oracle.tsv" "$c:/tmp/oracle.tsv"
  docker exec "$c" python3 /tmp/stszents_cases.py "$POC" /tmp/oracle.tsv > "$out.cases.log" 2>&1 || true
fi
cases=$(grep '^summary:' "$out.cases.log" | sed 's/^summary: //')

printf '%s | %s | build=OK | poc=%s | cases: %s\n' "$name" "$desc" "$poc" "$cases" >> "$outdir.log"
