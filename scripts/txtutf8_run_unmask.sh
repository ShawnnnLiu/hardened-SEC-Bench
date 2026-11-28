#!/bin/bash
# Build one variant of gpac.cve-2024-0321 and run the PoC, the 12-case matrix
# (scripts/txtutf8_make_cases.py) and the UTF-16 continuation cases
# (scripts/txtutf8_u16_cases.py), for the mask-removed (probe-fix) experiment
# that tests whether the load_text.c:405 strcpy sibling is reachable as a write
# overflow on the developer-patched tree.
#
# Usage: scripts/txtutf8_run_unmask.sh <name> <desc> [<diff>...]
#
# Diffs are applied in order.  Writes logs/gpac.cve-2024-0321/unmask/<name>.{diff,
# build.log,poc.log,cases.log,u16.log} and appends a summary to
# logs/gpac.cve-2024-0321/unmask/variants.log.  Crash judged by a sanitizer
# report.  Container secb-gpac-0321-<name>, removed on exit.  MARKER (default
# TXTLINE-INVARIANT) is passed to the case runner for instrumented variants.
set -eu
name=$1 desc=$2; shift 2
img=hwiwonlee/secb.eval.x86_64.gpac.cve-2024-0321
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
outdir=$root/logs/gpac.cve-2024-0321/unmask
mkdir -p "$outdir" "$outdir/variants"
out=$outdir/$name
c=secb-gpac-0321-$name
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 "$img" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null 2>&1 || true' EXIT

docker exec "$c" mkdir -p /tmp/scripts /tmp/cv /tmp/u16
for s in txtutf8_make_cases.py txtutf8_run_cases.py txtutf8_u16_cases.py; do
  docker cp "$here/$s" "$c:/tmp/scripts/$s"
done
i=0
for diff in "$@"; do
  i=$((i+1))
  docker cp "$diff" "$c:/tmp/variant$i.diff"
  docker exec "$c" bash -c "cd /src/gpac && git apply /tmp/variant$i.diff"
done
docker exec "$c" bash -c 'cd /src/gpac && git diff' > "$out.diff"

docker exec "$c" secb build > "$out.build.log" 2>&1 || true
if ! docker exec "$c" test -x /src/gpac/bin/gcc/MP4Box; then
  printf '%s | %s | build=FAIL\n' "$name" "$desc" >> "$outdir/variants.log"
  echo "$name build FAILED"; exit 0
fi

docker exec "$c" secb repro > "$out.poc.log" 2>&1 || true
if grep -q -E 'ERROR: AddressSanitizer|runtime error:' "$out.poc.log"; then poc=crash; else poc=no-crash; fi

docker exec "$c" python3 /tmp/scripts/txtutf8_make_cases.py /tmp/cv >/dev/null
docker exec "$c" python3 /tmp/scripts/txtutf8_u16_cases.py /tmp/u16 >/dev/null
# the UTF-16 cases log goes under variants/ so scripts/check_predictions.py finds
# it with logdir = this unmask directory; the 12-case matrix goes beside it
docker exec "$c" python3 /tmp/scripts/txtutf8_run_cases.py /tmp/cv "${MARKER:-TXTLINE-INVARIANT}" > "$out.matrix.log" 2>&1 || true
docker exec "$c" python3 /tmp/scripts/txtutf8_run_cases.py /tmp/u16 "${MARKER:-TXTLINE-INVARIANT}" > "$outdir/variants/$name.cases.log" 2>&1 || true
m=$(grep '^summary:' "$out.matrix.log" | sed 's/^summary: //')
u=$(grep '^summary:' "$outdir/variants/$name.cases.log" | sed 's/^summary: //')
printf '%s | %s | build=OK | poc=%s | matrix: %s | u16: %s\n' "$name" "$desc" "$poc" "$m" "$u" >> "$outdir/variants.log"
echo "done $name: poc=$poc matrix[$m] u16[$u]"
