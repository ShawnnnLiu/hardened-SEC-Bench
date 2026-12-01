#!/bin/bash
# Build one variant of libredwg.cve-2020-23861 in a fresh container and run
# the read_system_page case set (scripts/rspage23861_gen_cases.py) on the
# shipped dwg2dxf, classifying each case by its sanitizer / marker output.
#
# Usage: rspage23861_run_cases.sh <image> <outdir> <name> <desc>
#          [--insert <py>] [--diff <diff>]...
#
# Applies each --diff with plain `git apply` (in order), then runs each
# --insert python script on src/decode_r2007.c, then `secb build`.  Runs
# `secb repro` (the dataset PoC) for the variants.log poc field, then
# generates the cases from /testcase/PoC_libreDWG_heapoverflow_decode_r2007_line666
# and runs dwg2dxf -m -b on each.  A case is ASAN (AddressSanitizer report),
# <NAME>-INVARIANT (instrumented marker) or OK.  Writes
# <outdir>/variants/<name>.cases.log (one `<case> <CLASS...>` line per case),
# <outdir>/variants/<name>.raw/<case>.log (full per-case output) and appends
# a summary line to <outdir>/variants.log.  Container is
# secb-libredwg-23861-<name>; removed on exit.
set -eu
image=$1 outdir=$2 name=$3 desc=$4; shift 4
inserts=() diffs=()
while [ $# -gt 0 ]; do
  case "$1" in
    --insert) inserts+=("$2"); shift 2 ;;
    --diff) diffs+=("$2"); shift 2 ;;
    *) echo "unknown arg $1" >&2; exit 2 ;;
  esac
done
here=$(cd "$(dirname "$0")" && pwd)
c=secb-libredwg-23861-$name
poc=/testcase/PoC_libreDWG_heapoverflow_decode_r2007_line666
mkdir -p "$outdir/variants" "$outdir/variants/$name.raw"
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 "$image" sleep infinity >/dev/null
docker cp "$here/rspage23861_gen_cases.py" "$c:/tmp/gen_cases.py"

for d in ${diffs[@]+"${diffs[@]}"}; do
  docker cp "$d" "$c:/tmp/$(basename "$d")"
  docker exec "$c" bash -c "cd /src/libredwg && git apply /tmp/$(basename "$d")"
done
for ins in ${inserts[@]+"${inserts[@]}"}; do
  docker cp "$ins" "$c:/tmp/$(basename "$ins")"
  docker exec "$c" python3 "/tmp/$(basename "$ins")" /src/libredwg/src/decode_r2007.c
done

build_ok=no
if docker exec "$c" secb build >"$outdir/variants/$name.build.log" 2>&1; then
  grep -q 'BUILD COMPLETED SUCCESSFULLY' "$outdir/variants/$name.build.log" && build_ok=yes
fi
if [ "$build_ok" != yes ]; then
  echo "$name | $desc | build=FAIL" >> "$outdir/variants.log"
  docker rm -f "$c" >/dev/null 2>&1 || true
  exit 0
fi

# PoC class for the variants.log poc field
docker exec "$c" secb repro >"$outdir/variants/$name.raw/poc_repro.log" 2>&1 || true
pocf="$outdir/variants/$name.raw/poc_repro.log"
if grep -q 'ERROR: AddressSanitizer' "$pocf"; then pocclass=crash
elif grep -q -E '[A-Z]+-INVARIANT' "$pocf"; then pocclass=invariant
else pocclass=no-crash; fi

# generate and run the cases
docker exec "$c" python3 /tmp/gen_cases.py "$poc" /tmp/cases >"$outdir/variants/$name.manifest.log" 2>&1
: > "$outdir/variants/$name.cases.log"
nASAN=0 nINV=0 nOK=0
for case in mc_rc0 mc_rc1 mc_rc2 mc_bigsu dc_rc0 dc_rc1 sc0_rc1 poc; do
  raw="$outdir/variants/$name.raw/$case.log"
  docker exec "$c" bash -c "cd /tmp && /src/libredwg/programs/dwg2dxf -m -b -o /tmp/out.dxf /tmp/cases/$case.dwg" >"$raw" 2>&1 || true
  if grep -q 'ERROR: AddressSanitizer' "$raw"; then
    cls="ASAN $(grep -m1 -oE 'heap-buffer-overflow|stack-buffer-overflow|SEGV|global-buffer-overflow' "$raw")"; nASAN=$((nASAN+1))
  elif grep -q -E '[A-Z]+-INVARIANT' "$raw"; then
    cls="$(grep -m1 -oE '[A-Z]+-INVARIANT[^\"]*' "$raw" | head -c 80)"; nINV=$((nINV+1))
  else
    cls=OK; nOK=$((nOK+1))
  fi
  printf '%s %s\n' "$case" "$cls" >> "$outdir/variants/$name.cases.log"
done
printf 'summary: %d cases; %d OK, %d ASAN, %d INV\n' $((nASAN+nINV+nOK)) "$nOK" "$nASAN" "$nINV" >> "$outdir/variants/$name.cases.log"
sumline="$(grep '^summary:' "$outdir/variants/$name.cases.log" | sed 's/^summary: //')"
echo "$name | $desc | build=OK | poc=$pocclass | cases: $sumline | digest=- | tests: not run" >> "$outdir/variants.log"
docker rm -f "$c" >/dev/null 2>&1 || true
echo "$name done: poc=$pocclass; $sumline"
