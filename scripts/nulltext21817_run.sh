#!/bin/bash
# Build and run one variant of libredwg.cve-2020-21817 in a fresh container
# and classify every case from scripts/nulltext21817_cases.py.
#
# Usage: nulltext21817_run.sh <image> <variant> <logdir> [<desc>]
#
#   variant: before | after | assert_before | assert_after | probe
#     before        base tree
#     after         developer patch (patches/libredwg.cve-2020-21817.diff)
#     assert_before base + HTMLESCAPE-NULL-INVARIANT check
#     assert_after  developer patch + the same check
#     probe         base + dispatch logging in dwg2SVG (output_TEXT/BLOCK)
#
# Each case runs /src/libredwg/programs/dwg2SVG <file> in the container; the
# class is ASAN (sanitizer report), INV (a <NAME>-INVARIANT marker) or OK
# (no crash). Writes variants/<variant>.cases.log ("<case> <class>"),
# variants/<variant>.raw/<case>.log (full output per case), and, for probe,
# variants/probe.dispatch.log (the PROBE lines per case). Appends one summary
# line to variants.log. The container is secb-libredwg-21817-v<variant>.
set -u
image=$1 variant=$2 logdir=$3 desc=${4:-$2}
here=$(cd "$(dirname "$0")" && pwd)
cpus=${SECB_CPUSET:-16-23}
c=secb-libredwg-21817-v$variant
mkdir -p "$logdir/variants/$variant.raw"
docker rm -f "$c" >/dev/null 2>&1 || true
docker run -d --name "$c" --platform linux/amd64 --cpuset-cpus="$cpus" "$image" sleep infinity >/dev/null
trap 'docker rm -f "$c" >/dev/null' EXIT

case "$variant" in
  after|assert_after)
    docker cp "$here/../patches/libredwg.cve-2020-21817.diff" "$c:/tmp/patch.diff"
    docker exec "$c" bash -c 'cd /src/libredwg && git apply /tmp/patch.diff && echo PATCH-APPLIED' ;;
esac
case "$variant" in
  assert_before|assert_after)
    docker cp "$here/nulltext21817_assert_insert.py" "$c:/tmp/ins.py"
    docker exec "$c" bash -c 'python3 -I /tmp/ins.py /src/libredwg/programs/escape.c' ;;
  probe)
    docker cp "$here/nulltext21817_probe_insert.py" "$c:/tmp/pins.py"
    docker exec "$c" bash -c 'python3 -I /tmp/pins.py /src/libredwg/programs/dwg2SVG.c' ;;
esac

build=FAIL
docker exec "$c" secb build >"$logdir/variants/$variant.build.log" 2>&1 && build=OK
head=$(docker exec "$c" bash -c 'cd /src/libredwg && git rev-parse --short HEAD')

cl="$logdir/variants/$variant.cases.log"; : > "$cl"
disp="$logdir/variants/probe.dispatch.log"; [ "$variant" = probe ] && : > "$disp"
nok=0; nasan=0; ninv=0; pococls=NA
while IFS=$'\t' read -r name path; do
  [ -z "$name" ] && continue
  out=$(docker exec "$c" bash -c "ASAN_OPTIONS=abort_on_error=0 /src/libredwg/programs/dwg2SVG \"$path\" 2>&1; echo RC=\$?")
  printf '%s\n' "$out" > "$logdir/variants/$variant.raw/$name.log"
  if printf '%s\n' "$out" | grep -q -- '-INVARIANT'; then cls=$(printf '%s\n' "$out" | grep -o '[A-Z]*-INVARIANT' | head -1); ninv=$((ninv+1))
  elif printf '%s\n' "$out" | grep -q 'ERROR: AddressSanitizer\|AddressSanitizer:'; then cls=ASAN; nasan=$((nasan+1))
  else cls=OK; nok=$((nok+1)); fi
  printf '%s %s\n' "$name" "$cls" >> "$cl"
  [ "$name" = poc ] && pococls=$cls
  if [ "$variant" = probe ]; then
    printf '=== %s\n' "$name" >> "$disp"
    printf '%s\n' "$out" | grep '^PROBE ' >> "$disp" || true
  fi
done < <(python3 "$here/nulltext21817_cases.py" list)
sort -o "$cl" "$cl"
n=$(grep -c . "$cl")

# PoC verdict column
case "$pococls" in
  ASAN) pocv=crash ;;
  *INVARIANT) pocv=invariant ;;
  OK) pocv=no-crash ;;
  *) pocv=$pococls ;;
esac
echo "$variant | $desc | build=$build | poc=$pocv | cases: $n cases; $nok OK, $nasan ASAN, $ninv INV; timeouts 0 | digest=- | tests: not run" >> "$logdir/variants.log"
echo "wrote $cl: $n cases; $nok OK, $nasan ASAN, $ninv INV; poc=$pocv build=$build head=$head"
