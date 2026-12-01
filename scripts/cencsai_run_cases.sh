#!/bin/bash
# Run the gpac.cve-2024-50665 case files through three consumers in a
# container and classify each run.
#
# Usage: scripts/cencsai_run_cases.sh CONTAINER CASEDIR VARIANT OUTDIR [assert]
#
# CONTAINER  a running secb gpac container after "secb build"
# CASEDIR    host directory of <name>.mp4 files from cencsai_make_cases.py
# VARIANT    label (before, dev, assert_before, assert_dev, h1, h2, h3, ...);
#            the per-case result log is OUTDIR/variants/<VARIANT>.cases.log and
#            the full output of each run OUTDIR/variants/<VARIANT>.raw/
# assert     if the 5th arg is "assert", CENCSAI_ASSERT=1 is exported so an
#            instrumented build stops with _exit(86) at the marker
#
# Consumers (all reach gf_isom_cenc_get_sample_aux_info ->
# isom_cenc_get_sai_by_saiz_saio for these inputs):
#   dash     the secb repro command (MP4Box -dash ... -mvex-after-traks
#            -daisy-chain), the reported path
#   inspect  gpac -i <f> inspect:deep -o /dev/null
#   add      MP4Box -add <f> -new (remux, re-reads the source)
# A run is ASAN on a sanitizer report, INV on the CENCSAI-INVARIANT marker,
# OK on exit 0 with neither, else WRONG(exit=..).
set -u
cont=$1; casedir=$2; variant=$3; outdir=$4; mode=${5:-noassert}
vdir="$outdir/variants"; raw="$vdir/$variant.raw"
mkdir -p "$raw"; log="$vdir/$variant.cases.log"; : > "$log"
assert_env=""
[ "$mode" = assert ] && assert_env="-e CENCSAI_ASSERT=1"

docker exec "$cont" bash -lc 'rm -rf /tmp/cenccases && mkdir -p /tmp/cenccases'
docker cp "$casedir/." "$cont:/tmp/cenccases/" >/dev/null

classify() { # rawfile exitcode
  local f=$1 ec=$2
  if grep -q "CENCSAI-INVARIANT" "$f"; then echo "CENCSAI-INVARIANT";
  elif grep -qE "AddressSanitizer:|LeakSanitizer:|runtime error:" "$f"; then echo "ASAN";
  elif [ "$ec" = 0 ]; then echo "OK";
  else echo "WRONG(exit=$ec)"; fi
}

echo "--- variant $variant container $cont $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$log"
B=/src/gpac/bin/gcc
for f in $(cd "$casedir" && ls *.mp4 | sort); do
  name=${f%.mp4}
  docker exec $assert_env "$cont" bash -lc \
    "$B/MP4Box -dash 1000 -mvex-after-traks -daisy-chain -out /dev/null /tmp/cenccases/$f" \
    > "$raw/${name}_dash.log" 2>&1; ec=$?
  echo "${name}_dash $(classify "$raw/${name}_dash.log" "$ec")" >> "$log"
  docker exec $assert_env "$cont" bash -lc \
    "$B/gpac -i /tmp/cenccases/$f inspect:deep -o /dev/null" \
    > "$raw/${name}_inspect.log" 2>&1; ec=$?
  echo "${name}_inspect $(classify "$raw/${name}_inspect.log" "$ec")" >> "$log"
  docker exec $assert_env "$cont" bash -lc \
    "rm -f /tmp/remux_$name.mp4; $B/MP4Box -add /tmp/cenccases/$f -new /tmp/remux_$name.mp4" \
    > "$raw/${name}_add.log" 2>&1; ec=$?
  echo "${name}_add $(classify "$raw/${name}_add.log" "$ec")" >> "$log"
done
echo "done $variant"
grep -vE '^---|^done' "$log" | awk '{print $2}' | sed 's/(.*//' | sort | uniq -c
