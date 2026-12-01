#!/bin/bash
# Run the gpac.cve-2021-32440 branch-1 trackRef probe files through two
# consumers in a container and classify each run.
#
# Usage: scripts/odfref_run_cases.sh CONTAINER CASEDIR VARIANT OUTDIR [assert]
#
# CONTAINER  a running secb gpac container after "secb build"
# CASEDIR    host directory of <name>.mp4 files from odfref_make_cases.py
# VARIANT    label (before, dev, assert_before, assert_dev); the per-case
#            result log is written to OUTDIR/variants/<VARIANT>.cases.log and
#            the full output of each run to OUTDIR/variants/<VARIANT>.raw/
# assert     if the 5th arg is "assert", ODFREF_ASSERT=1 is exported so the
#            instrumented build stops with _exit(86) at the marker
#
# Each file is run through MP4Box -hint (the secb repro path, HintFile) and
# MP4Box -bt (scene export); both reach Media_RewriteODFrame via
# Media_GetSample. A run is ASAN on a sanitizer report, INV on the
# ODFREF-INVARIANT marker, OK on exit 0 with neither, else WRONG.
set -u
cont=$1; casedir=$2; variant=$3; outdir=$4; mode=${5:-noassert}
vdir="$outdir/variants"
raw="$vdir/$variant.raw"
mkdir -p "$raw"
log="$vdir/$variant.cases.log"
: > "$log"
assert_env=""
[ "$mode" = assert ] && assert_env="-e ODFREF_ASSERT=1"

docker exec "$cont" bash -lc 'rm -rf /tmp/odfcases && mkdir -p /tmp/odfcases'
docker cp "$casedir/." "$cont:/tmp/odfcases/" >/dev/null

classify() { # rawfile exitcode
  local f=$1 ec=$2
  if grep -q "ODFREF-INVARIANT" "$f"; then echo "ODFREF-INVARIANT";
  elif grep -qE "AddressSanitizer:|LeakSanitizer:|runtime error:" "$f"; then echo "ASAN";
  elif [ "$ec" = 0 ]; then echo "OK";
  else echo "WRONG(exit=$ec)"; fi
}

echo "--- variant $variant container $cont $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$log"
for f in $(cd "$casedir" && ls *.mp4 | sort); do
  name=${f%.mp4}
  # hint consumer
  docker exec $assert_env "$cont" bash -lc \
    "/src/gpac/bin/gcc/MP4Box -hint /tmp/odfcases/$f -out /dev/null" \
    > "$raw/${name}_hint.log" 2>&1
  ec=$?
  cls=$(classify "$raw/${name}_hint.log" "$ec")
  echo "${name}_hint $cls" >> "$log"
  # bt consumer
  docker exec $assert_env "$cont" bash -lc \
    "/src/gpac/bin/gcc/MP4Box -bt /tmp/odfcases/$f -out /tmp/odf_$name.bt" \
    > "$raw/${name}_bt.log" 2>&1
  ec=$?
  cls=$(classify "$raw/${name}_bt.log" "$ec")
  echo "${name}_bt $cls" >> "$log"
done
echo "done $variant"
grep -vE '^---' "$log" | awk '{print $2}' | sort | uniq -c
