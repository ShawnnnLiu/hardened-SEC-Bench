#!/bin/bash
# Run the gpac.cve-2021-32439 packed-trun sample_count probe files through two
# MP4Box consumers in a container and classify each run.
#
# Usage: scripts/stblpack_run_cases.sh CONTAINER CASEDIR VARIANT OUTDIR [assert]
#
# CONTAINER  a running secb gpac container after "secb build"
# CASEDIR    host directory of case_*.mp4 files from stblpack_make_cases.py
# VARIANT    label (before, dev, min, assert_before, assert_dev); the per-case
#            result log is written to OUTDIR/variants/<VARIANT>.cases.log and
#            the full output of each run to OUTDIR/variants/<VARIANT>.raw/
# assert     if the 5th arg is "assert", STBLPACK_ASSERT=1 is exported so the
#            instrumented build stops with _exit(87) at the marker
#
# Each file is run through MP4Box -hint (the secb repro path) and MP4Box -std
# (rewrite to stdout, discarded); both open the file for editing, which merges
# the track fragments (gf_isom_open -> MergeFragment -> MergeTrack ->
# stbl_AppendSize/stbl_AppendTime, the write-side table builders under
# GPAC_DISABLE_ISOM_WRITE). A read-only open (MP4Box -info) never reaches
# those builders, so it is not used here. ASAN_OPTIONS sets
# allocator_may_return_null=1 and max_allocation_size_mb=2048 so the
# huge-but-non-negative counts (which make stbl_AppendSize request a
# multi-gigabyte table) deterministically return GF_OUT_OF_MEM as a clean
# error; without the size cap an 8 GB request sits at the allocator limit and
# on some runs succeeds by overcommit, then spends minutes memset-ing the
# table. Neither option changes the out-of-bounds write of the wrap region,
# whose table stays a few hundred bytes. A run is INV on the STBLPACK-INVARIANT
# marker, ASAN on a sanitizer report, OK on exit 0 with neither, else WRONG.
set -u
cont=$1; casedir=$2; variant=$3; outdir=$4; mode=${5:-noassert}
vdir="$outdir/variants"
raw="$vdir/$variant.raw"
mkdir -p "$raw"
log="$vdir/$variant.cases.log"
: > "$log"
assert_env=""
[ "$mode" = assert ] && assert_env="-e STBLPACK_ASSERT=1"
AO="allocator_may_return_null=1:max_allocation_size_mb=2048:detect_leaks=0"

docker exec "$cont" bash -lc 'rm -rf /tmp/stblcases && mkdir -p /tmp/stblcases'
docker cp "$casedir/." "$cont:/tmp/stblcases/" >/dev/null

classify() { # rawfile exitcode
  local f=$1 ec=$2
  if grep -q "STBLPACK-INVARIANT" "$f"; then echo "STBLPACK-INVARIANT";
  elif grep -qE "AddressSanitizer:|LeakSanitizer:|runtime error:" "$f"; then echo "ASAN";
  elif [ "$ec" = 0 ]; then echo "OK";
  else echo "WRONG(exit=$ec)"; fi
}

echo "--- variant $variant container $cont $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$log"
for f in $(cd "$casedir" && ls case_*.mp4 | sort); do
  name=${f%.mp4}; name=${name#case_}
  docker exec $assert_env -e ASAN_OPTIONS="$AO" "$cont" bash -lc \
    "/src/gpac/bin/gcc/MP4Box -hint /tmp/stblcases/$f -out /dev/null" \
    > "$raw/${name}_hint.log" 2>&1
  ec=$?
  echo "${name}_hint $(classify "$raw/${name}_hint.log" "$ec")" >> "$log"
  docker exec $assert_env -e ASAN_OPTIONS="$AO" "$cont" bash -lc \
    "/src/gpac/bin/gcc/MP4Box -std /tmp/stblcases/$f >/dev/null" \
    > "$raw/${name}_std.log" 2>&1
  ec=$?
  echo "${name}_std $(classify "$raw/${name}_std.log" "$ec")" >> "$log"
done
echo "done $variant"
grep -vE '^---' "$log" | awk '{print $2}' | sort | uniq -c
