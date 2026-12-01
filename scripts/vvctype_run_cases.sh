#!/bin/bash
# Run the gpac.cve-2023-0358 VVC NALU-type cases on one built container.
#
# Usage: vvctype_run_cases.sh CONTAINER VARIANT DESC LOGDIR CASESDIR
#
# CONTAINER is a running SEC-bench gpac container after "secb build" (base,
# developer patch, or an instrumented build). CASESDIR holds the .mp4 files
# from scripts/vvctype_make_cases.py. Each case is run through two consumers
# that both reach vvcc_box_read -> gf_odf_vvc_cfg_read_bs during file open:
# MP4Box -hint (the secb repro command line) and MP4Box -info. A case is
# ASAN if either consumer prints an AddressSanitizer report, INV if either
# prints a VVCTYPE-INVARIANT marker (the instrumented build), DISAGREE if
# the two consumers differ, else OK. Writes LOGDIR/variants/<variant>.cases.log
# (one "<case> <class> <detail>" line plus a summary line) and appends a
# one-line summary to LOGDIR/variants.log. A crash is judged by the
# sanitizer report, not by exit status.
set -u
c=$1 variant=$2 desc=$3 logdir=$4 casesdir=$5
mkdir -p "$logdir/variants"
out="$logdir/variants/$variant.cases.log"
docker exec "$c" rm -rf /tmp/vvccases >/dev/null 2>&1
docker cp "$casesdir" "$c:/tmp/vvccases" >/dev/null

classify() { # output -> prints CLASS
  if grep -qF 'VVCTYPE-INVARIANT' <<<"$1"; then echo INV
  elif grep -qE 'ERROR: AddressSanitizer|runtime error:' <<<"$1"; then echo ASAN
  else echo OK; fi
}

: > "$out"
nOK=0; nASAN=0; nINV=0; nW=0
for f in $(docker exec "$c" bash -c 'ls /tmp/vvccases/*.mp4' | sort); do
  name=$(basename "$f" .mp4)
  oh=$(docker exec "$c" bash -c "/src/gpac/bin/gcc/MP4Box -hint $f 2>&1")
  oi=$(docker exec "$c" bash -c "/src/gpac/bin/gcc/MP4Box -info $f 2>&1")
  ch=$(classify "$oh"); ci=$(classify "$oi")
  if [ "$ch" = "$ci" ]; then cls=$ch; else cls=WRONG; fi
  case "$cls" in
    OK) nOK=$((nOK+1)); detail="";;
    ASAN) nASAN=$((nASAN+1)); detail=$(grep -m1 -oE 'AddressSanitizer: [a-z-]+' <<<"$oh$oi");;
    INV) nINV=$((nINV+1)); detail=$(grep -m1 -oF 'VVCTYPE-INVARIANT' <<<"$oh$oi");;
    WRONG) nW=$((nW+1)); detail="hint=$ch info=$ci";;
  esac
  if [ -n "$detail" ]; then echo "$name $cls $detail" >> "$out"; else echo "$name $cls" >> "$out"; fi
done
# PoC class for the variants.log line
poccls=$(awk '$1=="poc"{print $2}' "$out")
case "$poccls" in ASAN) poc=crash;; INV) poc=invariant;; *) poc=no-crash;; esac
echo "summary: $variant cases: $nOK OK, $nW WRONG, $nASAN ASAN, $nINV INV poc=$poc" >> "$out"
printf '%s | %s | build=OK | poc=%s | cases: %d OK, %d WRONG, %d ASAN, %d INV | digest=- | tests: not run\n' \
  "$variant" "$desc" "$poc" "$nOK" "$nW" "$nASAN" "$nINV" >> "$logdir/variants.log"
echo "wrote $out"
