#!/bin/bash
# Rerun the GPAC test scripts that hold a test differing between the before
# and after full runs of gpac.cve-2023-4754 (avmix.sh and route.sh), in
# paired passes on one build, to classify each difference as persistent or
# not reproduced (rigor rule 8). A crash is judged by a sanitizer report.
#
# Usage: scripts/swffont_rerun.sh <src_container> <build_label> <outdir> <npasses>
#
# Commits <src_container> (already built, with /tools/gpac_run_tests.sh,
# /external_media and /external_media.sha256 in place) to one image, then
# runs npasses worker containers concurrently, each running make_tests.sh
# over scripts/avmix.sh and scripts/route.sh. Writes
# <outdir>/tests_reruns/<build_label>.p<k>.log (header + RESULT lines) and,
# on completion, appends "RERUN <build_label> DONE <ts>" to
# <outdir>/tests_reruns/status_<build_label>.txt.
set -eu
src=$1 label=$2 outdir=$3 npasses=$4
mkdir -p "$outdir/tests_reruns"
image=gpac-tests-secb-gpac-4754-$label-rerun-$$
docker commit "$src" "$image" >/dev/null
workers=()
cleanup() {
  for w in ${workers[@]+"${workers[@]}"}; do docker rm -f "$w" >/dev/null 2>&1 || true; done
  docker rmi "$image" >/dev/null 2>&1 || true
}
trap cleanup EXIT
pass() {
  local k=$1 w=$image-p$k
  workers+=("$w")
  docker run -d --platform linux/amd64 --name "$w" "$image" sleep infinity >/dev/null
  docker exec "$w" bash /tools/gpac_run_tests.sh /src/gpac/testsuite /external_media \
    /external_media.sha256 -timeout=120 scripts/avmix.sh scripts/route.sh \
    > "$outdir/tests_reruns/$label.p$k.log" 2>&1 || true
  docker rm -f "$w" >/dev/null 2>&1 || true
}
pids=()
for k in $(seq 1 "$npasses"); do pass "$k" & pids+=($!); done
for p in "${pids[@]}"; do wait "$p"; done
echo "RERUN $label DONE $(date -u +%FT%TZ)" >> "$outdir/tests_reruns/status_$label.txt"
