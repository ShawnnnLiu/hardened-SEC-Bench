#!/bin/bash
# Per-hunk ablation for gpac.cve-2023-4682: build the developer patch split into
# its video hunk (AVI_read_frame) and its audio hunk (AVI_read_audio) and run the
# probe cases on each, to show each hunk is load-bearing for its own path.
# video.diff -> variant video_only ; audio.diff -> variant audio_only.
set -u
ROOT=/local0/rcs/xl3704/hardened-SEC-Bench
LOG=$ROOT/logs/gpac.cve-2023-4682
SD=/local0/rcs/xl3704/secb_examiner_work/scratch/gpac.cve-2023-4682
IMG=hwiwonlee/secb.eval.x86_64.gpac.cve-2023-4682:latest
cd "$ROOT"

do_role() {
  local variant=$1 diff=$2 C=secb-gpac-4682-ablate-$1
  docker rm -f "$C" >/dev/null 2>&1
  docker run -d --name "$C" "$IMG" sleep infinity >/dev/null
  docker cp "$diff" "$C":/tmp/h.diff
  docker exec "$C" bash -lc 'cd /src/gpac && git apply /tmp/h.diff && echo APPLY_OK'
  docker exec "$C" bash -lc 'cd /src/gpac && secb build' > "$LOG/build_${variant}.log" 2>&1
  echo "build_${variant} rc=$? tail:"; tail -2 "$LOG/build_${variant}.log"
  docker exec "$C" bash -lc 'mkdir -p /tmp/avipos/gen'
  docker cp "$SD/cases/gen/." "$C":/tmp/avipos/gen/
  bash scripts/avipos_cases_run.sh "$C" "$variant" /tmp/avipos/gen "$LOG"
  docker rm -f "$C" >/dev/null 2>&1
}

do_role video_only "$SD/video.diff"
do_role audio_only "$SD/audio.diff"
echo "ABLATE DONE $(date -u +%FT%TZ)"
