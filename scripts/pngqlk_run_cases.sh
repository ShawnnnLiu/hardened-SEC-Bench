#!/bin/bash
# Run the CVE-2017-11539 quantum-leak cases in one build container and classify.
# Usage: pngqlk_run_cases.sh CONTAINER LABEL CASESDIR OUTBASE
#   CONTAINER : a running container with a built /work/bin/magick
#   LABEL     : build label (before, after, root, assert_before, ...)
#   CASESDIR  : host dir produced by pngqlk_make_cases.py (holds *.png, cases.tsv)
#   OUTBASE   : host dir for outputs (<LABEL>.raw/<case>.log and <LABEL>.cases.log)
# Leaks are judged from the LeakSanitizer report, not the exit status; the
# default ASAN_OPTIONS of the image (leak detection on) is used unchanged.
set -u
C="$1"; LABEL="$2"; CASESDIR="$3"; OUTBASE="$4"
HERE="$(cd "$(dirname "$0")" && pwd)"
RAW="$OUTBASE/$LABEL.raw"
mkdir -p "$RAW"
docker exec "$C" rm -rf /tmp/pngqlk_cases >/dev/null 2>&1
docker cp "$CASESDIR" "$C":/tmp/pngqlk_cases >/dev/null 2>&1
OUT="$OUTBASE/$LABEL.cases.log"
DET="$OUTBASE/$LABEL.detail.log"
: > "$OUT"; : > "$DET"
for png in "$CASESDIR"/*.png; do
  case=$(basename "$png" .png)
  docker exec "$C" sh -c "/work/bin/magick convert /tmp/pngqlk_cases/$case.png /tmp/pngqlk_out.art" \
      > "$RAW/$case.log" 2>&1
  cls=$(python3 -I "$HERE/pngqlk_classify.py" "$RAW/$case.log")
  det=$(python3 -I "$HERE/pngqlk_classify.py" --mode detail "$RAW/$case.log")
  printf "%s %s\n" "$case" "$cls" >> "$OUT"
  printf "%-14s %s\n" "$case" "$det" >> "$DET"
done
echo "-- primary --"; cat "$OUT"
echo "-- detail --"; cat "$DET"
