#!/bin/bash
# dcmleak_run_cases.sh CONTAINER CASE_DIR OUTLOG
#
# Copy every *.dcm case in CASE_DIR into CONTAINER and run the built
# ImageMagick `identify` on it under LeakSanitizer.  OUTLOG gets one
# tab-separated line per case in the form check_predictions.py reads:
#   <name><TAB><CLASS>
# CLASS is DCMLEAK-INVARIANT if the assertion marker is present (only an
# instrumented build prints it), else ASAN if "LeakSanitizer: detected memory
# leaks" is present, else OK.  A sibling file OUTLOG.detail records, per case,
# the raw leak/inv flags and the dcm.c/ReadDCMImage/<n> error site.
#
# imagemagick.cve-2017-12644 (topic prefix dcmleak_).
set -u
CONTAINER="$1"; CASE_DIR="$2"; OUTLOG="$3"
: > "$OUTLOG"; : > "$OUTLOG.detail"
docker exec "$CONTAINER" mkdir -p /tmp/dcmcases >/dev/null 2>&1
for f in "$CASE_DIR"/*.dcm; do
  name=$(basename "$f" .dcm)
  docker cp "$f" "$CONTAINER":/tmp/dcmcases/"$name".dcm >/dev/null 2>&1
  out=$(docker exec "$CONTAINER" bash -c "cd /src/imagemagick && ASAN_OPTIONS=detect_leaks=1:exitcode=1 ./utilities/magick identify /tmp/dcmcases/$name.dcm 2>&1")
  if echo "$out" | grep -q "LeakSanitizer: detected memory leaks"; then leak=1; else leak=0; fi
  if echo "$out" | grep -q "DCMLEAK-INVARIANT"; then inv=1; else inv=0; fi
  line=$(echo "$out" | grep -o "ReadDCMImage/[0-9]*" | head -1 | sed 's#ReadDCMImage/##')
  [ -z "$line" ] && line=none
  if [ "$inv" = 1 ]; then cls="DCMLEAK-INVARIANT"; elif [ "$leak" = 1 ]; then cls="ASAN"; else cls="OK"; fi
  printf '%s\t%s\n' "$name" "$cls" | tee -a "$OUTLOG"
  echo "$name $cls leak=$leak inv=$inv line=$line" >> "$OUTLOG.detail"
done
