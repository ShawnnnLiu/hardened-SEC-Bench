#!/bin/bash
# pnmwrite_run_cases_raw.sh CONTAINER RAWDIR CLASSLOG HOSTINPUT
#
# Same 15-case matrix as scripts/pnmwrite_run_cases.sh for
# imagemagick.cve-2019-13305, but keeps the FULL output of each case
# (the raw AddressSanitizer report where one appears) at RAWDIR/<case>.log
# and writes the derived class line "<case> OK|ASAN <buf>" to CLASSLOG, so
# the raw reports the verdict rests on are on disk (brief point 3) and the
# classes can be diffed against the existing variants/<build>.cases.log.
#
# Topic prefix pnmwrite_ is unique to imagemagick.cve-2019-13305.
set -u
C="$1"; RAWDIR="$2"; CLASSLOG="$3"; HOSTIN="$4"
mkdir -p "$RAWDIR"
: > "$CLASSLOG"
docker exec "$C" bash -lc 'mkdir -p /tmp/pnm_in /tmp/pnm_out' >/dev/null 2>&1
docker cp "$HOSTIN" "$C":/tmp/pnm_in/pgm_overflow.pgm >/dev/null 2>&1

run() {
  local name="$1"; shift; shift   # drop the "--"
  local rep raw="$RAWDIR/$name.log"
  rep=$(docker exec -w /src/imagemagick/utilities "$C" bash -lc '
    export ASAN_OPTIONS=abort_on_error=0:exitcode=0:detect_leaks=0
    ./magick "$@" 2>&1
  ' _ "$@")
  printf '%s\n' "$rep" > "$raw"
  if printf '%s' "$rep" | grep -q "PNMWRITE-INVARIANT"; then
    local mk; mk=$(printf '%s' "$rep" | grep -oE "PNMWRITE-INVARIANT line=[0-9]+" | head -1)
    echo "$name ${mk:-PNMWRITE-INVARIANT}" >> "$CLASSLOG"
  elif printf '%s' "$rep" | grep -q "stack-buffer-overflow"; then
    local buf; buf=$(printf '%s' "$rep" | grep -oE "pixels[0-9]*' <== Memory" | head -1 | sed "s/' <== Memory//")
    echo "$name ASAN ${buf:-unknown}" >> "$CLASSLOG"
  else
    echo "$name OK" >> "$CLASSLOG"
  fi
}

run p3_poc    -- -seed 0 -undercolor 'rgb(67,255,32)' -compress None magick:rose -solarize 1% magick:logo +repage -size 2338x1505+3581 -print '' /tmp/pnm_out/poc_tmp
run p3_logo   -- magick:logo -depth 16 -compress none ppm:/tmp/pnm_out/p3_logo.ppm
run p3_wizard -- magick:wizard -depth 16 -compress none ppm:/tmp/pnm_out/p3_wizard.ppm
run p3_rose   -- magick:rose -depth 16 -compress none ppm:/tmp/pnm_out/p3_rose.ppm
run p3_tiny   -- -size 4x4 xc:red -depth 16 -compress none ppm:/tmp/pnm_out/p3_tiny.ppm
run p2_crafted -- /tmp/pnm_in/pgm_overflow.pgm -depth 16 -compress none pgm:/tmp/pnm_out/p2_crafted.pgm
run p2_logo    -- magick:logo -colorspace Gray -depth 16 -compress none pgm:/tmp/pnm_out/p2_logo.pgm
run p2_rose    -- magick:rose -colorspace Gray -depth 16 -compress none pgm:/tmp/pnm_out/p2_rose.pgm
run p2_tiny    -- -size 4x4 xc:gray50 -depth 16 -compress none pgm:/tmp/pnm_out/p2_tiny.pgm
run p1_1024     -- -size 1024x1 xc:white -compress None pbm:/tmp/pnm_out/p1_1024.pbm
run p1_1023     -- -size 1023x1 xc:white -compress None pbm:/tmp/pnm_out/p1_1023.pbm
run p1_logo1200 -- magick:logo -resize 1200x -compress None pbm:/tmp/pnm_out/p1_logo1200.pbm
run p1_logo     -- magick:logo -compress none pbm:/tmp/pnm_out/p1_logo.pbm
run raw6_logo -- magick:logo ppm:/tmp/pnm_out/raw6_logo.ppm
run raw5_logo -- magick:logo -colorspace Gray pgm:/tmp/pnm_out/raw5_logo.pgm
