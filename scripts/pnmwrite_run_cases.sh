#!/bin/bash
# pnmwrite_run_cases.sh CONTAINER VARIANT OUTLOG HOSTINPUT
#
# Run the WritePNMImage case matrix for imagemagick.cve-2019-13305 inside
# CONTAINER (built with the secb build flags, ASan) and write one
# "<case> OK|ASAN" line per case to OUTLOG, plus the overflowed buffer
# name where a report appears.  A crash is judged by an AddressSanitizer
# stack-buffer-overflow report in the command output, not by exit status.
# HOSTINPUT is the host path of the crafted P5 input (pgm_overflow.pgm),
# copied into the container at /tmp/pnm_in/pgm_overflow.pgm.
#
# Cases (two patched strncpy branches of WritePNMImage plus controls):
#   p3_*  case '3' PPM ASCII loop (coders/pnm.c:1902, the PoC branch)
#   p2_*  case '2' PGM ASCII loop (coders/pnm.c:1827, the sibling branch)
#   p1_logo  case '1' PBM ASCII (no strncpy; control)
#   raw*_logo binary P5/P6 (no strncpy; control)
# Topic prefix pnmwrite_ is unique to imagemagick.cve-2019-13305.
set -u
C="$1"; V="$2"; OUT="$3"; HOSTIN="$4"
: > "$OUT"
docker exec "$C" bash -lc 'mkdir -p /tmp/pnm_in /tmp/pnm_out' >/dev/null 2>&1
docker cp "$HOSTIN" "$C":/tmp/pnm_in/pgm_overflow.pgm >/dev/null 2>&1

run() {
  # run NAME -- magick args...
  local name="$1"; shift; shift   # drop the "--"
  local rep
  rep=$(docker exec -w /src/imagemagick/utilities "$C" bash -lc '
    export ASAN_OPTIONS=abort_on_error=0:exitcode=0:detect_leaks=0
    ./magick "$@" 2>&1
  ' _ "$@")
  if echo "$rep" | grep -q "PNMWRITE-INVARIANT"; then
    local mk
    mk=$(echo "$rep" | grep -oE "PNMWRITE-INVARIANT line=[0-9]+" | head -1)
    echo "$name ${mk:-PNMWRITE-INVARIANT}" >> "$OUT"
  elif echo "$rep" | grep -q "stack-buffer-overflow"; then
    local buf
    buf=$(echo "$rep" | grep -oE "pixels[0-9]*' <== Memory" | head -1 | sed "s/' <== Memory//")
    echo "$name ASAN ${buf:-unknown}" >> "$OUT"
  else
    echo "$name OK" >> "$OUT"
  fi
}

# --- case '3' PPM ASCII (the PoC branch) ---
run p3_poc    -- -seed 0 -undercolor 'rgb(67,255,32)' -compress None magick:rose -solarize 1% magick:logo +repage -size 2338x1505+3581 -print '' /tmp/pnm_out/poc_tmp
run p3_logo   -- magick:logo -depth 16 -compress none ppm:/tmp/pnm_out/p3_logo.ppm
run p3_wizard -- magick:wizard -depth 16 -compress none ppm:/tmp/pnm_out/p3_wizard.ppm
run p3_rose   -- magick:rose -depth 16 -compress none ppm:/tmp/pnm_out/p3_rose.ppm
run p3_tiny   -- -size 4x4 xc:red -depth 16 -compress none ppm:/tmp/pnm_out/p3_tiny.ppm

# --- case '2' PGM ASCII (the sibling branch) ---
run p2_crafted -- /tmp/pnm_in/pgm_overflow.pgm -depth 16 -compress none pgm:/tmp/pnm_out/p2_crafted.pgm
run p2_logo    -- magick:logo -colorspace Gray -depth 16 -compress none pgm:/tmp/pnm_out/p2_logo.pgm
run p2_rose    -- magick:rose -colorspace Gray -depth 16 -compress none pgm:/tmp/pnm_out/p2_rose.pgm
run p2_tiny    -- -size 4x4 xc:gray50 -depth 16 -compress none pgm:/tmp/pnm_out/p2_tiny.pgm

# --- case '1' PBM ASCII (sibling branch, *q++ not strncpy) ---
run p1_1024     -- -size 1024x1 xc:white -compress None pbm:/tmp/pnm_out/p1_1024.pbm
run p1_1023     -- -size 1023x1 xc:white -compress None pbm:/tmp/pnm_out/p1_1023.pbm
run p1_logo1200 -- magick:logo -resize 1200x -compress None pbm:/tmp/pnm_out/p1_logo1200.pbm
run p1_logo     -- magick:logo -compress none pbm:/tmp/pnm_out/p1_logo.pbm

# --- controls: binary branches of the same switch (no strncpy, no ASCII buffer) ---
run raw6_logo -- magick:logo ppm:/tmp/pnm_out/raw6_logo.ppm
run raw5_logo -- magick:logo -colorspace Gray pgm:/tmp/pnm_out/raw5_logo.pgm
