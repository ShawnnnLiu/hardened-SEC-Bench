#!/bin/bash
# Case runner for imagemagick.cve-2017-14400 (NULL nexus_info after MPC read).
# Usage: nexusnull_cases.sh MAGICK RAWDIR
# MAGICK is the magick binary; RAWDIR receives one <case>.log per case.
# Each case reads a persistent-cache (MPC) file and writes an output coder.
# A case is ASAN when the run reports a sanitizer fault (GetVirtualPixels NULL
# deref or any AddressSanitizer line), else OK.  The faulty state is a NULL
# cache_info->nexus_info reached when an MPC image is read and a direct
# GetVirtualPixels coder writes it without an intervening authentic-pixel
# access.  Prints "<case> OK" or "<case> ASAN:<summary>" to stdout.
set -u
M="$1"; RAW="$2"
mkdir -p "$RAW"
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=0
cd "$(mktemp -d)"

# Inputs.
$M -size 1x1 xc:red       base.mpc   >/dev/null 2>&1   # smallest
$M -size 2x2 xc:blue      big.mpc    >/dev/null 2>&1   # neighbouring size
$M -size 256x1 xc:green   wide.mpc   >/dev/null 2>&1
$M /testcase/im_poc_1505120100 poc.mpc >/dev/null 2>&1 # the crafted file (1x256)
$M -size 1x1 xc:red xc:blue multi.mpc >/dev/null 2>&1  # two frames
$M -size 1x1 xc:red       base.png   >/dev/null 2>&1   # non-persistent control

run() { # name cmd...
  local name="$1"; shift
  local out
  out="$("$@" 2>&1)"
  echo "$out" > "$RAW/$name.log"
  if echo "$out" | grep -q "NEXUS-INVARIANT"; then
    echo "$name NEXUS-INVARIANT"
  elif echo "$out" | grep -q "GetVirtualPixels"; then
    echo "$name ASAN:GetVirtualPixels"
  elif echo "$out" | grep -qiE "AddressSanitizer|SEGV|heap-buffer-overflow|heap-use-after-free|UNKNOWN SIGNAL"; then
    echo "$name ASAN:$(echo "$out" | grep -m1 -iE 'SUMMARY|ERROR:' | tr -d '\n' | cut -c1-80)"
  else
    echo "$name OK"
  fi
}

# route: output coder after reading a plain MPC (the reported family).
for c in aai ppm bmp txt pgm; do run "route_$c" $M convert base.mpc "out.$c"; done
# cacheview: coders that read via a cache view, not cache_info->nexus_info.
for c in png jpg gif uil mpc; do run "cv_$c" $M convert base.mpc "out.$c"; done

# size: the reported route over neighbouring sizes / frame counts, to AAI.
run size_1x1   $M convert base.mpc  s1.aai
run size_2x2   $M convert big.mpc   s2.aai
run size_256x1 $M convert wide.mpc  s3.aai
run size_poc   $M convert poc.mpc   s4.aai
run size_multi $M convert multi.mpc s5.aai

# modify: an intervening authentic-pixel access replaces the cache before write.
run mod_negate $M convert base.mpc -negate m1.aai
run mod_resize $M convert base.mpc -resize 200% m2.aai
run mod_crop   $M convert base.mpc -crop 1x1+0+0 m3.aai

# share: raise reference_count / exercise the GetImagePixelCache clone path.
run share_clone  $M convert base.mpc -clone 0 -append sc.aai
run share_append $M convert base.mpc base.mpc -append sa.aai
run share_coalesce $M convert multi.mpc -coalesce sco.aai

# control: a direct (non-persistent) read must never reach the faulty state.
run ctl_xc_aai  $M convert xc:red c1.aai
run ctl_png_aai $M convert base.png c2.aai
run ctl_identify $M identify base.mpc
