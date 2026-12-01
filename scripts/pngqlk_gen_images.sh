#!/bin/bash
# Generate valid base PNG images of each colour type / storage class with the
# project's own magick binary, for the quantum-leak (CVE-2017-11539) case set.
# Runs inside a built imagemagick container; writes to $OUT (default /tmp/pngqlk_img).
# The images are later corrupted on the host by scripts/pngqlk_make_cases.py so
# that png_read_row raises a png_error after ReadOnePNGImage has acquired
# quantum_info (every colour type) and, on the PseudoClass branch, quantum_scanline.
set -u
M=/work/bin/magick
OUT="${OUT:-/tmp/pngqlk_img}"
mkdir -p "$OUT"
export ASAN_OPTIONS=detect_leaks=0
# DirectClass colour types
$M -size 48x48 radial-gradient:white-black -alpha on   png32:"$OUT/rgba.png"
$M -size 48x48 radial-gradient:white-black -alpha off  -type TrueColor png24:"$OUT/rgb.png"
$M -size 48x48 radial-gradient:white-black -alpha on   -type GrayscaleAlpha -depth 8 "$OUT/grayalpha.png"
$M -size 48x48 radial-gradient:white-black -alpha off  -type Grayscale -depth 16 "$OUT/gray16.png"
# PseudoClass colour types (grayscale depth<16, or palette)
$M -size 48x48 radial-gradient:white-black -alpha off  -type Grayscale -depth 8 "$OUT/gray8.png"
$M -size 48x48 radial-gradient:white-black -alpha off  -type Grayscale -depth 4 "$OUT/gray4.png"
$M -size 48x48 plasma:fractal -colors 16 -type Palette PNG8:"$OUT/palette.png"
$M identify "$OUT"/*.png
