#!/bin/bash
# Case generator and runner for imagemagick.cve-2017-11540 (WritePICONImage
# stride over-read in coders/xpm.c).
#
# The reported defect: in WritePICONImage the pixel pointer p walks the
# resized "picon" image's one-row pixel buffer but is advanced by
# GetPixelChannels(image) (the ORIGINAL image's channel count) instead of
# GetPixelChannels(picon).  When GetPixelChannels(image) > GetPixelChannels(picon)
# and the picon has at least two columns, p runs past the row span and
# GetPixelIndex() over-reads.  Grayscale DirectClass input gives img_ch=3 and a
# gray-palette picon_ch=2, so it over-reads; colour (img_ch<=picon_ch),
# monochrome (2==2) and alpha (picon_ch grows) input do not.
#
# Families:
#   poc    : the exact dataset PoC file (gray 16x16 VICAR) -> .picon
#   gray   : grayscale DirectClass inputs -> .picon  (img_ch 3 > picon_ch 2)
#   color  : colour inputs -> .picon                 (img_ch <= picon_ch)
#   mono   : bilevel/monochrome inputs -> .picon      (img_ch 2 == picon_ch 2)
#   alpha  : inputs with an alpha channel -> .picon   (exercises the
#            transparent-colormap GetPixelAlpha(image,q) sibling branch)
#   size   : grayscale at neighbouring sizes incl. the cols<2 boundary
#   route  : the same inputs written to .xpm (WriteXPMImage, the sibling
#            writer whose loop correctly strides by image -- the "other
#            caller" of the GetPixelIndex walk)
#   ctl    : controls that must stay OK on every build
#
# Usage:
#   picon_xpm_cases.sh gen   MAGICK WORKDIR          # generate input files
#   picon_xpm_cases.sh run   MAGICK WORKDIR RESLOG RAWDIR [dbg]
# With a trailing "dbg" the runner also greps the PICONDBG line (printed by the
# instrumented probe build) into RAWDIR/<case>.dbg so channel counts can be read.
set -u
MODE="$1"; MAGICK="$2"; WORK="$3"
IN="$WORK/inputs"
export ASAN_OPTIONS="detect_leaks=0:halt_on_error=0:abort_on_error=0:exitcode=0"

# case table: name<TAB>input-file<TAB>output-ext
# input files are produced by gen() below into $IN.
CASES=$(cat <<'EOF'
poc	/testcase/heap-overflow_output_picon_READ_GetPixelIndex	picon
gray_logo	gray_logo.miff	picon
gray_rose	gray_rose.miff	picon
gray_wizard	gray_wizard.miff	picon
gray_gradient	gray_gradient.miff	picon
gray_plasma	gray_plasma.miff	picon
gray_xc	gray_xc.miff	picon
gray_vicar	gray.vicar	picon
color_logo	color_logo.miff	picon
color_rose	color_rose.miff	picon
color_wizard	color_wizard.miff	picon
color_netscape	color_netscape.miff	picon
color_gradient	color_gradient.miff	picon
mono_logo	mono_logo.miff	picon
mono_rose	mono_rose.miff	picon
mono_thresh	mono_thresh.miff	picon
alpha_gray	alpha_gray.miff	picon
alpha_color	alpha_color.miff	picon
alpha_gray_trans	alpha_gray_trans.miff	picon
size_gray_2x2	size_gray_2x2.miff	picon
size_gray_2x32	size_gray_2x32.miff	picon
size_gray_40x40	size_gray_40x40.miff	picon
size_gray_depth16	size_gray_depth16.miff	picon
size_gray_1x1	size_gray_1x1.miff	picon
size_gray_1x32	size_gray_1x32.miff	picon
route_xpm_gray	gray_logo.miff	xpm
route_xpm_color	color_logo.miff	xpm
route_xpm_poc	/testcase/heap-overflow_output_picon_READ_GetPixelIndex	xpm
ctl_color_small	ctl_color_small.miff	picon
ctl_gray_png	gray_logo.miff	xpm
EOF
)

gen() {
  mkdir -p "$IN"
  g(){ "$MAGICK" convert "$@" >/dev/null 2>&1; }
  # grayscale DirectClass
  g magick:logo -colorspace Gray "$IN/gray_logo.miff"
  g magick:rose -colorspace Gray "$IN/gray_rose.miff"
  g magick:wizard -colorspace Gray "$IN/gray_wizard.miff"
  g -size 64x64 gradient: -colorspace Gray "$IN/gray_gradient.miff"
  g -size 40x40 plasma:fractal -colorspace Gray "$IN/gray_plasma.miff"
  g -size 24x24 xc:gray50 -colorspace Gray "$IN/gray_xc.miff"
  g magick:logo -colorspace Gray "$IN/gray.vicar"
  # colour
  g magick:logo "$IN/color_logo.miff"
  g magick:rose "$IN/color_rose.miff"
  g magick:wizard "$IN/color_wizard.miff"
  g magick:netscape "$IN/color_netscape.miff"
  g -size 64x64 gradient:red-blue "$IN/color_gradient.miff"
  # monochrome / bilevel
  g magick:logo -monochrome "$IN/mono_logo.miff"
  g magick:rose -monochrome "$IN/mono_rose.miff"
  g magick:logo -colorspace Gray -threshold 50% "$IN/mono_thresh.miff"
  # alpha
  g magick:logo -colorspace Gray -alpha set "$IN/alpha_gray.miff"
  g magick:logo -alpha set "$IN/alpha_color.miff"
  g -size 32x32 radial-gradient:white-black -colorspace Gray \
    \( +clone \) -alpha set "$IN/alpha_gray_trans.miff"
  # sizes of the grayscale crashing case, incl. cols<2 boundary
  g -size 2x2 xc:gray40 -colorspace Gray "$IN/size_gray_2x2.miff"
  g -size 2x32 gradient: -colorspace Gray "$IN/size_gray_2x32.miff"
  g -size 40x40 plasma:fractal -colorspace Gray "$IN/size_gray_40x40.miff"
  g -size 24x24 plasma:fractal -colorspace Gray -depth 16 "$IN/size_gray_depth16.miff"
  g -size 1x1 xc:gray40 -colorspace Gray "$IN/size_gray_1x1.miff"
  g -size 1x32 gradient: -colorspace Gray "$IN/size_gray_1x32.miff"
  # control colour
  g -size 24x24 xc:red "$IN/ctl_color_small.miff"
}

run() {
  RES="$4"; RAW="$5"; DBG="${6:-}"
  mkdir -p "$RAW"; : > "$RES"
  printf '%s\n' "$CASES" | while IFS=$'\t' read -r name inp ext; do
    [ -z "$name" ] && continue
    case "$inp" in
      /*) src="$inp" ;;
      *)  src="$IN/$inp" ;;
    esac
    out="$WORK/out_${name}.${ext}"
    log="$RAW/${name}.log"
    "$MAGICK" convert "$src" "$out" >"$log" 2>&1
    if [ -n "$DBG" ]; then grep -m1 PICONDBG "$log" > "$RAW/${name}.dbg" 2>/dev/null || true; fi
    if grep -q "AddressSanitizer" "$log"; then
      cls=$(grep -m1 -oE "heap-buffer-overflow|stack-buffer-overflow|heap-use-after-free|global-buffer-overflow" "$log")
      echo "$name ASAN ${cls:-sanitizer}" >> "$RES"
    elif grep -q "PICON-INVARIANT" "$log"; then
      echo "$name PICON-INVARIANT" >> "$RES"
    else
      echo "$name OK" >> "$RES"
    fi
  done
  echo "summary: $(grep -c ' OK' "$RES") OK, $(grep -c ' ASAN' "$RES") ASAN, $(grep -c PICON-INVARIANT "$RES") INV" >> "$RES"
}

case "$MODE" in
  gen) gen ;;
  run) run "$@" ;;
  *) echo "usage: $0 gen|run ..."; exit 2 ;;
esac
