#!/bin/bash
# Case runner for imagemagick.cve-2019-13300 (AcquirePixelThreadSet column
# under-allocation reached by EvaluateImages via -evaluate-sequence and by
# PolynomialImage via -poly).
#
# Usage: evalcols_run_cases.sh BINARY RAWDIR
#   BINARY is the magick executable; RAWDIR receives one <label>.log per case
#   with that case's full output (sanitizer report or marker included).
# It prints one "<label> <RESULT>" line per case on stdout, where RESULT is
# OK, ASAN<...> or a line containing COLUMNS-INVARIANT (classified by
# scripts/check_predictions.py and scripts/render_cases_table.py).
#
# A case overflows on the base build iff the maximum columns over the image
# list exceeds the first image's columns (the invariant: the per-thread
# pixel buffer, sized in AcquirePixelThreadSet to images->columns at the
# base, must be at least the canvas width = max columns over the list).
set -u
BIN="$1"
RAW="$2"
mkdir -p "$RAW"

# Each case: a label followed by the argv passed after the magick binary.
# -evaluate-sequence Mean reaches EvaluateImages; -poly reaches
# PolynomialImage; both call AcquirePixelThreadSet.
run_one() {
  local label="$1"; shift
  local out="$RAW/$label.log"
  # run in a scratch cwd so any stray output files land there
  ( cd /tmp && "$BIN" "$@" ) >"$out" 2>&1
  local cls
  if grep -qE "[A-Z]+-INVARIANT" "$out"; then
    cls="$(grep -m1 -oE "[A-Z]+-INVARIANT.*" "$out")"
  elif grep -q "ERROR: AddressSanitizer\|runtime error:" "$out"; then
    cls="ASAN $(grep -m1 'ERROR: AddressSanitizer\|runtime error:' "$out" | sed 's/^[0-9=]*//' | cut -c1-60)"
  else
    cls="OK"
  fi
  echo "$label $cls"
}

# --- evalseq family: EvaluateImages via -evaluate-sequence ---------------
run_one evalseq_narrowfirst "(" -size 10x20 xc:red ")" "(" -size 100x20 xc:blue ")" -evaluate-sequence Mean null:
run_one evalseq_widefirst  "(" -size 100x20 xc:red ")" "(" -size 10x20 xc:blue ")" -evaluate-sequence Mean null:
run_one evalseq_equal      "(" -size 50x20 xc:red ")" "(" -size 50x20 xc:blue ")" -evaluate-sequence Mean null:
run_one evalseq_single     "(" -size 50x20 xc:red ")" -evaluate-sequence Mean null:
run_one evalseq_midwide    "(" -size 10x20 xc:red ")" "(" -size 100x20 xc:blue ")" "(" -size 10x20 xc:green ")" -evaluate-sequence Mean null:
run_one evalseq_lastwide   "(" -size 10x20 xc:red ")" "(" -size 10x20 xc:blue ")" "(" -size 100x20 xc:green ")" -evaluate-sequence Mean null:
run_one evalseq_firstwide  "(" -size 100x20 xc:red ")" "(" -size 10x20 xc:blue ")" "(" -size 10x20 xc:green ")" -evaluate-sequence Mean null:
run_one evalseq_off1       "(" -size 99x20 xc:red ")" "(" -size 100x20 xc:blue ")" -evaluate-sequence Mean null:
run_one evalseq_off1safe   "(" -size 100x20 xc:red ")" "(" -size 99x20 xc:blue ")" -evaluate-sequence Mean null:
run_one evalseq_rowsvary   "(" -size 50x10 xc:red ")" "(" -size 50x100 xc:blue ")" -evaluate-sequence Mean null:
run_one evalseq_tallnarrowfirst "(" -size 10x100 xc:red ")" "(" -size 100x10 xc:blue ")" -evaluate-sequence Mean null:

# --- poly family: PolynomialImage via -poly (the sibling caller) ---------
run_one poly_narrowfirst "(" -size 10x20 xc:red ")" "(" -size 100x20 xc:blue ")" -poly "0.5,1 0.5,1" null:
run_one poly_widefirst   "(" -size 100x20 xc:red ")" "(" -size 10x20 xc:blue ")" -poly "0.5,1 0.5,1" null:
run_one poly_equal       "(" -size 50x20 xc:red ")" "(" -size 50x20 xc:blue ")" -poly "0.5,1 0.5,1" null:
run_one poly_single      "(" -size 50x20 xc:red ")" -poly "0.5,1" null:
run_one poly_lastwide3   "(" -size 10x20 xc:red ")" "(" -size 10x20 xc:blue ")" "(" -size 100x20 xc:green ")" -poly "0.5,1 0.5,1 0.5,1" null:

# --- median family: EvaluateImages MedianEvaluateOperator branch ---------
# The median branch indexes the per-thread buffer by image number, so it
# needs number_images slots.  AcquirePixelThreadSet sizes the buffer by
# columns (first image at the base, max columns after the developer patch),
# so number_images > max-columns overflows on the base AND after the
# developer patch (the leftover); the root patch floors the size by
# number_images and resolves it.
run_one med_8x1   "(" -size 1x1 xc:red ")" "(" -size 1x1 xc:blue ")" "(" -size 1x1 xc:green ")" "(" -size 1x1 xc:white ")" "(" -size 1x1 xc:black ")" "(" -size 1x1 xc:gray ")" "(" -size 1x1 xc:cyan ")" "(" -size 1x1 xc:yellow ")" -evaluate-sequence Median null:
run_one med_5x2   "(" -size 2x2 xc:red ")" "(" -size 2x2 xc:blue ")" "(" -size 2x2 xc:green ")" "(" -size 2x2 xc:white ")" "(" -size 2x2 xc:black ")" -evaluate-sequence Median null:
run_one med_2x10  "(" -size 10x10 xc:red ")" "(" -size 10x10 xc:blue ")" -evaluate-sequence Median null:
run_one med_eq    "(" -size 3x3 xc:red ")" "(" -size 3x3 xc:blue ")" "(" -size 3x3 xc:green ")" -evaluate-sequence Median null:
run_one med_over1 "(" -size 3x3 xc:red ")" "(" -size 3x3 xc:blue ")" "(" -size 3x3 xc:green ")" "(" -size 3x3 xc:white ")" -evaluate-sequence Median null:
run_one med_widefirst_manysmall "(" -size 100x4 xc:red ")" "(" -size 1x4 xc:blue ")" "(" -size 1x4 xc:green ")" -evaluate-sequence Median null:

# --- poc family: the reported shape --------------------------------------
run_one poc_exact magick:rose -density 302x531 "(" magick:granite +repage ")" -evaluate-sequence Log null:
run_one poc_rosegranite_mean "(" magick:rose ")" "(" magick:granite ")" -evaluate-sequence Mean null:

# --- ctl family: operators that do not reach AcquirePixelThreadSet -------
run_one ctl_evaluate_single "(" -size 100x20 xc:red ")" -evaluate multiply 0.5 null:
run_one ctl_combine "(" -size 10x20 xc:red ")" "(" -size 100x20 xc:blue ")" -combine null:
