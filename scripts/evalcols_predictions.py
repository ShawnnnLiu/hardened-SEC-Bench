#!/usr/bin/env python3
"""Write per-case predictions for imagemagick.cve-2019-13300.

Usage: python3 evalcols_predictions.py OUT.tsv

Writes a predictions table that scripts/check_predictions.py diffs against
the case logs under logs/imagemagick.cve-2019-13300/variants/.

Invariant (ours)
----------------
AcquirePixelThreadSet returns a per-thread PixelChannels buffer.
EvaluateImages indexes it by column in the mean/other branches
(0..canvas-columns) and by image number in the Median branch
(0..number_images); PolynomialImage indexes it by column.  The output
canvas width (AcquireImageCanvas) is the maximum columns over the list.  So
the buffer must hold at least need = max(max_columns, number_images) slots.

- base: the buffer is sized to the first image's columns, so a case
  overflows iff first_columns < need.
- developer patch (a906fe92): the buffer is sized to max_columns, so a case
  overflows iff max_columns < need, i.e. number_images > max_columns (the
  Median leftover); every column-only case is fixed.
- root patch: the buffer is sized to max(max_columns, number_images), so no
  case overflows.
The BUFFER-INVARIANT marker (scripts/evalcols_insert_marker.py) fires when
the allocation is below need, so it fires on every base-overflow case on
assert_before, on the Median leftover cases on assert_after, and on none on
assert_root.

Model dev
---------
The developer's model from issue #1586 and the NVD text names only
EvaluateImages and only a column mishandling ("heap-based buffer overflow
... in EvaluateImages because of mishandling columns").  That model predicts
a case overflows on the base iff it is an EvaluateImages column-undersize
(first_columns < max_columns); it does not name the PolynomialImage caller
and does not model the Median branch's number_images indexing, and it
predicts all cases fixed after the patch.  Its base misses are the two
-poly column cases and the three Median cases with uniform columns; its
after misses are the three Median leftover cases.

Provenance (BRIEF point 4): the classes are derived from the invariant read
from MagickCore/statistic.c at the base (AcquireImageCanvas 429-441,
AcquirePixelThreadSet 153-188, the non-median write loop 652-654 and the
Median branch 508-592) and from the current upstream AcquirePixelTLS, and
were cross-checked against the case logs produced during analysis, so this
is a consistency check against the case runner, not a blind pre-registration.
"""
import sys

# per case: (max_columns, number_images, first_columns, caller)
#   caller "eval" reaches EvaluateImages (column or median), "poly"
#   reaches PolynomialImage (column only), "ctl" reaches neither.
#   median True means the case uses the Median operator (indexed by image
#   number); otherwise the write is indexed by column.
CASES = {
    # evalseq (EvaluateImages, column indexing)
    "evalseq_narrowfirst":     (100, 2, 10,  "eval", False),
    "evalseq_widefirst":       (100, 2, 100, "eval", False),
    "evalseq_equal":           (50,  2, 50,  "eval", False),
    "evalseq_single":          (50,  1, 50,  "eval", False),
    "evalseq_midwide":         (100, 3, 10,  "eval", False),
    "evalseq_lastwide":        (100, 3, 10,  "eval", False),
    "evalseq_firstwide":       (100, 3, 100, "eval", False),
    "evalseq_off1":            (100, 2, 99,  "eval", False),
    "evalseq_off1safe":        (100, 2, 100, "eval", False),
    "evalseq_rowsvary":        (50,  2, 50,  "eval", False),
    "evalseq_tallnarrowfirst": (100, 2, 10,  "eval", False),
    # poly (PolynomialImage, column indexing)
    "poly_narrowfirst":        (100, 2, 10,  "poly", False),
    "poly_widefirst":          (100, 2, 100, "poly", False),
    "poly_equal":              (50,  2, 50,  "poly", False),
    "poly_single":             (50,  1, 50,  "poly", False),
    "poly_lastwide3":          (100, 3, 10,  "poly", False),
    # median (EvaluateImages, image-number indexing)
    "med_8x1":                 (1,   8, 1,   "eval", True),
    "med_5x2":                 (2,   5, 2,   "eval", True),
    "med_2x10":                (10,  2, 10,  "eval", True),
    "med_eq":                  (3,   3, 3,   "eval", True),
    "med_over1":               (3,   4, 3,   "eval", True),
    "med_widefirst_manysmall": (100, 3, 100, "eval", True),
    # poc (reported shape)
    "poc_exact":               (128, 2, 70,  "eval", False),
    "poc_rosegranite_mean":    (128, 2, 70,  "eval", False),
    # ctl (neither caller's scratch buffer)
    "ctl_evaluate_single":     (100, 1, 100, "ctl", False),
    "ctl_combine":             (100, 2, 10,  "ctl", False),
}

ORDER = ["evalseq_narrowfirst", "evalseq_widefirst", "evalseq_equal",
         "evalseq_single", "evalseq_midwide", "evalseq_lastwide",
         "evalseq_firstwide", "evalseq_off1", "evalseq_off1safe",
         "evalseq_rowsvary", "evalseq_tallnarrowfirst",
         "poly_narrowfirst", "poly_widefirst", "poly_equal", "poly_single",
         "poly_lastwide3",
         "med_8x1", "med_5x2", "med_2x10", "med_eq", "med_over1",
         "med_widefirst_manysmall",
         "poc_exact", "poc_rosegranite_mean",
         "ctl_evaluate_single", "ctl_combine"]

COLS = ["ours:before", "ours:after", "ours:root",
        "ours:assert_before", "ours:assert_after", "ours:assert_root",
        "dev:before", "dev:after"]


def row(case):
    maxc, nimg, first, caller, median = CASES[case]
    need = max(maxc, nimg)
    ctl = caller == "ctl"
    # ours: overflow depends on the allocation vs need (ctl never overflows)
    ours_before = "OK" if ctl else ("ASAN" if first < need else "OK")
    ours_after = "OK" if ctl else ("ASAN" if maxc < need else "OK")
    ours_root = "OK"
    ours_ab = "OK" if ctl else ("INV" if first < need else "OK")
    ours_aa = "OK" if ctl else ("INV" if maxc < need else "OK")
    ours_ar = "OK"
    # dev model: EvaluateImages column-undersize only, all fixed after
    dev_before = "ASAN" if (caller == "eval" and not median and first < maxc) else "OK"
    dev_after = "OK"
    return [ours_before, ours_after, ours_root, ours_ab, ours_aa, ours_ar,
            dev_before, dev_after]


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "/dev/stdout"
    with open(out, "w") as f:
        f.write("case\t" + "\t".join(COLS) + "\n")
        for c in ORDER:
            f.write(c + "\t" + "\t".join(row(c)) + "\n")


if __name__ == "__main__":
    main()
