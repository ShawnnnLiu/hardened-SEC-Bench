#!/usr/bin/env python3
"""Derive per-case predictions for imagemagick.cve-2019-13297 and print a TSV.

Usage: python3 scripts/lat297_predictions.py > scripts/lat297_predictions.tsv

Provenance and timeline (BRIEF point 4): this file and the predictions TSV
were written before the case runner (scripts/lat297_run_cases.sh) was run on
any build, so these columns are a blind pre-registration, not a consistency
check.  The classes are derived from the invariant read from
MagickCore/threshold.c at the base commit a7759f41.

Key fact that distinguishes this CVE from imagemagick.cve-2019-13295: the
base commit a7759f41 is the developer fix of CVE-2019-13295 and already
carries the guard `if (width == 0) return(threshold_image);` at the head of
AdaptiveThresholdImage.  So on this base a zero width is already handled; the
only degenerate geometry that still reaches the neighbourhood computation is
a zero height.  The developer patch of this CVE (upstream 604588fc) changes
the guard to `if ((width == 0) || (height == 0))`, adding the zero-height half.

Invariant: AdaptiveThresholdImage iterates a width x height neighbourhood of
the acquired virtual-pixel region; a zero in either dimension makes a read
fall outside that region (a heap-buffer-overflow READ).  A zero height with a
width large relative to the image reads past the small region acquired for
zero rows.  On the rose: image (70 wide) the zero-height over-read appears for
width >= 10 (boundary between 9 and 10, pinned in cve-2019-13295); on
magick:wizard (480 wide) for width >= 500; magick:netscape is small, so the
reported geometry 514x0 over-reads.

Two models:
- ours: on the base, a case over-reads (ASAN) iff height==0 and the width is
  large enough on its image; a zero width does not over-read because the base
  already guards it.  The developer patch adds the zero-height guard, so after
  it no degenerate geometry reaches the computation and every case is OK.  The
  instrumentation marker LATREAD-INVARIANT (inserted below the entry guard,
  firing when (width==0)||(height==0) reaches the neighbourhood loop) fires on
  the base only for zero-height cases, because the base width==0 guard returns
  before the marker for width==0 cases; after the developer patch the guard
  catches every degenerate geometry before the marker, so it fires on none.
- dev: the developer model from issue #1609 and the CVE text ("a height of
  zero is mishandled"): over-read iff height==0; after the guard, none.  It
  over-predicts the small-width zero-height cases (1x0..9x0), which are
  degenerate but do not over-read on this image.
"""
import sys

# case -> (width, height, over_reads_on_base)
# over_reads_on_base: zero width never over-reads (base width==0 guard);
# zero height over-reads iff the width is large on the image (rose>=10,
# wizard>=500, netscape small so 514 over-reads).
CASES = [
    ("wzero_h1", 0, 1, False), ("wzero_h5", 0, 5, False),
    ("wzero_h50", 0, 50, False), ("wzero_h564", 0, 564, False),
    ("bothzero_0x0", 0, 0, False),
    ("normal_1x1", 1, 1, False), ("normal_3x3", 3, 3, False),
    ("normal_5x5", 5, 5, False), ("normal_8x2", 8, 2, False),
    ("normal_2x8", 2, 8, False),
    ("wone_1x5", 1, 5, False), ("wone_1x50", 1, 50, False),
    ("hzero_1x0", 1, 0, False), ("hzero_3x0", 3, 0, False),
    ("hzero_5x0", 5, 0, False), ("hzero_9x0", 9, 0, False),
    ("hzero_10x0", 10, 0, True), ("hzero_50x0", 50, 0, True),
    ("hzerowiz_500x0", 500, 0, True),
    ("route_convert_50x0", 50, 0, True),
    ("poc_exact", 514, 0, True),
]


def degenerate(w, h):
    return w == 0 or h == 0


def ours(w, h, over, variant):
    if variant == "before":                 # base a7759f41 (width==0 guarded)
        return "ASAN" if over else "OK"
    if variant == "after":                   # dev patch (width==0)||(height==0)
        return "OK"
    if variant == "assert_before":           # marker below base width==0 guard
        if w == 0:                           # base guard returns before marker
            return "OK"
        return "INV" if degenerate(w, h) else "OK"
    if variant == "assert_after":            # dev guard preempts all degenerate
        return "OK"
    raise ValueError(variant)


def dev(w, h, over, variant):
    # developer model (issue #1609): over-read iff height==0; fix guards it.
    if variant == "before":
        return "ASAN" if h == 0 else "OK"
    if variant == "after":
        return "OK"
    raise ValueError(variant)


def main():
    cols = [
        ("ours", "before"), ("ours", "after"),
        ("ours", "assert_before"), ("ours", "assert_after"),
        ("dev", "before"), ("dev", "after"),
    ]
    header = ["case"] + [f"{m}:{v}" for m, v in cols]
    print("\t".join(header))
    for case, w, h, over in CASES:
        row = [case]
        for m, v in cols:
            row.append(ours(w, h, over, v) if m == "ours" else dev(w, h, over, v))
        print("\t".join(row))


if __name__ == "__main__":
    main()
