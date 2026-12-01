#!/usr/bin/env python3
"""Derive per-case predictions for imagemagick.cve-2019-13295 and print a TSV.

Usage: python3 scripts/latread_predictions.py > scripts/latread_predictions.tsv

Provenance and timeline (BRIEF point 4): the `before` and `after` case
matrices were run during mechanism analysis before this file was written, so
the columns here are a consistency check against the formal case runner, not
a blind pre-registration.  The classes are derived from the stated invariant
read from MagickCore/threshold.c at the base commit bfc2e47d.

Invariant: AdaptiveThresholdImage iterates a width x height neighbourhood of
the acquired virtual-pixel region; a zero in either dimension makes a read
fall outside that region (a heap-buffer-overflow READ).  width == 0 (with
height >= 1) underflows the horizontal step pixels+=(width-1)*channels and
reads left of the region (the reported CVE, read at threshold.c:323).
height == 0 with a width large relative to the image reads past the small
region acquired for zero rows (a distinct read site, offset 0xb36dbf, not the
0xb36bb9 of the width==0 read).  On the rose: image (70x46) the height==0
over-read appears for width >= 10 (probed 6..12, boundary between 9 and 10).

Two models:
- ours: a case over-reads (ASAN) iff (width==0 and height>=1) or
  (height==0 and the width is large enough on this image); the degenerate
  geometry check width==0 or height==0 characterises what the root fix
  (upstream 604588fc, the (width==0)||(height==0) guard) rejects, so the
  instrumentation marker LATREAD-INVARIANT fires on exactly the zero-dimension
  cases that reach the neighbourhood computation.  The developer guard
  (width==0 only) returns before the marker for width==0 cases, so on the
  developer build the marker fires on the height==0 cases alone.
- dev: the developer model from issue #1608 ("a width of zero is mishandled")
  and the fix (guard width==0): over-read iff width==0; after the guard, none.
  It mispredicts bothzero (width==0 and height==0, which does not over-read)
  and, on both builds, the height==0 over-read hzero_50x0 (the leftover).

Marker variants return the clone before the crash, so a zero-dimension case
that would over-read is observed as INV, not ASAN, under assert_*.
"""
import sys

# case -> (width, height) and whether it over-reads on this image (observed
# boundary: width==0&height>=1, or height==0&width>=10 on rose 70-wide).
CASES = [
    ("wzero_h1", 0, 1), ("wzero_h2", 0, 2), ("wzero_h5", 0, 5),
    ("wzero_h50", 0, 50), ("wzero_h564", 0, 564),
    ("bothzero_0x0", 0, 0),
    ("normal_1x1", 1, 1), ("normal_3x3", 3, 3), ("normal_5x5", 5, 5),
    ("normal_2x8", 2, 8), ("normal_8x2", 8, 2),
    ("wone_1x5", 1, 5), ("wone_1x50", 1, 50),
    ("hzero_1x0", 1, 0), ("hzero_5x0", 5, 0), ("hzero_50x0", 50, 0),
    ("hzero_3x0", 3, 0),
    ("route_convert_w0h5", 0, 5),
    ("poc_exact", 0, 564),
]


def overreads(w, h):
    if w == 0 and h >= 1:
        return True            # the reported CVE over-read (backward)
    if h == 0 and w >= 10:     # the height==0 over-read on rose (70 wide)
        return True
    return False


def degenerate(w, h):
    return w == 0 or h == 0


def ours(case, w, h, variant):
    over = overreads(w, h)
    if variant == "before":
        return "ASAN" if over else "OK"
    if variant == "after":                 # developer guard: width==0 only
        if w == 0:
            return "OK"
        return "ASAN" if over else "OK"
    if variant == "root":                  # (width==0)||(height==0) guard
        return "OK"
    if variant == "assert_before":         # marker on any zero dimension
        return "INV" if degenerate(w, h) else "OK"
    if variant == "assert_dev":            # dev guard preempts width==0
        if w == 0:
            return "OK"
        return "INV" if degenerate(w, h) else "OK"
    if variant == "assert_root":           # root guard preempts all zero dims
        return "OK"
    raise ValueError(variant)


def dev(case, w, h, variant):
    # developer model: over-read iff width==0; after the guard, none.
    if variant == "before":
        return "ASAN" if w == 0 else "OK"
    if variant == "after":
        return "OK"
    raise ValueError(variant)


def main():
    cols = [
        ("ours", "before"), ("ours", "after"), ("ours", "root"),
        ("ours", "assert_before"), ("ours", "assert_dev"), ("ours", "assert_root"),
        ("dev", "before"), ("dev", "after"),
    ]
    header = ["case"] + [f"{m}:{v}" for m, v in cols]
    print("\t".join(header))
    for case, w, h in CASES:
        row = [case]
        for m, v in cols:
            row.append(ours(case, w, h, v) if m == "ours" else dev(case, w, h, v))
        print("\t".join(row))


if __name__ == "__main__":
    main()
