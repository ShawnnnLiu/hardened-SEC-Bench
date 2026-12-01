#!/usr/bin/env python3
"""Derive per-case predictions for imagemagick.cve-2019-13303 and write a TSV.

Usage: python3 scripts/compchan_predictions.py > scripts/compchan_predictions.tsv

Model (ours): the CopyCompositeOp branch of CompositeImage reads p[i] from the
source pixel row while the base loop bounds i by GetPixelChannels(image) (the
destination).  The invariant "i < GetPixelChannels(source_image) when p[i] is
read" is violated exactly when the destination (the -layers compare-* transparent
canvas image_a) has more channels than the source frame, i.e. dst > src.  The
instrumented marker COMPCHAN-INVARIANT fires on every such violated read, so the
ours:assert_before class is INV for the dst>src cases and OK otherwise, and
ours:assert_after is OK for all cases (the fix bounds the loop by the source).
On the plain base the AddressSanitizer heap-buffer-overflow is observed only when
the violated read crosses the allocation boundary (the last pixel of the last
row); of the dst>src cases only poc1 and poc2 (full-canvas composites) do so.

Provenance (BRIEF point 4): the classes are derived from the stated invariant
read from composite.c at the base, and this prediction file was written after
the case runs, so every column, the marker columns (assert_before,
assert_after) included, is a consistency check against the formal runner, not a
blind pre-registration; the invariant reasoning is the stated basis.

Model (dev): the developer's fix (loop bounded by the source channels, traits
re-ordered) addresses the whole over-read defect; the developer's model
therefore predicts the same observed classes as ours on the plain builds.  The
count of observations the developer's model does not predict is the number of
dev-column mismatches reported by scripts/check_predictions.py (0 here: the
single-branch fix leaves no case the developer's model gets wrong).
"""
import sys

# dst>src over-read cases (invariant violated)
OVERREAD = {"region_overlay", "region_any", "region_clear", "region_small",
            "region_alphaoff", "region_gray", "poc1", "poc2"}
# of those, the ones that cross the allocation boundary and ASan-report on base
ASAN_BASE = {"poc1", "poc2"}

CASES = [
    "region_overlay", "region_any", "region_clear", "region_small",
    "region_alphaoff", "region_gray", "poc1", "poc2",
    "equal_alphaon", "equal_plain_overlay", "equal_plain_two_any",
    "caller_coalesce", "caller_merge", "caller_mosaic", "caller_compare_ae",
    "sibling_over", "sibling_copy", "sibling_texture",
]

COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]


def cls(case, col):
    model, variant = col.split(":", 1)
    if variant == "after" or variant == "assert_after":
        return "OK"
    if variant == "assert_before":
        return "INV" if case in OVERREAD else "OK"
    # plain base: the observable sanitizer class
    if variant == "before":
        return "ASAN" if case in ASAN_BASE else "OK"
    return "OK"


def main():
    print("case\t" + "\t".join(COLS))
    for case in CASES:
        print(case + "\t" + "\t".join(cls(case, c) for c in COLS))


if __name__ == "__main__":
    main()
