#!/usr/bin/env python3
"""Emit the prediction table for libredwg.cve-2020-21834 thumbnail cases.

Usage: dwgbmp_thumb_predict.py > scripts/dwgbmp_thumb_predictions.tsv

Two models over the cases of scripts/dwgbmp_thumb_cases.py:

ours - the state model of this review.  get_bmp calls dwg_bmp a second time
  without resetting the parse cursor, so on the base and developer builds the
  cursor is wild (byte=2546934584) and `data = chain + byte` is out of bounds
  whenever dwg_bmp returns non-NULL (any size > 0).  The developer patch adds
  `size > dwg.thumbnail.size`, which rejects only size > 29315 and leaves the
  wild pointer unguarded for 1 <= size <= 29315.  The root patch resets the
  cursor (valid parse: size=21944, byte=103) and bounds byte+size by the
  buffer, so no case faults and v_size_huge is refused by the bound.
    before : ASAN if the garbage size > 0 else OK (data wild for any size>0)
    after  : ASAN if 1 <= garbage size <= 29315 else OK (guard rejects >29315,
             dwg_bmp returns NULL for size 0)
    root   : OK for every case
    assert_before : INV wherever get_bmp reaches fwrite with the invariant
             broken (every size>0 case); OK for size 0 (dwg_bmp returns NULL)
    assert_after  : INV on the residual window 1..29315 that the guard admits;
             OK where the guard rejects or size is 0
    assert_root   : OK for every case (invariant holds or data is NULL)

dev - the developer's model from the fix commit 6757b07c "dwgbmp: protect
  against BMP size overflow" ("same checks as in decode", reject
  size > thumbnail.size).  It attributes the fault to the BMP size field and
  predicts a crash only when size > 29315, and no crash after the patch.
    before : ASAN if garbage size > 29315 else OK
    after  : OK for every case
"""
import sys

TN = 29315
# case -> garbage-parse BMP size that get_bmp sees on the base/dev builds.
# v_size_huge edits the valid directory field (file 2215), not the garbage
# field (file 3380), so the base/dev garbage parse still sees the PoC's size.
POC_GARBAGE = 3789677025
GSIZE = {
    "poc": POC_GARBAGE,
    "g_size0": 0,
    "g_size1": 1,
    "g_size100": 100,
    "g_size_tn_minus1": TN - 1,
    "g_size_tn": TN,
    "g_size_tn_plus1": TN + 1,
    "g_size_64k": 65535,
    "g_size_max": 0xFFFFFFFF,
    "v_size_huge": POC_GARBAGE,
}
CASES = list(GSIZE)
COLS = ["ours:before", "ours:after", "ours:root",
        "ours:assert_before", "ours:assert_after", "ours:assert_root",
        "dev:before", "dev:after"]


def predict(case, col):
    s = GSIZE[case]
    if col == "ours:before":
        return "ASAN" if s > 0 else "OK"
    if col == "ours:after":
        return "ASAN" if 1 <= s <= TN else "OK"
    if col == "ours:root":
        return "OK"
    if col == "ours:assert_before":
        return "INV" if s > 0 else "OK"
    if col == "ours:assert_after":
        return "INV" if 1 <= s <= TN else "OK"
    if col == "ours:assert_root":
        return "OK"
    if col == "dev:before":
        return "ASAN" if s > TN else "OK"
    if col == "dev:after":
        return "OK"
    raise ValueError(col)


def main():
    print("case\t" + "\t".join(COLS))
    for c in CASES:
        print(c + "\t" + "\t".join(predict(c, col) for col in COLS))


if __name__ == "__main__":
    main()
