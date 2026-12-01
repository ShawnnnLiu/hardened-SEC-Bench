#!/usr/bin/env python3
"""Write per-case predictions for gpac.cve-2023-4754.

Usage: python3 swffont_predictions.py > scripts/swffont_predictions.tsv

The model: swf_def_font() writes offset_table[0] in the revision==0 branch
(DefineFont) only safely when nbGlyphs >= 1 (count >= 2). When count < 2 the
glyph count is 0, gf_malloc returns a tiny region and the unguarded write is
a heap-buffer-overflow. The revision==1 branch (DefineFont2) already guards
the allocation and the write, so it never overflows.

Two models are emitted:
  ours : the write overflows iff the DefineFont (rev0) glyph count is 0
         (cases font0_c0, font0_c1); every other case is safe.
  dev  : derived from the committed fix `if (ft->nbGlyphs) offset_table[0]=0;`
         (upstream 7e2e92feb, "Fixed #2582"); the issue text gives no
         root-cause analysis, so the developer model is read from the guard
         the fix installs, which encodes the same invariant as ours.

Columns: ours:{before,after,gold,upstream_master,assert_before,assert_after}
and dev:{before,after}. A cell is OK, ASAN, INV or - .
"""
import sys

CONSUMERS = ["dash", "add"]
# case -> True if the rev0 offset_table[0] write overflows on the base build
CASES = [
    ("font0_c0", True),
    ("font0_c1", True),
    ("font0_c2", False),
    ("font0_c3", False),
    ("font0_c4", False),
    ("font0_c8", False),
    ("font2_g0", False),
    ("font2_g1", False),
]

COLS = [
    "ours:before", "ours:after", "ours:gold",
    "ours:assert_before", "ours:assert_after", "dev:before", "dev:after",
]


def cell(col, overflow):
    model, variant = col.split(":")
    if variant in ("after", "gold", "assert_after"):
        return "OK"
    if variant == "assert_before":
        return "INV" if overflow else "OK"
    # before (base build), for both ours and dev
    return "ASAN" if overflow else "OK"


def main():
    print("case\t" + "\t".join(COLS))
    for name, overflow in CASES:
        for cons in CONSUMERS:
            row = [f"{name}__{cons}"] + [cell(c, overflow) for c in COLS]
            print("\t".join(row))


if __name__ == "__main__":
    main()
