#!/usr/bin/env python3
"""Emit the prediction table for the matio.cve-2019-9032 complex-char cases.

Usage: python3 charcplx_predictions.py > charcplx_predictions.tsv

Two models predict the result class (OK, ASAN, INV) of each case on each build.

ours: the wild free in Mat_VarFree happens exactly when a MAT_C_CHAR variable
  with matvar->isComplex set is read into a plain data buffer in Read5 (the
  type confusion), that buffer is stored in internal->data / data (so it
  reaches Mat_VarFree), AND the payload's first pointer-sized words are
  non-NULL.  Read5's char reader is entered (through matdump) only on the
  memory-optimization path of a cell element or struct field; a top-level
  complex char is read info-only and never allocates the plain buffer.
  - before (base): ASAN iff (confused AND payload non-NULL).
  - after / gold (a0539135 adds `if ( matvar->isComplex ) break;` in Read5):
    OK for every case (no plain buffer is ever allocated for a complex char).
  - assert_before: CHARCPLX-INVARIANT fires iff confused (the plain-buffer
    allocation for a complex char is reached), independent of the payload.
  - assert_after: OK for every case (the break precedes the marker).

dev: the developer's model from commit a0539135 and issue tbeu/matio#103.  The
  commit message enumerates "check read success", "check allocation success"
  and "fix array index out of bounds (if rank > 14)"; it does not name the
  complex-char type confusion or Mat_VarFree.  Read as a predictor of which
  inputs crash on the base, this model does not predict the complex-char wild
  free, so it predicts OK for the complex-char inputs.
  - dev:before = OK for every case (the enumerated concerns are not triggered
    by these inputs); it therefore mispredicts the two observed crashers.
  - dev:after  = OK for every case.

confused = isComplex AND class==MAT_C_CHAR AND the char reader is reached.
"""

# case: (confused, payload_nonnull)
CASES = [
    ("poc",              True,  True),   # struct field complex char, wild payload
    ("cc_cell_bad",      True,  True),   # cell element complex char, wild payload
    ("cc_cell_null",     True,  False),  # cell element complex char, NULL payload
    ("cc_top_bad",       False, True),   # top-level complex char: char reader not reached via matdump
    ("ctl_cell_char",    False, True),   # real char in a cell
    ("ctl_cell_dbl_cplx", False, True),  # complex double (proper split)
    ("ctl_cell_dbl_real", False, True),  # real double
]

COLS = ["ours:before", "ours:after", "ours:gold",
        "ours:assert_before", "ours:assert_after", "dev:before", "dev:after"]


def ours(col, confused, nonnull):
    if col == "ours:before":
        return "ASAN" if (confused and nonnull) else "OK"
    if col in ("ours:after", "ours:gold"):
        return "OK"
    if col == "ours:assert_before":
        return "INV" if confused else "OK"
    if col == "ours:assert_after":
        return "OK"


def dev(col, confused, nonnull):
    return "OK"


def main():
    print("case\t" + "\t".join(COLS))
    for name, confused, nonnull in CASES:
        row = [name]
        for c in COLS:
            v = dev(c, confused, nonnull) if c.startswith("dev:") else ours(c, confused, nonnull)
            row.append(v)
        print("\t".join(row))


if __name__ == "__main__":
    main()
