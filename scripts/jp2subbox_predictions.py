#!/usr/bin/env python3
"""Pre-registered predictions for exiv2.cve-2020-18899 generated cases.

Invariant (ours): before `DataBuf data(subBox.length - sizeof(box))` in
Exiv2::Jp2Image::printStructure, subBox.length >= sizeof(box) (8) must
hold; otherwise the subtraction underflows in unsigned 64-bit and the
allocation size is not controlled (ASan allocation-size-too-big).  A case
reaches the DataBuf line only if it passes the active guard, and crashes
there iff subBox.length < 8.  All cases have 56 bytes remaining at the
check, so only the overlarge cases (L > 56) are rejected by the upper
bound.

Guards by build:
- before (base, 62826516):        throw iff L > rem
- after  (developer 051b5d9):     throw iff L == 0 or L > rem
- root   (backport 25ddbaa):      throw iff L < 8 or L > rem

Assertion build: a marker `JP2SUBBOX-INVARIANT` aborts right before the
DataBuf line when subBox.length < sizeof(box); it fires (INV) iff the case
reaches that line with L < 8, else the run is OK.

Developer model: the reported fault is subBox.length == 0 only; it predicts
a crash on the base iff L == 0, and no crash after the developer patch for
any case.  Scored on before and after only.

Timeline: the before and after case columns were produced before this file
(they are a consistency check of the invariant, not a pre-run prediction);
the assert_before, assert_after, root and assert_root columns are written
here before those variants were built or run.
"""
REM = 56  # bytes remaining at the subBox.length check for every case

# (name, length)
CASES = [
    ("len0_poc", 0), ("len1", 1), ("len2", 2), ("len3", 3), ("len4", 4),
    ("len5", 5), ("len6", 6), ("len7", 7), ("len8_boundary", 8),
    ("len20", 20), ("len30", 30), ("len48", 48), ("len56", 56),
    ("over100", 100), ("over1000", 1000), ("over_max", 0xffffffff),
]


def reaches(L, guard):
    if guard == "before":
        return not (L > REM)
    if guard == "after":
        return not (L == 0 or L > REM)
    if guard == "root":
        return not (L < 8 or L > REM)
    raise ValueError(guard)


def ours(L, variant):
    if variant in ("before", "after", "root"):
        return "ASAN" if (reaches(L, variant) and L < 8) else "OK"
    if variant == "assert_before":
        return "INV" if (reaches(L, "before") and L < 8) else "OK"
    if variant == "assert_after":
        return "INV" if (reaches(L, "after") and L < 8) else "OK"
    if variant == "assert_root":
        return "INV" if (reaches(L, "root") and L < 8) else "OK"
    raise ValueError(variant)


def dev(L, variant):
    if variant == "before":
        return "ASAN" if L == 0 else "OK"
    if variant == "after":
        return "OK"
    return "-"


COLS = [
    ("ours", "before"), ("ours", "after"), ("ours", "root"),
    ("ours", "assert_before"), ("ours", "assert_after"), ("ours", "assert_root"),
    ("dev", "before"), ("dev", "after"),
]


def main():
    header = ["case"] + [f"{m}:{v}" for m, v in COLS]
    print("\t".join(header))
    for name, L in CASES:
        row = [name]
        for m, v in COLS:
            row.append(ours(L, v) if m == "ours" else dev(L, v))
        print("\t".join(row))


if __name__ == "__main__":
    main()
