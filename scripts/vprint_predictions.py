#!/usr/bin/env python3
"""Predicted case classes for matio.cve-2019-9037, two models.

Case set (scripts/vprint_make_cases.py plus the dataset PoC):
  poc   - the dataset testcase Mat_VarPrint_global-buffer-overflow, data_type 23
  dtN   - a cell holding a CHAR child whose data tag byte is N

Reached data_type at Mat_VarPrint is TYPE_FROM_TAG(N):
  N if N <= 24 (MAT_T_FUNCTION) else 0 (clamped to MAT_T_UNKNOWN).

ours model (the memory-safety invariant): the read data_type_desc[dt] is out
of bounds exactly when the reached data_type dt satisfies dt >= len(array),
where len(array) is 23 on the base build and 25 after the patch; dt == 0
skips the printed block, so it is never a fault.  TYPE_FROM_TAG clamps every
tag byte above 24 to 0, so no reachable dt exceeds 24 and the [25] array is
sufficient.

dev model (the developer's explanation): commit 2c20d21 "Fix printing
variables from v5 MAT file / Fix array index out of bounds" enlarges the
descriptor array from [23] to [25] to cover the matio_types values up to
MAT_T_FUNCTION(24); the commit adds no bounds check and its message does not
mention the TYPE_FROM_TAG clamp.  Read as a predictor of which file-supplied
data types over-read the base array, with the data type taken as it appears
in the file (0..255), it marks every byte >= 23 as a fault on the base.
It therefore over-predicts the clamped bytes (25, 100, 255), which are safe.

Usage: vprint_predictions.py > scripts/vprint_predictions.tsv
"""
import sys

# case -> raw tag byte (poc is the dataset testcase, data_type 23)
CASES = [
    ("poc", 23),
    ("dt1", 1),
    ("dt18", 18),
    ("dt22", 22),
    ("dt23", 23),
    ("dt24", 24),
    ("dt25", 25),
    ("dt100", 100),
    ("dt255", 255),
]

MAT_T_FUNCTION = 24


def reached(byte):
    return byte if byte <= MAT_T_FUNCTION else 0


def ours(byte, arraylen, assertion):
    dt = reached(byte)
    if dt == 0:
        return "OK"
    if dt >= arraylen:
        return "INV" if assertion else "ASAN"
    return "OK"


def dev(byte, arraylen):
    # developer's model: the file-supplied data type (unclamped) indexes the
    # array; fault when that raw value is a valid index past the array end.
    if byte == 0:
        return "OK"
    return "ASAN" if byte >= arraylen else "OK"


COLUMNS = [
    ("ours", "before", lambda b: ours(b, 23, False)),
    ("ours", "after", lambda b: ours(b, 25, False)),
    ("ours", "min", lambda b: ours(b, 25, False)),
    ("ours", "gold", lambda b: ours(b, 25, False)),
    ("ours", "assert_before", lambda b: ours(b, 23, True)),
    ("ours", "assert_after", lambda b: ours(b, 25, True)),
    ("dev", "before", lambda b: dev(b, 23)),
]


def main():
    header = ["case"] + ["%s:%s" % (m, v) for (m, v, _) in COLUMNS]
    print("\t".join(header))
    for name, byte in CASES:
        row = [name] + [f(byte) for (_, _, f) in COLUMNS]
        print("\t".join(row))


if __name__ == "__main__":
    main()
