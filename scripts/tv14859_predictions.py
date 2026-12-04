#!/usr/bin/env python3
"""Emit pre-registered predictions for the exiv2.cve-2017-14859 cases.

Usage: tv14859_predictions.py > scripts/tv14859_predictions.tsv

Root-cause rule (ours): readTiffEntry forms pData = pData_ + baseOffset() +
offset and reads [pData, pData+size). With baseOffset()=578 and the TIFF
buffer size_=7807, the read leaves [pData_, pLast_) exactly when the uint32
sum base+V wraps past 2^32 (V >= 2^32-578 = 4294966718): then the mod-2^32
guards pass but the 64-bit pointer is ~4 GB out of bounds. So:
  breach  <=> base + V >= 2^32
On a breach: plain base build -> ASAN (SEGV in StringValueBase::read), plain
developer/min/gold build -> OK (the added pLast_ check throws Error 58),
assert base build -> INV (TIFFVIS-INVARIANT), assert developer build -> OK.
On a non-breach (in bounds, or base+V >= size_ so the base guard truncates):
OK everywhere, no marker.

Developer model: the commit comment says "setting pData to pData_ +
baseOffset() + offset can result in pData pointing to invalid memory, as
offset can be arbitrarily large"; it adds an overflow check and pData>pLast_
check. That model predicts exactly the same breach set and the same repair,
so dev:assert_before/after equal ours:assert_before/after here.
"""
import struct
import sys
from pathlib import Path

BASE = 578
TWO32 = 1 << 32

# (name, V); keep in sync with scripts/tv14859_make_cases.py
CASES = [
    ("poc", 4294967167),
    ("inb_0", 0), ("inb_1", 100), ("inb_2", 612), ("inb_3", 6000), ("inb_4", 7000),
    ("trunc_0", 7300), ("trunc_1", 8000), ("trunc_2", 50000),
    ("trunc_3", 1000000), ("trunc_4", 4294966717),
    ("breach_0", 4294966718), ("breach_1", 4294967000),
    ("breach_2", 4294967167), ("breach_3", 4294967295),
]

COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "ours:min", "ours:gold", "dev:assert_before", "dev:assert_after"]


def row(v):
    breach = (BASE + v) >= TWO32
    if breach:
        # before, after, assert_before, assert_after, min, gold, dev:ab, dev:aa
        return ["ASAN", "OK", "INV", "OK", "OK", "OK", "INV", "OK"]
    return ["OK"] * 8


def main():
    print("case\t" + "\t".join(COLS))
    for name, v in CASES:
        print(name + "\t" + "\t".join(row(v)))


if __name__ == "__main__":
    main()
