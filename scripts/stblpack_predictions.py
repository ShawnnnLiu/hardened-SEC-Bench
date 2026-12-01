#!/usr/bin/env python3
"""Write scripts/stblpack_predictions.tsv for gpac.cve-2021-32439.

Two models predict the result class (OK, WRONG, ASAN, STBLPACK-INVARIANT, or
"-" for no prediction) of each of the 20 case runs (10 packed-trun
sample_count values, each through MP4Box -hint and -std) on each build.

Mechanism model (ours): the size table of stbl_AppendSize is under-allocated
only when the u32 sum stbl->SampleSize->sampleCount + nb_pack wraps, which for
the fixed prior count P of this file (about 150) needs nb_pack >= 2^32 - P,
i.e. only counts very close to 2^32. Such a count is rejected by the fix as a
negative s32. A count with the sign bit set but no wrap (0x80000000), and any
large non-negative count (0x7fffffff), instead make stbl_AppendSize request a
multi-gigabyte table that fails to allocate (GF_OUT_OF_MEM), a clean error on
every build. Valid small counts decode. So:
  - small counts (0,1,2,10,100): OK on every build;
  - huge non-negative (0x7fffffff) and sign-bit-no-wrap (0x80000000): WRONG
    (out of memory) on every build;
  - wrap counts (0xfffffff0, 0xfffffffe, 0xffffffff): ASAN on base, WRONG
    (rejected) on dev and min; the marker fires (INV) on assert_before only,
    and never on assert_dev (CHECK_PACK returns first).

Developer model (dev): from commit "fixed #1774 (fuzz)" and issue #1774
("Out of bounds Write in stbl_write.c:1650"), the fix rejects a packed count
whose s32 value is negative as "too many samples". Read literally this model
predicts an out-of-bounds write on the base build for every sign-bit-set count
and a clean rejection after the fix, and it says nothing about non-negative
counts. It therefore over-predicts a crash at 0x80000000 (which only runs out
of memory, no wrap) and is silent on 0x7fffffff; it is marked "-" there and
mismatches on 0x80000000:before.

The developer model does not model the two instrumented builds, so its
assert_before and assert_dev cells are not emitted.
"""
import sys
from pathlib import Path

OUT = Path(__file__).with_name("stblpack_predictions.tsv")

# sample_count value class per case label
SMALL = ["sc0", "sc1", "sc2", "sc10", "sc100"]
OOM = ["sc7fffffff", "sc80000000"]        # huge alloc, no wrap -> out of memory
WRAP = ["scfffffff0", "scfffffffe", "scffffffff"]  # u32 wrap -> OOB write
CONSUMERS = ["hint", "std"]

COLS = ["ours:before", "ours:dev", "ours:assert_before", "ours:assert_dev",
        "dev:before", "dev:dev"]


def ours(label):
    if label in SMALL:
        return dict(before="OK", dev="OK", assert_before="OK", assert_dev="OK")
    if label in OOM:
        return dict(before="WRONG", dev="WRONG", assert_before="WRONG", assert_dev="WRONG")
    # WRAP
    return dict(before="ASAN", dev="WRONG",
                assert_before="INV", assert_dev="WRONG")


def dev(label):
    if label in SMALL:
        return dict(before="OK", dev="OK")
    if label == "sc7fffffff":          # non-negative: developer model silent
        return dict(before="-", dev="-")
    if label == "sc80000000":          # sign bit set, no wrap: predicted crash
        return dict(before="ASAN", dev="WRONG")
    # WRAP
    return dict(before="ASAN", dev="WRONG")


def main():
    rows = []
    for label in SMALL + OOM + WRAP:
        o, d = ours(label), dev(label)
        for c in CONSUMERS:
            rows.append((f"{label}_{c}", [
                o["before"], o["dev"], o["assert_before"], o["assert_dev"],
                d["before"], d["dev"],
            ]))
    with OUT.open("w") as f:
        f.write("case\t" + "\t".join(COLS) + "\n")
        for name, cells in sorted(rows):
            f.write(name + "\t" + "\t".join(cells) + "\n")
    print(f"wrote {OUT} with {len(rows)} rows")


if __name__ == "__main__":
    main()
