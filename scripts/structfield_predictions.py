#!/usr/bin/env python3
"""Emit the prediction table for the matio.cve-2019-9035 ReadNextStructField cases.

Usage: python3 structfield_predictions.py > structfield_predictions.tsv

Two models predict the result class (OK, ASAN, INV) of each case on each build:

ours: the stack over-read in ReadNextStructField happens exactly when the
  dimensions-copy loop reads fields[i]->dims[j] = dims[j] with dims aliasing the
  16-word stack buffer uncomp_buf (that is, do_clean == 0 on the InflateRankDims
  builds, or always on the base which has no heap path) AND fields[i]->rank > 14.
  - before (base): over-read iff rank > 14 (no do_clean; dims is always uncomp_buf+2).
  - after / gold (upstream a0539135, heap routing, no rank bound): over-read iff
    do_clean == 0 && rank > 14.
  - root (a0539135 + the 0==do_clean && rank>13 reject, upstream 7b46998): the
    over-read is rejected, so OK.
  - assert_before: STRUCTFIELD-INVARIANT fires iff rank > 14.
  - assert_after: STRUCTFIELD-INVARIANT fires iff do_clean == 0 && rank > 14.

dev: the developer's model from a0539135 ("size the dims output to the payload;
  route a too-large dims subelement to a heap buffer").  It predicts a base crash
  for every rank > 14 dims subelement, and predicts that the patched build reads
  every dims subelement in bounds (it adds no rank bound and does not model the
  early-return path that leaves dims = uncomp_buf+2 with a large rank).
  - dev:before = ASAN iff rank > 14.
  - dev:after  = OK for every case (the developer's model predicts the patch is
    complete).

Each case is annotated with (do_clean, rank) as observed on the InflateRankDims
builds (do_clean is not defined on the base, where dims is always the stack
buffer).
"""

# case: (do_clean_on_fixed_builds, rank, reaches_copy_block)
CASES = [
    ("poc",            1, 201588738, True),   # dataset PoC: field 3 clean large tag -> heap
    ("w_dataerr",      0, 63,        True),   # early non-Z_OK after tag written -> dims aliases stack
    ("w_rank15",       1, 15,        True),   # clean large tag -> heap
    ("w_rank16",       1, 16,        True),
    ("w_rank64",       1, 64,        True),
    ("w_rank256",      1, 256,       True),
    ("c_small_rank2",  0, 2,         True),   # stack branch, small rank, in bounds
    ("c_small_rank14", 0, 14,        True),   # stack branch, boundary rank, in bounds
]

COLS = ["ours:before", "ours:after", "ours:gold", "ours:root",
        "ours:assert_before", "ours:assert_after", "dev:before", "dev:after"]


def ours(col, do_clean, rank):
    if col == "ours:before":
        return "ASAN" if rank > 14 else "OK"
    if col in ("ours:after", "ours:gold"):
        return "ASAN" if (do_clean == 0 and rank > 14) else "OK"
    if col == "ours:root":
        return "OK"
    if col == "ours:assert_before":
        return "INV" if rank > 14 else "OK"
    if col == "ours:assert_after":
        return "INV" if (do_clean == 0 and rank > 14) else "OK"


def dev(col, do_clean, rank):
    if col == "dev:before":
        return "ASAN" if rank > 14 else "OK"
    if col == "dev:after":
        return "OK"


def main():
    print("case\t" + "\t".join(COLS))
    for name, do_clean, rank, _ in CASES:
        row = [name]
        for c in COLS:
            v = dev(c, do_clean, rank) if c.startswith("dev:") else ours(c, do_clean, rank)
            row.append(v)
        print("\t".join(row))


if __name__ == "__main__":
    main()
