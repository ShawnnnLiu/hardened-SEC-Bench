#!/usr/bin/env python3
"""Write the prediction TSV for gpac.cve-2023-0358.

Usage: python3 vvctype_predictions.py > scripts/vvctype_predictions.tsv

Two models predict the result class of each VVC NALU-type case on four
builds. Checked against the case logs by scripts/check_predictions.py.

ours: gf_odf_vvc_cfg_read_bs frees ar on the default (invalid NALU type)
branch of the switch, then the base reads ar->type in the post-switch
condition, a use-after-free for every type not in the valid set
{12,13,14,15,16,23,24}. So on the base an invalid type is ASAN and a valid
type is OK; the developer patch's `!valid ||` skips the read on the freed
branch, so after the patch every type is OK. The instrumented build fires
VVCTYPE-INVARIANT exactly where the freed ar->type is read: on the base
that is every invalid type (INV), on the developer tree the `!valid ||`
short-circuit means the check is never reached on the freed branch and the
valid branch has ar_freed false, so no type fires it (OK).

dev: the developer model derived from issue #2378 and the fix (commit
9971fb12 'fixed #2378'): reading ar->type after gf_free(ar) on the invalid
NALU-type branch is the use-after-free; guard the read with !valid. It
predicts the same classes as ours on the before and after builds, because
the single freed-branch read is the whole defect and the guard covers every
invalid type reaching it.
"""
import sys

VALID = {12, 13, 14, 15, 16, 23, 24}
CASES = [
    ("poc", 22), ("t00_invalid", 0), ("t11_invalid_below", 11),
    ("t12_opi", 12), ("t13_dec_param", 13), ("t14_vid_param", 14),
    ("t15_seq_param", 15), ("t16_pic_param", 16), ("t17_invalid_gap", 17),
    ("t22_invalid_poc", 22), ("t23_sei_prefix", 23), ("t24_sei_suffix", 24),
    ("t25_invalid_above", 25), ("t31_invalid_max", 31),
]
COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]


def cell(col, t):
    valid = t in VALID
    if col in ("ours:before", "dev:before"):
        return "OK" if valid else "ASAN"
    if col in ("ours:after", "dev:after"):
        return "OK"
    if col == "ours:assert_before":
        return "OK" if valid else "INV"
    if col == "ours:assert_after":
        return "OK"


def main():
    print("case\t" + "\t".join(COLS))
    for name, t in CASES:
        print(name + "\t" + "\t".join(cell(c, t) for c in COLS))


if __name__ == "__main__":
    main()
