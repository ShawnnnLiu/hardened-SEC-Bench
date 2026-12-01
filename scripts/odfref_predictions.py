#!/usr/bin/env python3
"""Emit the prediction table for the gpac.cve-2021-32440 branch-1 probes.

The invariant of Media_RewriteODFrame is: every 1-based reference used to
index mpod->trackIDs must lie in [1, trackIDCount]; here trackIDCount = 3.
The reported branch dereferences mpod->trackIDs[trackRef - 1], so a trackRef
of 0 (index -1) or greater than 3 reads out of the heap array.

Two models predict the result class of each of the 16 runs (8 files, two
consumers each). The mechanism model (ours) is this record's root cause; the
developer model (dev) is read from the fix commit and issue #1772, which
adds the guard !ref->trackRef || ref->trackRef>trackIDCount (plus a
redundant !mpod->trackIDs) on each branch. For branch 1 both models predict
the same: a crash on the base build for every out-of-range reference and no
crash otherwise, and no crash on the patched build. The developer model
makes no prediction for the two sibling branches (ES_ID_Ref in an
ESDUpdate command, the ES_ID array of an ESDRemoveRef command); those are
not exercised by these files and are covered from the source only.

Columns map to case logs: ours:before and dev:before read
variants/before.cases.log; ours:dev and dev:dev read variants/dev.cases.log;
ours:assert_before and ours:assert_dev read the instrumented logs.

Usage: python3 scripts/odfref_predictions.py > scripts/odfref_predictions.tsv
"""
# file -> (reference value, in_range).  tr* probe branch 1 (OD_UPDATE,
# ref->trackRef); b3_* probe the sibling branch 3 (ESD_REMOVE_REF,
# esdR->ES_ID[0]) with a crafted 33-byte OD sample (odfref_make_sibling.py).
FILES = [
    ("tr0", 0, False), ("tr1", 1, True), ("tr2", 2, True), ("tr3", 3, True),
    ("tr4", 4, False), ("tr5", 5, False), ("trOrig", 32769, False),
    ("trMax", 65535, False),
    ("b3_tr0", 0, False), ("b3_valid", 2, True), ("b3_oob", 65535, False),
]
CONSUMERS = ["hint", "bt"]
COLS = ["ours:before", "ours:dev", "ours:assert_before", "ours:assert_dev",
        "dev:before", "dev:dev"]


def cell(col, in_range):
    base_like = "OK" if in_range else "ASAN"
    assert_base = "OK" if in_range else "INV"
    return {
        "ours:before": base_like,
        "dev:before": base_like,
        "ours:dev": "OK",
        "dev:dev": "OK",
        "ours:assert_before": assert_base,
        "ours:assert_dev": "OK",
    }[col]


def main():
    print("case\t" + "\t".join(COLS))
    for name, tr, inr in FILES:
        for c in CONSUMERS:
            row = [f"{name}_{c}"] + [cell(col, inr) for col in COLS]
            print("\t".join(row))


if __name__ == "__main__":
    main()
