#!/usr/bin/env python3
"""Derive per-case predictions for wabt.cve-2022-43282 and print a TSV.

Usage: python3 wabtrci_predictions.py CASES.tsv

CASES.tsv is scripts/wabtrci_cases.py output (name<TAB>expect<TAB>desc). For
each case the predicted class (OK, WRONG, ASAN, INV, -) is printed for each
model:variant column, for comparison by scripts/check_predictions.py.

Models:
  ours  the stated invariant: OnReturnCallExpr / OnReturnCallIndirectExpr read
        func_types_[func_index] / module_.func_types[sig_index] before the
        index is validated, so an out-of-range func_index / sig_index is an
        out-of-bounds read at decode time. The table index is validated by the
        trailing validator and is never the index of that read, so a case whose
        only out-of-range value is the table index is rejected without a crash.
  dev   the developer's model from the fix commit (fd730433, which adds
        validator_.OnReturnCall / validator_.OnReturnCallIndirect at the head of
        both callbacks) and issue 1929: the same two callbacks reach the vector
        read before validation. It coincides with ours on these cases.

Variants: before (base), after (developer patch), gold (secbench gold patch),
min (minimized patch), assert_before (base + WABTRCI-INVARIANT), assert_after
(developer patch + WABTRCI-INVARIANT).

An "oob-read" case is one whose func_index / sig_index used in the pre-validation
vector read is out of range: every reject case except the tbl_* cases, whose
sig_index is 0 (in range) and whose out-of-range value is the table index.

Prediction rules:
  before:        ASAN on an oob-read case, else OK (valid accepted, table-OOB
                 rejected cleanly).
  after/gold/min: OK on every case (the index is validated / bounds-checked
                 before the read; valid modules still accepted).
  assert_before: INV on an oob-read case (the marker fires at the read), else OK.
  assert_after:  OK on every case (the fix returns before the marker).

Written 2026-11-29. The before and after variants were already run by hand when
this file was written (consistency check for ours:before, ours:after, dev:before,
dev:after); gold, min, assert_before and assert_after had not been run, so those
columns are predictions proper.
"""
import sys
from pathlib import Path

COLUMNS = [
    "ours:before", "ours:after", "ours:gold", "ours:min",
    "ours:assert_before", "ours:assert_after",
    "dev:before", "dev:after",
]


def main():
    cases = Path(sys.argv[1])
    rows = []
    for line in cases.read_text().splitlines():
        if not line.strip():
            continue
        name, expect, _desc = line.split("\t", 2)
        oob_read = (expect == "reject" and not name.startswith("tbl_"))
        pred = {}
        pred["ours:before"] = "ASAN" if oob_read else "OK"
        pred["ours:after"] = "OK"
        pred["ours:gold"] = "OK"
        pred["ours:min"] = "OK"
        pred["ours:assert_before"] = "INV" if oob_read else "OK"
        pred["ours:assert_after"] = "OK"
        pred["dev:before"] = "ASAN" if oob_read else "OK"
        pred["dev:after"] = "OK"
        rows.append((name, pred))
    print("case\t" + "\t".join(COLUMNS))
    for name, pred in rows:
        print(name + "\t" + "\t".join(pred[c] for c in COLUMNS))


if __name__ == "__main__":
    main()
