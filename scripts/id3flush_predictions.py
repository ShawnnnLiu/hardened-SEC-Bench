#!/usr/bin/env python3
"""Write per-case predictions for gpac.cve-2023-3291 from the allocator model.

Usage: python3 id3flush_predictions.py > scripts/id3flush_predictions.tsv

Columns:
  ours:before          our model on the base build
  ours:after           our model on the developer-patch build
  ours:assert_before   base build + the IDBUF-INVARIANT assertion
  ours:assert_after    developer patch + the assertion
  ours:gold            the SEC-bench gold patch (same changed lines as dev)
  dev:before           the developer's own model on the base build
  dev:after            the developer's model on the developer-patch build

Our model: a case crashes (ASAN) on a build iff the build's realloc guard
leaves buf_alloc < fsize+3 for some frame before the terminator writes
(scripts/id3flush_make_cases.py base_oob / patched_oob). The assertion
fires (INV) on exactly those frames, before the write. The gold patch has
the same changed source lines as the developer patch, so it predicts as
`after`.

Developer model: the fix commit changes the realloc guard from
`buf_alloc <= fsize` to `buf_alloc <= fsize+2`, i.e. the buffer must be at
least fsize+3 and the guard was short by two. This is exactly our allocator
model, so the developer model predicts the same classes as ours; it is kept
as a separate column to count any observation it fails to predict.

Predictions are written from the model alone, before the cases are run.
"""
from pathlib import Path
import importlib.util

spec = importlib.util.spec_from_file_location(
    "mk", Path(__file__).with_name("id3flush_make_cases.py"))
mk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mk)


def cls_before(sizes):
    return "ASAN" if mk.base_oob(sizes) >= 0 else "OK"


def cls_after(sizes):
    return "ASAN" if mk.patched_oob(sizes) >= 0 else "OK"


def cls_assert_before(sizes):
    return "INV" if mk.base_oob(sizes) >= 0 else "OK"


def cls_assert_after(sizes):
    return "INV" if mk.patched_oob(sizes) >= 0 else "OK"


def main():
    cols = ["ours:before", "ours:after", "ours:assert_before",
            "ours:assert_after", "ours:gold", "dev:before", "dev:after"]
    print("case\t" + "\t".join(cols))
    rows = list(mk.CASES) + [("poc", [5, 7])]  # poc behaves as a delta-2 pair
    for name, sizes in rows:
        b = cls_before(sizes)
        a = cls_after(sizes)
        ab = cls_assert_before(sizes)
        aa = cls_assert_after(sizes)
        gold = a
        dev_b = b           # developer model == our model for this defect
        dev_a = a
        print("\t".join([name, b, a, ab, aa, gold, dev_b, dev_a]))


if __name__ == "__main__":
    main()
