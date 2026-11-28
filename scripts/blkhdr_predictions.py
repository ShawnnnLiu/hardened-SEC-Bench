#!/usr/bin/env python3
"""Emit the prediction table for libredwg.cve-2020-6615.

Usage: python3 blkhdr_predictions.py CASES_DIR > blkhdr_predictions.tsv

Model "ours" is the identified root cause of the CVE:

  Invariant I1: at the `dynget (_hdr, "BLOCK_HEADER", "name", &name)` call in
  output_BLOCK_HEADER (examples/dwg2svg2.c) the pointer _hdr returned by
  dwg_object_to_BLOCK_HEADER(hdr) is non-NULL. When the block-control
  reference resolves to a non-BLOCK_HEADER object, _hdr is NULL and the
  base code memcpy's from the NULL object (the reported SEGV).

  The developer patch (= gold, = upstream 757b87f2) does three things:
   (a) adds `if (!_hdr) log_error(...)`, which exit(1)s before dynget when
       _hdr is NULL -> the reported crash becomes a clean abort;
   (b) replaces the base graceful skip of a NULL hdr (empty ref:
       `if (!hdr) { fprintf("Found null ref->obj"); return; }`) with
       `if (!hdr || error) log_error(...)`, which exit(1)s on a NULL hdr.
  Change (b) is a regression: a NULL hdr (empty ref) is a legitimate and
  common condition in valid drawings that the base skipped, and the patch
  now aborts the whole render.

Classes: OK (exit 0, renders), WRONG (clean non-zero exit, e.g. a log_error
abort), ASAN (sanitizer report), INV (BLKHDR-INVARIANT marker), - (no
prediction).

Predicted per family:

  stock_* (9 valid drawings)
    before        OK      base renders (empty refs skipped)
    after         WRONG   patch aborts on the first empty ref
    assert_before OK      no _hdr-NULL reached (empty refs are hdr-NULL,
                          caught before _hdr; valid refs give non-NULL _hdr)
    assert_after  WRONG   patch aborts before the marker site
  poc
    before ASAN; after WRONG; assert_before INV; assert_after WRONG
  sweep_b071 (= unchanged example_2000.dwg)
    before OK; after WRONG; assert_before OK; assert_after WRONG
  sweep_b199 (= PoC byte)
    before ASAN; after WRONG; assert_before INV; assert_after WRONG
  sweep_b* (other 254 values)
    before -      the decoder's per-byte behaviour is not analytic
    after  WRONG  the fix removes every crash; example_2000's empty ref
                  aborts the render for every byte value -> 0 ASAN, exit 1
    assert_before -
    assert_after WRONG

Model "dev" is the developer's own model from the commit message
("dwg2svg2: fail on NULL _hdr, Fixes GH #179 id:000026 case 7"): _hdr may be
NULL, so fail cleanly instead of crashing; a valid drawing still renders.
  dev:before = ours:before.
  dev:after  = poc WRONG, every stock_* and the whole sweep OK (the
               developer's model does not predict the valid-file regression).
"""
import sys
from pathlib import Path

COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]


def predict(case):
    if case.startswith("stock_"):
        return dict(zip(COLS, ["OK", "WRONG", "OK", "WRONG", "OK", "OK"]))
    if case == "poc":
        return dict(zip(COLS, ["ASAN", "WRONG", "INV", "WRONG", "ASAN", "WRONG"]))
    if case.startswith("sweep_b"):
        v = int(case[len("sweep_b"):])
        if v == 0x47:
            return dict(zip(COLS, ["OK", "WRONG", "OK", "WRONG", "OK", "OK"]))
        if v == 0xC7:
            return dict(zip(COLS, ["ASAN", "WRONG", "INV", "WRONG", "ASAN", "OK"]))
        return dict(zip(COLS, ["-", "WRONG", "-", "WRONG", "-", "OK"]))
    return dict(zip(COLS, ["-"] * len(COLS)))


def main():
    cases_dir = Path(sys.argv[1])
    cases = [l.split("\t")[0] for l in
             (cases_dir / "manifest.tsv").read_text().splitlines()[1:] if l]
    print("case\t" + "\t".join(COLS))
    for c in cases:
        p = predict(c)
        print(c + "\t" + "\t".join(p[col] for col in COLS))


if __name__ == "__main__":
    main()
