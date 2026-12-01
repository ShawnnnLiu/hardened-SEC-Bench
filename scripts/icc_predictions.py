#!/usr/bin/env python3
"""Derive predicted case classes for the InterColorProfile alloc cases.

Usage: python3 icc_predictions.py CASES_DIR OUT.tsv

Reads CASES_DIR/MANIFEST.tsv (written by icc_make_cases.py), whose
description column carries `typeSize <s>, count <c>` for every case that
carries an InterColorProfile tag.  Emits a TSV with a header
`case<TAB>ours:before ours:after ours:assert_before ours:assert_after
dev:before dev:after` and one predicted class per cell, in the format
scripts/check_predictions.py reads (OK, ASAN, INV).

Model (ours): TiffImage::readMetadata allocates iccProfile_ with
alloc(count) bytes and then pos->copy() writes count*typeSize bytes, so on
the unpatched build the write overflows exactly when typeSize > 1 and
count >= 1 (class ASAN).  The developer patch allocates
count*typeSize bytes, so every case is OK.  The assertion variant inserts a
check iccProfile_.size_ >= count*typeSize before the copy, firing the
ICCALLOC-INVARIANT marker (class INV) on exactly the undersized cases on
the base and on none after the patch.

Model (dev): the fix commit afb98cbc6e ("fixed #453: InterColorProfile
read was allocating count bytes instead of count*typeSize") multiplies the
allocation by the element size.  This is the same invariant, so the dev
columns equal the ours columns (before = ASAN on the overflowing set, after
= OK everywhere).  The dev model therefore has no case it does not predict.

These predictions were written before the full case set was run through
scripts/icc_run_cases.py, on 2026-11-29; while the mechanism was being
derived, double_c1, double_c10, short_c1, byte_c10, double_c0 and no_icc
had been hand-checked on the base build (recorded in the run log).
"""
import re
import sys
from pathlib import Path

SPEC = re.compile(r"typeSize (\d+), count (\d+)")


def overflows(desc):
    m = SPEC.search(desc)
    if not m:
        return False  # no InterColorProfile tag: branch skipped
    tsize, count = int(m.group(1)), int(m.group(2))
    return tsize > 1 and count >= 1


def main():
    cases_dir, out = Path(sys.argv[1]), Path(sys.argv[2])
    rows = [l.split("\t") for l in (cases_dir / "MANIFEST.tsv").read_text().splitlines()[1:] if l.strip()]
    header = ["case", "ours:before", "ours:after", "ours:assert_before",
              "ours:assert_after", "dev:before", "dev:after"]
    lines = ["\t".join(header)]
    for name, desc in rows:
        bad = overflows(desc)
        before = "ASAN" if bad else "OK"
        assert_before = "INV" if bad else "OK"
        lines.append("\t".join([name, before, "OK", assert_before, "OK", before, "OK"]))
    out.write_text("\n".join(lines) + "\n")
    print(f"wrote {len(lines) - 1} predicted rows to {out}")


if __name__ == "__main__":
    main()
