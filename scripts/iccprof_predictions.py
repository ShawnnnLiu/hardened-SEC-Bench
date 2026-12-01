#!/usr/bin/env python3
"""Pre-registered predictions for the exiv2.cve-2018-17230 case set.

Usage: python3 iccprof_predictions.py CASES_DIR/MANIFEST > iccprof_predictions.tsv

Model (ours): TiffImage::readMetadata does iccProfile_.alloc(N) then
pos->copy(...) which writes pos->size() = count*typeSize bytes.  On the
base N = count (too small when typeSize > 1 and count >= 1); the developer
patch sets N = count*typeSize = size.  The overflow therefore occurs
exactly when typeSize > 1 and count >= 1.
  ours:before         ASAN iff (typeSize > 1 and count >= 1), else OK
  ours:after          OK for every case (buffer == size)
  ours:assert_before  INV iff (typeSize > 1 and count >= 1), else OK
                      (the invariant check aborts before copy)
  ours:assert_after   OK for every case
  ours:gold           OK for every case (gold == developer patch)

Model (dev): the developer's explanation is that the ICC buffer was
allocated with the element count instead of the byte size and the fix
multiplies by typeSize (commit afb98cbc, issue #455).  This predicts the
same before/after sets as ours, so dev:before == ours:before and
dev:after == ours:after.  Any case the two models split on would be a
developer-model contradiction.

The rules above are the hypothesis; they are written before the case set
is run (the ts8 rational cases were hand-checked on the base while the
mechanism was derived, recorded here).
"""
import sys
from pathlib import Path

HEADER = ["case", "ours:before", "ours:after", "ours:assert_before",
          "ours:assert_after", "dev:before", "dev:after", "ours:gold"]


def parse_manifest(path):
    rows = []
    for line in Path(path).read_text().splitlines():
        if not line.strip():
            continue
        case, typ, ts, cnt = line.split("\t")
        rows.append((case, int(ts.split("=")[1]), int(cnt.split("=")[1])))
    return rows


def main():
    rows = parse_manifest(sys.argv[1])
    print("\t".join(HEADER))
    for case, ts, count in rows:
        bad = ts > 1 and count >= 1
        before = "ASAN" if bad else "OK"
        assert_before = "INV" if bad else "OK"
        print("\t".join([case, before, "OK", assert_before, "OK", before, "OK", "OK"]))


if __name__ == "__main__":
    main()
