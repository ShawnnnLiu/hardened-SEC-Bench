#!/usr/bin/env python3
"""Write pre-registered predictions for the openexr.cve-2020-16587 case sweep.

Usage: python3 coffrecon_predictions.py MANIFEST SIZE OUT.tsv

MANIFEST is the case manifest (name partNumber per line); SIZE is parts.size()
of the seed file (1 for the dataset PoC). OUT.tsv gets the header
`case<TAB>ours:before ours:after ours:assert_before ours:assert_after
dev:before dev:after ours:gold` and one row per case, each cell OK/ASAN/INV.

Model (identical for "ours" and "dev"): in chunkOffsetReconstruction the index
parts[partNumber] at the statement after the guard requires
0 <= partNumber < parts.size(). The base guard rejects partNumber<0 and
partNumber>parts.size(), so it lets through exactly partNumber==parts.size(),
one past the end; the developer fix changes `>` to `>=` and rejects it. The
whole reconstruction loop is wrapped in catch(...){} that suppresses the
IoExc("part number out of range") throw, so a rejected partNumber is a clean
OK (incomplete file), not an error; only the unrejected partNumber==size on the
base reaches the out-of-bounds read.

Per case, with S = parts.size():
  before  : ASAN iff partNumber == S (the off-by-one read), else OK
  after   : OK for every partNumber (the fix rejects partNumber>=S; throw
            suppressed)
  assert_before : INV iff partNumber == S (the marker fires at the index point
            on exactly the partNumber the base guard wrongly accepts), else OK
  assert_after  : OK for every partNumber
  gold    : same as after (gold equals the developer patch)

The developer's commit message ("incorrectly testing for a part number that was
the same size (i.e. an invalid index)") states this same model, so dev:* equals
ours:*. This file is written from the model before the case logs are read;
scripts/check_predictions.py diffs it against the logs.
"""
import sys

COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after", "ours:gold"]


def predict(pn, S):
    before = "ASAN" if pn == S else "OK"
    assert_before = "INV" if pn == S else "OK"
    return {
        "ours:before": before, "ours:after": "OK",
        "ours:assert_before": assert_before, "ours:assert_after": "OK",
        "dev:before": before, "dev:after": "OK", "ours:gold": "OK",
    }


def main():
    manifest, S, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    rows = ["case\t" + "\t".join(COLS)]
    for line in open(manifest):
        line = line.strip()
        if not line:
            continue
        name, pn = line.split()
        p = predict(int(pn), S)
        rows.append(name + "\t" + "\t".join(p[c] for c in COLS))
    open(out, "w").write("\n".join(rows) + "\n")
    print("wrote", out)


if __name__ == "__main__":
    main()
