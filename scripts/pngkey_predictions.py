#!/usr/bin/env python3
"""Write pre-registered predictions for the keyTXTChunk cases.

Usage: python3 pngkey_predictions.py CASES.tsv OUT.tsv

Reads the case manifest (column 1 = case name) and writes a TSV with a
header `case` and the columns ours:before, ours:after, ours:assert_before,
ours:assert_after, dev:before, dev:after. Each cell is a predicted class:
OK, ASAN, or INV (the PNGKEY-INVARIANT marker fired).

Model (the invariant): in keyTXTChunk the scan reads key[keysize] =
data.pData_[offset+keysize]; every read must have offset+keysize <
data.size_. All cases here reach keyTXTChunk through decodeTXTChunk with
stripHeader=false, so offset=0. The base over-reads by one byte when the
chunk data holds no NUL in [0, size-1]; the fix throws Error 14 before the
over-reading read. Prediction by case-name prefix:
  guard_*   : empty chunk, size<=offset pre-check throws before any read -> OK everywhere.
  nonul*/poc*: no NUL in the data -> base ASAN, fix OK; the marker fires on base (INV).
  nulstart_/nulmid_/nulend_/nulsec_ : a NUL inside [0,size-1] stops the scan in bounds -> OK everywhere.

The developer model is the fix commit message of 4429b962 ("adding offset
to the check in the loop" and "Rewrote loop so that keysize is checked
before the next iteration"): the loop rewrite repairs the offset=0 path of
every case here, so dev predictions equal ours on this case set. The offset
term of the developer model covers the stripHeader=true (offset=8)
doWriteMetadata call site, which no case here reaches (it is masked by the
read-path crash); that is recorded as unpredicted-by-cases, not a mismatch.
"""
import sys

cols = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]


def predict(case):
    if case.startswith("guard_"):
        c = dict(before="OK", after="OK", assert_before="OK", assert_after="OK")
    elif case.startswith("nonul") or case.startswith("poc"):
        c = dict(before="ASAN", after="OK", assert_before="INV", assert_after="OK")
    else:  # nulstart_, nulmid_, nulend_, nulsec_
        c = dict(before="OK", after="OK", assert_before="OK", assert_after="OK")
    return {
        "ours:before": c["before"], "ours:after": c["after"],
        "ours:assert_before": c["assert_before"], "ours:assert_after": c["assert_after"],
        "dev:before": c["before"], "dev:after": c["after"],
    }


def main():
    rows = []
    for line in open(sys.argv[1]):
        parts = line.rstrip("\n").split("\t")
        if not parts or parts[0] in ("case", ""):
            continue
        rows.append(parts[0])
    with open(sys.argv[2], "w") as f:
        f.write("case\t" + "\t".join(cols) + "\n")
        for case in rows:
            p = predict(case)
            f.write(case + "\t" + "\t".join(p[c] for c in cols) + "\n")
    print("wrote %d prediction rows" % len(rows))


if __name__ == "__main__":
    main()
