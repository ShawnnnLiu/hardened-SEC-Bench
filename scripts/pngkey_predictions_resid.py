#!/usr/bin/env python3
"""Refined predictions: the keyTXTChunk invariant plus the parseTXTChunk residual.

Usage: python3 pngkey_predictions_resid.py CASES.tsv OUT.tsv

This is a consistency check written AFTER the first case run, not a
pre-registration (scripts/pngkey_predictions.py is the pre-registered
keyTXTChunk-invariant model, written before any case ran). The first run
revealed that five valid-key iTXt/zTXt cases crash in a different function,
Exiv2::Internal::PngChunk::parseTXTChunk, on every build (base, developer
patch and the instrumented builds), a residual the CVE patch does not touch
(CWE-125 in parseTXTChunk, distinct from the keyTXTChunk defect).

This model keeps the keyTXTChunk-invariant predictions and adds the
observed residual: the five cases nulstart_iTXt, nulmid_iTXt, nulsec_iTXt,
nulend_iTXt and nulend_zTXt crash with AddressSanitizer in parseTXTChunk on
every build, so they are ASAN everywhere. All other predictions are
unchanged from the pre-registered model.
"""
import sys

cols = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]
RESID = {"nulstart_iTXt", "nulmid_iTXt", "nulsec_iTXt", "nulend_iTXt", "nulend_zTXt"}


def predict(case):
    if case in RESID:
        # parseTXTChunk residual: AddressSanitizer on every build.
        return {c: "ASAN" for c in cols}
    if case.startswith("guard_"):
        c = dict(b="OK", a="OK", ab="OK", aa="OK")
    elif case.startswith("nonul") or case.startswith("poc"):
        c = dict(b="ASAN", a="OK", ab="INV", aa="OK")
    else:
        c = dict(b="OK", a="OK", ab="OK", aa="OK")
    return {"ours:before": c["b"], "ours:after": c["a"],
            "ours:assert_before": c["ab"], "ours:assert_after": c["aa"],
            "dev:before": c["b"], "dev:after": c["a"]}


def main():
    rows = [l.split("\t")[0] for l in open(sys.argv[1]) if l.strip() and not l.startswith("case")]
    with open(sys.argv[2], "w") as f:
        f.write("case\t" + "\t".join(cols) + "\n")
        for case in rows:
            p = predict(case)
            f.write(case + "\t" + "\t".join(p[c] for c in cols) + "\n")
    print("wrote %d rows" % len(rows))


if __name__ == "__main__":
    main()
