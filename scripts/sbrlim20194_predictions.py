#!/usr/bin/env python3
"""Write pre-registered predictions for the faad2.cve-2018-20194 corpus.

Written before the corpus is run on any build (only the dataset PoC had been
run, on the four builds, when this was authored on 2026-12-02).  The model
is the single invariant: a limiter-band border ml1 or ml2 greater than MAX_M
(49) is the one and only cause of the out-of-bounds gain-array access, and
the developer clamp caps both borders at MAX_M on every band.

Columns (model:variant; variant names match the cases.log files):
  ours:before / dev:before          base build
  ours:after  / dev:after           developer-patched build
  ours:assert_before                base + SBRLIM instrumentation
  ours:assert_after                 developer patch + SBRLIM instrumentation

Falsifiable pre-registered claims, for every case:
  ours:after = OK and ours:assert_after = OK  (the patch admits no fault),
  the PoC: before = ASAN, assert_before = INV, after = OK, assert_after = OK.
Per-mutation base/assert_before classes are left unpredicted ("-"): with no
encoder the band structure a given byte mutation yields cannot be derived by
hand.  The equality of the base-ASAN set and the assert_before-INV set is
checked separately as a consistency check (both ran together), not
pre-registered here.

The developer model (commit 6b4a7cd "sanitize frequency band borders": the
borders "should never exceed MAX_M") is the same invariant, so dev columns
equal ours where predicted.

Usage: sbrlim20194_predictions.py CORPUS_DIR OUT_TSV
"""
import sys
from pathlib import Path

HEADER = ["case", "ours:before", "dev:before", "ours:after", "dev:after",
          "ours:assert_before", "ours:assert_after"]


def main():
    corpus, out = Path(sys.argv[1]), Path(sys.argv[2])
    cases = corpus.joinpath("cases.list").read_text().split()
    lines = ["\t".join(HEADER)]
    for c in cases:
        if c == "poc":
            row = [c, "ASAN", "ASAN", "OK", "OK", "INV", "OK"]
        else:
            # mutations/truncations: only the completeness claim is predicted
            row = [c, "-", "-", "OK", "OK", "-", "OK"]
        lines.append("\t".join(row))
    out.write_text("\n".join(lines) + "\n")
    sys.stderr.write("wrote %d prediction rows\n" % len(cases))


if __name__ == "__main__":
    main()
