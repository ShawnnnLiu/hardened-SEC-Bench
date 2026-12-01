#!/usr/bin/env python3
"""Write predictions for libredwg.cve-2020-21817 before the case runs.

Usage: nulltext21817_predict.py > scripts/nulltext21817_predictions.tsv

Two models, one column per build (before, after, assert_before,
assert_after):

- ours: the state model of this review. The reported failure is a NULL
  pointer dereference: output_TEXT passes text->text_value to htmlescape,
  which dereferences src with strlen before any NULL check, while its twin
  htmlwescape and the block-name call site already guard NULL. Invariant I1:
  the string pointer passed to an escape function is non-NULL where the
  function dereferences it. The developer patch adds `if (!src) return NULL`
  to htmlescape and `if (!text->text_value) return` to output_TEXT, which
  restores I1 for the only reachable NULL path. So for an input that drives
  output_TEXT with a NULL text_value and version < R_2007 (the PoC): base
  faults (ASAN), the developer build is OK; the HTMLESCAPE-NULL-INVARIANT
  marker fires on base (INV) and not after the patch (OK). A valid drawing
  (non-NULL strings) is OK on every build and fires no marker.

- dev: the developer's model from commit b7fa220b ("dwg2SVG: skip NULL
  text_value", "Fixes Case 1 of GH #182"): a TEXT entity may have a NULL
  text_value, so skip it and make htmlescape NULL-safe. This names the exact
  cause and is equal to ours on every case here, so the count of
  observations the developer's model does not predict is 0.

The fuzzed f_* corpus files are arbitrary mutations whose class is not
derived analytically; they carry no prediction (-) and are reported as a
characterisation from the probe and before runs.
"""
import sys

# name -> (before, after, assert_before, assert_after) under the ours model
PRED = {
    "poc": ("ASAN", "OK", "INV", "OK"),
    "ex_r13": ("OK", "OK", "OK", "OK"),
    "ex_r14": ("OK", "OK", "OK", "OK"),
    "ex_2000": ("OK", "OK", "OK", "OK"),
    "ex_2004": ("OK", "OK", "OK", "OK"),
    "ex_2007": ("OK", "OK", "OK", "OK"),
    "ex_2010": ("OK", "OK", "OK", "OK"),
    "ex_2013": ("OK", "OK", "OK", "OK"),
    "ex_2018": ("OK", "OK", "OK", "OK"),
}
FUZZ = ["f_015", "f_016", "f_020", "f_025", "f_099", "f_109", "f_144"]
ORDER = ["poc"] + FUZZ + ["ex_r13", "ex_r14", "ex_2000", "ex_2004",
                          "ex_2007", "ex_2010", "ex_2013", "ex_2018"]
COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after", "dev:assert_before", "dev:assert_after"]


def main():
    print("case\t" + "\t".join(COLS))
    for name in ORDER:
        p = PRED.get(name)
        if p is None:
            cells = ["-"] * len(COLS)
        else:
            cells = list(p) + list(p)  # dev equals ours on every case here
        print(name + "\t" + "\t".join(cells))


if __name__ == "__main__":
    main()
