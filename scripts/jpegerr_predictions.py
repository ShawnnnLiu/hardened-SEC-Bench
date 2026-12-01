#!/usr/bin/env python3
"""Write per-case predicted result classes for imagemagick.cve-2019-17541
(topic prefix jpegerr_) as a TSV for scripts/check_predictions.py.

Two models:
  ours  derived from the stated invariant: error_manager->profile must not
        dangle after the profile is freed; only ReadICCProfile's truncated
        -read branch violated it on the base, so only the two icc truncation
        cases crash on the base, the fix clears the pointer, and the marker
        fires on exactly those two cases on the instrumented base build.
  dev   the developer's own model, read from the commit message / issue and
        the CVE text: a use-after-free in DestroyStringInfo because the ICC
        error manager is mishandled in coders/jpeg.c.  This model names the
        same ReadICCProfile defect and predicts the same classes; it makes
        no claim beyond ReadICCProfile, and the sibling readers are in fact
        already correct, so it has no contradiction here.

Provenance (BRIEF point 4): the classes are derived from the invariant read
from coders/jpeg.c at the base, and were cross-checked against ad-hoc
magick-convert probes during mechanism analysis, so this is a consistency
check against the formal case runner, not a blind pre-registration.

Usage: python3 jpegerr_predictions.py OUT.tsv
"""
import sys

# case -> (ours:before, ours:after, ours:gold, ours:min,
#          ours:assert_before, ours:assert_after, dev:before, dev:after)
CASES = {
    "app_trunc":       ("OK",   "OK", "OK", "OK", "OK",  "OK", "OK",   "OK"),
    "com_trunc":       ("OK",   "OK", "OK", "OK", "OK",  "OK", "OK",   "OK"),
    "icc_complete":    ("OK",   "OK", "OK", "OK", "OK",  "OK", "OK",   "OK"),
    "icc_notag":       ("OK",   "OK", "OK", "OK", "OK",  "OK", "OK",   "OK"),
    "icc_tiny":        ("OK",   "OK", "OK", "OK", "OK",  "OK", "OK",   "OK"),
    "icc_trunc":       ("ASAN", "OK", "OK", "OK", "INV", "OK", "ASAN", "OK"),
    "icc_trunc_small": ("ASAN", "OK", "OK", "OK", "INV", "OK", "ASAN", "OK"),
    "iptc_trunc":      ("OK",   "OK", "OK", "OK", "OK",  "OK", "OK",   "OK"),
}

COLS = ["ours:before", "ours:after", "ours:gold", "ours:min",
        "ours:assert_before", "ours:assert_after", "dev:before", "dev:after"]


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1], "w") as f:
        f.write("case\t" + "\t".join(COLS) + "\n")
        for name in sorted(CASES):
            f.write(name + "\t" + "\t".join(CASES[name]) + "\n")
    print("wrote", sys.argv[1])


if __name__ == "__main__":
    main()
