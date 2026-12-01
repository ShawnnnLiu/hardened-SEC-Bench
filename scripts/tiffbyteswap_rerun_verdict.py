#!/usr/bin/env python3
"""Classify the before/after raw-output differences of the exiv2.cve-2017-17723
legacy suite as persistent or run-to-run noise, using 3 paired reruns.

For each test it compares, across the 3 before passes and 3 after passes:
  - within-build raw variation: do the 3 before passes differ byte for byte
    among themselves (same for after)? If so the raw output is nondeterministic
    for a single binary.
  - before-vs-after after normalization (scripts/pngkey_normalize.py): is every
    before pass normalized-equal to every after pass? If so the before/after
    difference is not reproduced beyond the ASan pid/ASLR tokens.
A test is "not reproduced" when its normalized output is identical across all
before and after passes; it is "persistent" otherwise.

Usage: tiffbyteswap_rerun_verdict.py BEFORE_DIR AFTER_DIR NORMALIZER
  BEFORE_DIR / AFTER_DIR hold pass1/, pass2/, pass3/ each with <test>.out
"""
import subprocess
import sys
from pathlib import Path

TESTS = ["bugfixes-test", "conversions", "exiv2-test", "geotag-test",
         "icc-test", "webp-test", "xmpparser-test"]


def norm(path, normalizer):
    return subprocess.run([sys.executable, "-I", normalizer, str(path)],
                          capture_output=True, text=True).stdout


def main():
    before, after, normalizer = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    passes = ["pass1", "pass2", "pass3"]
    print(f"{'test':16} {'before_raw_varies':18} {'after_raw_varies':17} {'norm_before==after':20} verdict")
    npersist = 0
    for t in TESTS:
        braw = [(before / p / f"{t}.out").read_bytes() for p in passes
                if (before / p / f"{t}.out").exists()]
        araw = [(after / p / f"{t}.out").read_bytes() for p in passes
                if (after / p / f"{t}.out").exists()]
        bnorm = [norm(before / p / f"{t}.out", normalizer) for p in passes
                 if (before / p / f"{t}.out").exists()]
        anorm = [norm(after / p / f"{t}.out", normalizer) for p in passes
                 if (after / p / f"{t}.out").exists()]
        b_varies = len(set(braw)) > 1
        a_varies = len(set(araw)) > 1
        norm_equal = len(set(bnorm) | set(anorm)) == 1
        verdict = "not reproduced" if norm_equal else "persistent"
        if verdict == "persistent":
            npersist += 1
        print(f"{t:16} {str(b_varies):18} {str(a_varies):17} {str(norm_equal):20} {verdict}")
    print("---")
    print(f"persistent before/after differences after 3 paired reruns: {npersist} of {len(TESTS)}")


if __name__ == "__main__":
    main()
