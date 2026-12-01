#!/usr/bin/env python3
"""Compare two runs of the exiv2 legacy shell suite per test for
exiv2.cve-2017-17723.

For each test it reports the exit code on each build (from summary.txt), whether
the raw <test>.out differs byte for byte between the two builds, and whether it
still differs after normalizing the AddressSanitizer / LeakSanitizer process-id
and ASLR tokens with scripts/pngkey_normalize.py. It then lists the tests whose
exit code differs, the tests whose raw output differs, and the tests whose
normalized output differs, with counts.

Usage: tiffbyteswap_compare_tests.py BEFORE_DIR AFTER_DIR NORMALIZER
  BEFORE_DIR / AFTER_DIR  directories each holding summary.txt and <test>.out
  NORMALIZER              path to pngkey_normalize.py
"""
import re
import subprocess
import sys
from pathlib import Path


def summary(d):
    out = {}
    for line in (d / "summary.txt").read_text().splitlines():
        m = re.match(r"(\S+) rc=(\S+)", line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def norm(path, normalizer):
    if not path.exists():
        return None
    return subprocess.run([sys.executable, "-I", normalizer, str(path)],
                          capture_output=True, text=True).stdout


def main():
    before, after, normalizer = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    sb, sa = summary(before), summary(after)
    tests = sorted(set(sb) | set(sa))
    rc_diff, raw_diff, norm_diff = [], [], []
    print(f"{'test':24} {'rc_before':10} {'rc_after':10} {'raw':5} {'norm':5}")
    for t in tests:
        rb, ra = sb.get(t, "NA"), sa.get(t, "NA")
        pb, pa = before / f"{t}.out", after / f"{t}.out"
        raw = "diff" if (pb.exists() and pa.exists()
                         and pb.read_bytes() != pa.read_bytes()) else "same"
        nd = "same"
        if raw == "diff":
            if norm(pb, normalizer) != norm(pa, normalizer):
                nd = "diff"
        print(f"{t:24} {rb:10} {ra:10} {raw:5} {nd:5}")
        if rb != ra:
            rc_diff.append(t)
        if raw == "diff":
            raw_diff.append(t)
        if nd == "diff":
            norm_diff.append(t)
    print("---")
    print(f"tests: {len(tests)}")
    print(f"rc differs ({len(rc_diff)}): {' '.join(rc_diff) or 'none'}")
    print(f"raw output differs ({len(raw_diff)}): {' '.join(raw_diff) or 'none'}")
    print(f"normalized output differs ({len(norm_diff)}): {' '.join(norm_diff) or 'none'}")


if __name__ == "__main__":
    main()
