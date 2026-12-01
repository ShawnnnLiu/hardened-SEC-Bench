#!/usr/bin/env python3
"""Per-test comparison of the ImageMagick suite across builds for CVE-2017-11539.

Usage: python3 -I scripts/pngqlk_compare_tests.py BEFORE.log AFTER.log ROOT.log

Each log is a pngqlk_run_tests.sh output holding `TRS <base> <r1,r2,...,>`
lines (the automake .trs per-subtest results).  This prints, for every
(test file, subtest index), the result on each build, then the tests that
differ between builds, then per-build PASS/FAIL/other totals.  Comparison is
per test, not by totals (BRIEF point 1 and 2); totals are derived from the
per-subtest result lines, not from word matches.
"""
import sys
from collections import Counter


def parse(path):
    out = {}
    for line in open(path, errors="replace").read().splitlines():
        if line.startswith("TRS "):
            parts = line.split(None, 2)
            base = parts[1]
            res = parts[2].strip().strip(",").split(",") if len(parts) > 2 else []
            res = [r.strip() for r in res if r.strip()]
            for i, r in enumerate(res, 1):
                out[f"{base}#{i}"] = r
    return out


def main():
    names = ["before", "after", "root"]
    builds = [parse(p) for p in sys.argv[1:4]]
    keys = sorted(set().union(*[set(b) for b in builds]))
    print(f"{'test':<48} " + " ".join(f"{n:<6}" for n in names))
    diffs = []
    for k in keys:
        vals = [b.get(k, "-") for b in builds]
        print(f"{k:<48} " + " ".join(f"{v:<6}" for v in vals))
        if len(set(vals)) > 1:
            diffs.append((k, vals))
    print("\n=== differing tests (per subtest) ===")
    if diffs:
        for k, vals in diffs:
            print(f"{k:<48} " + " ".join(f"{n}={v}" for n, v in zip(names, vals)))
    else:
        print("none: every subtest has the same result on before, after and root")
    print("\n=== per-build totals (from the per-subtest result lines) ===")
    for n, b in zip(names, builds):
        c = Counter(b.values())
        total = sum(c.values())
        print(f"{n:<8} total {total}  " + "  ".join(f"{k}={v}" for k, v in sorted(c.items())))


if __name__ == "__main__":
    main()
