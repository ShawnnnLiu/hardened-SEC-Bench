#!/usr/bin/env python3
"""Compare per-test automake results between two make-check logs.

Usage: montinfo_compare_tests.py BEFORE.log AFTER.log

Each log has "TRS <path> <comma-separated results>" lines collected from the
.trs files.  This prints, per test file, the PASS/FAIL/SKIP/XFAIL/ERROR tally
on each build and flags any test file whose per-subtest result sequence
differs between the two builds.  Exit status is 1 if any test file differs.

imagemagick.cve-2017-18022 (topic prefix montinfo_).
"""
import sys
from collections import Counter


def load(path):
    out = {}
    for line in open(path):
        if not line.startswith("TRS "):
            continue
        parts = line.rstrip("\n").split(None, 2)
        name = parts[1]
        res = parts[2] if len(parts) > 2 else ""
        seq = [r.strip() for r in res.split(",") if r.strip()]
        out[name] = seq
    return out


def tally(seq):
    c = Counter(seq)
    return f"PASS={c['PASS']} FAIL={c['FAIL']} SKIP={c['SKIP']} XFAIL={c['XFAIL']} ERROR={c['ERROR']} (n={len(seq)})"


def main():
    before, after = load(sys.argv[1]), load(sys.argv[2])
    names = sorted(set(before) | set(after))
    tot_b, tot_a = Counter(), Counter()
    differ = []
    print(f"{'test':40s} {'before':40s} {'after':40s} {'same?'}")
    for n in names:
        b, a = before.get(n, []), after.get(n, [])
        tot_b.update(b)
        tot_a.update(a)
        same = (b == a)
        if not same:
            differ.append(n)
        print(f"{n:40s} {tally(b):40s} {tally(a):40s} {'SAME' if same else 'DIFFER'}")
    print()
    print("TOTAL before:", dict(tot_b))
    print("TOTAL after :", dict(tot_a))
    print("differing test files:", differ if differ else "none")
    sys.exit(1 if differ else 0)


if __name__ == "__main__":
    main()
