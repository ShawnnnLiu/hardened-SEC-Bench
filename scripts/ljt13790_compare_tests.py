#!/usr/bin/env python3
"""Compare two ljt13790_run_tests.sh logs per test for libjpeg-turbo.cve-2020-13790.

Usage: ljt13790_compare_tests.py BEFORE.log AFTER.log

Reads the "RESULT <name> <status>" lines of each log and prints one line per
test "<name> <before> <after>", then the tests whose status differs, then the
totals. Exit status is 1 if any test differs.
"""
import sys


def load(path):
    out = {}
    for line in open(path):
        p = line.split()
        if len(p) == 3 and p[0] == "RESULT":
            out[p[1]] = p[2]
    return out


def main():
    before = load(sys.argv[1])
    after = load(sys.argv[2])
    names = sorted(set(before) | set(after))
    for n in names:
        print(f"{n} {before.get(n,'ABSENT')} {after.get(n,'ABSENT')}")
    diffs = [n for n in names if before.get(n) != after.get(n)]
    print("--- differing tests ---")
    for n in diffs:
        print(f"DIFF {n} before={before.get(n,'ABSENT')} after={after.get(n,'ABSENT')}")
    okb = sum(1 for v in before.values() if v == "Passed")
    oka = sum(1 for v in after.values() if v == "Passed")
    print(f"TOTAL before {okb}/{len(before)} Passed, after {oka}/{len(after)} Passed, "
          f"{len(diffs)} differing")
    sys.exit(1 if diffs else 0)


if __name__ == "__main__":
    main()
