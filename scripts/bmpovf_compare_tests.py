#!/usr/bin/env python3
"""Compare two ctest logs per test for openjpeg.cve-2016-10507.

Usage: python3 scripts/bmpovf_compare_tests.py BEFORE.log AFTER.log

Parses lines of the form `... Test #N: <name> ... Passed|Failed|Not Run`
and prints the per-status totals of each log and the list of tests whose
status differs between the two. Exit status is 1 if any test differs.
"""
import re
import sys

LINE = re.compile(r"Test\s+#(\d+):\s+(\S+)\s+.*?\s(Passed|Failed|Not Run|\*\*\*\w+)")
STATUS = re.compile(r"(Passed|Failed|Not Run|\*\*\*Failed|\*\*\*Timeout|\*\*\*Not Run)")


def parse(path):
    out = {}
    for line in open(path, errors="replace"):
        m = re.search(r"Test\s+#(\d+):\s+(\S+)", line)
        if not m:
            continue
        name = m.group(2)
        if "Passed" in line:
            st = "Passed"
        elif "Not Run" in line:
            st = "Not Run"
        elif "Failed" in line or "Timeout" in line:
            st = "Failed"
        else:
            continue
        out[name] = st
    return out


def main():
    before, after = parse(sys.argv[1]), parse(sys.argv[2])
    def totals(d):
        from collections import Counter
        c = Counter(d.values())
        return f"{len(d)} tests: {c['Passed']} Passed, {c['Failed']} Failed, {c['Not Run']} Not Run"
    print("before:", totals(before))
    print("after :", totals(after))
    names = sorted(set(before) | set(after))
    diffs = [(n, before.get(n, "-"), after.get(n, "-")) for n in names
             if before.get(n) != after.get(n)]
    print(f"per-test differences: {len(diffs)}")
    for n, b, a in diffs:
        print(f"  DIFF {n}: before={b} after={a}")
    sys.exit(1 if diffs else 0)


if __name__ == "__main__":
    main()
