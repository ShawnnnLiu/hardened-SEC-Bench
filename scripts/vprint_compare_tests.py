#!/usr/bin/env python3
"""Compare matio 'make check' autotest logs per test (matio.cve-2019-9037).

Usage: vprint_compare_tests.py BEFORE.log AFTER.log

Parses lines of the form `  N: description   STATUS (...)` where STATUS is
ok, FAILED, skipped or expected failure, keyed by test number N.  Prints the
per-build status counts and every test whose status differs between the two
logs, then a one-line summary.  Exit status 1 if any test differs.
"""
import re
import sys
from collections import Counter

PAT = re.compile(r'^\s*(\d+):\s+(.*?)\s+(ok|FAILED|skipped|expected failure)(\s*\(.*)?\s*$')


def parse(path):
    d = {}
    for line in open(path, encoding='utf-8', errors='replace'):
        m = PAT.match(line.rstrip('\n'))
        if m:
            d[int(m.group(1))] = (m.group(2).strip(), m.group(3))
    return d


def main():
    b, a = parse(sys.argv[1]), parse(sys.argv[2])
    cb = Counter(s for _, s in b.values())
    ca = Counter(s for _, s in a.values())
    print("before: %d tests %s" % (len(b), dict(cb)))
    print("after:  %d tests %s" % (len(a), dict(ca)))
    diffs = []
    for n in sorted(set(b) | set(a)):
        if n not in b:
            diffs.append((n, 'MISSING_BEFORE', a[n][1]))
        elif n not in a:
            diffs.append((n, b[n][1], 'MISSING_AFTER'))
        elif b[n][1] != a[n][1]:
            diffs.append((n, b[n][1], a[n][1], b[n][0]))
    for d in diffs:
        print("DIFF", d)
    print("per-test differences: %d" % len(diffs))
    sys.exit(1 if diffs else 0)


if __name__ == "__main__":
    main()
