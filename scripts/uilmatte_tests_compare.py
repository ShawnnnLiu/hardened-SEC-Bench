#!/usr/bin/env python3
"""Compare TAP per-test results of make check across builds.

Usage: python3 uilmatte_tests_compare.py LABEL=LOGFILE [LABEL=LOGFILE ...]

Each LOGFILE is a make-check log holding automake TAP lines of the form
"<RESULT>: <test>.tap <subtest>" (RESULT in PASS, FAIL, SKIP, XFAIL, XPASS,
ERROR). Prints one line per (test, subtest) with its result under each
label, then the tests whose result differs between labels, then per-label
totals. A test that passes under the first label and fails under another is
the only kind that counts as a regression of the patch.
"""
import re
import sys
from collections import OrderedDict

LINE = re.compile(r"^(PASS|FAIL|SKIP|XFAIL|XPASS|ERROR):\s+(\S+)\s+(\d+)\s*$")


def parse(path):
    res = {}
    for line in open(path, errors="replace"):
        m = LINE.match(line)
        if m:
            res[(m.group(2), int(m.group(3)))] = m.group(1)
    return res


def main():
    labels, data = [], {}
    for arg in sys.argv[1:]:
        label, path = arg.split("=", 1)
        labels.append(label)
        data[label] = parse(path)
    keys = sorted(set().union(*[set(d) for d in data.values()]),
                  key=lambda k: (k[0], k[1]))
    print("# per-test results: test subtest | " + " | ".join(labels))
    diffs = []
    for k in keys:
        cells = [data[l].get(k, "-") for l in labels]
        print(f"{k[0]} {k[1]} | " + " | ".join(cells))
        if len(set(cells)) > 1:
            diffs.append((k, cells))
    print()
    if diffs:
        print("# differing tests:")
        for k, cells in diffs:
            print(f"  {k[0]} {k[1]} | " + " | ".join(f"{l}={c}" for l, c in zip(labels, cells)))
    else:
        print("# differing tests: none (per-test results identical across all builds)")
    print()
    for l in labels:
        c = {}
        for v in data[l].values():
            c[v] = c.get(v, 0) + 1
        total = sum(c.values())
        print(f"# {l}: TOTAL {total} " + ", ".join(f"{k} {v}" for k, v in sorted(c.items())))


if __name__ == "__main__":
    main()
