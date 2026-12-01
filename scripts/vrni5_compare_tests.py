#!/usr/bin/env python3
"""Compare two matio autotest `make check` logs per test.

Usage: python3 vrni5_compare_tests.py BEFORE.log AFTER.log

Each test line of the autotest suite looks like
"  123: description of the test            ok" with a trailing status of
ok, FAILED (file:line), skipped (...) or expected failure.  The script
parses (number, description, status-class) from each log, prints the
per-class totals for each log, and lists every test whose status-class
differs between the two logs (by test number, with its description).  It
exits 1 if any test differs, else 0.
"""
import re
import sys
from pathlib import Path

LINE = re.compile(
    r"^\s*(\d+):\s+(.*?)\s+(ok|FAILED|skipped|expected failure)"
    r"(?:\s+\([^)]*\))?\s*$")


def parse(path):
    out = {}
    for line in Path(path).read_text(errors="replace").splitlines():
        m = LINE.match(line)
        if m:
            num = int(m.group(1))
            out[num] = (m.group(2).strip(), m.group(3))
    return out


def totals(d):
    c = {}
    for _, st in d.values():
        c[st] = c.get(st, 0) + 1
    return c


def main():
    a, b = parse(sys.argv[1]), parse(sys.argv[2])
    print(f"before: {len(a)} tests, {totals(a)}")
    print(f"after:  {len(b)} tests, {totals(b)}")
    nums = sorted(set(a) | set(b))
    diffs = 0
    for n in nums:
        va, vb = a.get(n), b.get(n)
        if va is None or vb is None:
            print(f"DIFF {n}: present before={va} after={vb}")
            diffs += 1
        elif va[1] != vb[1]:
            print(f"DIFF {n}: {va[0]!r} before={va[1]} after={vb[1]}")
            diffs += 1
    print(f"total tests: before {len(a)}, after {len(b)}; differing tests: {diffs}")
    sys.exit(1 if diffs else 0)


if __name__ == "__main__":
    main()
