#!/usr/bin/env python3
"""Parse exiv2 system_tests (runner.py -v) logs and compare them per test.

Usage: python3 isospeed_compare_tests.py BEFORE.log AFTER.log

The unittest verbose output writes one "test_x (id)" line followed by a
line whose tail is the status (ok, ERROR, FAIL, or "skipped '<why>'").
The two lines are paired into {id: status}. The script prints per-build
status totals, the count of identical and differing tests, and one line
per differing test. Exit status is 1 if any test differs.
"""
import re
import sys
from pathlib import Path

ID = re.compile(r"^(test_\w+) \((.+?)\)\s*$")
STATUS = re.compile(r"\.\.\. (ok|ERROR|FAIL|skipped.*)\s*$")


def parse(path):
    lines = Path(path).read_text().splitlines()
    out = {}
    i = 0
    while i < len(lines):
        m = ID.match(lines[i])
        if m and i + 1 < len(lines):
            s = STATUS.search(lines[i + 1])
            status = s.group(1) if s else "?"
            if status.startswith("skipped"):
                status = "skipped"
            out[m.group(2)] = status
            i += 2
        else:
            i += 1
    return out


def totals(d):
    t = {}
    for v in d.values():
        t[v] = t.get(v, 0) + 1
    return t


def main():
    before = parse(sys.argv[1])
    after = parse(sys.argv[2])
    print(f"before: {len(before)} tests {totals(before)}")
    print(f"after:  {len(after)} tests {totals(after)}")
    ids = sorted(set(before) | set(after))
    diffs = []
    for i in ids:
        b = before.get(i, "<absent>")
        a = after.get(i, "<absent>")
        if b != a:
            diffs.append((i, b, a))
    print(f"identical: {len(ids) - len(diffs)}  differing: {len(diffs)}")
    for i, b, a in diffs:
        print(f"DIFF {i}: before={b} after={a}")
    return 1 if diffs else 0


if __name__ == "__main__":
    sys.exit(main())
