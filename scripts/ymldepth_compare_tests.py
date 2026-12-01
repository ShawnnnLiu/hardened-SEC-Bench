#!/usr/bin/env python3
"""Compare two yaml-cpp gtest run-tests logs per test.

Usage: python3 ymldepth_compare_tests.py BEFORE.log AFTER.log OUT.log

Reads the per-test result lines of each gtest log ("[       OK ] Suite.Test"
or "[  FAILED  ] Suite.Test") and writes OUT.log with one line per test
"<Suite.Test> <before> <after>", then the tests whose result differs and the
totals. Counts come from the per-test lines, not from word matches.
"""
import re
import sys
from pathlib import Path

LINE = re.compile(r"^\[\s+(OK|FAILED)\s+\]\s+(\S+)")


def results(path):
    out = {}
    for line in Path(path).read_text(errors="replace").splitlines():
        m = LINE.match(line)
        if m:
            status, name = m.group(1), m.group(2).rstrip(",")
            out[name] = status
    return out


def main():
    before = results(sys.argv[1])
    after = results(sys.argv[2])
    out = Path(sys.argv[3])
    names = sorted(set(before) | set(after))
    lines = []
    diffs = []
    for n in names:
        b = before.get(n, "ABSENT")
        a = after.get(n, "ABSENT")
        lines.append(f"{n} {b} {a}")
        if b != a:
            diffs.append(f"{n} {b} {a}")
    body = ["# per-test comparison: <test> <before> <after>"]
    body += lines
    body.append("")
    body.append(f"before: {len(before)} tests, "
                f"{sum(v == 'OK' for v in before.values())} OK, "
                f"{sum(v == 'FAILED' for v in before.values())} FAILED")
    body.append(f"after:  {len(after)} tests, "
                f"{sum(v == 'OK' for v in after.values())} OK, "
                f"{sum(v == 'FAILED' for v in after.values())} FAILED")
    body.append(f"differing tests: {len(diffs)}")
    body += diffs
    out.write_text("\n".join(body) + "\n")
    print(f"before {len(before)} / after {len(after)} tests, {len(diffs)} differing")


if __name__ == "__main__":
    main()
