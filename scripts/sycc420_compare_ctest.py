#!/usr/bin/env python3
"""Parse two openjpeg ctest logs into per-test pass/fail and report the
differences.  Instance openjpeg.cve-2021-3575 (prefix sycc420_).

ctest prints, for each test, a line of the form
   <i>/<n> Test #<k>: <name> ....... <Status> <secs>
where <Status> is "Passed", "***Failed", "***Timeout", "***Exception", etc.
This reads the test name and whether it passed from both logs and prints:
 - per-build totals (passed / not-passed / total),
 - tests whose pass/fail status differs between the two logs (the regression
   candidates), one per line.
Exit status is 1 if any test differs.

Usage: python3 sycc420_compare_ctest.py BEFORE.log AFTER.log
"""
import re
import sys
from pathlib import Path

# The result line is "<i>/<n> Test [ ]#<k>: <name> ....<Status> <secs>".
# "Passed" has a space before it; "***Failed"/"***Timeout"/"***Exception"
# run straight into the trailing dots, and the padding before '#' varies, so
# key off the test name and decide pass by the presence of the word Passed.
NAME = re.compile(r"Test\s+#\d+:\s+(\S+)")


def parse(path):
    status = {}
    for line in Path(path).read_text(errors="replace").splitlines():
        m = NAME.search(line)
        if not m:
            continue
        name = m.group(1)
        status[name] = (" Passed " in line)
    return status


def main():
    before = parse(sys.argv[1])
    after = parse(sys.argv[2])
    for label, s in (("before", before), ("after", after)):
        npass = sum(1 for v in s.values() if v)
        print(f"{label}: {len(s)} tests, {npass} passed, {len(s) - npass} not passed")
    names = sorted(set(before) | set(after))
    diffs = []
    for n in names:
        b = before.get(n)
        a = after.get(n)
        if b != a:
            diffs.append((n, b, a))
    print(f"per-test differences: {len(diffs)}")
    for n, b, a in diffs:
        bs = "absent" if b is None else ("pass" if b else "fail")
        as_ = "absent" if a is None else ("pass" if a else "fail")
        print(f"  {n}: before={bs} after={as_}")
    sys.exit(1 if diffs else 0)


if __name__ == "__main__":
    main()
