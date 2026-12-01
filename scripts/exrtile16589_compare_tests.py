#!/usr/bin/env python3
"""Compare OpenEXR ctest results between two builds, per test.

Usage: python3 exrtile16589_compare_tests.py BEFORE.log AFTER.log OUT.log

BEFORE.log and AFTER.log are ctest console logs (as produced by
`ctest --output-on-failure`).  Each test line of the form

    1/5 Test #1: IlmBase.Half .......   Passed    1.60 sec

is parsed into a per-test result (Passed / Failed / "***Failed" / Timeout /
Not Run).  OUT.log lists, sorted by test name, one line per test with the
result on each build, then the tests whose result differs, then the counts
(tests, identical, differing) on each build.  Exit status is 1 if any test
differs.
"""
import re
import sys
from pathlib import Path

LINE = re.compile(r"Test\s+#(\d+):\s+(\S+)\s+\.+\**\s*(Passed|Failed|\*\*\*Failed|\*\*\*Timeout|Not Run|Timeout)", re.I)


def parse(path):
    res = {}
    for line in Path(path).read_text(errors="replace").splitlines():
        m = LINE.search(line)
        if m:
            res[m.group(2)] = m.group(3).replace("***", "").strip()
    return res


def main():
    before, after, out = parse(sys.argv[1]), parse(sys.argv[2]), Path(sys.argv[3])
    names = sorted(set(before) | set(after))
    diff = []
    lines = []
    for n in names:
        b, a = before.get(n, "ABSENT"), after.get(n, "ABSENT")
        lines.append("%-24s before=%-8s after=%-8s%s" % (n, b, a, "" if b == a else "  <<< DIFF"))
        if b != a:
            diff.append(n)
    with out.open("w") as f:
        f.write("\n".join(lines) + "\n\n")
        f.write("differing tests: %s\n" % (", ".join(diff) if diff else "none"))
        f.write("before: %d tests, %d passed\n" %
                (len(before), sum(1 for v in before.values() if v.lower() == "passed")))
        f.write("after:  %d tests, %d passed\n" %
                (len(after), sum(1 for v in after.values() if v.lower() == "passed")))
        f.write("identical: %d, differing: %d\n" % (len(names) - len(diff), len(diff)))
    print(out.read_text())
    sys.exit(1 if diff else 0)


if __name__ == "__main__":
    main()
