#!/usr/bin/env python3
"""Compare the OpenEXR ctest suite between two builds, per test.

Usage: preview16588_compare_tests.py BEFORE.log AFTER.log [OUT.log]

Each input is the output of `ctest -V`.  The per-test result is read from the
ctest summary lines of the form `N/M Test #K: NAME ... Passed` or
`... ***Failed`.  The script prints one line per test with its result on each
build, then the tests whose result differs and the pass/fail counts.  A test
counts as differing only when its Passed/Failed result is not the same on both
builds.  Exit status is 1 if any test differs.
"""
import re
import sys
from pathlib import Path

LINE = re.compile(r"Test\s+#(\d+):\s+(\S+)\s+\.*\s*(Passed|\*\*\*Failed|Failed|\*\*\*Timeout)")


def results(path):
    out = {}
    for line in Path(path).read_text(errors="replace").splitlines():
        m = LINE.search(line)
        if m:
            name = m.group(2)
            res = "Passed" if m.group(3) == "Passed" else "Failed"
            out[name] = res
    return out


def main():
    before = results(sys.argv[1])
    after = results(sys.argv[2])
    out = open(sys.argv[3], "w") if len(sys.argv) > 3 else sys.stdout
    names = sorted(set(before) | set(after))
    diff = []
    for n in names:
        b = before.get(n, "MISSING")
        a = after.get(n, "MISSING")
        print(f"{n} before={b} after={a}", file=out)
        if b != a:
            diff.append(n)
    print(f"--- {len(names)} tests; "
          f"before {sum(v=='Passed' for v in before.values())} passed / "
          f"{sum(v=='Failed' for v in before.values())} failed; "
          f"after {sum(v=='Passed' for v in after.values())} passed / "
          f"{sum(v=='Failed' for v in after.values())} failed", file=out)
    if diff:
        print("DIFFERING: " + ", ".join(diff), file=out)
    else:
        print("DIFFERING: none", file=out)
    if out is not sys.stdout:
        out.close()
    sys.exit(1 if diff else 0)


if __name__ == "__main__":
    main()
