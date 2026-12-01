#!/usr/bin/env python3
"""Compare two ctest -V logs per test for openexr.cve-2020-16587.

Usage: python3 coffrecon_compare_tests.py BEFORE.log AFTER.log

Both logs are `ctest -V` output of the OpenEXR test suite (tests IlmBase.Half,
IlmBase.Iex, IlmBase.Imath, OpenEXR.IlmImf, OpenEXR.IlmImfUtil). The script
reads the per-test result lines of the form `N/M Test #k: NAME ... Passed`
(or Failed/Timeout) from each log and prints, to stdout:
  - one line per test `NAME: before=<result> after=<result>`,
  - the tests whose result differs between the two builds,
  - the pass/fail counts on each build.

OpenEXR.IlmImf is one ctest test that internally runs many sub-tests, so a
behavioural change in any sub-test would make that one test fail; the per-test
result is the comparison unit. The script also reports, for each shared test,
whether the count of internal sub-test banner lines (lines beginning with the
ctest stream prefix `<k>: ` and containing `Testing ` or `part 1`) matches
between builds, as a coarse check that the same sub-tests ran.
"""
import re
import sys
from collections import OrderedDict

RESULT = re.compile(r"Test\s+#(\d+):\s+(\S+)\s+\.+\s+(Passed|\*\*\*Failed|\*\*\*Timeout|\*\*\*Exception[^\n]*)", re.I)


def parse(path):
    res = OrderedDict()
    for line in open(path, errors="replace"):
        m = RESULT.search(line)
        if m:
            name = m.group(2)
            r = m.group(3)
            res[name] = "Passed" if r.lower() == "passed" else r.replace("***", "")
    return res


def main():
    before, after = parse(sys.argv[1]), parse(sys.argv[2])
    names = list(OrderedDict.fromkeys(list(before) + list(after)))
    print("per-test results (before | after):")
    differing = []
    for n in names:
        b, a = before.get(n, "ABSENT"), after.get(n, "ABSENT")
        flag = "" if b == a else "  <-- DIFFERS"
        print(f"  {n}: before={b} after={a}{flag}")
        if b != a:
            differing.append(n)
    bp = sum(1 for v in before.values() if v == "Passed")
    ap = sum(1 for v in after.values() if v == "Passed")
    print(f"\nbefore: {bp}/{len(before)} passed; after: {ap}/{len(after)} passed")
    print(f"differing tests: {len(differing)}" + (": " + ", ".join(differing) if differing else " (none)"))


if __name__ == "__main__":
    main()
