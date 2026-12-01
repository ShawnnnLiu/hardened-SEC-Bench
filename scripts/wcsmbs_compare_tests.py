#!/usr/bin/env python3
"""Compare two libarchive test-suite logs per test and print tests_compare.log.

Usage: python3 wcsmbs_compare_tests.py BEFORE.log AFTER.log

Each input log is the output of scripts/wcsmbs_run_tests.sh; a per-test result
is a line "<label> <num>: <name> ... <status>" (status ok, ok (S), skip or
FAIL).  A test is classed FAIL when its line ends in FAIL, else pass (ok,
ok (S) and skip are runs that did not fail).  The test identity is
"<label>/<name>".  For every test seen in either log this prints one line
"<label>/<name> before=<r> after=<r>", then the SUMMARY line of each log, the
per-build pass/fail totals, and the tests whose result differs between the two
builds (or "no per-test differences").  A test present in only one log is
reported with "absent" for the missing build.
"""
import re
import sys
from pathlib import Path

LINE = re.compile(r"^(libarchive|bsdtar|bsdcpio|bsdcat)\s+\d+:\s+(\S+)\s+.*?(\S+)\s*$")


def results(path):
    out = {}
    for line in Path(path).read_text(errors="replace").splitlines():
        m = LINE.match(line.rstrip())
        if not m:
            continue
        label, name = m.group(1), m.group(2)
        status = "FAIL" if re.search(r"\bFAIL\s*$", line) else "pass"
        out[f"{label}/{name}"] = status
    return out


def summary(path):
    for line in Path(path).read_text(errors="replace").splitlines():
        if line.startswith("SUMMARY "):
            return line
    return "SUMMARY (not found)"


def main():
    before_log, after_log = sys.argv[1], sys.argv[2]
    b, a = results(before_log), results(after_log)
    names = sorted(set(b) | set(a))
    print(f"# before: {before_log}")
    print(f"# after:  {after_log}")
    print(f"# per-test lines: before={len(b)} after={len(a)} union={len(names)}")
    diffs = []
    for n in names:
        rb, ra = b.get(n, "absent"), a.get(n, "absent")
        print(f"{n} before={rb} after={ra}")
        if rb != ra:
            diffs.append((n, rb, ra))
    print("--- " + summary(before_log))
    print("--- " + summary(after_log))
    bp = sum(1 for v in b.values() if v == "pass")
    bf = sum(1 for v in b.values() if v == "FAIL")
    ap = sum(1 for v in a.values() if v == "pass")
    af = sum(1 for v in a.values() if v == "FAIL")
    print(f"--- totals before: pass={bp} FAIL={bf} ; after: pass={ap} FAIL={af}")
    if diffs:
        print(f"--- {len(diffs)} differing test(s):")
        for n, rb, ra in diffs:
            print(f"    {n} before={rb} after={ra}")
    else:
        print("--- no per-test differences")


if __name__ == "__main__":
    main()
