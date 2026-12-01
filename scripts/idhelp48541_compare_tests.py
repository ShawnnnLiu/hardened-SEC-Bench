#!/usr/bin/env python3
"""Build a per-test comparison across builds for imagemagick.cve-2022-48541.

Usage: idhelp48541_compare_tests.py LOGDIR NAME=tests_before.log NAME=... [...]

Each tests_<build>.log holds, after a "=== PER-TEST TRS RESULTS ===" marker,
lines of the form `TRS <test-base> <comma-joined :test-result: values>`
(written by scripts/idhelp48541_run_tests.sh).  This script reads the TRS
lines of each named log, prints one line per test with its result on each
build, then the tests whose result differs between builds, then the per-build
counts (PASS/FAIL/SKIP/ERROR/XFAIL totals over the TAP subtests).  Numbers in
the note come from this script, not from memory.  Topic prefix idhelp48541_.
"""
import re
import sys
from collections import Counter, OrderedDict
from pathlib import Path


def load(path):
    out = OrderedDict()
    seen = False
    for line in Path(path).read_text(errors="replace").splitlines():
        if line.startswith("=== PER-TEST TRS RESULTS ==="):
            seen = True
            continue
        if not seen:
            continue
        m = re.match(r"^TRS (\S+) (.*)$", line)
        if not m:
            continue
        name = m.group(1)
        results = [r for r in m.group(2).split(",") if r.strip()]
        out[name] = results
    return out


def summarize(results):
    c = Counter()
    for test in results.values():
        for r in test:
            c[r.strip().upper()] += 1
    return c


def main():
    logdir = Path(sys.argv[1])
    builds = OrderedDict()
    for arg in sys.argv[2:]:
        name, fn = arg.split("=", 1)
        builds[name] = load(logdir / fn)
    alltests = []
    for b in builds.values():
        for t in b:
            if t not in alltests:
                alltests.append(t)
    names = list(builds)
    print("per-test TAP :test-result: tallies across builds: " + ", ".join(names))
    print("test\t" + "\t".join(names))
    diffs = []
    for t in sorted(alltests):
        cells = []
        for b in names:
            res = builds[b].get(t)
            cells.append("/".join(Counter(r.strip() for r in res).elements()) if res else "MISSING")
        print(f"{t}\t" + "\t".join(cells))
        # a difference in the multiset of per-subtest results
        multisets = [tuple(sorted(r.strip() for r in builds[b].get(t, []))) for b in names]
        if len(set(multisets)) > 1:
            diffs.append((t, cells))
    print("\n=== DIFFERING TESTS (per-subtest result multiset differs between builds) ===")
    if not diffs:
        print("none: every test has the same per-subtest result multiset on every build")
    for t, cells in diffs:
        print(f"{t}\t" + "\t".join(cells))
    print("\n=== PER-BUILD SUBTEST RESULT COUNTS ===")
    for b in names:
        c = summarize(builds[b])
        total = sum(c.values())
        print(f"{b}: total {total}, " + ", ".join(f"{k} {v}" for k, v in sorted(c.items())))


if __name__ == "__main__":
    main()
