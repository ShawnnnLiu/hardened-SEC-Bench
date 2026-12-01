#!/usr/bin/env python3
"""Per-test comparison of the libredwg.cve-2022-33034 regression suites.

Usage: copybytes_tests_compare.py LOGDIR > LOGDIR/tests_compare.log

Reads the per-test result lines (the "--- per-test results" section of
scripts/libredwg_run_tests.sh output) from LOGDIR/tests_{before,after,gold,
root}.log and the reruns tests_{after,root}_rerun.log, and prints, with no new
runs: the SUMMARY line of each log, a per-test table of the result on each
build, the list of tests that PASS on base and not on a build (the
PASS->FAIL regressions), and the counts.  Differences between a build and its
rerun are listed so a flaky test is visible.
"""
import sys
from pathlib import Path

ORDER = ("PASS", "FAIL", "SKIP", "XFAIL", "XPASS", "ERROR")


def load(path):
    d = {}
    if not path.exists():
        return d
    inblock = False
    for line in path.read_text(errors="replace").splitlines():
        if line.startswith("--- per-test results"):
            inblock = True
            continue
        if line.startswith("--- per-directory"):
            inblock = False
            continue
        if inblock:
            parts = line.rsplit(" ", 1)
            if len(parts) == 2 and parts[1] in ORDER:
                d[parts[0]] = parts[1]
    return d


def summary(path):
    if not path.exists():
        return "(missing)"
    for line in path.read_text(errors="replace").splitlines():
        if line.startswith("SUMMARY tests="):
            return line
    return "(no SUMMARY)"


def main():
    L = Path(sys.argv[1])
    builds = ["before", "after", "gold", "root"]
    res = {b: load(L / f"tests_{b}.log") for b in builds}
    rerun = {b: load(L / f"tests_{b}_rerun.log") for b in ("after", "root")}

    print("--- per-test comparison: base vs developer (fe03c5a) vs gold vs root (fe03c5a+83a71b1)")
    print("--- SUMMARY lines:")
    for b in builds:
        print(f"  {b:7}: {summary(L / f'tests_{b}.log')}")
    for b in ("after", "root"):
        print(f"  {b}_rerun: {summary(L / f'tests_{b}_rerun.log')}")

    names = sorted(set().union(*[set(res[b]) for b in builds]))
    print(f"\n--- per-test result (base / after / gold / root), {len(names)} tests")
    for n in names:
        row = " ".join(f"{b}={res[b].get(n,'-')}" for b in builds)
        mark = "" if (res['before'].get(n) == res['root'].get(n)) else "  <-- differs base vs root"
        print(f"  {n}: {row}{mark}")

    def regressions(b):
        return [n for n in names if res['before'].get(n) == 'PASS' and res[b].get(n) not in ('PASS', None)]

    for b in ("after", "gold", "root"):
        reg = regressions(b)
        print(f"\n--- tests that PASS on base and NOT on {b} ({len(reg)}):")
        for n in reg:
            print(f"  {n}: base=PASS {b}={res[b].get(n)}")

    print("\n--- rerun stability (a build vs its own rerun; listed lines = tests that differ):")
    for b in ("after", "root"):
        diff = [n for n in set(res[b]) | set(rerun[b]) if res[b].get(n) != rerun[b].get(n)]
        print(f"  {b}: {len(diff)} test(s) differ between run and rerun" + (": " + ", ".join(sorted(diff)) if diff else " (stable)"))

    def counts(b):
        from collections import Counter
        c = Counter(res[b].values())
        return " ".join(f"{k}={c.get(k,0)}" for k in ORDER)

    print("\n--- counts:")
    for b in builds:
        print(f"  {b:7}: {counts(b)}  (PASS->notPASS vs base: {len(regressions(b))})")


if __name__ == "__main__":
    main()
