#!/usr/bin/env python3
"""Compare mruby mrbtest -v output per test between two run logs.

Usage: python3 sprintfovf_compare_tests.py BEFORE.log AFTER.log

Each log is the output of scripts/sprintfovf_run_tests.sh. The per-test
lines come from the `build/test/bin/mrbtest -v` section and have the form
`<name> : <marks>` where a mark of `.` is a pass and `F` a failure. The
script prints one line per test with its result on each build, then the
tests whose result differs, then the totals (OK/KO/Crash) parsed from each
log's mrbtest -v summary. It reads only the verbose (second) mrbtest block
of each file.
"""
import re
import sys
from pathlib import Path

VERBOSE_MARK = "--- build/test/bin/mrbtest -v"
LINE = re.compile(r"^(.*?) : ([.FE]+)\s*$")
TOTAL = re.compile(r"^(Total|   OK|   KO|Crash):\s*(\d+)")


def parse(path):
    text = Path(path).read_text(errors="replace").splitlines()
    # take the section after the last verbose marker
    idx = max(i for i, l in enumerate(text) if l.startswith(VERBOSE_MARK))
    block = text[idx + 1:]
    tests = {}
    totals = {}
    for l in block:
        m = LINE.match(l)
        if m:
            name, marks = m.group(1).strip(), m.group(2)
            if not name or name.startswith("---"):
                continue
            res = "OK" if set(marks) <= {"."} else "FAIL"
            tests[name] = res
        mt = TOTAL.match(l)
        if mt:
            totals[mt.group(1).strip()] = int(mt.group(2))
    return tests, totals


def main():
    before, after = parse(sys.argv[1]), parse(sys.argv[2])
    bt, btot = before
    at, atot = after
    names = sorted(set(bt) | set(at))
    print(f"per-test comparison: {len(names)} distinct test names")
    print(f"before totals: {btot}")
    print(f"after  totals: {atot}")
    print("--- one line per test (name | before | after)")
    diffs = []
    for n in names:
        b = bt.get(n, "ABSENT")
        a = at.get(n, "ABSENT")
        print(f"{n} | {b} | {a}")
        if b != a:
            diffs.append((n, b, a))
    print("--- differing tests")
    if not diffs:
        print("NONE: every test has the same result on both builds")
    else:
        for n, b, a in diffs:
            print(f"DIFF {n}: before={b} after={a}")
    print(f"--- counts: before OK={sum(1 for v in bt.values() if v=='OK')} "
          f"FAIL={sum(1 for v in bt.values() if v=='FAIL')} ; "
          f"after OK={sum(1 for v in at.values() if v=='OK')} "
          f"FAIL={sum(1 for v in at.values() if v=='FAIL')} ; "
          f"differing={len(diffs)}")


if __name__ == "__main__":
    main()
