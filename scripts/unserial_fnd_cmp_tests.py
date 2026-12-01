#!/usr/bin/env python3
"""Compare two run-tests.php logs for php.cve-2017-12933 per test.

Usage: unserial_fnd_cmp_tests.py BEFORE.log AFTER.log

Each log is produced by scripts/unserial_fnd_run_tests.sh and holds per-test
status lines of the form `STATUS description [relative/path.phpt]`. The script
builds a map path -> status for each log, prints the totals per status, and
lists every test whose status differs between the two logs. Exit status is 1
if any test differs, else 0. Numbers printed here are the ones used in the
note and the row; they come from the logs, not from memory.
"""
import re
import sys
from collections import Counter
from pathlib import Path

LINE = re.compile(r"^(PASS|FAIL|XFAIL|XLEAK|SKIP|WARN|BORK|LEAK|REDIRECT)\s+.*\[([^\]]+\.phpt)\]")


def parse(path):
    out = {}
    for line in Path(path).read_text(errors="replace").splitlines():
        m = LINE.match(line)
        if m:
            status, test = m.group(1), m.group(2)
            # last status wins (a redirected test may appear twice)
            out[test] = status
    return out


def main():
    a, b = parse(sys.argv[1]), parse(sys.argv[2])
    ca, cb = Counter(a.values()), Counter(b.values())
    keys = sorted(set(ca) | set(cb))
    print(f"{'status':<10} {'before':>8} {'after':>8}")
    for k in keys:
        print(f"{k:<10} {ca.get(k,0):>8} {cb.get(k,0):>8}")
    print(f"{'TOTAL':<10} {sum(ca.values()):>8} {sum(cb.values()):>8}")
    alltests = sorted(set(a) | set(b))
    diffs = [(t, a.get(t, "-"), b.get(t, "-")) for t in alltests if a.get(t) != b.get(t)]
    print(f"\nper-test differences: {len(diffs)}")
    for t, sa, sb in diffs:
        print(f"  {t}: before={sa} after={sb}")
    sys.exit(1 if diffs else 0)


if __name__ == "__main__":
    main()
