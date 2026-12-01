#!/usr/bin/env python3
"""Compare two runs of the exiv2 v0.26 bash suite per test script, for the
exiv2.cve-2017-14857 before/after regression comparison.

Usage: python3 bktovfl_compare_tests.py BEFORE_DIR AFTER_DIR

Each directory holds one <script>.log per test script (from
scripts/bktovfl_run_tests.sh), ending in a line `<script> EXIT <rc>`.
A test script is classified `pass` when its own reportTest wrote
"all testcases passed." and no sanitizer or diff noise remains after
normalisation, else `diff`. The combined output of each script is
normalised to drop non-deterministic text (hex addresses, pids, thread
ids, leaked byte counts, ASan pc/bp/sp) so that two runs of the same build
compare equal; the normalised text of the two builds is then compared byte
for byte. The script prints one line per test script with its exit code and
pass/diff class on both builds and whether the normalised output is
identical, then the differing scripts and the counts. Exit status is 1 if
any script differs between the two builds.
"""
import re
import sys
from pathlib import Path

SCRIPTS = ["addmoddel.sh", "bugfixes-test.sh", "conversions.sh", "exifdata-test.sh",
           "exiv2-test.sh", "geotag-test.sh", "imagetest.sh", "icc-test.sh",
           "iotest.sh", "iptctest.sh", "iso65k-test.sh", "modify-test.sh",
           "path-test.sh", "preview-test.sh", "stringto-test.sh", "tiff-test.sh",
           "webp-test.sh", "write-test.sh", "write2-test.sh", "xmpparser-test.sh",
           "version-test.sh"]

SUBS = [
    (re.compile(r"0x[0-9a-fA-F]+"), "0xADDR"),
    (re.compile(r"==\d+=="), "==PID=="),
    (re.compile(r"thread T\d+"), "thread TN"),
    (re.compile(r"\b\d+ byte\(s\) leaked"), "N byte(s) leaked"),
    (re.compile(r"Direct leak of \d+ byte\(s\) in \d+ object\(s\)"),
     "Direct leak of N byte(s) in M object(s)"),
    (re.compile(r"Indirect leak of \d+ byte\(s\) in \d+ object\(s\)"),
     "Indirect leak of N byte(s) in M object(s)"),
    (re.compile(r"leaked in \d+ allocation\(s\)"), "leaked in M allocation(s)"),
    (re.compile(r"#\d+ "), "#N "),
]


def norm(text):
    out = []
    for line in text.splitlines():
        if re.match(r"^\S+\.sh EXIT \d+$", line):
            continue
        for rx, rep in SUBS:
            line = rx.sub(rep, line)
        out.append(line.rstrip())
    return "\n".join(out)


def classify(text):
    n = norm(text)
    noise = ("AddressSanitizer" in n or "LeakSanitizer" in n
             or re.search(r"^[<>]", n, re.M) or re.search(r"^\d+[ac]\d+", n, re.M))
    passed = "all testcases passed." in n
    if passed and not noise:
        return "pass"
    return "diff"


def exit_rc(text):
    m = re.search(r"EXIT (\d+)\s*$", text.strip())
    return m.group(1) if m else "?"


def main():
    bdir, adir = Path(sys.argv[1]), Path(sys.argv[2])
    differ = []
    print(f"{'script':<20} {'before':<18} {'after':<18} normalised")
    for s in SCRIPTS:
        bp, ap = bdir / f"{s}.log", adir / f"{s}.log"
        if not bp.exists() or not ap.exists():
            print(f"{s:<20} MISSING log")
            differ.append(s)
            continue
        bt, at = bp.read_text(errors="replace"), ap.read_text(errors="replace")
        bc, ac = classify(bt), classify(at)
        brc, arc = exit_rc(bt), exit_rc(at)
        same = norm(bt) == norm(at)
        tag = "identical" if same else "DIFFERS"
        print(f"{s:<20} {bc+'(rc='+brc+')':<18} {ac+'(rc='+arc+')':<18} {tag}")
        if bc != ac or brc != arc or not same:
            differ.append(s)
    print()
    if differ:
        print("differing scripts (class, rc, or normalised output): " + " ".join(differ))
    else:
        print("differing scripts: none")
    print(f"scripts: {len(SCRIPTS)}, differing between builds: {len(differ)}")
    return 1 if differ else 0


if __name__ == "__main__":
    sys.exit(main())
