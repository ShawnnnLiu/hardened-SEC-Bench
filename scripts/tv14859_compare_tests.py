#!/usr/bin/env python3
"""Compare the exiv2.cve-2017-14859 per-test outputs of two builds.

Usage: tv14859_compare_tests.py BEFORE_DIR AFTER_DIR

Each directory holds <test>.out files (full stdout+stderr of a test driver)
and a results.tsv. Volatile fields that vary run to run on an ASan build and
say nothing about the source change are normalised before comparison:
hex pointers (0x...), AddressSanitizer/LeakSanitizer process ids (==N==),
binary load offsets (+0x...), and the version-test clock line (time=HH:MM:SS).
For each test the script prints the self-reported class on each build and
whether the normalised outputs are identical (SAME) or still differ (DIFFER).
It then lists the tests whose normalised output differs and the counts.
Exit status is 1 if any normalised output differs.
"""
import re
import sys
from pathlib import Path

HEX = re.compile(r"0x[0-9a-fA-F]+")
PID = re.compile(r"==\d+==")
TIME = re.compile(r"time=\d{2}:\d{2}:\d{2}")
THREAD = re.compile(r"T\d+\)")


def norm(text):
    text = HEX.sub("0xADDR", text)
    text = PID.sub("==PID==", text)
    text = TIME.sub("time=HH:MM:SS", text)
    text = THREAD.sub("TN)", text)
    return text


def results(d):
    out = {}
    p = d / "results.tsv"
    if p.exists():
        for line in p.read_text().splitlines():
            f = line.split("\t")
            if len(f) >= 3:
                out[f[0]] = (f[1], f[2])
    return out


def main():
    before, after = Path(sys.argv[1]), Path(sys.argv[2])
    rb, ra = results(before), results(after)
    tests = sorted(set(p.stem for p in before.glob("*.out")) |
                   set(p.stem for p in after.glob("*.out")))
    differ = []
    print(f"{'test':<18} {'before(rc,cls)':<20} {'after(rc,cls)':<20} normalised")
    for t in tests:
        fb, fa = before / f"{t}.out", after / f"{t}.out"
        tb = norm(fb.read_text(errors="replace")) if fb.exists() else "<missing>"
        ta = norm(fa.read_text(errors="replace")) if fa.exists() else "<missing>"
        same = "SAME" if tb == ta else "DIFFER"
        if same == "DIFFER":
            differ.append(t)
        b = ",".join(rb.get(t, ("?", "?")))
        a = ",".join(ra.get(t, ("?", "?")))
        print(f"{t:<18} {b:<20} {a:<20} {same}")
    print()
    print(f"tests: {len(tests)}; normalised-identical: {len(tests) - len(differ)}; "
          f"normalised-differ: {len(differ)}")
    if differ:
        print("differing after normalisation: " + ", ".join(differ))
    sys.exit(1 if differ else 0)


if __name__ == "__main__":
    main()
