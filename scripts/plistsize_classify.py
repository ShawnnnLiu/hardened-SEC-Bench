#!/usr/bin/env python3
"""Classify libplist.cve-2017-5545 case runs into OK / WRONG / ASAN / INV.

Usage: python3 scripts/plistsize_classify.py OUTDIR MANIFEST VARIANT [--ref REFDIR]

Reads OUTDIR/variants/<VARIANT>.raw/<case>.log (combined output), .out (stdout)
and .err for every case in MANIFEST, and writes
OUTDIR/variants/<VARIANT>.cases.log with one "<case> <CLASS>" line per case.

CLASS:
  ASAN  the combined output holds an AddressSanitizer or LeakSanitizer report
  INV   the combined output holds a <NAME>-INVARIANT marker (assertion variant)
  WRONG a valid case (kind=valid) whose stdout differs from the reference
        (--ref REFDIR, the before-variant raw dir); detects a patch-introduced
        regression on input the base converts
  OK    otherwise (no sanitizer report; valid case matches the reference, or a
        short case simply did not crash)

A short case (kind=short) has no valid conversion, so it is OK whenever no
sanitizer report and no marker appear; it is never WRONG.
"""
import sys
from pathlib import Path

SAN = ("ERROR: AddressSanitizer", "ERROR: LeakSanitizer",
       "AddressSanitizer:", "LeakSanitizer:", "runtime error:")
MARK = "-INVARIANT"


def main():
    outdir = Path(sys.argv[1])
    manifest = Path(sys.argv[2])
    variant = sys.argv[3]
    ref = None
    if "--ref" in sys.argv:
        ref = Path(sys.argv[sys.argv.index("--ref") + 1])
    raw = outdir / "variants" / f"{variant}.raw"
    lines = []
    for row in manifest.read_text().splitlines():
        if not row.strip():
            continue
        name, kind, size, desc = row.split("\t", 3)
        log = (raw / f"{name}.log").read_text(errors="replace")
        out = (raw / f"{name}.out").read_bytes()
        if MARK in log:
            cls = "INV " + next((l for l in log.splitlines() if MARK in l), "")
        elif any(s in log for s in SAN):
            kind_san = "LeakSanitizer" if "LeakSanitizer" in log else "AddressSanitizer"
            cls = f"ASAN {kind_san}"
        elif kind == "valid" and ref is not None:
            refout = (ref / f"{name}.out").read_bytes()
            cls = "OK" if out == refout else "WRONG output-differs-from-reference"
        else:
            cls = "OK"
        lines.append(f"{name} {cls}")
    dest = outdir / "variants" / f"{variant}.cases.log"
    dest.write_text("\n".join(lines) + "\n")
    sys.stdout.write(dest.read_text())


if __name__ == "__main__":
    main()
