#!/usr/bin/env python3
"""Derive predicted result classes for the openjpeg.cve-2017-14041 probe cases.

Usage: python3 pgxscan_predictions.py [--manifest cases.tsv]  # prints the TSV

Prints a predictions TSV for scripts/check_predictions.py with the columns
  case  ours:before  ours:after  ours:assert_before  ours:assert_after
        dev:before   dev:after
A cell is a predicted class: OK, WRONG, ASAN, INV.

ours model (the buffer-bound invariant): each %[...] scanset of the pgxtoimage
fscanf must write at most 31 characters (plus NUL) into its 32-byte buffer
(signtmp for the sign field, temp for the three whitespace fields). A field
run longer than 31 violates the invariant. Observed consequences on this image
(established by the exploratory base-build probes recorded in
scripts/pgxscan_cases.py):
  - the sign field (signtmp) overflow gives a clean AddressSanitizer
    stack-buffer-overflow report (ASAN on the base);
  - a leading-whitespace (temp) overflow of moderate size is not flagged by the
    ASan scanf interceptor and the parse continues, so the base silently
    accepts a malformed file (observed accept, expected reject -> WRONG);
  - a very long leading-whitespace run (about 2000) causes a hard SEGV
    (DEADLYSIGNAL, reported as AddressSanitizer -> ASAN on the base);
  - whitespace before a numeric field is absorbed by the following %d, so a
    bounded reader accepts it (accept on both builds), yet the field still
    exceeds 31 chars, so the invariant is violated (INV on assert_before).
The assertion variant observes every scanset field length uniformly, so it
fires INV on every case whose run exceeds 31 regardless of which buffer, and on
none after the fix.

dev model (from the commit title "pgxtoimage(): fix write stack buffer
overflow (#997)" and issue #997, which give no root-cause text beyond the
AddressSanitizer output): an unbounded scanf-style write of a long field
overflows the fixed buffer and crashes; bounding the scanset with width 31
fixes it. This crash-only model predicts a sanitizer report (ASAN) for every
over-long field and does not model the silent corruption of the whitespace
fields nor the benign absorption of whitespace before a number; after the fix
it predicts no crash and the oracle disposition (OK) for every case.
"""
import argparse
import sys

# family -> (ours: before, after, assert_before, assert_after)
OURS = {
    "valid":    ("OK",   "OK", "OK",  "OK"),
    "b31":      ("OK",   "OK", "OK",  "OK"),
    "sign":     ("ASAN", "OK", "INV", "OK"),
    "tsign":    ("ASAN", "OK", "INV", "OK"),
    "lead":     ("WRONG","OK", "INV", "OK"),
    "leadhuge": ("ASAN", "OK", "INV", "OK"),
    "wnum":     ("OK",   "OK", "INV", "OK"),
    "badmag":   ("OK",   "OK", "OK",  "OK"),
    "short":    ("OK",   "OK", "OK",  "OK"),
    "poc":      ("ASAN", "OK", "INV", "OK"),
}
# family -> (dev: before, after); the crash-only model predicts ASAN for any
# over-long field on the base and OK everywhere after the fix.
DEV = {
    "valid":    ("OK",   "OK"),
    "b31":      ("OK",   "OK"),
    "sign":     ("ASAN", "OK"),
    "tsign":    ("ASAN", "OK"),
    "lead":     ("ASAN", "OK"),
    "leadhuge": ("ASAN", "OK"),
    "wnum":     ("ASAN", "OK"),
    "badmag":   ("OK",   "OK"),
    "short":    ("OK",   "OK"),
    "poc":      ("ASAN", "OK"),
}


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--manifest", default=None,
                    help="cases.tsv to read case->family from; default: the built-in case list")
    a = ap.parse_args()
    if a.manifest:
        rows = []
        for line in open(a.manifest):
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 2 or parts[0] in ("name", ""):
                continue
            rows.append((parts[0], parts[1]))
    else:
        import importlib.util
        here = __file__.rsplit("/", 1)[0]
        spec = importlib.util.spec_from_file_location("pgxscan_cases", here + "/pgxscan_cases.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        rows = [(n, f) for (n, f, _e, _b) in mod.cases()]
    print("case\tours:before\tours:after\tours:assert_before\tours:assert_after\tdev:before\tdev:after")
    for name, fam in rows:
        o = OURS[fam]
        d = DEV[fam]
        print(f"{name}\t{o[0]}\t{o[1]}\t{o[2]}\t{o[3]}\t{d[0]}\t{d[1]}")


if __name__ == "__main__":
    main()
