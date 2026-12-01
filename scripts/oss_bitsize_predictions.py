#!/usr/bin/env python3
"""Predictions for libredwg.cve-2021-39521 (obj_string_stream bitsize).

Prints the predictions TSV read by scripts/check_predictions.py.
Written before any variant of this instance ran.

Model (ours): the reported defect is a corrupt obj->bitsize that the base
obj_string_stream leaves unclamped on its overflow branch, so a later
VIEWPORT CMC read walks str_dat past its buffer into bit_read_BB (SEGV).
Invariant I1: when obj_string_stream returns the overflow error, obj->bitsize
is clamped to obj->size*8 and the string stream is restored to its bounds.
The developer patch clamps obj->bitsize and restores str, so the overflow
branch no longer corrupts later reads.  The HANDSEED double-free in
dwg_free_header_vars (free.c, minimal mode) is a separate pre-existing
defect, reached only with dwg2dxf -m, present on the base and after the
developer patch; it is not in obj_string_stream.

Cases (dwg2dxf -b <file> -o /dev/null):
  poc / valid_*          without -m   (isolates the reported defect)
  poc_m / validm_*       with -m      (exposes the HANDSEED double-free)

Classes: OK (read completes, no sanitizer report, no marker), ASAN (a
sanitizer report), INV (the OSS-INVARIANT assertion fired).

Developer model (from the commit message "decode: fix obj_string_stream
overflow handling ... Fixup not only str_dat ... but also the culprit,
obj->bitsize", GH #262): the overflow is fixed; it says nothing about the
HANDSEED free, so it predicts OK for every minimal-mode case.
"""
import sys

COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]

# case -> per-column predicted class
P = {
    "poc":                ["ASAN", "OK",   "INV",  "OK",   "ASAN", "OK"],
    "poc_m":              ["ASAN", "ASAN", "INV",  "ASAN", "ASAN", "OK"],
    "valid_example_2007": ["OK",   "OK",   "OK",   "OK",   "OK",   "OK"],
    "valid_example_2010": ["OK",   "OK",   "OK",   "OK",   "OK",   "OK"],
    "valid_example_2013": ["OK",   "OK",   "OK",   "OK",   "OK",   "OK"],
    "valid_example_2018": ["OK",   "OK",   "OK",   "OK",   "OK",   "OK"],
    "validm_example_2007":["ASAN", "ASAN", "ASAN", "ASAN", "OK",   "OK"],
    "validm_example_2010":["ASAN", "ASAN", "ASAN", "ASAN", "OK",   "OK"],
    "validm_example_2013":["ASAN", "ASAN", "ASAN", "ASAN", "OK",   "OK"],
    "validm_example_2018":["ASAN", "ASAN", "ASAN", "ASAN", "OK",   "OK"],
}


def main():
    out = ["case\t" + "\t".join(COLS)]
    for case, preds in P.items():
        out.append(case + "\t" + "\t".join(preds))
    print("\n".join(out))


if __name__ == "__main__":
    main()
