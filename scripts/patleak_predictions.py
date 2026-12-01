#!/usr/bin/env python3
"""Emit scripts/patleak_predictions.tsv for imagemagick.cve-2018-5246.

Provenance (BRIEF point 4): the classes are derived from the stated invariant
(ReadPATTERNImage must destroy the blob_info it clones on every exit path; the
only early-exit is the blob==NULL 'UnrecognizedImageFormat' branch) read from
coders/pattern.c at the base commit, and cross-checked against ad-hoc single
command probes run during mechanism analysis before the formal case matrix was
run. It is therefore a consistency check against the case runner, not a blind
pre-registration.

Two models:
  ours  every pattern name that matches no built-in reaches the blob==NULL
        branch and leaks on the base; the developer patch destroys blob_info
        there, so all such cases are clean after; valid names take the normal
        exit and never leak. The assertion marker fires on exactly the
        blob==NULL branch, so on every invalid case on both instrumented
        builds (the leak's fix is a cleanup at the same branch, which is still
        reached after the fix; LeakSanitizer gives the before/after
        discrimination).
  dev   the developer's model from the commit/issue: a leak in ReadPATTERNImage
        when the pattern format is unrecognized, fixed by destroying blob_info
        before the throw. The defect has a single branch, so the developer
        model covers every invalid case and predicts the same as ours.

Columns: case  ours:before ours:after ours:assert_before ours:assert_after
              dev:before dev:after
"""
import sys

# invalid names reach the blob==NULL leaking branch; route-invalid and the
# -size invalid neighbour reach it too.
INVALID = [
    "inv_nosuch", "inv_empty", "inv_zzz", "inv_check_prefix", "inv_check_suffix",
    "inv_numeric", "inv_space", "inv_longname",
    "route_poc_montage", "route_convert", "route_identify", "size_invalid",
]
VALID = [
    "val_checkerboard", "val_bricks", "val_circles", "val_gray0",
    "val_lc_checker", "val_lc_bricks", "route_montage_val", "size_valid",
]
ORDER = [
    "inv_nosuch", "inv_empty", "inv_zzz", "inv_check_prefix", "inv_check_suffix",
    "inv_numeric", "inv_space", "inv_longname",
    "val_checkerboard", "val_bricks", "val_circles", "val_gray0",
    "val_lc_checker", "val_lc_bricks",
    "route_poc_montage", "route_convert", "route_identify", "route_montage_val",
    "size_valid", "size_invalid",
]

COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]


def row(name):
    inv = name in INVALID
    return {
        "ours:before": "ASAN" if inv else "OK",
        "ours:after": "OK",
        "ours:assert_before": "INV" if inv else "OK",
        "ours:assert_after": "INV" if inv else "OK",
        "dev:before": "ASAN" if inv else "OK",
        "dev:after": "OK",
    }


def main():
    sys.stdout.write("case\t" + "\t".join(COLS) + "\n")
    for name in ORDER:
        r = row(name)
        sys.stdout.write(name + "\t" + "\t".join(r[c] for c in COLS) + "\n")


if __name__ == "__main__":
    main()
