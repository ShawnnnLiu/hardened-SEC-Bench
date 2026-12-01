#!/usr/bin/env python3
"""Predicted result class per case for openjpeg.cve-2016-7445, two models.

Usage: python3 pnmhdr_predictions.py > pnmhdr_predictions.tsv

Columns: case, dev:before, dev:after, ours:before, ours:after,
ours:assert_before, ours:assert_after. A cell is OK, WRONG, ASAN, INV or -.
These are written before the pnmhdr_run_variant.sh case runs (2026-11-29);
checked by scripts/check_predictions.py against the variant case logs.

Exploratory probes made before writing these, on the base build only, not
kept as variant logs: one valid single-line file of each of P1-P6 and P7
(all loaded), one valid multi-line-header P6 (crash), one magic-only file
(rejected). They set the oracle (which formats opj_compress supports) and
the classifier strings; the 66-case run had not been made.

ours model (the root cause): opj_compress crashes iff read_pnm_header calls
skip_int (hence skip_white) with a NULL pointer, which happens in the
non-P7 width/height/maxval chain when a previous skip_int returned NULL
(the header line ended before an expected integer) and the result is passed
on without a check:
  - a blank first data line makes the width skip_int return NULL, so the
    following height skip_int gets NULL and crashes, for every format
    (family blank);
  - a line with only the width makes the height skip_int return NULL, so
    for P2/P3/P5/P6 the maxval skip_int gets NULL and crashes (families
    onlyw and vml for P2/P3/P5/P6, and the dataset poc);
  - P1/P4 break after width and height, so they never reach the crashing
    maxval skip_int; a valid multi-line P1/P4 file is instead wrongly
    rejected on the base (height read as 0), a non-crash wrong result that
    the fix repairs (family vml for P1/P4: WRONG before, OK after).
After the developer patch the skip_white NULL guard and the checked
read_pnm_header accept every valid file (single-line, one-line, multi-line,
whitespace, comment) and reject every malformed one without a crash, so
every case is OK, and the assertion fires on no case (assert_after).

dev model (from the commit message "Malformed PNM file could cause a crash
in opj_compress. Checks were added to prevent this. Fixes #843" and the
issue #843 analysis "variable s is unchecked after skip_int is called, a
null ptr will be passed to skip_int again"): a malformed PNM that omits a
header integer passes NULL to skip_int and crashes; the checks prevent it.
This predicts ASAN-before on exactly the NULL-to-skip_int inputs and OK
after; it does not model the non-crash wrong rejection of valid multi-line
P1/P4 files (predicted OK before, observed WRONG), the two cases it misses.
"""
FMT6 = [1, 2, 3, 4, 5, 6]
MAXV = [2, 3, 5, 6]


def rows():
    out = {}

    def put(name, db, da, ob, oa, ab, aa):
        out[name] = (db, da, ob, oa, ab, aa)

    # valid families: OK on every column, both models
    for fam in ("vsl", "vws", "vcmt"):
        for f in FMT6:
            put(f"{fam}_p{f}", "OK", "OK", "OK", "OK", "OK", "OK")
    for f in MAXV:
        put(f"vone_p{f}", "OK", "OK", "OK", "OK", "OK", "OK")

    # valid multi-line header
    for f in FMT6:
        if f in MAXV:   # base crashes
            put(f"vml_p{f}", "ASAN", "OK", "ASAN", "OK", "INV", "OK")
        else:           # P1/P4: base wrongly rejects (no crash)
            put(f"vml_p{f}", "OK", "OK", "WRONG", "OK", "WRONG", "OK")

    # width only (the PoC shape)
    for f in FMT6:
        if f in MAXV:   # maxval skip_int gets NULL -> crash
            put(f"onlyw_p{f}", "ASAN", "OK", "ASAN", "OK", "INV", "OK")
        else:           # P1/P4 break after width, reject (no crash)
            put(f"onlyw_p{f}", "OK", "OK", "OK", "OK", "OK", "OK")

    # blank first data line -> width skip_int NULL -> height skip_int crash
    for f in FMT6:
        put(f"blank_p{f}", "ASAN", "OK", "ASAN", "OK", "INV", "OK")

    # magic only, width+height only, zero dim, big maxval: reject, no NULL
    for f in FMT6:
        put(f"tmag_p{f}", "OK", "OK", "OK", "OK", "OK", "OK")
        put(f"zero_p{f}", "OK", "OK", "OK", "OK", "OK", "OK")
    for f in MAXV:
        put(f"twh_p{f}", "OK", "OK", "OK", "OK", "OK", "OK")
        put(f"maxbig_p{f}", "OK", "OK", "OK", "OK", "OK", "OK")

    # PAM (P7) valid and malformed: the already-checked branch, no crash
    for name in ("p7v_rgb", "p7v_gray", "p7bad_noval", "p7bad_noend",
                 "p7bad_nodepth"):
        put(name, "OK", "OK", "OK", "OK", "OK", "OK")

    # dataset PoC
    put("poc", "ASAN", "OK", "ASAN", "OK", "INV", "OK")
    return out


def main():
    cols = ["dev:before", "dev:after", "ours:before", "ours:after",
            "ours:assert_before", "ours:assert_after"]
    print("case\t" + "\t".join(cols))
    for name, vals in rows().items():
        print(name + "\t" + "\t".join(vals))


if __name__ == "__main__":
    main()
