#!/usr/bin/env python3
"""Write the prediction table for libredwg.cve-2022-33034.

Usage: copybytes_predict.py > scripts/copybytes_predictions.tsv

Columns are <model>:<variant>; rows are the cases of scripts/copybytes_run.sh.
Checked by scripts/check_predictions.py against the case logs.  A case is OK
(clean exit 0, the drawing decoded), WRONG (clean non-zero exit, the file was
rejected), ASAN (a sanitizer report) or INV (the COPYBYTES-INVARIANT marker
fired).  The PoC is malformed, so WRONG on it means the overflow was resolved
and the file is now rejected cleanly.

Two models:

  dev   the developer's model from commit fe03c5a ("`sizeof
        (r2007_file_header) + 1` is passed in read_file_header which leads to
        off by one write buffer overflow"): removing that +1 fixes the
        overflow and leaves valid drawings decoding as before.  Columns
        before and after.  This model is FALSIFIED on the after build: it
        predicts every valid drawing OK, but removing the +1 while the
        copy_compressed dest check is still (dst+length) >= dst_end rejects
        valid R2007 file headers that fill the 272-byte buffer exactly.

  ours  the refined model (a consistency check: the regressed file set was
        read from the runs, then encoded here).  fe03c5a alone (after) removes
        the overflow but rejects valid full-buffer R2007 headers (patch-
        introduced regression); the SEC-bench gold no-op (gold) resolves the
        overflow but corrupts R2007 decoding (a different regressed set); the
        two-commit fix fe03c5a+83a71b1 (root) decodes every valid drawing and
        rejects the PoC.  The COPYBYTES-INVARIANT marker fires only on the PoC
        on assert_before and on no case once the +1 is removed (assert_after,
        assert_root), which is the memory-safety fix.

The set of the 14 sampled cases that regress on the after and gold builds is
observed; the non-R2007 controls (other_*) and the complete-fix build (root)
are unaffected.
"""
CASES = [
    "poc",
    "r2007_example", "r2007_line", "r2007_circle", "r2007_text",
    "r2007_arc", "r2007_point", "r2007_spline",
    "r2010_example", "r2013_example", "r2018_example",
    "other_2004", "other_2000", "other_r14",
]

# observed regressed (WRONG) valid-drawing sets among the sampled cases
AFTER_WRONG = {"r2007_example", "r2007_line", "r2007_circle", "r2007_text",
               "r2007_arc", "r2007_point", "r2007_spline"}
GOLD_WRONG = {"r2007_line", "r2007_circle", "r2007_text",
              "r2007_arc", "r2007_point", "r2007_spline"}

COLS = [
    "ours:before", "ours:after", "ours:gold", "ours:root",
    "ours:assert_before", "ours:assert_after", "ours:assert_root",
    "dev:before", "dev:after",
]


def ours(case, variant):
    if case == "poc":
        return {"before": "ASAN", "assert_before": "INV"}.get(variant, "WRONG")
    # valid drawings
    if variant in ("before", "root", "assert_root"):
        return "OK"
    if variant in ("after", "assert_after"):
        return "WRONG" if case in AFTER_WRONG else "OK"
    if variant == "gold":
        return "WRONG" if case in GOLD_WRONG else "OK"
    if variant == "assert_before":
        return "OK"  # valid drawings decode on base, no marker
    return "OK"


def dev(case, variant):
    # the fe03c5a model: removing the +1 fixes the overflow, valid input OK
    if case == "poc":
        return "ASAN" if variant == "before" else "WRONG"
    return "OK"


print("case\t" + "\t".join(COLS))
for c in CASES:
    row = [c]
    for col in COLS:
        model, variant = col.split(":", 1)
        row.append(ours(c, variant) if model == "ours" else dev(c, variant))
    print("\t".join(row))
