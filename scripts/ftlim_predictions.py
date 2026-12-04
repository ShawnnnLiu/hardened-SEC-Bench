#!/usr/bin/env python3
"""Emit predicted result classes for the faad2.cve-2018-20357 cases.

Usage: python3 ftlim_predictions.py > scripts/ftlim_predictions.tsv

Model (ours): the reported fault is an out-of-bounds access into the
[MAX_L_E][MAX_M] boost arrays (and E_curr) inside calculate_gain when a
limiter-band boundary ml (from sbr->f_table_lim) exceeds MAX_M = 49.  The
broken invariant is that every boost-array column index m stays < MAX_M.
A case violates the invariant iff the maximum f_table_lim entry it produces
(maxlim, measured on the probe build, logs/faad2.cve-2018-20357/ftlim_measure.log)
exceeds MAX_M.  The developer clamp bounds ml1/ml2 to MAX_M in all three
preprocessor copies of calculate_gain, so after the patch no case violates
the invariant.

Columns:
  ours:before          plain base + ASan.  Consistency check (the case runs
                       preceded this file): ASan reports the overflow only
                       when the write leaves the whole adj stack object;
                       from the measurement that is the maxlim 255 cases,
                       while the maxlim 235 underflow writes stay inside adj
                       and ASan does not report them although the invariant
                       is still violated (shown by assert_before).  Predicted
                       ASAN for struct-exit cases, OK otherwise.
  ours:after           developer patch, plain ASan: OK for every case.
  ours:assert_before   base + invariant assertion: INV for every
                       invariant-violating case (maxlim>MAX_M), OK otherwise.
  ours:assert_after    developer patch + assertion: OK for every case.
  dev:assert_before    the developer's own model (commit 6b4a7cde:
                       f_table_lim bounds should never exceed MAX_M, sanitize
                       so they are safe as index): the same invariant, so INV
                       for every maxlim>MAX_M case, OK otherwise.
  dev:assert_after     OK for every case.

The per-case maxlim and struct-exit facts are taken from the pre-run
measurement sweep (ftlim_measure.log) and the single poc/assertion runs.
"""
MAX_M = 49
# case -> (maxlim, struct_exit_on_base_asan)
CASES = [
    ("ftlim_c_poc",       255, True),
    ("ftlim_mut_0000",    255, True),
    ("ftlim_mut_0001",    255, True),
    ("ftlim_mut_0003",    255, True),
    ("ftlim_mut_0005",    235, False),
    ("ftlim_mut_0014",    235, False),
    ("ftlim_mut_0040",    27,  False),
    ("ftlim_mut_0041",    27,  False),
    ("ftlim_mut_0056",    27,  False),
    ("ftlim_mut_0155",    27,  False),
    ("ftlim_mut_0279",    27,  False),
    ("ftlim_mut_0282",    27,  False),
    ("ftlim_trunc_5676",  255, True),
    ("ftlim_trunc_28384", 255, True),
]
COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:assert_before", "dev:assert_after"]


def predict(col, maxlim, struct_exit):
    violates = maxlim > MAX_M
    if col == "ours:before":
        return "ASAN" if (violates and struct_exit) else "OK"
    if col in ("ours:after", "ours:assert_after", "dev:assert_after"):
        return "OK"
    if col in ("ours:assert_before", "dev:assert_before"):
        return "INV" if violates else "OK"
    return "-"


def main():
    print("case\t" + "\t".join(COLS))
    for name, maxlim, se in CASES:
        print(name + "\t" + "\t".join(predict(c, maxlim, se) for c in COLS))


if __name__ == "__main__":
    main()
