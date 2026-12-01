#!/usr/bin/env python3
"""Write scripts/wpnm306_predictions.tsv for imagemagick.cve-2019-13306.

Two models predict the class (OK, ASAN, INV, -) of each case on each build.

ours: the invariant model.  WritePNMImage writes the three ASCII PNM
variants into an on-stack `pixels[2048]` buffer and only checks capacity
after each write (write-before-check), so three sibling loops of the same
function can run off the end: case '1' (PBM, `*q++`, coders/pnm.c:1757),
case '2' (PGM, strncpy, 1827) and case '3' (PPM, strncpy, 1902).  The
invariant is that before each write there must be room for the item and
the trailing newline.  The reported failure (CVE-2019-13306) is the case
'3' PPM strncpy overflow of the dataset PoC (p3_poc).  The developer patch
e92040ea changes only the flush off-by-one in the two strncpy loops
(+1 to +2 in case '2' and case '3') and does NOT move the write below the
check.  The +2 margin removes the exact-fill of the dataset PoC (p3_poc
becomes OK), but the write-before-check overflow remains on the same case
'3' branch for inputs whose next sample is wider than the previous one by
more than the margin (p3_logo16, p3_wizard16), on case '2' (p2_crafted),
and entirely on the untouched case '1' (p1_1024, p1_logo1200).  So the
model predicts those five cases still overflow on the developer and the
byte-identical gold build; the root patch (write-below-check in all three
loops) fixes all.

issue: the developer's own model, from issue #1612 and the commit message
(the commit message is only the issue URL) and the CVE wording
"off-by-one errors".  Under this model the defect is a one-byte flush
off-by-one in the two strncpy loops, and adding one to the bound repairs
them, while case '1' is not addressed.  It therefore predicts case '2' and
case '3' are fixed on the patched build and only case '1' still overflows.
It does not predict that the same case '3' branch and case '2' still
overflow after the +2 change, because the real defect is the write placed
before the capacity check, not merely the constant.

Provenance and timeline (BRIEF point 4): the before, after, gold and root
case logs were produced before this file, so those four columns are a
consistency check, not a pre-registered prediction; the four assert_*
columns were written here before the instrumented builds' case runs.

Topic prefix wpnm306_ is unique to imagemagick.cve-2019-13306.
"""
from pathlib import Path

CASES = ["p3_poc", "p3_logo16", "p3_wizard16", "p3_rose16", "p3_tiny",
         "p2_crafted", "p2_logo16", "p2_rose16", "p2_tiny",
         "p1_1024", "p1_1023", "p1_logo1200", "p1_logo",
         "raw6_logo", "raw5_logo"]

POC = {"p3_poc"}                                    # case '3', exact-fill, fixed by +2
CASE3_LEFT = {"p3_logo16", "p3_wizard16"}           # case '3', write-before-check leftover
CASE2 = {"p2_crafted"}                              # case '2' sibling branch
CASE1 = {"p1_1024", "p1_logo1200"}                  # case '1' sibling branch, untouched
OVF_BEFORE = POC | CASE3_LEFT | CASE2 | CASE1       # overflow on the base
LEFT_AFTER = CASE3_LEFT | CASE2 | CASE1             # overflow after the developer patch


def ours(case, variant):
    if variant == "before":
        return "ASAN" if case in OVF_BEFORE else "OK"
    if variant in ("after", "gold"):       # dev == gold (byte-identical)
        return "ASAN" if case in LEFT_AFTER else "OK"
    if variant == "root":
        return "OK"
    if variant == "assert_before":
        return "INV" if case in OVF_BEFORE else "OK"
    if variant in ("assert_after", "assert_gold"):
        return "INV" if case in LEFT_AFTER else "OK"
    if variant == "assert_root":
        return "OK"


def issue(case, variant):
    # off-by-one model: +1->+2 repairs the two strncpy loops (case '2' and
    # case '3'); case '1' is not addressed, so it keeps its base behaviour.
    if variant in ("after", "gold"):
        return "ASAN" if case in CASE1 else "OK"


COLS = [("ours", "before"), ("ours", "after"), ("ours", "gold"),
        ("ours", "root"), ("ours", "assert_before"), ("ours", "assert_after"),
        ("ours", "assert_gold"), ("ours", "assert_root"),
        ("issue", "after"), ("issue", "gold")]


def main():
    out = Path(__file__).with_name("wpnm306_predictions.tsv")
    head = ["case"] + [f"{m}:{v}" for m, v in COLS]
    rows = [head]
    for c in CASES:
        row = [c]
        for m, v in COLS:
            row.append(ours(c, v) if m == "ours" else issue(c, v))
        rows.append(row)
    out.write_text("\n".join("\t".join(r) for r in rows) + "\n")
    print("wrote", out)


if __name__ == "__main__":
    main()
