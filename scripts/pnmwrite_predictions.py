#!/usr/bin/env python3
"""Write scripts/pnmwrite_predictions.tsv for imagemagick.cve-2019-13305.

Two models predict the class (OK, ASAN, INV, -) of each case on each build.

ours: the invariant model.  WritePNMImage writes the three ASCII PNM
variants into an on-stack `pixels[2048]` buffer and only checks capacity
after each write, so three sibling loops of the same function can run off
the end: case '1' (PBM, `*q++` writes, coders/pnm.c:1757), case '2' (PGM,
strncpy, 1827) and case '3' (PPM, strncpy, 1902).  The invariant is that
before each write there must be room for the item and the trailing
newline.  The model predicts an overflow (ASAN) on the base for the p3
edge images, the crafted p2 input and the p1 wide-PBM inputs; a marker
(INV) on the instrumented builds where the write is still unchecked; and
OK where a bounds check precedes the write.  The developer patch fixes
case '2' and case '3' but not case '1', so the model predicts the p1
cases still overflow on the developer build.

issue: the model of GitHub issue #1613 and the developer's commit message
(the commit message is only the issue URL), which name only
coders/pnm.c:1906 (case '3').  It predicts a correct fix addresses case '3'
alone, so case '1' and case '2' stay broken after the fix.

Provenance and timeline (BRIEF point 4): the before, after, gold and root
case logs were produced before this file, so those columns are a
consistency check; the assert_* columns for the four instrumented builds
were written before those builds' case runs.  The assertion guard was
corrected once during the run (a strict `>` missed the exact-fill newline
overflow; it was changed to `>=` and the newline writes were guarded for
case '1'); the predictions here are for the corrected instrumentation.

Topic prefix pnmwrite_ is unique to imagemagick.cve-2019-13305.
"""
from pathlib import Path

CASES = ["p3_poc", "p3_logo", "p3_wizard", "p3_rose", "p3_tiny",
         "p2_crafted", "p2_logo", "p2_rose", "p2_tiny",
         "p1_1024", "p1_1023", "p1_logo1200", "p1_logo",
         "raw6_logo", "raw5_logo"]

CASE3 = {"p3_poc", "p3_logo", "p3_wizard"}        # PPM overflow on base
CASE2 = {"p2_crafted"}                              # PGM overflow on base
CASE1 = {"p1_1024", "p1_logo1200"}                 # PBM overflow on base
OVF = CASE3 | CASE2 | CASE1


def ours(case, variant):
    if variant == "before":
        return "ASAN" if case in OVF else "OK"
    if variant == "after":                 # developer patch: case '1' remains
        return "ASAN" if case in CASE1 else "OK"
    if variant == "gold":                  # gold: case '1' and case '2' remain
        return "ASAN" if case in (CASE1 | CASE2) else "OK"
    if variant == "root":                  # root: all fixed
        return "OK"
    if variant == "assert_before":
        return "INV" if case in OVF else "OK"
    if variant == "assert_after":
        return "INV" if case in CASE1 else "OK"
    if variant == "assert_gold":
        return "INV" if case in (CASE1 | CASE2) else "OK"
    if variant == "assert_root":
        return "OK"


def issue(case, variant):
    # only case '3' is modelled as the defect; a fix fixes case '3' alone,
    # so cases '1' and '2' keep their base behaviour.
    if variant in ("after", "gold"):
        return "ASAN" if case in (CASE1 | CASE2) else "OK"


COLS = [("ours", "before"), ("ours", "after"), ("ours", "gold"),
        ("ours", "root"), ("ours", "assert_before"), ("ours", "assert_after"),
        ("ours", "assert_gold"), ("ours", "assert_root"),
        ("issue", "after"), ("issue", "gold")]


def main():
    out = Path(__file__).with_name("pnmwrite_predictions.tsv")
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
