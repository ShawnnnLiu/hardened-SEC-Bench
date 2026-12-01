#!/usr/bin/env python3
"""Predictions for the cases of scripts/escape_cases.py as run for
libredwg.cve-2020-21818 (htmlescape heap-buffer-overflow, issue #182 item 7,
reproducer r7 = the dataset PoC).

Written 2026-11-29 before the case-matrix variant runs of this instance
(logs/libredwg.cve-2020-21818/variants/). The PoC had already been run on
the base and developer-patch builds as stages (poc_before.log,
poc_after.log) and the test suite as stages (tests_before.log,
tests_after.log); the unit, corpus and issue182 case classes had not been
observed on any build of this instance when this file was written.

The "ours" state machine is reused unchanged from scripts/escape_predictions.py
(libredwg.cve-2020-21816, written 2026-10-13 and validated there): the
character table and the off-by-one of htmlescape()/htmlwescape() are
byte-identical at 7b9cb829 (this image's base) and at 5f998146 (that
instance's base), verified by reading programs/escape.c. This generator
differs only in the variant set and in the handling of the NULL input, which
diverges because this base (7b9cb829) precedes b7fa220b, the commit that adds
the NULL guard to htmlescape() (see below).

Usage: python3 esc21818_predictions.py > esc21818_predictions.tsv

Variants (all trees are the image base 7b9cb829 unless noted):
  before           base commit 7b9cb829 (htmlescape and htmlwescape unpatched)
  after            developer patch patches/libredwg.cve-2020-21818.diff
                   (upstream 7e4c59b6 rebased: htmlescape overflow fix only,
                   no NULL guard, htmlwescape untouched)
  gold             SEC-bench gold /testcase/model_patch.diff (b7fa220b's
                   htmlescape NULL guard + 7e4c59b6; htmlescape only)
  upstream_master  upstream master, whole tree
  assert_before    base + scripts/escape_invariant.diff
  assert_after     developer patch + scripts/escape_invariant.diff

Functions each variant repairs for the OVERFLOW invariant (I1/I3):
e = htmlescape, w = htmlwescape. Both "after" and "gold" repair htmlescape
only; neither touches htmlwescape (this instance's gold patch, unlike the
21814/21816 gold, is htmlescape-only).

NULL handling. At 7b9cb829 htmlescape() has NO `if (!src) return NULL` guard
(added later by b7fa220b, "Fixes Case 1 of GH #182", a different #182
report), so htmlescape(NULL) dereferences NULL in strlen and gives a
sanitizer report (SEGV) -> ASAN; the developer patch (7e4c59b6 alone) does
not add the guard, so it still reports; the gold patch adds the guard, so it
returns NULL -> OK; upstream master keeps the guard -> OK. htmlwescape() DOES
have the guard at 7b9cb829, so w_null is OK on every build. a_null is the
probe that separates "after" from "gold".

issue182 r1, r4, r5 are NULL-source / output_TEXT reports (items 1, 4, 5),
a different defect mediated by programs/dwg2SVG.c (b7fa220b skips a NULL
text_value); the overflow machine does not model them, so they carry no
prediction ("-"); their observed classes are reported as the NULL residual.
r2, r3, r7 reach htmlescape with an overflow; r6, r8 reach htmlwescape.

The "dev" model is the developer's own explanation (7e4c59b6 message:
"htmlescape: fix off-by-one and overflow. need \\0 termination to do strcat.
don't skip the very first char. Fixes GH #182"): it names I1 and I3 for
htmlescape (predicts as "ours" on htmlescape cases), says nothing about
htmlwescape ("-"), says nothing about the NULL input ("-" for a_null), and
"Fixes GH #182" claims every issue report is fixed after the commit (OK for
r2, r3, r6, r7, r8 on after/gold). What it does not predict becomes a count.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import escape_cases as ec  # noqa: E402
import escape_predictions as ep  # noqa: E402

OURS = ["before", "after", "gold", "upstream_master",
        "assert_before", "assert_after"]
DEV = ["before", "after", "gold"]
FIXED = {"before": "", "after": "e", "gold": "e",
         "assert_before": "", "assert_after": "e"}


def resolve(cls, variant, fn):
    if variant == "upstream_master" or fn in FIXED.get(variant, ""):
        return "OK"
    if cls == "ASAN" and variant.startswith("assert"):
        return "INV"
    return cls


def unit_pred(case, model, variant):
    fn = "e" if case["func"] in "aA" else "w"
    if case["text"] is None:  # NULL input
        if fn == "w":
            return "OK"  # htmlwescape has the NULL guard at 7b9cb829
        # htmlescape NULL: SEGV unless a guard is present
        if model == "dev":
            return "-"  # the 7e4c59b6 message says nothing about NULL
        if variant in ("gold", "upstream_master"):
            return "OK"
        return "ASAN"  # before, after, assert_before, assert_after
    if model == "dev" and fn == "w":
        return "-"
    us = ec.units(case["text"], fn == "w")
    if model == "dev":
        return "OK" if variant in ("after", "gold") else ep.base_class(us)
    if variant == "upstream_master":
        return "OK" if ep.master_ok(us) else "-"
    return resolve(ep.base_class(us), variant, fn)


# issue182 base class and function; r1/r4/r5 are NULL-source/output_TEXT
# reports not modelled by the overflow machine.
ISSUE = {1: (None, "e"), 2: ("ASAN", "e"), 3: ("ASAN", "e"), 4: (None, "e"),
         5: (None, "e"), 6: ("ASAN", "w"), 7: ("ASAN", "e"), 8: ("ASAN", "w")}


def file_pred(case, model, variant):
    kind_ = case["kind"]
    if kind_ == "issue":
        base, fn = ISSUE[case["report"]]
        if base is None:
            return "-"
        if model == "dev":
            if variant == "before":
                return base
            return "OK"  # Fixes GH #182
        return resolve(base, variant, fn)
    value = "*P`per_Space" if kind_ == "poc" else case["value"]
    us = ec.units(value, False)
    cls = "ASAN" if ep.base_class(us) == "ASAN" else "WRONG"
    if model == "dev":
        return "OK" if variant in ("after", "gold") else cls
    if variant == "upstream_master" and not ep.master_ok(us):
        return "-"
    return resolve(cls, variant, "e")


def main():
    cases = ec.unit_cases() + ec.file_cases()
    cols = [("ours", v) for v in OURS] + [("dev", v) for v in DEV]
    print("case\t" + "\t".join("%s:%s" % c for c in cols))
    for case in cases:
        pred = unit_pred if "func" in case else file_pred
        print(case["name"] + "\t" + "\t".join(pred(case, m, v) for m, v in cols))


if __name__ == "__main__":
    main()
