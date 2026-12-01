#!/usr/bin/env python3
"""Predictions for the cases of scripts/escape_cases.py as run for
libredwg.cve-2020-21819 (htmlescape heap-buffer-overflow, GH #182 item 3,
reproducer r3 = the dataset PoC, reached through output_TEXT).

Written 2026-11-29 before the case-matrix variant runs of this instance
(logs/libredwg.cve-2020-21819/variants/). The PoC had already been run on
the base, developer-patch and gold builds as stages (poc_before.log,
poc_after.log, poc_gold.log) and the test suite as stages; the unit, corpus
and issue182 case classes had not been observed on any build of this
instance when this file was written.

The image base of this instance is 5f998146, the parent of the fix 7e4c59b6
and the SAME base commit as libredwg.cve-2020-21816. The "ours" state
machine, the character table and the off-by-one are therefore reused
unchanged from scripts/escape_predictions.py (libredwg.cve-2020-21816,
written and validated 2026-10-13); programs/escape.c is byte-identical at
the two instances, verified by reading it in the image. This generator
differs only in the variant set (this instance names before/after/gold,
where 21816 names before/after/after_wfix) and in the PoC value (this PoC
mutates the TEXT value "teksto simpla" -> "teksto si}pla" of
example_2000.dwg; 21816's PoC mutated the block name to "*P`per_Space").

Usage: python3 esc21819_predictions.py > esc21819_predictions.tsv

Variants (all trees are the image base 5f998146 unless noted):
  before           base commit 5f998146 (htmlescape and htmlwescape unpatched)
  after            developer patch patches/libredwg.cve-2020-21819.diff
                   (examiner-identified upstream 7e4c59b6: htmlescape
                   overflow fix only; htmlwescape untouched)
  gold             SEC-bench gold /testcase/model_patch.diff
                   (7e4c59b6 + e8c3edb9: htmlescape AND htmlwescape)
  upstream_master  upstream master, whole tree
  assert_before    base + scripts/escape_invariant.diff
  assert_after     developer patch + scripts/escape_invariant.diff

Functions each variant repairs for the OVERFLOW invariant (I1/I3):
e = htmlescape, w = htmlwescape. "after" repairs htmlescape only; "gold"
repairs both (unlike 21818's htmlescape-only gold, this instance's gold is
the 21816/21814 gold which bundles e8c3edb9).

NULL handling. At 5f998146 BOTH htmlescape and htmlwescape carry the
`if (!src) return NULL` guard (b7fa220b, before this base), so a_null and
w_null are OK on every build.

issue182 r1, r4 are fixed before the base commit (b7fa220b skips a NULL
text_value), so OK on the base; r5 is an output_TEXT read with no modelled
cause ("-"); r2, r3, r7 reach htmlescape with an overflow (ASAN on base);
r6, r8 reach htmlwescape (ASAN on base). r3 is the dataset PoC.

The "dev" model is the developer's own explanation (7e4c59b6 message:
"htmlescape: fix off-by-one and overflow. need \\0 termination to do strcat.
don't skip the very first char. Fixes GH #182"): it names I1 and I3 for
htmlescape (predicts as "ours" on htmlescape cases), says nothing about
htmlwescape ("-"), and "Fixes GH #182" claims every issue report is fixed
after the commit. What it does not predict becomes a count; on after it is
contradicted by r6 and r8 (htmlwescape still crashes); on gold both are OK.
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
FIXED = {"before": "", "after": "e", "gold": "ew",
         "assert_before": "", "assert_after": "e"}

POC_VALUE = "teksto si}pla"  # TEXT value of the dataset PoC (r3)


def resolve(cls, variant, fn):
    if variant == "upstream_master" or fn in FIXED.get(variant, ""):
        return "OK"
    if cls == "ASAN" and variant.startswith("assert"):
        return "INV"
    return cls


def unit_pred(case, model, variant):
    if case["text"] is None:  # NULL input: both functions guard it at 5f998146
        return "OK"
    fn = "e" if case["func"] in "aA" else "w"
    if model == "dev" and fn == "w":
        return "-"
    us = ec.units(case["text"], fn == "w")
    if model == "dev":
        return "OK" if variant in ("after", "gold") else ep.base_class(us)
    if variant == "upstream_master":
        return "OK" if ep.master_ok(us) else "-"
    return resolve(ep.base_class(us), variant, fn)


# issue182 base class on this base (5f998146, with b7fa220b) and the
# function that causes it; r1/r4 fixed before base, r5 unknown.
ISSUE = {1: ("OK", "e"), 2: ("ASAN", "e"), 3: ("ASAN", "e"), 4: ("OK", "e"),
         5: (None, "e"), 6: ("ASAN", "w"), 7: ("ASAN", "e"), 8: ("ASAN", "w")}


def file_pred(case, model, variant):
    kind_ = case["kind"]
    if kind_ == "issue":
        base, fn = ISSUE[case["report"]]
        if base is None:
            return "-"
        if model == "dev":
            if variant == "before":
                return base if case["report"] in (2, 3, 6, 7, 8) else "-"
            return "OK"  # Fixes GH #182
        return resolve(base, variant, fn)
    value = POC_VALUE if kind_ == "poc" else case["value"]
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
