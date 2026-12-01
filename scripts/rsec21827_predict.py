#!/usr/bin/env python3
"""Predicted case classes for libredwg.cve-2020-21827, two models.

Usage: python3 rsec21827_predict.py > scripts/rsec21827_predictions.tsv

Columns are <model>:<variant>; rows are cases from rsec21827_cases.py.
Classes: OK, WRONG, ASAN, INV, or - (no prediction).

Timeline: the variant runs of this session were executed before this file was
written, so the columns are a consistency check of the two state models
against the observed logs, not a pre-registered prediction (see the note).

ours: the state model of this review.
  The reported overflow is that the uncompressed memcpy destination offset is
  i*info->size while bytes_left tracks only the non-empty sections, so empty
  sections let the offset (i) outrun the buffer; the base crashes exactly when
  i*info->size + copylen > max_decomp_size (the PoC, from empty sections).
  The developer patch (= gold) makes the offset j (non-empty count), which is
  consistent with bytes_left, AND adds a check
    address + es.fields.address + 32 + info->size > max_decomp_size
  comparing a source-file offset to the decomp-buffer size; that check rejects
  every valid R2004+ uncompressed section whose source address exceeds the
  small decomp buffer (a patch-introduced regression). The j-index alone (root)
  resolves the PoC and rejects nothing. The check alone (checkonly) resolves
  the PoC by rejecting and causes the same regression. On assert_before the
  marker fires exactly where the base violates the invariant (the PoC); on
  assert_after the dev check rejects the section before the memcpy so the
  marker never fires; on assert_root the offset j is in bounds so it never
  fires.

dev: the developer's model from commit bcec483e ("adjust for empty sections",
  "Add a separate writer index j", "Fix the uncompressed write overflow check",
  "Fixes GH #183"). It predicts the PoC fixed and holds the new check correct,
  so it predicts valid drawings unchanged after the patch (OK). It is silent
  about the instrumented and partial variants, which carry no dev prediction.
"""
import sys

POC = "poc"
VALID = ["ex_2004", "v2004_arc", "v2004_text", "v2004_spline", "ex_2010",
         "v2010_arc", "v2010_text", "ex_2013", "v2013_arc", "ex_2018",
         "sample_2018", "v2018_arc", "v2018_text"]
R2007 = ["ex_2007", "v2007_arc"]
PRE = ["ex_2000", "ex_r14", "ex_r13"]
ORDER = [POC] + VALID + R2007 + PRE

OURS_COLS = ["before", "after", "root", "checkonly",
             "assert_before", "assert_after", "assert_root"]


def ours(case, variant):
    if case == POC:
        return {"before": "ASAN", "after": "OK", "root": "OK", "checkonly": "OK",
                "assert_before": "INV", "assert_after": "OK", "assert_root": "OK"}[variant]
    if case in VALID:
        return {"before": "OK", "after": "WRONG", "root": "OK", "checkonly": "WRONG",
                "assert_before": "OK", "assert_after": "WRONG", "assert_root": "OK"}[variant]
    # r2007 and pre-2004 do not reach the function; OK everywhere
    return "OK"


def dev(case, variant):
    # developer's model only speaks to before and after
    if variant not in ("before", "after"):
        return "-"
    if case == POC:
        return {"before": "ASAN", "after": "OK"}[variant]
    # dev holds the new check correct, so valid drawings stay OK after
    return "OK"


def main():
    cols = [f"ours:{v}" for v in OURS_COLS] + ["dev:before", "dev:after"]
    print("case\t" + "\t".join(cols))
    for case in ORDER:
        cells = [ours(case, v) for v in OURS_COLS]
        cells += [dev(case, "before"), dev(case, "after")]
        print(case + "\t" + "\t".join(cells))


if __name__ == "__main__":
    main()
