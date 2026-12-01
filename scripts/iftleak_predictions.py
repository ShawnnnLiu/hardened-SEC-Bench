#!/usr/bin/env python3
"""Per-case predictions for imagemagick.cve-2019-13311 (topic prefix iftleak_).

Writes scripts/iftleak_predictions.tsv with a header
`case<TAB>ours:before ours:after ours:gold ours:min ours:assert_before
ours:assert_after dev:before dev:after` and one row per case of
scripts/iftleak_cases.tsv.  Classes: OK, ASAN, INV.

Provenance and timeline (BRIEF point 4): the ours columns are derived from
the stated invariant (an operator that detaches an image with
RemoveFirst/RemoveLastImageFromList must re-list or destroy it on every exit
path, including the success path).  The ours:before and ours:after columns
were cross-checked against single-command probes run during mechanism
analysis, so for those two builds this is a consistency check, not a blind
pre-registration; the ours:gold, ours:min, ours:assert_before and
ours:assert_after columns are genuine predictions written before those
variants were built.

The dev column is the model from the developer commit 4a334bbf: the list
operators that silently fail on insufficient images leak the removed image
and are fixed by throwing an exception and destroying it.  It predicts a
leak wherever the commit ADDS a DestroyImage on an error or success path,
and OK where a destroy already existed.  At this base the operation.c
-clut, -composite and -hald-clut error branches do not leak (they retain
the removed image in the output variable new_images), so the developer's
added destroys there are not leak fixes and the dev model over-predicts on
those three cases.
"""
from pathlib import Path

HERE = Path(__file__).resolve().parent
CASES = [l.split("\t")[0] for l in (HERE / "iftleak_cases.tsv").read_text().splitlines() if l]

OPIFT = {"ift_poc", "ift_combine1", "ift_1img"}          # operation.c -ift, 1 image -> leak
IFTOK = {"ift_2img", "ift_3img"}                          # operation.c -ift, >=2 images -> safe
SIB = {"sib_clut_1img", "sib_compare_1img", "sib_composite_1img", "sib_haldclut_1img"}
ROUTE = {c for c in CASES if c.startswith("route_")}      # mogrify.c MogrifyImageList
CTL = {"ctl_montage_ift", "ctl_combine_ok"}
# dev model: branches where the commit adds a new DestroyImage
DEV_ADDS = OPIFT | {"sib_clut_1img", "sib_composite_1img", "sib_haldclut_1img"} | ROUTE


def ours(case, build):
    if build == "before":
        return "ASAN" if case in OPIFT or case in ROUTE else "OK"
    if build in ("after",):               # developer patch: both functions fixed
        return "OK"
    if build in ("gold", "min"):          # operation.c -ift hunk only
        return "ASAN" if case in ROUTE else "OK"   # mogrify residuals remain
    if build == "assert_before":
        if case in OPIFT:
            return "INV"
        return "ASAN" if case in ROUTE else "OK"
    if build == "assert_after":           # dev patch + marker: route fixed, marker still fires
        if case in OPIFT:
            return "INV"
        return "OK"
    raise ValueError(build)


def dev(case, build):
    if build == "after":
        return "OK"
    # before: leak wherever the commit adds a destroy, exercised with too few images
    return "ASAN" if case in DEV_ADDS else "OK"


COLS = [("ours", "before"), ("ours", "after"), ("ours", "gold"), ("ours", "min"),
        ("ours", "assert_before"), ("ours", "assert_after"),
        ("dev", "before"), ("dev", "after")]


def main():
    header = "case\t" + "\t".join(f"{m}:{b}" for m, b in COLS)
    rows = [header]
    for c in CASES:
        cells = [(ours(c, b) if m == "ours" else dev(c, b)) for m, b in COLS]
        rows.append(c + "\t" + "\t".join(cells))
    out = HERE / "iftleak_predictions.tsv"
    out.write_text("\n".join(rows) + "\n")
    print(f"wrote {out} ({len(CASES)} cases)")


if __name__ == "__main__":
    main()
