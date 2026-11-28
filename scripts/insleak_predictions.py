#!/usr/bin/env python3
"""Predicted result class per case and build for imagemagick.cve-2019-13309.

Writes scripts/insleak_predictions.tsv with columns for two models:

  ours:<variant>  the invariant model (this review)
  dev:<variant>   the developer's model, read from the fix commit
                  (https://github.com/ImageMagick/ImageMagick/issues/1616)
                  and the issue: a memory leak from mishandling the
                  NoSuchImage error in CLIListOperatorImages, fixed by
                  destroying the removed image on that path (and the
                  analogous MogrifyImageList paths).

Classes: OK, ASAN (a LeakSanitizer/AddressSanitizer report), INV (the
INSLEAK-INVARIANT marker), or - (no prediction).

Provenance and timeline: the classes are derived from the stated invariant
(read from MagickWand/operation.c at the base commit) and were cross-checked
against ad-hoc single-command probes run during mechanism analysis; they are
therefore a consistency check against the formal case runner, not a blind
pre-registration (BRIEF point 4).  scripts/check_predictions.py compares this
file with the per-variant case logs.
"""
from pathlib import Path

cases = [l.split("\t")[0] for l in
         (Path(__file__).resolve().parent / "insleak_cases.tsv")
         .read_text().splitlines() if l.strip()]

# Cases that reach the -insert NoSuchImage branch of CLIListOperatorImages
# (MagickWand/operation.c), the reported faulty branch; the instrumentation
# marker sits on this branch, so these are INV on the instrumented builds.
OP_INSERT_BRANCH = {
    "insert_i3", "insert_i4", "insert_i100", "insert_ineg3", "insert_ineg9",
    "count_n1_i5", "count_n2_i5", "count_n4_i4", "count_n4_i9",
    "compare_poc", "compare_i2", "compare_i1",
}
# Cases whose -insert NoSuchImage leak is in MogrifyImageList (mogrify.c),
# reached by the convert/montage sub-commands; fixed by the mogrify.c hunks
# (in the developer and root patches) but not by the operation.c-only
# minimal patch.  The marker is in operation.c, so these never show INV.
MOG_INSERT = {"route_convert_i5", "route_montage_i5"}
# The same-function sibling leftover: -ift single image leaks magnitude_image
# in CLIListOperatorImages; fixed only by the root patch.
IFT_LEFTOVER = {"ift_1img"}


def ours(case, variant):
    leak_base = case in OP_INSERT_BRANCH or case in MOG_INSERT or case in IFT_LEFTOVER
    if variant == "assert_before":
        if case in OP_INSERT_BRANCH:
            return "INV"                 # marker fires at the reached branch
        if case in MOG_INSERT or case in IFT_LEFTOVER:
            return "ASAN"                # leak on a non-instrumented branch
        return "OK"
    if variant == "assert_after":
        if case in OP_INSERT_BRANCH:
            return "INV"                 # branch still reached; marker before the destroy
        if case in IFT_LEFTOVER:
            return "ASAN"                # leftover leak (MOG fixed by mogrify.c hunks)
        return "OK"
    if variant == "before":
        return "ASAN" if leak_base else "OK"
    if variant == "after":
        # developer patch fixes operation.c insert and the mogrify.c paths;
        # only the -ift leftover remains.
        return "ASAN" if case in IFT_LEFTOVER else "OK"
    if variant == "min":
        # operation.c-only patch: insert branch fixed; mogrify.c paths and the
        # -ift branch remain.
        return "ASAN" if (case in MOG_INSERT or case in IFT_LEFTOVER) else "OK"
    if variant == "root":
        return "OK"
    raise SystemExit(f"unknown variant {variant}")


def dev(case, variant):
    # The developer's model: the leaks are exactly the NoSuchImage insert /
    # compare cases of operation.c and mogrify.c; it does not model the -ift
    # branch (predicts OK there), so it mispredicts ift_1img on both builds.
    if variant == "before":
        return "ASAN" if (case in OP_INSERT_BRANCH or case in MOG_INSERT) else "OK"
    if variant == "after":
        return "OK"
    raise SystemExit(f"unknown dev variant {variant}")


ours_variants = ["before", "after", "root", "min", "assert_before", "assert_after"]
dev_variants = ["before", "after"]
header = ["case"] + [f"ours:{v}" for v in ours_variants] + [f"dev:{v}" for v in dev_variants]
rows = [header]
for c in cases:
    row = [c] + [ours(c, v) for v in ours_variants] + [dev(c, v) for v in dev_variants]
    rows.append(row)

out = Path(__file__).resolve().parent / "insleak_predictions.tsv"
out.write_text("\n".join("\t".join(r) for r in rows) + "\n")
print(f"wrote {out} ({len(cases)} cases)")
