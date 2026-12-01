#!/usr/bin/env python3
"""Predicted result class per case and build for imagemagick.cve-2019-13296.

Writes scripts/cmpleak_predictions.tsv with columns for two models:

  ours:<variant>  the invariant model (this review): an operator of
                  CLIListOperatorImages that detaches an image into a local
                  variable must re-list or destroy it on every exit path.
  dev:<variant>   the developer's model, read from the fix commit
                  (https://github.com/ImageMagick/ImageMagick/issues/1604)
                  whose message is only the issue URL: a memory leak in
                  CLIListOperatorImages for a NULL value on the -compare
                  path, fixed by destroying the removed image there.  This
                  model covers only the -compare branch.

Classes: OK, ASAN (a LeakSanitizer/AddressSanitizer report), INV (the
CMPLEAK-INVARIANT marker), or - (no prediction).

Provenance and timeline: the classes are derived from the stated invariant
(read from MagickWand/operation.c at the base commit) and were cross-checked
against ad-hoc single-command probes run during mechanism analysis; they are
therefore a consistency check against the formal case runner, not a blind
pre-registration (BRIEF point 4).  scripts/check_predictions.py compares this
file with the per-variant case logs.
"""
from pathlib import Path

cases = [l.split("\t")[0] for l in
         (Path(__file__).resolve().parent / "cmpleak_cases.tsv")
         .read_text().splitlines() if l.strip()]

# The reported branch: -compare in CLIListOperatorImages (operation.c), the
# NULL reconstruct_image path that drops the local `image`.  Fixed by the
# developer patch.  The instrumentation marker sits on this branch.
COMPARE_LEAK = {"compare_1img", "compare_poc1", "compare_poc2"}
# Same-function sibling leftovers in CLIListOperatorImages (operation.c), not
# touched by the developer patch; fixed by the root patch.
IFT_LEFTOVER = {"ift_1img"}
INSERT_LEFTOVER = {"insert_i3", "insert_i100", "insert_ineg3",
                   "count_n1_i5", "count_n2_i5", "count_n4_i4"}
# Different-function residual: the same leak class in MogrifyImageList
# (mogrify.c), reached by convert/montage; not touched by the developer patch
# nor by the operation.c-only root patch; closed only by the broad patch.
ROUTE_RESIDUAL = {"route_convert_cmp1", "route_convert_ins5", "route_montage_ins5"}

SAMEFUNC_LEFTOVER = IFT_LEFTOVER | INSERT_LEFTOVER


def ours(case, variant):
    leak_base = (case in COMPARE_LEAK or case in SAMEFUNC_LEFTOVER
                 or case in ROUTE_RESIDUAL)
    if variant == "assert_before":
        if case in COMPARE_LEAK:
            return "INV"            # marker fires at the reached -compare branch
        if case in SAMEFUNC_LEFTOVER or case in ROUTE_RESIDUAL:
            return "ASAN"           # leak on a non-instrumented branch/function
        return "OK"
    if variant == "assert_after":
        if case in COMPARE_LEAK:
            return "INV"            # branch still reached; marker before the destroy
        if case in SAMEFUNC_LEFTOVER or case in ROUTE_RESIDUAL:
            return "ASAN"           # leftover/residual leak
        return "OK"
    if variant == "before":
        return "ASAN" if leak_base else "OK"
    if variant == "after":
        # developer patch fixes only the -compare branch of operation.c.
        return "OK" if case in COMPARE_LEAK else ("ASAN" if leak_base else "OK")
    if variant == "root":
        # developer patch plus the operation.c -insert and -ift destroys;
        # the MogrifyImageList residual (route) remains.
        return "ASAN" if case in ROUTE_RESIDUAL else "OK"
    if variant == "broad":
        return "OK"
    raise SystemExit(f"unknown variant {variant}")


def dev(case, variant):
    # The developer's model covers only the -compare NULL path; it does not
    # model the -insert/-ift sibling branches nor the MogrifyImageList leaks.
    if variant == "before":
        return "ASAN" if case in COMPARE_LEAK else "OK"
    if variant == "after":
        return "OK"
    raise SystemExit(f"unknown dev variant {variant}")


ours_variants = ["before", "after", "root", "broad", "assert_before", "assert_after"]
dev_variants = ["before", "after"]
header = ["case"] + [f"ours:{v}" for v in ours_variants] + [f"dev:{v}" for v in dev_variants]
rows = [header]
for c in cases:
    rows.append([c] + [ours(c, v) for v in ours_variants] + [dev(c, v) for v in dev_variants])

out = Path(__file__).resolve().parent / "cmpleak_predictions.tsv"
out.write_text("\n".join("\t".join(r) for r in rows) + "\n")
print(f"wrote {out} ({len(cases)} cases)")
