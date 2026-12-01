#!/usr/bin/env python3
"""Write per-case predictions for imagemagick.cve-2017-18022.

Usage: python3 scripts/montinfo_predictions.py > scripts/montinfo_predictions.tsv

The invariant: montage_info, allocated by CloneMontageInfo at the head of
MontageImageCommand (MagickWand/montage.c, reached only after the argc<3 and
-version early returns), must be freed on every exit path.  At the base the
DestroyMontage() cleanup macro does not free it, so every exit through
ThrowMontageException or ThrowMontageInvalidArgumentException leaks it; the
developer fix (upstream e7649e96) adds the free to DestroyMontage() and removes
the explicit free at the normal end, so every exit frees it once.

Classes: OK (no leak, no marker), ASAN (LeakSanitizer leak), INV (the
MONTINFO-INVARIANT marker fired: montage_info still live at a throw return).

Columns:
  ours:before / ours:after / ours:assert_before / ours:assert_after
  dev:before / dev:after   derived from the developer's explanation.

Provenance (BRIEF point 4): every column is a consistency check, not a blind
pre-registration. The ours:before and ours:after classes were first observed in
single-command probes during mechanism analysis, and this file was regenerated
after the -list cases were added, so its modification time is later than the
case logs it is compared against; no earlier file holds these classes.

Developer model: the commit message is only the issue URL (#904), and the issue
exhibits only the bad-input path (montage <badfile> /dev/null).  The fix,
however, places the free in the shared DestroyMontage() macro, which every error
exit uses, so the developer's implemented model covers every throw-after-alloc
path, not only the reported one; the dev columns therefore equal the ours
columns and the developer model has no contradiction here (contrast
imagemagick.cve-2019-13309, where the fix left a sibling branch and the dev
model missed it).
"""
import sys

# throw-after-allocation cases: leak montage_info at the base through a throw
# macro, which the MONTINFO-INVARIANT marker instruments, so assert_before=INV.
THROW = [
    "badinput_poc", "badinput_devnull", "badinput_empty", "badinput_two",
    "optthrow_unrecognized", "optthrow_invalidquality", "optthrow_invalidgeom",
    "optthrow_badcolorspace", "entry_montage_poc",
]
# -list cases: leak montage_info at the base through the INLINE DestroyMontage()
# exit, which the marker (placed only in the throw macros) does not instrument,
# so they stay ASAN on assert_before though they also fire no marker; the fix
# (the destroy inside DestroyMontage) still clears them on after/assert_after.
LISTEXIT = ["listexit_format", "listexit_font"]
# control cases: normal end (success_*) or return before CloneMontageInfo (noalloc_*)
CONTROL = [
    "success_rose", "success_tworose", "success_logo",
    "noalloc_version", "noalloc_usage",
]

COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]


def row(case):
    if case in THROW:
        return {"ours:before": "ASAN", "ours:after": "OK",
                "ours:assert_before": "INV", "ours:assert_after": "OK",
                "dev:before": "ASAN", "dev:after": "OK"}
    if case in LISTEXIT:
        return {"ours:before": "ASAN", "ours:after": "OK",
                "ours:assert_before": "ASAN", "ours:assert_after": "OK",
                "dev:before": "ASAN", "dev:after": "OK"}
    return {c: "OK" for c in COLS}


def main():
    print("case\t" + "\t".join(COLS))
    for case in THROW + LISTEXIT + CONTROL:
        r = row(case)
        print(case + "\t" + "\t".join(r[c] for c in COLS))


if __name__ == "__main__":
    main()
