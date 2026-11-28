#!/usr/bin/env python3
"""Write scripts/bfrread_predictions.tsv for libredwg.cve-2020-6614.

Columns are <model>:<variant>; cells are the predicted class OK/WRONG/
ASAN/INV, or `-` for no prediction.  The model `ours` is the invariant
model, `dev` the developer's own model ("forgot 32", commit 25228ca3).

Invariant I1: before `bfr_read (info, &ptr, 32 + 64)` in
read_R2004_section_info the span `decomp_end - ptr` must be at least 96.
The base guard admits `decomp_end - ptr` in 65..95 (it checks only 64),
so the 96-byte read over-reads by 1..31 bytes; the patch requires the span
to exceed 96.

Predictions:
  poc            the dataset PoC reaches the entry read with a span of
                 65..95 bytes.  before ASAN, after OK (the patch rejects the
                 last entry before the read), assert_before INV (site=entry),
                 assert_after OK.  (before/after of the poc were already seen
                 in the stage logs poc_before.log / poc_after.log, so for the
                 poc those two columns are a consistency check; assert_before
                 and assert_after are genuine predictions.)
  every mutant   after OK and assert_after OK: the hypothesis is that no
                 generated input reaches the reported faulty state after the
                 patch and that the invariant assertion never fires after the
                 patch (neither at the entry read nor at the sibling inner
                 page read `bfr_read (&page,&ptr,16)`).  before and
                 assert_before are left unpredicted (`-`): whether a given
                 mutant reaches the over-read on the base build is not
                 derivable without running it.

The `dev` model equals `ours` on before/after; the commit message names the
entry read only and does not model the inner page read, so a page-site event
(if any) is counted as unpredicted by the developer model in the note.

Usage: bfrread_predictions.py <manifest.tsv> > bfrread_predictions.tsv
"""
import sys

COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]


def main():
    manifest = sys.argv[1]
    print("case\t" + "\t".join(COLS))
    # poc
    print("\t".join(["poc", "ASAN", "OK", "INV", "OK", "ASAN", "OK"]))
    for line in open(manifest):
        line = line.rstrip("\n")
        if not line:
            continue
        name = line.split("\t", 1)[0]
        # ours:before, ours:after, ours:assert_before, ours:assert_after, dev:before, dev:after
        print("\t".join([name, "-", "OK", "-", "OK", "-", "OK"]))


if __name__ == "__main__":
    main()
