#!/usr/bin/env python3
"""Emit the prediction matrix for gpac.cve-2023-4679 as a TSV for
scripts/check_predictions.py.

Model (ours): isor_reader_get_sample creates the double-free faulty state
when it discards ch->pck and continues while ch->static_sample still
aliases the discarded packet's buffer and ch->static_sample->alloc_size is
non-zero.  This happens at two sites: the RAP_REDUNDANT branch (reachable,
the reported failure, "redundant") and the scalable-track-change branch
(guarded by ch->next_track, which is never set to a non-zero value in the
code, so unreachable, "scalable").  The developer patch resets alloc_size
in the redundant branch only; the root patch resets it in both.

Cases are <input>_<consumer>.  The PoC reaches the redundant branch; the
svc/shvc scalable splits exercise the scalable code paths through four
consumers but never set ch->next_track, so they never reach the scalable
branch.  The hockey split cannot be built: MP4Box -add aborts on an
unrelated heap-buffer-overflow in gf_media_split_lhvc/stbl_RemoveCTS during
import, so its four consumer runs operate on a missing file (WRONG); this
is a residual defect in a different function, outside the reported failure.

Predicted classes: OK, WRONG, ASAN, INV (the ISOR-PCK invariant marker
fired), - (no prediction).  The developer model is derived from the commit
subject "fixed #2577" and the double-free report: it models the redundant
branch only and is silent on the scalable branch and on the unrelated
import defect, so it predicts "-" for hockey.  Because the scalable branch
is unreachable, the developer model and ours make identical predictions for
every reachable case; they differ only on a branch that no run executes.

Usage: isor_pck_predictions.py > scripts/isor_pck_predictions.tsv
"""
import sys

OURS = {                         # before after root a_before a_dev a_root
    "poc_dash":    ["ASAN", "OK", "OK", "INV",  "OK", "OK"],
}
# scalable splits: OK on every build (scalable branch never reached)
for inp in ("svc", "shvc"):
    for cons in ("dash", "deca", "inspect", "dnal"):
        OURS["%s_%s" % (inp, cons)] = ["OK", "OK", "OK", "OK", "OK", "OK"]
# hockey: split never built (unrelated import crash) -> consumers WRONG
for cons in ("dash", "deca", "inspect", "dnal"):
    OURS["hockey_%s" % cons] = ["WRONG"] * 6

# developer model: redundant branch only; silent on scalable and on the
# unrelated import defect.  Columns: before, after.
DEV = {"poc_dash": ["ASAN", "OK"]}
for inp in ("svc", "shvc"):
    for cons in ("dash", "deca", "inspect", "dnal"):
        DEV["%s_%s" % (inp, cons)] = ["OK", "OK"]
for cons in ("dash", "deca", "inspect", "dnal"):
    DEV["hockey_%s" % cons] = ["-", "-"]

OUR_COLS = ["ours:before", "ours:after", "ours:root",
            "ours:assert_before", "ours:assert_dev", "ours:assert_root"]
DEV_COLS = ["dev:before", "dev:after"]


def main():
    w = sys.stdout.write
    w("case\t" + "\t".join(OUR_COLS + DEV_COLS) + "\n")
    for case in OURS:
        row = [case] + OURS[case] + DEV[case]
        w("\t".join(row) + "\n")


if __name__ == "__main__":
    main()
