#!/usr/bin/env python3
"""Derive per-(case, consumer) result predictions for gpac.cve-2023-0760.

Usage: python3 sgpd0_predictions.py > sgpd0_predictions.tsv

Two models are written as columns, each checked by check_predictions.py
against logs/gpac.cve-2023-0760/variants/<variant>.cases.log.

ours (the root-cause model): the reported failure is a type confusion that
needs a default sample-group entry with grouping_type 0 to be created at
parse (sgpd_parse_entry default branch), stored in an sgpd box, and then
reached at MergeTrack line 913, which casts the entry to GF_Box and calls
gf_isom_box_size() because new_sgdesc->grouping_type is 0. The crash is
reached only when the two sgpd boxes (moov/stbl and moof/traf) share
grouping_type 0 so that the fragment merge runs an entry-level comparison
(track.c:883 then :913), and only by a consumer that opens the file in the
dump path that runs the fragment merge (bt and inspect), not by plain
MP4Box -info. The faulty state (a grouping_type-0 default entry) is created
at parse for any file that has a grouping_type-0 sgpd box, so the
SGPDNULL-INVARIANT marker fires on every open consumer for those files.

  - before: ASAN for gt0_both under bt and inspect; OK otherwise.
  - after / min / gold / upstream_master: OK everywhere (grouping_type 0 is
    rejected at parse; the non-zero and mismatch cases are unchanged).
  - assert_before: INV for the three files with a grouping_type-0 sgpd box
    (gt0_both, gt0_moov_only, gt0_traf_only) on every consumer; OK otherwise.
  - assert_after: OK everywhere (grouping_type 0 returns before the marker).

dev (the developer's model from commit ea7395f "sgpd box entry: disallow
null grouping_type"): a grouping_type-0 sgpd entry causes the heap overflow
and is rejected by the fix. It predicts a crash for every file that parses
a grouping_type-0 entry, on every consumer, before the patch, and no crash
after. It does not model the consumer split (MP4Box -info does not crash)
or that a grouping_type-0 sgpd box that is not entry-merged does not reach
the cast.
"""
import sys

CONSUMERS = ["bt", "info", "inspect"]
# files with a grouping_type-0 sgpd box that is parsed
HAS_GT0 = {"gt0_both", "gt0_moov_only", "gt0_traf_only"}
# files whose merged grouping_type-0 pair reaches the cast under a dump consumer
CRASHES = {("gt0_both", "bt"), ("gt0_both", "inspect")}
CASES = ["gt0_both", "gt1_both", "gt_unknown_both", "gt_roll_both",
         "gt_seig_both", "gt0_moov_only", "gt0_traf_only"]

COLUMNS = ["ours:before", "ours:after", "ours:min", "ours:gold",
           "ours:upstream_master", "ours:assert_before", "ours:assert_after",
           "dev:before", "dev:after"]


def ours(variant, case, cons):
    if variant == "before":
        return "ASAN" if (case, cons) in CRASHES else "OK"
    if variant in ("after", "min", "gold", "upstream_master"):
        return "OK"
    if variant == "assert_before":
        return "INV" if case in HAS_GT0 else "OK"
    if variant == "assert_after":
        return "OK"
    raise ValueError(variant)


def dev(variant, case, cons):
    # developer model: any parsed grouping_type-0 entry crashes before the fix
    if variant == "before":
        return "ASAN" if case in HAS_GT0 else "OK"
    return "OK"


def main():
    print("case\t" + "\t".join(COLUMNS))
    for case in CASES:
        for cons in CONSUMERS:
            row = [f"{case}__{cons}"]
            for col in COLUMNS:
                model, variant = col.split(":", 1)
                fn = ours if model == "ours" else dev
                row.append(fn(variant, case, cons))
            print("\t".join(row))


if __name__ == "__main__":
    main()
