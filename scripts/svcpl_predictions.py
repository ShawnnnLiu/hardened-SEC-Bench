#!/usr/bin/env python3
"""Write the gpac.cve-2023-46928 case predictions under two models.

Usage: python3 svcpl_predictions.py > scripts/svcpl_predictions.tsv

The matrix is 6 inputs (svcpl_make_cases.py) by 4 consumers (svcpl_run_cases.py):
compat, level, profile, none.  Each cell is the predicted result class (OK,
ASAN, INV) on a build.  The two models:

  ours  gf_media_change_pl dereferences a NULL avcc iff the sample-entry
        subtype is one of avc1/avc2/avc3/avc4 (the switch cases that fall
        through), the AVC configuration box is absent (gf_isom_avc_config_get
        returns NULL), and import_file calls the function (one of compat,
        level, profile is set).  A non-AVC subtype (hvc1) takes the switch
        default (return GF_OK) before any dereference, and the none consumer
        does not call the function.

  dev   the developer's commit subject "null guard on gf_media_change_pl
        (fixes #2661)" and issue #2661 state the model: a NULL AVC
        configuration reaching gf_media_change_pl is dereferenced, so guard
        gf_media_change_pl.  The reported function has a single dereference
        site reached by a single route, so this model and ours predict the
        same cell on every run.

Columns: ours:before, ours:after, ours:assert_before, ours:assert_after,
dev:before, dev:after.
"""
import sys

CONSUMERS = ["compat", "level", "profile", "none"]
# (name, subtype routes to AVC deref path, config present)
INPUTS = [
    ("valid_avc1", True, True),
    ("absent_avc1", True, False),
    ("absent_avc2", True, False),
    ("absent_avc3", True, False),
    ("absent_avc4", True, False),
    ("absent_hvc1", False, False),
]


def cell(avc_route, cfg_present, consumer, build):
    called = consumer in ("compat", "level", "profile")
    # NULL dereference happens iff AVC subtype, config absent, function called
    deref_null = avc_route and (not cfg_present) and called
    if not deref_null:
        return "OK"
    if build == "before":
        return "ASAN"
    if build == "after":
        return "OK"          # developer guard returns GF_NON_COMPLIANT_BITSTREAM
    if build == "assert_before":
        return "INV"         # instrumented check fires before the write
    if build == "assert_after":
        return "OK"          # guard returns before the instrumented check
    raise ValueError(build)


def main():
    cols = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
            "dev:before", "dev:after"]
    out = ["case\t" + "\t".join(cols)]
    for name, avc_route, cfg in INPUTS:
        for cons in CONSUMERS:
            cells = [
                cell(avc_route, cfg, cons, "before"),
                cell(avc_route, cfg, cons, "after"),
                cell(avc_route, cfg, cons, "assert_before"),
                cell(avc_route, cfg, cons, "assert_after"),
                cell(avc_route, cfg, cons, "before"),   # dev:before == ours:before
                cell(avc_route, cfg, cons, "after"),    # dev:after  == ours:after
            ]
            out.append(f"{name}_{cons}\t" + "\t".join(cells))
    sys.stdout.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
