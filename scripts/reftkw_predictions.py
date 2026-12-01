#!/usr/bin/env python3
"""Emit the predicted result class of each gpac.cve-2023-4755 case per build.

Usage: python3 scripts/reftkw_predictions.py > scripts/reftkw_predictions.tsv

Two models predict the class (OK, ASAN, INV) of each case on each build.

ours: the ctx->ref_tkw invariant. ctx->ref_tkw must point to a TrackWriter
still in ctx->tracks (or be NULL). The fuzzed PoC forces a DASH period
switch that removes the reference track's PID; mp4_mux_configure_pid frees
that TrackWriter (mux_isom.c:3994) but, on the base, does not update
ctx->ref_tkw, so the next mp4_mux_process_fragmented reads the freed region
(mux_isom.c:6632). A crash needs the fragmented-mux read to run after the
reference track is freed; the DASH command lines that segment the PoC reach
it, while -dash 100 (which does not leave ctx->ref_tkw dangling at the read
site), -info and -add (no fragmented mux) and a valid clean file do not.

dev: the developer's model from commit 895ac12da1 and the Huntr report,
"update ctx->ref_tkw when the referenced track writer is freed". It makes
the same per-case prediction as ours for this case set: a crash exactly on
the DASH reconfigure cases before the fix, and none after.
"""
import sys

CRASH = [
    "poc_dash1000", "poc_dash500", "poc_dash2000",
    "poc_dash1000_frag500", "poc_dash1000_live", "poc_dash1000_single",
]
OK = ["poc_dash100", "poc_info", "poc_add", "clean_dash1000"]
CASES = CRASH + OK

COLS = [
    "ours:before", "ours:after", "ours:gold", "ours:upstream_master",
    "ours:assert_before", "ours:assert_after", "dev:before", "dev:after",
]


def cls(col, case):
    crash = case in CRASH
    if col in ("ours:before", "dev:before"):
        return "ASAN" if crash else "OK"
    if col == "ours:assert_before":
        return "INV" if crash else "OK"
    # after, gold, upstream_master, assert_after, dev:after
    return "OK"


def main():
    print("case\t" + "\t".join(COLS))
    for case in CASES:
        print(case + "\t" + "\t".join(cls(c, case) for c in COLS))


if __name__ == "__main__":
    main()
