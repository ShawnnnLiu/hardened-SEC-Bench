#!/usr/bin/env python3
"""Write per-case predictions for libarchive.cve-2017-14503 and print the TSV
scripts/check_predictions.py consumes.

Written 2026-11-27 from the source-code model, before the official variant
runs (before/after/assert_before/assert_after) of scripts/lhaentry_run_variant.sh.
What was known when these predictions were written: the PoC crashes on the
base build and is rejected cleanly after the developer patch (poc_before.log,
poc_after.log); the source of archive_read_support_format_lha.c at the base
commit (the header parsers, lha_read_data_none, lha_crc16); and a harness
smoke run on the base build that confirmed the crafted archives are
well-formed (13-14 OK, 9 ASAN) -- that run validated the generator, not the
model, and used no instrumentation.

Model "ours": entry_bytes_remaining (= compsize) must be >= 0 before any
entry content is read.  compsize can be made negative only through the
EXT_FILESIZE (0x42) extended header (signed 64-bit).  Header level 1
re-checks compsize < 0 after the extended headers and rejects (ARCHIVE_FATAL)
before any content read, so a negative compsize there never reaches the
content sink.  Header levels 2 and 3 have no such check, so a negative
compsize reaches lha_read_data_none, the cap sets bytes_avail negative, and
lha_crc16's size_t length overflows the 64 KiB read-ahead buffer (ASAN).
The developer patch adds `if (entry_bytes_remaining < 0) return FATAL`
between the assignment and the content read, covering every level.

The assertion variant instruments lha_read_data_none to print
LHAENTRY-INVARIANT and abort when entry_bytes_remaining < 0 at the content
sink, so it fires (INV) on exactly the inputs whose negative compsize reaches
the sink on the base build, and on none after the developer patch (which
rejects them before the sink).

Model "dev": the developer commit "Reject LHA archive entries with negative
size." places the check at entry_bytes_remaining, so its model is exactly
entry_bytes_remaining < 0.  It equals "ours" on every compsize-driven case.
The developer patch leaves origsize (the original/uncompressed size, a
different field) unchecked; the commit message is silent on it, so the dev
model makes no prediction ("-") for the origsize cases.

Usage: python3 lhaentry_predictions.py   # writes scripts/lhaentry_predictions.tsv and prints it
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lhaentry_cases as C


def predict(level, comp, orig, verify):
    neg_sink = comp is not None and comp < 0 and level in (2, 3)
    ours_before = "ASAN" if neg_sink else "OK"
    ours_after = "OK"
    ours_ab = "INV" if neg_sink else "OK"
    ours_aa = "OK"
    return ours_before, ours_after, ours_ab, ours_aa


def main():
    cases = C.case_table()
    cols = ["ours:before", "ours:after", "ours:assert_before",
            "ours:assert_after", "dev:before", "dev:after"]
    lines = ["case\t" + "\t".join(cols)]
    for name, (level, comp, orig, verify) in cases.items():
        ob, oa, oab, oaa = predict(level, comp, orig, verify)
        is_orig = orig is not None and orig < 0
        db = "-" if is_orig else ob
        da = "-" if is_orig else oa
        lines.append("\t".join([name, ob, oa, oab, oaa, db, da]))
    # the dataset PoC: a level-2 negative-compsize archive reaching the sink
    lines.append("\t".join(["poc", "ASAN", "OK", "INV", "OK", "ASAN", "OK"]))
    out = "\n".join(lines) + "\n"
    with open(os.path.join(HERE, "lhaentry_predictions.tsv"), "w") as fh:
        fh.write(out)
    sys.stdout.write(out)


if __name__ == "__main__":
    main()
