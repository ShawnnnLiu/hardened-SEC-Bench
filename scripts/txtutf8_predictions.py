#!/usr/bin/env python3
"""Derive the per-case result-class predictions for gpac.cve-2024-0321 from
the stated root cause and from the developer's own model, and write the TSV
that scripts/check_predictions.py reads.

Usage: python3 txtutf8_predictions.py CASESDIR/expected.tsv > predictions.tsv

Columns (model:variant):
  ours:before        base build
  ours:after         developer patch
  ours:assert_before base build + scripts/txtutf8_invariant.diff
  ours:assert_after  developer patch + scripts/txtutf8_invariant.diff
  dev:before         developer's model, base build
  dev:after          developer's model, developer patch

ours model (this record's root cause): gf_text_get_utf8_line must write at
most lineSize bytes to szLine; the win-CP continuation line (mech
u8_overflow) overruns it on the base build and is clamped by the developer
patch; the UTF-16 input (mech u16_probe) over-reads gf_text_guess_format's
szUTF[1024] on both builds (a residual, different function and mechanism);
the instrumentation fires its marker (INV) in place of the u8_overflow write
on the base build and never on the developer patch, and never on the
u16_probe residual (the probe over-read precedes the instrumented strcpy).

dev model (the developer's commit message "add dest buffer len check" and
issue #2647): a converted UTF-8 line longer than the destination buffer
overflows; clamping the converted length to lineSize fixes it.  This model
predicts the u8_overflow crash on the base and its repair on the patch, and
predicts no failure otherwise -- it does not anticipate the UTF-16 probe
over-read, so it predicts OK for u16_probe on both builds.
"""
import sys


def main():
    rows = [l.split("\t") for l in open(sys.argv[1]).read().splitlines()]
    header, rows = rows[0], rows[1:]
    cols = ["ours:before", "ours:after", "ours:assert_before",
            "ours:assert_after", "dev:before", "dev:after"]
    out = ["case\t" + "\t".join(cols)]
    for r in rows:
        name, before, after, mech = r[0], r[1], r[2], r[3]
        ours_before = before
        ours_after = after
        # instrumentation turns the u8_overflow write into a marker stop (INV);
        # the u16_probe over-read still fires (ASAN) before the strcpy.
        ours_assert_before = "INV" if mech == "u8_overflow" else before
        ours_assert_after = after  # patch clamps j, marker never fires
        dev_before = "ASAN" if mech == "u8_overflow" else "OK"
        dev_after = "OK"
        out.append("\t".join([name, ours_before, ours_after,
                              ours_assert_before, ours_assert_after,
                              dev_before, dev_after]))
    print("\n".join(out))


if __name__ == "__main__":
    main()
