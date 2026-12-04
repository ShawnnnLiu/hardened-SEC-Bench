#!/usr/bin/env python3
"""Derive per-case predictions for the WriteUILImage matte cases.

Usage: python3 uilmatte_predictions.py > scripts/uilmatte_predictions.tsv

Provenance and timeline (BRIEF point 4): the classes below were derived
from the stated invariant, read from coders/uil.c at the base commit
9871b4ad, and written before the case matrix (scripts/uilmatte_run_cases.sh)
was run. One ad-hoc smoke probe (a 2x2 image, first pixel transparent) had
confirmed the base over-read before this file was written; the full matrix
had not been run. So this is a pre-registration for every column except the
single 2x2-over-read fact, which was already known. One format-only edit was
made after the first check run: the invariant cells were spelled
"UILMATTE-INVARIANT" and were changed to the class token "INV" that
check_predictions.py expects; no predicted outcome (which case fires the
marker) was changed.

Models:
- ours: the invariant is that in the second loop the index used to read
  matte_image for the pixel at row-major position pos must equal pos and lie
  in [0, columns*rows). The base leaves i = columns*rows and never resets or
  advances it (over-read, ASAN). The developer patch decrements i once
  (i = columns*rows-1): the read is in bounds (memory safety fixed) but the
  same fixed index is used for every pixel, so the transparency remap uses
  the last pixel's matte value for all pixels -> correct only when that value
  equals every pixel's own (a single-pixel image, or an all-transparent
  image), otherwise a wrong result. The root patch resets i=0 and advances
  i++ (correct). A case triggers the second loop only when the input is
  DirectClass, has an alpha channel, and has at least one transparent pixel.
- dev: the developer's model from commit f0c29cc / issue #562 is that the
  only defect is the one-past-the-end read, repaired by the single decrement;
  it predicts the patched build correct on every case (no residual).

Variants:
- before: base build.                      - after: base + developer patch.
- root: base + root patch.                 - assert_*: + the index-equality
  marker UILMATTE-INVARIANT, which fires before the read whenever the index
  does not equal the per-pixel position pos.
"""

# Trigger cases (DirectClass, alpha, >=1 transparent pixel) and whether the
# developer patch (last-pixel matte for all pixels) gives the correct output.
#   dev_ok True  -> all pixels share the last pixel's matte truth (1x1, all-T)
#   dev_ok False -> some pixel's matte differs from the last pixel's -> WRONG
# npix 1 means a single-pixel image (the developer index then equals pos).
CASES = {
    "s_1x1":       dict(trigger=True,  dev_ok=True,  npix=1),
    "s_2x2":       dict(trigger=True,  dev_ok=False, npix=4),
    "s_3x3":       dict(trigger=True,  dev_ok=False, npix=9),
    "s_10x10":     dict(trigger=True,  dev_ok=False, npix=100),
    "s_1x4":       dict(trigger=True,  dev_ok=False, npix=4),
    "s_4x1":       dict(trigger=True,  dev_ok=False, npix=4),
    "p_firstt":    dict(trigger=True,  dev_ok=False, npix=3),
    "p_midt":      dict(trigger=True,  dev_ok=False, npix=3),
    "p_allt":      dict(trigger=True,  dev_ok=True,  npix=4),
    "p_checker":   dict(trigger=True,  dev_ok=False, npix=4),
    "p_last2t":    dict(trigger=True,  dev_ok=False, npix=4),
    "p_lastt_only":dict(trigger=True,  dev_ok=False, npix=4),
    "c_poc":       dict(trigger=True,  dev_ok=False, npix=34780),
    "c_notrans":   dict(trigger=False, dev_ok=True,  npix=4),
    "c_noalpha":   dict(trigger=False, dev_ok=True,  npix=4),
    "c_pseudo":    dict(trigger=False, dev_ok=True,  npix=4),
}

COLS = ["ours:before", "ours:after", "ours:root",
        "ours:assert_before", "ours:assert_after", "ours:assert_root",
        "dev:before", "dev:after"]


def predict(name, c, col):
    model, variant = col.split(":")
    trig = c["trigger"]
    if variant == "before":
        # base: over-read on every trigger case, controls fine
        return "ASAN" if trig else "OK"
    if variant == "after":
        if not trig:
            return "OK"
        if model == "dev":
            return "OK"            # developer believed the decrement fixes all
        return "OK" if c["dev_ok"] else "WRONG"
    if variant == "root":
        return "OK"
    if variant == "assert_before":
        return "INV" if trig else "OK"
    if variant == "assert_after":
        # marker fires when the developer index (columns*rows-1) != pos;
        # that holds for every multi-pixel trigger case, not a single pixel
        if trig and c["npix"] > 1:
            return "INV"
        return "OK"
    if variant == "assert_root":
        return "OK"
    return "-"


def main():
    print("case\t" + "\t".join(COLS))
    for name, c in CASES.items():
        cells = []
        for col in COLS:
            if col.startswith("dev:"):
                # the developer model does not model assert variants; only
                # before/after are predicted for it
                cells.append(predict(name, c, col))
            else:
                cells.append(predict(name, c, col))
        print(name + "\t" + "\t".join(cells))


if __name__ == "__main__":
    main()
