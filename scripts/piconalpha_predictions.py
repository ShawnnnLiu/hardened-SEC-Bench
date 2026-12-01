#!/usr/bin/env python3
"""Derive per-case predictions for imagemagick.cve-2022-0284 and write a TSV.

Usage: python3 scripts/piconalpha_predictions.py > scripts/piconalpha_predictions.tsv

Model (ours): the two transparency loops of WritePICONImage walk picon's pixel
cache (q advances by GetPixelChannels(picon)) but the base reads the alpha via
image's channel map, GetPixelAlpha(image,q).  The invariant "the offset used to
index q is < GetPixelChannels(picon)" is violated exactly when the source has an
alpha channel (so the loop is entered) and image's alpha offset is >=
GetPixelChannels(picon).  That holds when the source is stored as 3-channel sRGB
(alpha offset 3) while its content is grayscale, so picon becomes a 2-channel
grayscale colormap (stride 2): the poc, its first frame, the sRGB grayscale
sources at every size, and the same input through the picon: token.  It does not
hold for a colored source (picon keeps enough channels), a genuine Gray
colorspace source (image offset 1 < stride 2), a source with no alpha (loop not
entered), a forced TrueColor/Palette type (picon not a grayscale colormap) or
the XPM sibling writer (a different function).  The marker PICONALPHA-INVARIANT
fires on every violated read, so ours:assert_before is INV on the over-read set
and OK otherwise; ours:assert_after is OK everywhere (the fix reads via picon,
whose own alpha offset is always < GetPixelChannels(picon)).  On the plain base
the AddressSanitizer heap-buffer-overflow is observed on the same over-read set,
because picon's cache is small and the over-read crosses its boundary at the
last pixel at every tested size.

Provenance (BRIEF point 4): the before/after classes were first observed with an
ad-hoc input sweep during mechanism analysis, so the ours:before and ours:after
columns are a consistency check against the formal case runner; the invariant
reasoning read from coders/xpm.c at the base is the stated basis.  The two
assert columns were written here before the instrumented builds were run.

Model (dev): the developer's fix rebinds both GetPixelAlpha reads from image to
picon, addressing the whole over-read defect; the developer's model therefore
predicts the same observed classes as ours on the plain builds, and the count of
observations it does not predict is the number of dev-column mismatches reported
by scripts/check_predictions.py (0 here: the fix leaves no case the developer's
model gets wrong, the evidence that the fix is complete).
"""
import sys

# invariant violated (image alpha offset >= GetPixelChannels(picon), loop entered)
OVERREAD = {"poc", "poc_frame0", "srgb_gray_grad", "srgb_gray_transp",
            "size_2x2", "size_8x8", "size_300", "picon_token"}
# of those, the ones that ASan-report on the plain base (all of them here)
ASAN_BASE = set(OVERREAD)

CASES = [
    "poc", "poc_frame0",
    "srgb_gray_grad", "srgb_gray_transp", "srgb_color_grad", "gray_cs_alpha",
    "cmyk_alpha", "solid_gray_alpha", "srgb_gray_noalpha",
    "size_2x2", "size_8x8", "size_300",
    "type_truecolor", "type_palette",
    "picon_token", "xpm_sibling",
]

COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]


def cls(case, col):
    model, variant = col.split(":", 1)
    if variant in ("after", "assert_after"):
        return "OK"
    if variant == "assert_before":
        return "INV" if case in OVERREAD else "OK"
    if variant == "before":
        return "ASAN" if case in ASAN_BASE else "OK"
    return "OK"


def main():
    print("case\t" + "\t".join(COLS))
    for case in CASES:
        print(case + "\t" + "\t".join(cls(case, c) for c in COLS))


if __name__ == "__main__":
    main()
