#!/usr/bin/env python3
"""Predicted result class per case and build for imagemagick.cve-2019-13298.

Writes scripts/enhpx_predictions.tsv with columns for two models:

  ours:<variant>  the invariant model of this review.  The invariant is
                  broken when EnhanceImage writes enhance_image's pixel q
                  with the source image's channel map and the source image
                  is PseudoClass with an alpha/black channel, so the
                  DirectClass clone has fewer channels than the source's
                  max write offset (maxoff >= GetPixelChannels(enhance_image)).
                  The write then lands one quantum past q's row.  Whether
                  AddressSanitizer reports it depends on the allocation
                  size: a 1x1 canvas's cache block is padded, so the single
                  one-past write stays inside the block and ASan does not
                  trip, while an 8x8 or larger block ends exactly at the
                  overflow and ASan reports it.
  dev:<variant>   the developer's model, read from the fix commit
                  (https://github.com/ImageMagick/ImageMagick/issues/1611,
                  which is the whole commit message) and issue #1611: a
                  heap-buffer-overflow write in SetPixelViaPixelInfo from
                  EnhanceImage, fixed by passing enhance_image.  This model
                  is mechanistic (any PseudoClass+alpha enhance overflows)
                  and does not model ASan detectability, so it over-predicts
                  a crash on the 1x1 case.

Classes: OK, ASAN (an AddressSanitizer report), INV (the ENHPX-INVARIANT
marker), or - (no prediction).

Provenance and timeline (BRIEF point 4): the classes are derived from the
stated invariant (read from MagickCore/enhance.c and pixel-accessor.h at the
base commit) and were cross-checked against ad-hoc single-command probes run
during mechanism analysis; they are a consistency check against the formal
case runner, not a blind pre-registration.  The size_1x1_pa / size_64x64_pa
split in particular was confirmed with the before run.  scripts/
check_predictions.py compares this file with the per-variant case logs.
"""
from pathlib import Path

cases = [l.split("\t")[0] for l in
         (Path(__file__).resolve().parent / "enhpx_cases.tsv")
         .read_text().splitlines() if l.strip()]

# Cases where the base code's write offset exceeds enhance_image's channel
# count (the invariant is violated): source is PseudoClass with an alpha
# channel at an offset the DirectClass clone no longer has.
VIOL = {
    "type_palette_alpha", "ns_shear", "ns_poc", "size_1x1_pa", "size_64x64_pa",
}
# Of those, the ones whose cache block is large enough that the one-past
# write falls outside the allocation and AddressSanitizer reports it.
ASAN_DETECT = {"type_palette_alpha", "ns_shear", "ns_poc", "size_64x64_pa"}


def ours(case, variant):
    if variant == "before" or variant == "px_only":
        # px_only is the pixel-accessor.h hunk alone: it does not touch the
        # EnhanceImage write, so it behaves exactly like the base.
        return "ASAN" if case in ASAN_DETECT else "OK"
    if variant == "after" or variant == "min":
        # min is the enhance.c hunk alone (the fix); after is the full dev
        # patch; both pass enhance_image, so no case overflows.
        return "OK"
    if variant == "assert_before":
        return "INV" if case in VIOL else "OK"
    if variant == "assert_after":
        return "OK"
    raise SystemExit(f"unknown variant {variant}")


def dev(case, variant):
    if variant == "before":
        # mechanistic: every PseudoClass+alpha enhance overflows, including
        # the 1x1 case (the model does not account for allocator padding).
        return "ASAN" if case in VIOL else "OK"
    if variant == "after":
        return "OK"
    raise SystemExit(f"unknown dev variant {variant}")


ours_variants = ["before", "after", "min", "px_only", "assert_before", "assert_after"]
dev_variants = ["before", "after"]
header = ["case"] + [f"ours:{v}" for v in ours_variants] + [f"dev:{v}" for v in dev_variants]
rows = [header]
for c in cases:
    rows.append([c] + [ours(c, v) for v in ours_variants] + [dev(c, v) for v in dev_variants])

out = Path(__file__).resolve().parent / "enhpx_predictions.tsv"
out.write_text("\n".join("\t".join(r) for r in rows) + "\n")
print(f"wrote {out} ({len(cases)} cases)")
