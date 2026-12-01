#!/usr/bin/env python3
"""Generate the case matrix and predictions for imagemagick.cve-2019-13302.

Topic prefix cmplxch_ (ComplexImages channel-count over-read).

The reported defect is a heap-buffer-overflow in ComplexImages
(MagickCore/fourier.c): the inner channel loop is bounded by
GetPixelChannels(Cr_image), but the six pixel rows it indexes
(Ar, Ai, Br, Bi, Cr, Ci) can belong to images with fewer channels, so a
row with fewer channels than Cr is read or written out of bounds at the
end of its pixel-cache allocation.  The developer patch (upstream
d5089971) bounds the loop by the minimum number_channels over the six.

Invariant I1: for every i taken by the inner loop, i < number_channels of
each of the six indexed images.  The faulty state is the loop bound
GetPixelChannels(Cr_image), which can exceed min(channels of the six).

The cases are magick command lines that feed ComplexImages images of
controlled channel counts through the CLI list operator -complex.  All use
magick:logo (640x480) as the canvas so the virtual pixel cache allocates a
per-row nexus whose end a short row over-reads (a small built-in such as
rose is fully cached and the over-read stays in bounds).

Channel counts of the transforms (verified with magick -identify):
  gray  = 1   (-colorspace Gray -alpha off)
  srgb  = 3   (-alpha off)
  srgba = 4   (-alpha on)
  cmyk  = 4   (-colorspace CMYK -alpha off)
  cmyka = 5   (-colorspace CMYK -alpha on)

Image-selection in ComplexImages:
  1 image : ImageSequenceRequired, no processing.
  2 images (i0,i1): Ar=Br=i0, Ai=Bi=i1, Cr=Ci=clone(i0).
  3 images (i0,i1,i2): next->next set but next->next->next not, so B=A;
                       i2 is ignored, behaviour equals 2 images (i0,i1).
  4 images (i0,i1,i2,i3): Ar=i0, Ai=i1, Br=i2, Bi=i3, Cr=Ci=clone(i0).
The inner loop bound is channels(Cr)=channels(i0).

Prediction model (ours), written before the matrix is run:
  base (before) ASAN iff min(channels of the indexed images other than the
       bound image) < channels(i0); after the patch always OK.
  For 1 image: OK on both (ImageSequenceRequired).
dev model: the fix commit message is only the issue URL and the issue text
  names the crash site fourier.c:305 with two PoCs but gives no channel
  mechanism; the developer's model is read from the patch itself (bound by
  the minimum of the six channel counts), which coincides with ours, so the
  dev columns equal the ours columns (a complete fix leaves the developer's
  model no contradiction).
assert_before: the instrumented marker fires (INV) on exactly the base
  ASAN cases and is OK on the rest; assert_after: OK on all (the loop is
  bounded by the minimum, so the marker never fires).
"""
import sys
from pathlib import Path

CH = {"gray": 1, "srgb": 3, "srgba": 4, "cmyk": 4, "cmyka": 5}
PAREN = {
    "gray": "'(' magick:logo -colorspace Gray -alpha off ')'",
    "srgb": "'(' magick:logo -alpha off ')'",
    "srgba": "'(' magick:logo -alpha on ')'",
    "cmyk": "'(' magick:logo -colorspace CMYK -alpha off ')'",
    "cmyka": "'(' magick:logo -colorspace CMYK -alpha on ')'",
}


def imgs(types):
    return " ".join(PAREN[t] for t in types)


# Each case: name, subcommand ("" for the bare magick CLI, "convert" for the
# convert sub-command), list of image channel types, operator.
CASES = []


def add(name, types, op="multiply", sub=""):
    CASES.append((name, sub, types, op))


# chan family: 2-image, multiply, varying channel pair (first, second)
add("chan_srgb_srgb", ["srgb", "srgb"])
add("chan_srgb_gray", ["srgb", "gray"])
add("chan_gray_srgb", ["gray", "srgb"])
add("chan_srgba_srgb", ["srgba", "srgb"])
add("chan_srgb_srgba", ["srgb", "srgba"])
add("chan_cmyk_gray", ["cmyk", "gray"])
add("chan_gray_gray", ["gray", "gray"])
add("chan_srgba_gray", ["srgba", "gray"])
add("chan_cmyka_srgb", ["cmyka", "srgb"])

# op family: srgb,gray shape across all seven -complex operators
for op in ["add", "subtract", "multiply", "divide", "conjugate",
           "realimaginary", "magnitudephase"]:
    add("op_%s" % op, ["srgb", "gray"], op=op)

# count family: 3- and 4-image lists
add("count_4img_Bgray", ["srgb", "srgb", "gray", "gray"])
add("count_4img_allsrgb", ["srgb", "srgb", "srgb", "srgb"])
add("count_4img_Agray", ["gray", "srgb", "srgb", "srgb"])
add("count_3img_mid_gray", ["srgb", "gray", "srgb"])

# route family: the convert sub-command (same CLIListOperatorImages caller)
add("route_convert_srgb_gray", ["srgb", "gray"], sub="convert")
add("route_convert_allsrgb", ["srgb", "srgb"], sub="convert")

# ctl family: safe controls
add("ctl_single_srgb", ["srgb"])
add("ctl_cmyk_cmyk", ["cmyk", "cmyk"])
add("ctl_srgba_srgba", ["srgba", "srgba"])


def predict_base(types):
    """Return 'ASAN' or 'OK' for the base build under model I1."""
    if len(types) < 2:
        return "OK"  # ImageSequenceRequired
    ch = [CH[t] for t in types]
    if len(types) == 2 or len(types) == 3:
        # B=A: indexed non-bound images are i1 (Ai=Bi); bound is channels(i0)
        bound = ch[0]
        others = [ch[1]]
    else:  # 4 images
        bound = ch[0]
        others = [ch[1], ch[2], ch[3]]
    return "ASAN" if min(others) < bound else "OK"


def main():
    outdir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    cases_tsv = outdir / "cmplxch_cases.tsv"
    pred_tsv = outdir / "cmplxch_predictions.tsv"
    clines, plines = [], []
    plines.append("case\tours:before\tours:after\tdev:before\tdev:after\t"
                  "ours:assert_before\tours:assert_after")
    for name, sub, types, op in CASES:
        args = ("%s " % sub if sub else "") + imgs(types) + " -complex %s null:" % op
        clines.append("%s\t%s" % (name, args))
        base = predict_base(types)
        after = "OK"
        assert_before = "INV" if base == "ASAN" else "OK"
        assert_after = "OK"
        # dev model coincides with ours (see module docstring)
        plines.append("\t".join([name, base, after, base, after,
                                  assert_before, assert_after]))
    cases_tsv.write_text("\n".join(clines) + "\n")
    pred_tsv.write_text("\n".join(plines) + "\n")
    print("wrote", cases_tsv, "(%d cases)" % len(CASES))
    print("wrote", pred_tsv)


if __name__ == "__main__":
    main()
