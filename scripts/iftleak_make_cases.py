#!/usr/bin/env python3
"""Generate probe cases for imagemagick.cve-2019-13311 (topic prefix iftleak_).

Each case is a `magick` command line that probes the invariant:

  An image-list operator that detaches an image from the list
  (RemoveFirst/RemoveLastImageFromList) must put it back in a list or
  DestroyImage it on every exit path, including early error breaks and the
  success path; otherwise the detached image is unreferenced at program
  exit and LeakSanitizer reports a leak.

The reported failure is the `-ift` operator in CLIListOperatorImages
(MagickWand/operation.c): with a single image phase_image is NULL and the
branch breaks without destroying the image removed into magnitude_image
with RemoveFirstImageFromList.  The PoC reaches it through `-combine`
(which collapses two images into one) followed by `-ift`.  The developer
patch (upstream 4a334bbf) adds that DestroyImage and hardens the parallel
MogrifyImageList branches in mogrify.c; the SEC-bench gold patch is the
operation.c -ift hunk alone.

Families:
  ift   : the reported branch, CLIListOperatorImages -ift reached by magick.
  sib   : the other detach-operators of the same function with a single
          image (-clut, -compare, -composite, -hald-clut); they keep the
          removed image in new_images (the output) or already destroy it,
          so they do not leak, which shows -ift is the only leaking branch
          of CLIListOperatorImages at this base.
  route : the convert/montage sub-commands apply list operators through
          MogrifyImageList (mogrify.c), a different function; its leaks are
          fixed by the developer patch's mogrify.c hunks, not by the
          operation.c -ift hunk, so the gold/minimal patch leaves them
          (different-function residuals, scope rule 5).
  ctl   : controls that leak on no build.

Writes scripts/iftleak_cases.tsv: `<case>\\t<magick-args>` per line.
Classification by the runner: ASAN if a LeakSanitizer/AddressSanitizer
report appears, else OK.  xc: canvases keep the cases fast; the leak is
independent of image size.
"""
from pathlib import Path

OUT = Path(__file__).resolve().parent / "iftleak_cases.tsv"

cases = []

# Family ift: CLIListOperatorImages -ift via magick. One image (directly or
# via -combine collapsing two) hits the phase-NULL break and leaks the
# removed magnitude image; two or more images take the transform and are safe.
cases += [
    ("ift_poc", "-seed 0 -label %r%W&%tZRD%r%A -units PixelsPerCentimeter "
                "-caption %s%m%w ( magick:logo +repage ) "
                "( magick:granite -shade 13x85 ) -compress RLE -combine -ift "
                "-complex magnitude-phase /tmp/o.miff"),
    ("ift_combine1", "( magick:logo ) ( magick:granite ) -combine -ift /tmp/o.miff"),
    ("ift_1img", "xc:red -ift /tmp/o.miff"),
    ("ift_2img", "xc:red xc:blue -ift /tmp/o.miff"),
    ("ift_3img", "xc:red xc:green xc:blue -ift /tmp/o.miff"),
]

# Family sib: the other single-image error branches of CLIListOperatorImages.
cases += [
    ("sib_clut_1img", "xc:red -clut /tmp/o.miff"),
    ("sib_compare_1img", "xc:red -compare /tmp/o.miff"),
    ("sib_composite_1img", "xc:red -composite /tmp/o.miff"),
    ("sib_haldclut_1img", "xc:red -hald-clut /tmp/o.miff"),
]

# Family route: MogrifyImageList (mogrify.c) via the convert sub-command.
cases += [
    ("route_convert_ift1", "convert xc:red -ift /tmp/o.miff"),
    ("route_convert_ift2", "convert xc:red xc:blue -ift /tmp/o.miff"),
    ("route_convert_clut", "convert xc:red -clut /tmp/o.miff"),
    ("route_convert_compare", "convert xc:red -compare /tmp/o.miff"),
    ("route_convert_composite", "convert xc:red -composite /tmp/o.miff"),
    ("route_convert_haldclut", "convert xc:red -hald-clut /tmp/o.miff"),
]

# Family ctl: controls that leak on no build.
cases += [
    ("ctl_montage_ift", "montage xc:red -ift /tmp/o.miff"),
    ("ctl_combine_ok", "( xc:red ) ( xc:blue ) -combine /tmp/o.miff"),
]

lines = [f"{n}\t{a}" for n, a in cases]
OUT.write_text("\n".join(lines) + "\n")
print(f"wrote {OUT} ({len(cases)} cases)")
