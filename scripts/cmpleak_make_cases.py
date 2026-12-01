#!/usr/bin/env python3
"""Generate probe cases for imagemagick.cve-2019-13296 (topic prefix cmpleak_).

Each case is a `magick`/`convert`/`montage` command line that probes the
invariant:

  An image-list operator in CLIListOperatorImages (MagickWand/operation.c)
  that detaches an image from the list with RemoveFirst/RemoveLastImageFromList
  into a LOCAL variable must re-list or DestroyImage it on every exit path,
  including the early error break; otherwise the detached image is
  unreferenced at program exit and LeakSanitizer reports a leak.

The reported failure of this CVE is the `-compare` branch: it detaches the
first image into the local `image`, then the second into `reconstruct_image`;
with a single image reconstruct_image is NULL and the branch breaks without
destroying `image`.  The developer patch adds `image=DestroyImage(image)` on
that break.

The same invariant is broken on two sibling branches of the same function,
not touched by the developer patch:
  -ift    detaches magnitude_image, breaks on a NULL phase_image (single
          image), dropping magnitude_image;
  -insert detaches insert_image with RemoveLastImageFromList, breaks on an
          out-of-range index (NoSuchImage) dropping insert_image.
          (This `-insert` branch is the reported failure of the sibling
          CVE-2019-13309, fixed upstream later in commit 5f21230b.)

The convert/montage sub-commands apply the same operators through a
different function, MogrifyImageList (MagickWand/mogrify.c); those leaks are
a different-function residual (rule 5), not touched by the developer patch
nor by the operation.c-only root patch.

Writes scripts/cmpleak_cases.tsv: `<case>\\t<magick-args>` per line.
Images are 1x1 solid `xc:` canvases so the cases are fast and low-memory;
the leak is independent of image size.
"""
from pathlib import Path

OUT = Path(__file__).resolve().parent / "cmpleak_cases.tsv"
L3 = "xc:red xc:green xc:blue"
L4 = "xc:red xc:green xc:blue xc:yellow"

cases = []

# Family compare: the reported branch of CLIListOperatorImages.
# 1 image -> reconstruct NULL -> image leaks (base); >=2 images -> success
# path destroys both.  The two PoC command tails both end in -compare with a
# single image remaining in the list.
cases += [
    ("compare_1img",  "xc:red -compare /tmp/o.miff"),
    ("compare_2img",  "xc:red xc:blue -compare /tmp/o.miff"),
    ("compare_3img",  f"{L3} -compare /tmp/o.miff"),
    ("compare_poc1",  "-seed 0 ( magick:netscape +repage ) ( magick:granite "
                      "+repage ) -append -fft -compare /tmp/o.miff"),
    ("compare_poc2",  "-seed 0 -bias 0% ( magick:rose +repage ) ( magick:rose "
                      "-despeckle -threshold 26 -wave 55x83 ) "
                      "-sampling-factor 3.65x3.408 -channel RGBA -compare "
                      "-mosaic -compare /tmp/o.miff"),
]

# Family ift: sibling branch; single image drops magnitude_image on the NULL
# phase break (leftover after the developer patch; fixed by the root patch).
cases += [
    ("ift_1img", "xc:red -ift /tmp/o.miff"),
    ("ift_2img", "xc:red xc:blue -ift /tmp/o.miff"),
]

# Family insert: sibling branch; out-of-range index drops insert_image on the
# NoSuchImage break (leftover after the developer patch; fixed by the root
# patch).  In-range indices re-list the removed image and do not leak.
cases += [
    ("insert_i0",    f"{L3} -insert 0 /tmp/o.miff"),
    ("insert_i2",    f"{L3} -insert 2 /tmp/o.miff"),
    ("insert_i3",    f"{L3} -insert 3 /tmp/o.miff"),
    ("insert_i100",  f"{L3} -insert 100 /tmp/o.miff"),
    ("insert_ineg1", f"{L3} -insert -1 /tmp/o.miff"),
    ("insert_ineg3", f"{L3} -insert -3 /tmp/o.miff"),
]

# Family count: the out-of-range -insert leak is independent of list size.
cases += [
    ("count_n1_i5", "xc:red -insert 5 /tmp/o.miff"),
    ("count_n2_i5", "xc:red xc:green -insert 5 /tmp/o.miff"),
    ("count_n4_i3", f"{L4} -insert 3 /tmp/o.miff"),
    ("count_n4_i4", f"{L4} -insert 4 /tmp/o.miff"),
]

# Family ctl: controls.  Success paths (swap, delete) and the sibling
# detach-operators clut/composite/hald, which keep the removed image in
# new_images (the output variable) and so do not leak even with one image.
cases += [
    ("ctl_swap",          f"{L3} -swap 0,2 /tmp/o.miff"),
    ("ctl_delete",        f"{L3} -delete 1 /tmp/o.miff"),
    ("ctl_clut_1img",     "xc:red -clut /tmp/o.miff"),
    ("ctl_composite_1img","xc:red -composite /tmp/o.miff"),
    ("ctl_hald_1img",     "xc:red -hald-clut /tmp/o.miff"),
]

# Family route: convert/montage apply the same operators through
# MogrifyImageList (mogrify.c), a different function.  The developer patch and
# the operation.c-only root patch do not touch mogrify.c, so these leak on
# before, after and root; only the broader beyond-CVE patch closes them.
cases += [
    ("route_convert_cmp1", "convert xc:red -compare /tmp/o.miff"),
    ("route_convert_ins5", f"convert {L3} -insert 5 /tmp/o.miff"),
    ("route_montage_ins5", "montage xc:red xc:green -insert 5 /tmp/o.miff"),
]

lines = [f"{n}\t{a}" for n, a in cases]
OUT.write_text("\n".join(lines) + "\n")
print(f"wrote {OUT} ({len(cases)} cases)")
