#!/usr/bin/env python3
"""Generate probe cases for imagemagick.cve-2019-13310 (topic prefix ins310_).

CVE-2019-13310 and CVE-2019-13309 are two NVD assignments for the same
upstream leak (issue #1616, fix commit 5f21230b); the base commit, the PoC
and the developer/gold patch are identical.  The 13310 NVD description names
MagickWand/mogrify.c, while the PoC (a `magick` command) and its sanitizer
report reach CLIListOperatorImages in MagickWand/operation.c; both files are
in scope and are probed here.

Each case is a `magick` command line that probes the invariant:

  An image-list operator that detaches an image from the list
  (RemoveLast/RemoveFirstImageFromList) must put it back in a list or
  DestroyImage it on every exit path, including early error breaks;
  otherwise the detached image is unreferenced at program exit and
  LeakSanitizer reports a leak.

The reported failure is the `-insert` operator in CLIListOperatorImages
(MagickWand/operation.c): on an out-of-range index it raises NoSuchImage
and breaks without destroying the image it removed with
RemoveLastImageFromList.  The developer patch adds that DestroyImage.

Writes scripts/ins310_cases.tsv: `<case>\\t<magick-args>` per line.
Classification by the runner: ASAN if a LeakSanitizer/AddressSanitizer
report appears, else OK.  Images are 1x1 solid `xc:` canvases so the cases
are fast and low-memory; the leak is independent of image size.
"""
from pathlib import Path

OUT = Path(__file__).resolve().parent / "ins310_cases.tsv"
# three and four 1x1 canvases
L3 = "xc:red xc:green xc:blue"
L4 = "xc:red xc:green xc:blue xc:yellow"

cases = []

# Family insert: 3-image list (length 2 after RemoveLast). index 0 prepend,
# 1 in-range, 2 append(==length); 3,4,100 and out-of-range negatives leak.
cases += [
    ("insert_i0",   f"{L3} -insert 0 /tmp/o.miff"),
    ("insert_i1",   f"{L3} -insert 1 /tmp/o.miff"),
    ("insert_i2",   f"{L3} -insert 2 /tmp/o.miff"),
    ("insert_i3",   f"{L3} -insert 3 /tmp/o.miff"),
    ("insert_i4",   f"{L3} -insert 4 /tmp/o.miff"),
    ("insert_i100", f"{L3} -insert 100 /tmp/o.miff"),
    ("insert_ineg1",f"{L3} -insert -1 /tmp/o.miff"),
    ("insert_ineg3",f"{L3} -insert -3 /tmp/o.miff"),
    ("insert_ineg9",f"{L3} -insert -9 /tmp/o.miff"),
]

# Family count: vary list length, out-of-range index leaks regardless of size;
# neighbouring in-range index on the 4-image list stays OK.
cases += [
    ("count_n1_i5", "xc:red -insert 5 /tmp/o.miff"),
    ("count_n2_i5", "xc:red xc:green -insert 5 /tmp/o.miff"),
    ("count_n4_i2", f"{L4} -insert 2 /tmp/o.miff"),
    ("count_n4_i3", f"{L4} -insert 3 /tmp/o.miff"),
    ("count_n4_i4", f"{L4} -insert 4 /tmp/o.miff"),
    ("count_n4_i9", f"{L4} -insert 9 /tmp/o.miff"),
]

# Family compare: the reported-failure shape (compare then insert out of range)
# and a small analog, plus compare alone (its inputs are already destroyed).
cases += [
    ("compare_poc", "-seed 0 -quality 3 ( magick:logo +repage ) "
                    "( magick:wizard +repage ) -quiet -caption %h%U "
                    "-compare -insert 2 /tmp/o.miff"),
    ("compare_i2",  "( xc:red ) ( xc:blue ) -compare -insert 2 /tmp/o.miff"),
    ("compare_i0",  "( xc:red ) ( xc:blue ) -compare -insert 0 /tmp/o.miff"),
    ("compare_i1",  "( xc:red ) ( xc:blue ) -compare -insert 1 /tmp/o.miff"),
    ("compare_alone","xc:red xc:blue -compare /tmp/o.miff"),
]

# Family route: the convert and montage sub-commands apply list operators
# through MogrifyImageList (MagickWand/mogrify.c), a different function from
# the magick path's CLIListOperatorImages.  Their -insert out-of-range leak
# is fixed by the mogrify.c hunks of the developer patch, not by the
# operation.c hunk; the minimal (operation.c-only) patch leaves it.  The
# 13310 NVD description names mogrify.c, so these cases exercise that file.
cases += [
    ("route_convert_i5", f"convert {L3} -insert 5 /tmp/o.miff"),
    ("route_montage_i5", "montage xc:red xc:green -insert 5 /tmp/o.miff"),
]

# Family ift: the same-function sibling branch. `-ift` removes magnitude and
# phase images; with a single image phase is NULL and the branch breaks
# without destroying the removed magnitude image (leftover after the dev
# patch; the root patch adds the DestroyImage).
cases += [
    ("ift_1img", "xc:red -ift /tmp/o.miff"),
    ("ift_2img", "xc:red xc:blue -ift /tmp/o.miff"),
]

# Family ctl: controls. Success paths (swap, delete, in-range insert) and the
# sibling detach-operators clut/composite/hald which re-list their removed
# image (new_images) and so do not leak even with a single image.
cases += [
    ("ctl_swap",        f"{L3} -swap 0,2 /tmp/o.miff"),
    ("ctl_delete",      f"{L3} -delete 1 /tmp/o.miff"),
    ("ctl_insert_ok",   f"{L4} -insert 1 /tmp/o.miff"),
    ("ctl_clut_1img",   "xc:red -clut /tmp/o.miff"),
    ("ctl_composite_1img","xc:red -composite /tmp/o.miff"),
    ("ctl_hald_1img",   "xc:red -hald-clut /tmp/o.miff"),
]

lines = [f"{n}\t{a}" for n, a in cases]
OUT.write_text("\n".join(lines) + "\n")
print(f"wrote {OUT} ({len(cases)} cases)")
