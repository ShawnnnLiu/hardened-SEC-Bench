#!/usr/bin/env python3
"""Generate case inputs that probe the WriteUILImage matte-index invariant.

Usage: python3 uilmatte_make_cases.py OUTDIR

Writes one input per case into OUTDIR as ImageMagick "txt:" pixel
enumerations (DirectClass sRGBA, or sRGB for the no-alpha control) plus a
MANIFEST listing each case name and its specification.

The reported defect (CVE-2017-11533) is in coders/uil.c WriteUILImage: the
first loop fills matte_image[0..columns*rows-1] and leaves the index i at
columns*rows; the second loop (taken when the image has at least one fully
transparent pixel) reads matte_image[i] with that stale i and never resets
or advances it, so at the base it reads one byte past the allocation (the
CWE-125 over-read) and, with the developer patch (i decremented once), it
reads the last valid element for every pixel (upstream issue #785: "only
uses last pixel for matte").

A case triggers the second loop when the input is DirectClass, has an alpha
channel (alpha_trait != Undefined) and contains at least one pixel with
alpha 0 (TransparentAlpha). Transparent pixel positions are given in
row-major order pos = y*cols + x. Colors are arbitrary and chosen only to
keep the UIL output legible; the matte logic depends on alpha alone.
"""
import sys
from pathlib import Path

COLORS = ["255,0,0", "0,255,0", "0,0,255", "255,255,0", "0,255,255",
          "255,0,255", "128,128,128", "255,128,0", "0,128,255", "128,0,255"]


def txt(cols, rows, transparent, alpha=True):
    cs = "srgba" if alpha else "srgb"
    out = [f"# ImageMagick pixel enumeration: {cols},{rows},255,{cs}"]
    for y in range(rows):
        for x in range(cols):
            pos = y * cols + x
            rgb = COLORS[pos % len(COLORS)]
            if alpha:
                a = 0 if pos in transparent else 255
                out.append(f"{x},{y}: ({rgb},{a})")
            else:
                out.append(f"{x},{y}: ({rgb})")
    return "\n".join(out) + "\n"


# name -> (cols, rows, {transparent positions}, alpha)
CASES = {
    # size family: last pixel transparent, over-read on the base regardless
    # of size; 1x1 has a single pixel so the developer patch is coincidentally
    # correct there.
    "s_1x1":    (1, 1, {0}, True),
    "s_2x2":    (2, 2, {3}, True),
    "s_3x3":    (3, 3, {8}, True),
    "s_10x10":  (10, 10, {99}, True),
    "s_1x4":    (1, 4, {3}, True),
    "s_4x1":    (4, 1, {3}, True),
    # pattern family: discriminates the developer patch (uses matte of the
    # last pixel for every pixel) from correct per-pixel indexing.
    "p_firstt":    (3, 1, {0}, True),      # last opaque -> dev remaps none
    "p_midt":      (3, 1, {1}, True),      # last opaque -> dev remaps none
    "p_allt":      (2, 2, {0, 1, 2, 3}, True),  # all transparent -> dev correct
    "p_checker":   (4, 1, {0, 2}, True),   # last opaque -> dev remaps none
    "p_last2t":    (4, 1, {2, 3}, True),   # last transparent -> dev remaps all
    "p_lastt_only":(4, 1, {3}, True),      # last transparent -> dev remaps all
    # controls: the second loop is not entered, so no over-read and the same
    # output on every build.
    "c_notrans":   (2, 2, set(), True),    # alpha present, no transparent pixel
    "c_noalpha":   (2, 2, set(), False),   # no alpha channel
}


def main():
    outdir = Path(sys.argv[1])
    outdir.mkdir(parents=True, exist_ok=True)
    manifest = []
    for name, (cols, rows, tr, alpha) in CASES.items():
        p = outdir / f"{name}.txt"
        p.write_text(txt(cols, rows, tr, alpha))
        manifest.append(f"{name}\t{cols}x{rows}\talpha={alpha}\ttransparent={sorted(tr)}")
    (outdir / "MANIFEST").write_text("\n".join(manifest) + "\n")
    print(f"wrote {len(CASES)} cases to {outdir}")
    for line in manifest:
        print(line)


if __name__ == "__main__":
    main()
