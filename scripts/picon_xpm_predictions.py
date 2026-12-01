#!/usr/bin/env python3
"""Emit per-case predictions for imagemagick.cve-2017-11540.

The invariant: in WritePICONImage the pixel pointer p walks the picon one-row
buffer and must advance by GetPixelChannels(picon); the base advances it by
GetPixelChannels(image).  The pointer leaves the logical row span
(picon->columns*GetPixelChannels(picon)) exactly when
GetPixelChannels(image) > GetPixelChannels(picon) and the picon has at least two
columns (with one column the pointer is advanced only after the final read).

Two witnesses of the same stride defect:
  * the instrumented marker (PICON-INVARIANT, assertion variant) fires the moment
    the pointer leaves the logical row span: INV iff img_ch>picon_ch and cols>=2;
  * AddressSanitizer reports a heap-buffer-overflow only when the accumulated
    stride drift runs past the end of the picon pixel-cache allocation, which
    needs the picon to be more than a few pixels; the one generated
    invariant-violating case below the ASan allocation granularity is
    size_gray_2x2 (a 2x2 picon), which the marker still flags.

Channel counts (img_ch, picon_ch, picon_cols) are the values printed by the
instrumented probe build (logs/.../variants/probe.cases.log and the .dbg lines);
they are embedded here.  Provenance: the case logs already existed when this
file was written, so the predictions are a consistency check against the formal
runner (BRIEF point 4), not a blind pre-registration; the classification rule is
derived from the invariant read from coders/xpm.c at the base.

Columns:
  ours:before          ASAN iff the over-read crosses the ASan allocation, else OK
  ours:after           OK (the fix strides by picon)
  ours:assert_before   INV iff img_ch>picon_ch and cols>=2, else OK
  ours:assert_after    OK (fix restores the invariant)
  dev:before / dev:after  the developer's model (the terse fix: stride by picon);
                       it predicts the over-read for img_ch>picon_ch and is
                       silent (-) on the sub-threshold geometry cases whose ASan
                       outcome the one-line fix does not reason about.
"""
import sys

# case: (img_ch, picon_ch, picon_cols, writer)  writer 'picon' or 'xpm'
DATA = {
    "poc":              (3, 2, 16, "picon"),
    "gray_logo":        (3, 2, 48, "picon"),
    "gray_rose":        (3, 2, 48, "picon"),
    "gray_wizard":      (3, 2, 36, "picon"),
    "gray_gradient":    (3, 2, 48, "picon"),
    "gray_plasma":      (3, 2, 40, "picon"),
    "gray_xc":          (3, 2, 24, "picon"),
    "gray_vicar":       (3, 2, 48, "picon"),
    "color_logo":       (4, 4, 48, "picon"),
    "color_rose":       (3, 4, 48, "picon"),
    "color_wizard":     (4, 4, 36, "picon"),
    "color_netscape":   (4, 4, 48, "picon"),
    "color_gradient":   (3, 4, 48, "picon"),
    "mono_logo":        (2, 2, 48, "picon"),
    "mono_rose":        (2, 2, 48, "picon"),
    "mono_thresh":      (1, 2, 48, "picon"),
    "alpha_gray":       (4, 5, 48, "picon"),
    "alpha_color":      (5, 5, 48, "picon"),
    "alpha_gray_trans": (4, 5, 32, "picon"),
    "size_gray_2x2":    (3, 2, 2,  "picon"),
    "size_gray_2x32":   (3, 2, 2,  "picon"),
    "size_gray_40x40":  (3, 2, 40, "picon"),
    "size_gray_depth16":(3, 2, 24, "picon"),
    "size_gray_1x1":    (3, 2, 1,  "picon"),
    "size_gray_1x32":   (3, 2, 1,  "picon"),
    "route_xpm_gray":   (3, 2, 48, "xpm"),
    "route_xpm_color":  (4, 4, 48, "xpm"),
    "route_xpm_poc":    (3, 2, 16, "xpm"),
    "ctl_color_small":  (3, 4, 24, "picon"),
    "ctl_gray_png":     (3, 2, 48, "xpm"),
}
ORDER = list(DATA)
# the single invariant-violating picon case whose over-read stays within the
# pixel-cache allocation, so ASan does not witness it (the marker does).
SUBTHRESHOLD = {"size_gray_2x2"}


def inv_violated(name):
    img, pic, cols, w = DATA[name]
    return w == "picon" and img > pic and cols >= 2


def main():
    cols = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
            "dev:before", "dev:after"]
    print("case\t" + "\t".join(cols))
    for name in ORDER:
        viol = inv_violated(name)
        ours_before = "ASAN" if (viol and name not in SUBTHRESHOLD) else "OK"
        ours_assert_before = "INV" if viol else "OK"
        # developer model: predicts the over-read where img>picon on a picon
        # writer; silent on the sub-threshold / single-column geometry cases.
        img, pic, cols_, w = DATA[name]
        if w == "picon" and img > pic:
            if name in SUBTHRESHOLD or cols_ < 2:
                dev_before = "-"
            else:
                dev_before = "ASAN"
        else:
            dev_before = "OK"
        row = [ours_before, "OK", ours_assert_before, "OK", dev_before, "OK"]
        print(name + "\t" + "\t".join(row))


if __name__ == "__main__":
    main()
