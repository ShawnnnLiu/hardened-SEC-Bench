#!/usr/bin/env python3
"""Write the prediction table for imagemagick.cve-2017-14400.

Usage: python3 nexusnull_predictions.py OUT.tsv

Provenance (BRIEF point 4): the case runs in logs/imagemagick.cve-2017-14400/
variants/ were made before this table, so the "ours" columns are a
consistency check of the stated invariant against the case runner, not a
blind pre-registration.  The "dev" columns are what the developer's
explanation predicts; the two fix commits (2c2206bc, 76f94fa2) carry no
message body, only the issue URLs (746, 741), so the developer's model is
limited to "an MPC read mishandles cache_info->nexus_info and a later
GetVirtualPixels crashes; removing the two nexus lines fixes issue 746".
That model predicts the reported route/size cases on before and after; it
is silent on the cache-view coders, the modify cases and the per-hunk
split (marked '-'), so the per-hunk necessity is established by the
ablation, not by the developer's statement.

Invariant (ours): when GetVirtualPixels reads an image, cache_info->nexus_info
must be a non-NULL array.  Reading a persistent-cache (MPC) image through
the PersistPixelCache attach branch destroys cache_info->nexus_info, so a
direct GetVirtualPixels coder (aai, ppm, bmp, txt, pgm) dereferences a NULL
array.  Cache-view coders (png, jpg, gif, uil, mpc) read through a view's
own nexus; an intervening authentic-pixel access (negate, resize, crop)
replaces the cache with a freshly opened one; both avoid the faulty state.
"""
import sys

# The reported-crash family: direct GetVirtualPixels coders and sizes.
CRASH = ["route_aai", "route_ppm", "route_bmp", "route_txt", "route_pgm",
         "size_1x1", "size_2x2", "size_256x1", "size_poc", "size_multi"]
# The safe family: cache-view coders, modify, share, controls.
SAFE = ["cv_png", "cv_jpg", "cv_gif", "cv_uil", "cv_mpc",
        "mod_negate", "mod_resize", "mod_crop",
        "share_clone", "share_append", "share_coalesce",
        "ctl_xc_aai", "ctl_png_aai", "ctl_identify"]

COLS = ["ours:before", "ours:after", "ours:persist_only", "ours:getimg_only",
        "ours:assert_before", "ours:assert_after", "dev:before", "dev:after"]


def row(case):
    if case in CRASH:
        ours = {"before": "ASAN", "after": "OK", "persist_only": "OK",
                "getimg_only": "ASAN", "assert_before": "INV", "assert_after": "OK"}
        dev = {"before": "ASAN", "after": "OK"}
    else:
        ours = {k: "OK" for k in ["before", "after", "persist_only",
                                  "getimg_only", "assert_before", "assert_after"]}
        dev = {"before": "-", "after": "-"}
    cells = [ours["before"], ours["after"], ours["persist_only"],
             ours["getimg_only"], ours["assert_before"], ours["assert_after"],
             dev["before"], dev["after"]]
    return cells


def main():
    out = sys.argv[1]
    lines = ["case\t" + "\t".join(COLS)]
    for case in CRASH + SAFE:
        lines.append(case + "\t" + "\t".join(row(case)))
    open(out, "w").write("\n".join(lines) + "\n")
    print(f"wrote {out}: {len(CRASH)+len(SAFE)} cases, {len(COLS)} columns")


if __name__ == "__main__":
    main()
