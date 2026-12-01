#!/usr/bin/env python3
"""Generate the case matrix for imagemagick.cve-2018-5246 (prefix patleak_).

Each case is a magick command line run in the instance container; the oracle
is LeakSanitizer (a case leaks iff the output contains
'LeakSanitizer: detected memory leaks'). The cases probe the invariant that
ReadPATTERNImage (coders/pattern.c) must destroy the blob_info it clones from
image_info on every exit path. The only early-exit is the blob==NULL
('UnrecognizedImageFormat') branch, reached for every pattern name that does
not match a built-in pattern; that is the reported leak.

Families:
  inv   invalid pattern name -> reaches the blob==NULL branch (leak on base)
  val   valid built-in pattern name -> normal exit (no leak)
  route other command entry points (montage/convert/identify) with an invalid
        name, plus the dataset PoC file, and a valid name via montage
  size  the tiling path (-size WxH): valid (no leak) and invalid (leak, extra
        option allocation) neighbours

Usage: python3 patleak_make_cases.py > cases.tsv   (name<TAB>command)
"""
import sys

MAGICK = "/work/bin/magick"
OUT = "/tmp/patleak_out.miff"

CASES = [
    # invalid pattern names: the reported leaking branch
    ("inv_nosuch",        f'{MAGICK} pattern:NOSUCHNAME {OUT}'),
    ("inv_empty",         f'{MAGICK} "pattern:" {OUT}'),
    ("inv_zzz",           f'{MAGICK} pattern:ZZZ {OUT}'),
    ("inv_check_prefix",  f'{MAGICK} pattern:CHECK {OUT}'),
    ("inv_check_suffix",  f'{MAGICK} pattern:CHECKERBOARDX {OUT}'),
    ("inv_numeric",       f'{MAGICK} pattern:12345 {OUT}'),
    ("inv_space",         f'{MAGICK} "pattern:CHECKER BOARD" {OUT}'),
    ("inv_longname",      f'{MAGICK} pattern:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA {OUT}'),
    # valid built-in pattern names: the normal exit path
    ("val_checkerboard",  f'{MAGICK} pattern:CHECKERBOARD {OUT}'),
    ("val_bricks",        f'{MAGICK} pattern:BRICKS {OUT}'),
    ("val_circles",       f'{MAGICK} pattern:CIRCLES {OUT}'),
    ("val_gray0",         f'{MAGICK} pattern:GRAY0 {OUT}'),
    ("val_lc_checker",    f'{MAGICK} pattern:checkerboard {OUT}'),
    ("val_lc_bricks",     f'{MAGICK} pattern:bricks {OUT}'),
    # other entry points reaching ReadPATTERNImage
    ("route_poc_montage", f'{MAGICK} montage /testcase/poc.pattern {OUT}'),
    ("route_convert",     f'{MAGICK} convert pattern:ZZZ {OUT}'),
    ("route_identify",    f'{MAGICK} identify pattern:ZZZ'),
    ("route_montage_val", f'{MAGICK} montage pattern:CHECKERBOARD {OUT}'),
    # tiling path neighbours
    ("size_valid",        f'{MAGICK} -size 32x32 pattern:CHECKERBOARD {OUT}'),
    ("size_invalid",      f'{MAGICK} -size 32x32 pattern:NOSUCH {OUT}'),
]


def main():
    for name, cmd in CASES:
        sys.stdout.write(f"{name}\t{cmd}\n")


if __name__ == "__main__":
    main()
