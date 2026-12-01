#!/usr/bin/env python3
"""Generate BMP probe files for openjpeg.cve-2016-10507 (convertbmp.c).

The reported failure is a heap-buffer-overflow read in bmp24toimage: the
pData buffer in bmptoimage is sized from stride * biHeight, where stride is
((biWidth * biBitCount + 31U) / 32U) * 4U, and both multiplications are
OPJ_UINT32 and can wrap, so an overflowed stride (or stride * biHeight)
undersizes pData while the pixel readers access the true (large) row.

These cases probe the invariant that the 32-bit allocation equals the true
64-bit byte count, across the sibling pixel-format branches of bmptoimage
(24-bit RGB, 8-bit indexed, 16/32-bit masks, RLE8, RLE4), the stride *
biHeight product, the zero-dimension edges, and valid files of each format.
They are generated cases that probe the invariant, not the dataset PoC.

Usage: python3 scripts/bmpovf_cases.py OUTDIR
writes <name>.bmp per case into OUTDIR and the manifest
scripts/bmpovf_cases.tsv (name, family, bitcount, compression, width,
height, expected) where expected is the disposition on a correct build
(reject = return NULL / "Unable to load bmp file"; accept = image loaded).
"""
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def bmp(width, height, bitcount, comp, pixel, palette=b""):
    off = 54 + len(palette)
    info = struct.pack("<IiiHHIIiiII", 40, width, height, 1, bitcount, comp,
                       0, 2835, 2835, 0, 0)
    fh = b"BM" + struct.pack("<I", off + len(pixel)) + b"\x00\x00\x00\x00" \
        + struct.pack("<I", off)
    return fh + info + palette + pixel


def valid_pixels(width, height, bitcount, palette=False):
    # stride on a correct build
    stride = ((width * bitcount + 31) // 32) * 4
    bpp = bitcount // 8
    row = bytearray()
    for x in range(width):
        v = (x * 7) & 0xFF
        if bpp >= 1:
            row += bytes([v])
        if bpp >= 2:
            row += bytes([(v + 40) & 0xFF])
        if bpp >= 3:
            row += bytes([(v + 80) & 0xFF])
        if bpp >= 4:
            row += bytes([0])
    row += b"\x00" * (stride - len(row))
    return bytes(row) * height


# cases: name, family, bitcount, comp, width, height, expected
CASES = [
    # width*biBitCount overflow per sibling pixel-format branch
    ("ovf24", "ovf_w", 24, 0, 0x0AAAAAAB, 1, "reject"),
    ("ovf8", "ovf_w", 8, 0, 0x20000001, 1, "reject"),
    ("ovf32", "ovf_w", 32, 0, 0x08000001, 1, "reject"),
    ("ovf16", "ovf_w", 16, 0, 0x10000001, 1, "reject"),
    ("ovfrle8", "ovf_w", 8, 1, 0x20000001, 1, "reject"),
    # RLE4 sibling branch: biBitCount 4 passes the first guard, the *8
    # stride overflows and is caught only by the dedicated RLE4 guard
    ("ovfrle4", "ovf_rle4", 4, 2, 0x20000001, 1, "reject"),
    # stride * biHeight product overflow (guard d)
    ("ovfH", "ovf_h", 24, 0, 4, 400000000, "reject"),
    # zero-dimension edges (guard a)
    ("w0", "zero", 24, 0, 0, 4, "reject"),
    ("h0", "zero", 24, 0, 4, 0, "reject"),
    # valid files of each pixel-format branch (no regression)
    ("v24", "valid", 24, 0, 32, 32, "accept"),
    ("v8", "valid", 8, 0, 32, 32, "accept"),
    ("v32", "valid", 32, 0, 32, 32, "accept"),
    ("v16", "valid", 16, 0, 32, 32, "accept"),
]


def main():
    outdir = Path(sys.argv[1])
    outdir.mkdir(parents=True, exist_ok=True)
    rows = []
    for name, fam, bc, comp, w, h, exp in CASES:
        palette = b""
        if bc == 8 and exp == "accept":
            palette = b"".join(struct.pack("<BBBB", i, i, i, 0)
                               for i in range(256))
        if exp == "accept":
            pixel = valid_pixels(w, h, bc, palette=bool(palette))
        else:
            # enough bytes that an undersized fread of the wrapped stride
            # still succeeds, so the pixel readers run and over-read
            pixel = b" " * 256
        data = bmp(w, h, bc, comp, pixel, palette)
        (outdir / f"{name}.bmp").write_bytes(data)
        rows.append((name, fam, bc, comp, w, h, exp))
    tsv = ROOT / "scripts" / "bmpovf_cases.tsv"
    with tsv.open("w") as f:
        f.write("name\tfamily\tbitcount\tcompression\twidth\theight\texpected\n")
        for r in rows:
            f.write("\t".join(str(x) for x in r) + "\n")
    print(f"wrote {len(rows)} cases to {outdir} and {tsv}")


if __name__ == "__main__":
    main()
