#!/usr/bin/env python3
"""Corrupt the compressed data of the first IDAT chunk of a PNG.

Usage: python3 -I scripts/pngqlk_corrupt.py IN OUT [FRAC] [N]

Reads PNG IN, locates the first IDAT chunk, and overwrites N bytes
(default 8) of its compressed data starting at FRAC (default 0.6) of
the way through that chunk's data with 0xFF.  This makes libpng raise a
png_error during png_read_row (a bad adaptive filter value or an inflate
error) after ReadOnePNGImage has acquired quantum_info and, on the
PseudoClass branch, quantum_scanline.  The IDAT CRC is left wrong on
purpose; ImageMagick enables benign errors so a CRC mismatch is a
warning, not the fatal error, and the read still reaches png_read_row.

This is the corruption pattern of the dataset PoC
(memory-leak_output_art_ReadOnePNGImage), applied to a generated image
so that neighbouring colour types and storage classes can be probed.
It writes no network and reads only the file named on the command line.
"""
import struct
import sys


def main():
    inp, outp = sys.argv[1], sys.argv[2]
    frac = float(sys.argv[3]) if len(sys.argv) > 3 else 0.6
    n = int(sys.argv[4]) if len(sys.argv) > 4 else 8
    data = bytearray(open(inp, "rb").read())
    off = 8  # skip signature
    while off + 8 <= len(data):
        length = struct.unpack(">I", data[off:off + 4])[0]
        ctype = bytes(data[off + 4:off + 8])
        body = off + 8
        if ctype == b"IDAT":
            if length < 4:
                raise SystemExit("IDAT too small to corrupt")
            start = body + max(2, int(length * frac))
            for i in range(start, min(start + n, body + length)):
                data[i] = 0xFF
            open(outp, "wb").write(data)
            return
        off = body + length + 4
    raise SystemExit("no IDAT found")


if __name__ == "__main__":
    main()
