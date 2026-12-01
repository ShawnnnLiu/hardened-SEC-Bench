#!/usr/bin/env python3
"""Write a minimal valid uncompressed scanline OpenEXR file by hand.

Usage: preview16588_make_exr.py OUT W H [PIXEL_ASPECT_RATIO]

The file has a dataWindow and displayWindow of 0..W-1 by 0..H-1, four HALF
channels A,B,G,R (all-zero pixel data), NO_COMPRESSION and INCREASING_Y.
It is a crafted input for the exrmakepreview utility, read through the real
binary; it does not link the OpenEXR library (bytes are written directly),
so it is not a standalone API driver.  W and H must be at least 1.
"""
import struct
import sys


def attr(name, typ, value):
    return name.encode() + b"\x00" + typ.encode() + b"\x00" + \
        struct.pack("<i", len(value)) + value


def chlist():
    out = b""
    for ch in ("A", "B", "G", "R"):          # must be alphabetically sorted
        out += ch.encode() + b"\x00"
        out += struct.pack("<i", 1)          # pixelType HALF
        out += struct.pack("<B", 0)          # pLinear
        out += b"\x00\x00\x00"               # reserved
        out += struct.pack("<i", 1)          # xSampling
        out += struct.pack("<i", 1)          # ySampling
    return out + b"\x00"


def main():
    out = sys.argv[1]
    w = int(sys.argv[2])
    h = int(sys.argv[3])
    par = float(sys.argv[4]) if len(sys.argv) > 4 else 1.0
    if w < 1 or h < 1:
        sys.exit("W and H must be >= 1")

    header = b""
    header += attr("channels", "chlist", chlist())
    header += attr("compression", "compression", struct.pack("<B", 0))
    header += attr("dataWindow", "box2i", struct.pack("<iiii", 0, 0, w - 1, h - 1))
    header += attr("displayWindow", "box2i", struct.pack("<iiii", 0, 0, w - 1, h - 1))
    header += attr("lineOrder", "lineOrder", struct.pack("<B", 0))
    header += attr("pixelAspectRatio", "float", struct.pack("<f", par))
    header += attr("screenWindowCenter", "v2f", struct.pack("<ff", 0.0, 0.0))
    header += attr("screenWindowWidth", "float", struct.pack("<f", 1.0))
    header += b"\x00"                         # end of header

    row_bytes = 4 * w * 2                     # 4 HALF channels, w samples each
    chunk_bytes = 4 + 4 + row_bytes           # y, dataSize, data
    pre = 4 + 4 + len(header)                 # magic + version + header
    table_start = pre
    first_chunk = table_start + h * 8
    offsets = [first_chunk + i * chunk_bytes for i in range(h)]

    body = b""
    body += struct.pack("<I", 0x01312F76)     # magic
    body += struct.pack("<i", 2)              # version 2, no flags
    body += header
    for o in offsets:
        body += struct.pack("<Q", o)
    for y in range(h):
        body += struct.pack("<i", y)
        body += struct.pack("<i", row_bytes)
        body += b"\x00" * row_bytes
    open(out, "wb").write(body)


if __name__ == "__main__":
    main()
