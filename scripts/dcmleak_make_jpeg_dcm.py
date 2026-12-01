#!/usr/bin/env python3
"""Build a valid JPEG-encapsulated DICOM file to witness the dcm.c:3854 leak.

imagemagick.cve-2017-12644 (topic prefix dcmleak_).

ReadDCMImage returns at dcm.c:3854 after reading JPEG/JPEG2000 encapsulated
pixel data, destroying read_info and image but never relinquishing stream_info
(allocated at dcm.c:3073), so a well-formed JPEG-encapsulated DICOM leaks the
168-byte stream_info on every build.  This is a sibling exit of the same
function that breaks the same release invariant as the reported error-exit
leak; it is reached only by this encapsulated-pixel path, not by the corrupt
input of the PoC.

This builds such a file from a real JPEG fragment (produced by the project's
own `magick`) wrapped in a minimal DICOM, in explicit VR little endian, with:
  (0002,0010) UI transfer syntax 1.2.840.10008.1.2.4.50 (JPEG Baseline) ->
              ReadDCMImage sets image->compression = JPEGCompression
  (0028,0010) US Rows, (0028,0011) US Columns, (0028,0100) US Bits Allocated
  (7FE0,0010) OB pixel data, undefined length, encapsulated: an empty Basic
              Offset Table item then one fragment item (FFFE,E000) holding the
              JPEG bytes.

Usage: dcmleak_make_jpeg_dcm.py JPEG_FILE OUT_DCM [rows cols]
"""
import struct
import sys


def elem_explicit_short(group, element, vr, value):
    # explicit VR little endian, 2-byte length form (non-OB/OW/SQ/UN)
    assert len(vr) == 2
    return struct.pack("<HH", group, element) + vr + struct.pack("<H", len(value)) + value


def us(group, element, val):
    return elem_explicit_short(group, element, b"US", struct.pack("<H", val))


def main():
    if len(sys.argv) < 3:
        sys.stderr.write("usage: dcmleak_make_jpeg_dcm.py JPEG_FILE OUT_DCM [rows cols]\n")
        return 2
    jpeg = open(sys.argv[1], "rb").read()
    out = sys.argv[2]
    rows = int(sys.argv[3]) if len(sys.argv) > 3 else 4
    cols = int(sys.argv[4]) if len(sys.argv) > 4 else 4

    buf = bytearray()
    buf += bytes(128)          # preamble
    buf += b"DICM"             # magic
    # (0002,0010) transfer syntax UID, JPEG Baseline (Process 1)
    uid = b"1.2.840.10008.1.2.4.50"
    if len(uid) % 2:
        uid += b"\x00"
    buf += elem_explicit_short(0x0002, 0x0010, b"UI", uid)
    # image geometry
    buf += us(0x0028, 0x0010, rows)   # Rows
    buf += us(0x0028, 0x0011, cols)   # Columns
    buf += us(0x0028, 0x0100, 8)      # Bits Allocated
    # (7FE0,0010) OB pixel data, undefined length (encapsulated)
    buf += struct.pack("<HH", 0x7FE0, 0x0010) + b"OB" + b"\x00\x00" + struct.pack("<I", 0xFFFFFFFF)
    # Basic Offset Table item (FFFE,E000), length 0
    buf += struct.pack("<HH", 0xFFFE, 0xE000) + struct.pack("<I", 0)
    # single fragment item (FFFE,E000) with the JPEG bytes
    frag = jpeg
    if len(frag) % 2:
        frag += b"\x00"
    buf += struct.pack("<HH", 0xFFFE, 0xE000) + struct.pack("<I", len(frag)) + frag
    # sequence delimiter item (FFFE,E0DD), length 0
    buf += struct.pack("<HH", 0xFFFE, 0xE0DD) + struct.pack("<I", 0)

    with open(out, "wb") as f:
        f.write(buf)
    print(f"wrote {out} ({len(buf)} bytes; jpeg fragment {len(frag)} bytes; rows={rows} cols={cols})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
