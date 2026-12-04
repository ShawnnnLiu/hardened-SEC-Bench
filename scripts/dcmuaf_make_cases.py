#!/usr/bin/env python3
"""Generate DICOM cases that probe the RelinquishDCMMemory double-free invariant.

Usage: python3 dcmuaf_make_cases.py POC OUTDIR

POC is the dataset proof of concept (a DICOM file); OUTDIR receives one
<case>.dcm per case plus a MANIFEST line per case.

The cases are byte mutations of the dataset PoC, not fresh files: the PoC
already navigates the DICOM header of coders/dcm.c ReadDCMImage into the
encapsulated-JPEG block and stops at the first fragment item in the scene
loop (coders/dcm.c around line 3936).  The mutation offsets were read from
a trace build of the base source (logs/imagemagick.cve-2021-3962, the
DCMTRACE lines): the scene-loop item tag is read as two little-endian
shorts at file offset 960 (the high short) and 962 (the low short), the
fragment length as a little-endian long at offset 964, the transfer-syntax
subtype digits sit at offset 266 inside "1.2.840.10008.1.2.4.91", and the
Number-of-Frames value "1 " sits at offset 786.

The invariant (see notes/imagemagick.cve-2021-3962.md): RelinquishDCMMemory
is called exactly once per entry to the cleanup block that follows the
scene loop.  On the base the call at line 3999 runs unconditionally and the
ThrowDCMException macro calls it a second time on the same freed memory when
the scene loop left status == MagickFalse and no error was thrown
(exception->severity < ErrorException).  Each case drives one branch of the
scene loop or the compression dispatch:

  uaf_poc      the dataset PoC unchanged: item tag 0x0000F302 (not the
               item tag 0xFFFEE000 and not the delimiter 0xFFFEE0DD), so
               the scene loop sets status=MagickFalse and breaks -> double
               free on the base.
  uaf_badtag   item tag 0x12345678 (a different unexpected tag): same
               status=MagickFalse break, to show the branch is not specific
               to 0xF302.
  uaf_eof      item tag 0xFFFEE000 (a valid item) but the file is truncated
               right after the tag, so EOFBlob is true and the scene loop
               sets status=MagickFalse and breaks -> double free.
  uaf_jpeg     the uaf_poc tag with the transfer syntax changed to subtype
               50, so image->compression is JPEGCompression instead of
               JPEG2000Compression (the sibling arm of the || at line 3870).
  safe_delim   item tag 0xFFFEE0DD (sequence delimiter): the scene loop
               breaks with status still MagickTrue, so the macro is not
               reached -> one free.
  safe_oversize fragment length 0xFFFFFFF0 (> blob size): the loop throws
               InsufficientImageDataInFile through the macro and returns
               from inside the loop, before line 3999 -> one free.
  safe_validfrag item tag 0xFFFEE000 and length 8 (a real item): the
               fragment is processed, the loop ends with status MagickTrue
               -> one free.
  safe_nframes0 Number of Frames set to 0, so the scene loop body never
               runs and status stays MagickTrue -> one free.
  safe_plain   transfer syntax 1.2.840.10008.1.2.1 (explicit VR little
               endian, not JPEG): the encapsulated block is never entered
               and the read reaches the normal cleanup at line 4344 -> one
               free; the common DCM path, to show the fix leaves it alone.
"""
import sys
from pathlib import Path

# Offsets read from the base trace build (see module docstring).
TAG_OFF = 960      # item tag high short at 960, low short at 962
LEN_OFF = 964      # fragment length (LE long)
TS_SUB_OFF = 266   # transfer-syntax subtype digits inside the UID
FRAMES_OFF = 786   # Number of Frames value


def le_tag(tag):
    """Bytes that ReadBlobLSBShort<<16 | ReadBlobLSBShort reads as tag."""
    hi = (tag >> 16) & 0xFFFF
    lo = tag & 0xFFFF
    return bytes([hi & 0xFF, hi >> 8, lo & 0xFF, lo >> 8])


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    poc = bytearray(Path(sys.argv[1]).read_bytes())
    out = Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    # sanity: the decisive bytes are where the trace said they are
    assert bytes(poc[TS_SUB_OFF - 20:TS_SUB_OFF + 2]) == b"1.2.840.10008.1.2.4.91", \
        poc[TS_SUB_OFF - 20:TS_SUB_OFF + 2]
    assert bytes(poc[FRAMES_OFF:FRAMES_OFF + 2]) == b"1 ", poc[FRAMES_OFF:FRAMES_OFF + 2]
    cases = {}

    cases["uaf_poc"] = bytes(poc)

    x = bytearray(poc); x[TAG_OFF:TAG_OFF + 4] = le_tag(0x12345678)
    cases["uaf_badtag"] = bytes(x)

    x = bytearray(poc[:LEN_OFF]); x[TAG_OFF:TAG_OFF + 4] = le_tag(0xFFFEE000)
    cases["uaf_eof"] = bytes(x)

    x = bytearray(poc); x[TS_SUB_OFF:TS_SUB_OFF + 2] = b"50"
    cases["uaf_jpeg"] = bytes(x)

    x = bytearray(poc); x[TAG_OFF:TAG_OFF + 4] = le_tag(0xFFFEE0DD)
    cases["safe_delim"] = bytes(x)

    x = bytearray(poc); x[LEN_OFF:LEN_OFF + 4] = bytes([0xF0, 0xFF, 0xFF, 0xFF])
    cases["safe_oversize"] = bytes(x)

    x = bytearray(poc); x[TAG_OFF:TAG_OFF + 4] = le_tag(0xFFFEE000)
    x[LEN_OFF:LEN_OFF + 4] = bytes([8, 0, 0, 0])
    cases["safe_validfrag"] = bytes(x)

    x = bytearray(poc); x[FRAMES_OFF:FRAMES_OFF + 2] = b"0 "
    cases["safe_nframes0"] = bytes(x)

    x = bytearray(poc)
    ts = b"1.2.840.10008.1.2.1"
    ts = ts + b"\x00" * (22 - len(ts))
    x[TS_SUB_OFF - 20:TS_SUB_OFF + 2] = ts
    cases["safe_plain"] = bytes(x)

    manifest = []
    for name, data in cases.items():
        (out / f"{name}.dcm").write_bytes(data)
        manifest.append(f"{name}\t{len(data)}")
    (out / "MANIFEST").write_text("\n".join(manifest) + "\n")
    for line in manifest:
        print(line)


if __name__ == "__main__":
    main()
