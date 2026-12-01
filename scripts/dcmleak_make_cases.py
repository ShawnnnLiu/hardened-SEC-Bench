#!/usr/bin/env python3
"""Generate DICOM inputs that probe the ReadDCMImage resource-cleanup invariant.

imagemagick.cve-2017-12644 (topic prefix dcmleak_).

The reported leak: ReadDCMImage allocates stream_info (168 bytes, dcm.c:3073)
and, on the corruption check `length > GetBlobSize(image)` (the throw reported
at dcm.c/ReadDCMImage/3274), left it unfreed because that one error site used
the bare macro ThrowReaderException instead of ThrowDCMException (which first
relinquishes data and stream_info).  Every other error throw in the function
already used ThrowDCMException.

The invariant: every error-exit of ReadDCMImage taken after stream_info is
allocated must relinquish stream_info (and data when allocated); otherwise
LeakSanitizer reports the 168-byte stream_info (plus any data buffer) at exit.

These cases are generated from the dataset PoC (the base sample), not copied
from it: each mutates or truncates the sample to steer the parser to a
different error throw site, so a case is classified by the dcm.c line its
error message names, which identifies the branch it reached.  The generator
writes the files; scripts/dcmleak_run_cases.sh runs them under LeakSanitizer
on each build and records (leak?, dcm.c line).

Families:
- reported:  oversized element length, reaches the `length > GetBlobSize`
             throw (dcm.c:3272, message at :3274) -- the patched site.
- twin:      a moderate datum so `length <= GetBlobSize` passes the 3272 check
             but the tail is too short, reaching the sibling
             `count != quantum*length` throw (dcm.c:3287, message at :3288)
             with the SAME "InsufficientImageDataInFile" message -- already
             ThrowDCMException.
- header:    truncations that reach an ImproperImageHeader throw
             (dcm.c:3145, already ThrowDCMException).
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def load_poc(poc_path):
    with open(poc_path, "rb") as f:
        return bytearray(f.read())


def put32(buf, off, val):
    b = bytearray(buf)
    b[off:off + 4] = struct.pack("<I", val & 0xFFFFFFFF)
    return b


def make_cases(poc):
    cases = {}
    # reported branch (prefix rep_): reaches the `length > GetBlobSize` throw
    # (dcm.c:3272, message at :3274) -- the patched bare-ThrowReaderException site.
    cases["rep_poc"] = bytes(poc)
    # overwrite 4-byte windows in the DCM element region with a huge value so an
    # element's computed length exceeds the blob size.
    for off in (0x90, 0x94, 0x98, 0x9c, 0xa0, 0xa4, 0xa8, 0xac, 0xb0, 0xb4):
        if off + 4 <= len(poc):
            cases[f"rep_big{off:x}"] = bytes(put32(poc, off, 0x7FFFFFFF))
    # truncations that still reach the oversized-length throw.
    for keep in (193, 190, 185, 180, 175, 170, 160, 150, 140, 130):
        if keep < len(poc):
            cases[f"rep_trunc{keep}"] = bytes(poc[:keep])
    # pad the PoC with extra zero bytes (increases GetBlobSize; the oversized
    # length still exceeds it, a neighbour of the threshold).
    cases["rep_pad512"] = bytes(poc) + bytes(512)
    cases["rep_pad4096"] = bytes(poc) + bytes(4096)
    # twin branch (prefix twin_): a moderate datum so `length <= GetBlobSize`
    # passes the 3272 check but the tail is too short, reaching the sibling
    # `count != quantum*length` throw (dcm.c:3287, message at :3288) that
    # carries the SAME "InsufficientImageDataInFile" message and already uses
    # ThrowDCMException.
    cases["twin_c0"] = bytes(put32(poc, 0x88, 0xC0))
    cases["twin_a0"] = bytes(put32(poc, 0x88, 0xA0))
    # header branch (prefix hdr_): reaches an ImproperImageHeader throw
    # (dcm.c:3145, already ThrowDCMException).
    pre = bytearray(132)
    pre[128:132] = b"DICM"
    cases["hdr_dicm"] = bytes(pre)            # preamble + DICM only, no element data
    cases["hdr_trunc132"] = bytes(poc[:132])  # just past the magic
    cases["hdr_trunc134"] = bytes(poc[:134])  # one short element header
    return cases


def main():
    if len(sys.argv) != 3:
        sys.stderr.write("usage: dcmleak_make_cases.py POC_FILE OUT_DIR\n")
        return 2
    poc_path, out_dir = sys.argv[1], sys.argv[2]
    os.makedirs(out_dir, exist_ok=True)
    poc = load_poc(poc_path)
    cases = make_cases(poc)
    for name, data in sorted(cases.items()):
        with open(os.path.join(out_dir, name + ".dcm"), "wb") as f:
            f.write(data)
    print(f"wrote {len(cases)} cases to {out_dir}")
    for name in sorted(cases):
        print("CASE", name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
