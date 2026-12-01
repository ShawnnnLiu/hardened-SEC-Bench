#!/usr/bin/env python3
"""Generate JP2 test cases for exiv2.cve-2020-18899 that probe the invariant.

The reported failure is an uncontrolled allocation in
Exiv2::Jp2Image::printStructure (src/jp2image.cpp): the line
`DataBuf data(subBox.length - sizeof(box))` subtracts sizeof(box)==8 from
the file-controlled uint32_t subBox.length.  The subtraction is evaluated
in unsigned 64-bit, so it underflows to a near-SIZE_MAX value for every
subBox.length < 8, which `new byte[...]` then rejects (allocation too big).

The invariant that the failure breaks: before the subtraction,
subBox.length >= sizeof(box) (8) must hold, otherwise the allocation size
is not controlled.  The existing upper-bound check
(subBox.length > io_->size() - io_->tell()) only guards too-large values.

Each case is the shipped PoC (84 bytes) with the 4-byte big-endian
subBox.length field at offset 20 set to a chosen value, and (for the valid
group) the jp2h box.length field at offset 12 widened so the inner subbox
loop stops after one iteration (position 20 + box.length <= tell).

Groups:
- underflow (L in 0..7): the subtraction underflows; base crashes.  L==0 is
  the PoC value the developer patch guards; L in 1..7 is the sibling range
  the developer `== 0` guard leaves unguarded.
- boundary (L == 8): subBox.length - 8 == 0, DataBuf(0); no underflow.
- valid (L in 20,30,48,56): a real read of L-8 bytes within the file.
- overlarge (L in 100, 1000, 0xffffffff): larger than the remaining bytes,
  caught by the existing upper-bound check before the subtraction.

Written for exiv2.cve-2020-18899; the base PoC is read from the path given
as the first argument, the output directory as the second.
"""
import struct
import sys
from pathlib import Path

OFF_SUBBOX_LEN = 20   # big-endian uint32 subBox.length
OFF_JP2H_LEN = 12     # big-endian uint32 jp2h box.length

# (name, group, subBox.length value, widen jp2h box.length to stop the loop)
CASES = [
    ("len0_poc",      "underflow", 0,          False),
    ("len1",          "underflow", 1,          False),
    ("len2",          "underflow", 2,          False),
    ("len3",          "underflow", 3,          False),
    ("len4",          "underflow", 4,          False),
    ("len5",          "underflow", 5,          False),
    ("len6",          "underflow", 6,          False),
    ("len7",          "underflow", 7,          False),
    ("len8_boundary", "boundary",  8,          True),
    ("len20",         "valid",     20,         True),
    ("len30",         "valid",     30,         True),
    ("len48",         "valid",     48,         True),
    ("len56",         "valid",     56,         True),
    ("over100",       "overlarge", 100,        False),
    ("over1000",      "overlarge", 1000,       False),
    ("over_max",      "overlarge", 0xffffffff, False),
]


def main():
    poc = Path(sys.argv[1]).read_bytes()
    outdir = Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    manifest = []
    for name, group, length, widen in CASES:
        data = bytearray(poc)
        struct.pack_into(">I", data, OFF_SUBBOX_LEN, length)
        if widen:
            # make the jp2h box.length cover the first subbox so the inner
            # while loop (tell < position + box.length) stops after it.
            struct.pack_into(">I", data, OFF_JP2H_LEN, 8 + length)
        out = outdir / ("case_%s.jp2" % name)
        out.write_bytes(bytes(data))
        manifest.append((name, group, length))
    for name, group, length in manifest:
        print("%s\t%s\t%d" % (name, group, length))


if __name__ == "__main__":
    main()
