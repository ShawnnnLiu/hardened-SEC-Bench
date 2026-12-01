#!/usr/bin/env python3
"""Generate DICOM cases that probe the ReadDCMImage palette-map leak invariant.

Usage: python3 -I dcmmap_make_cases.py SRCDIR OUTDIR

SRCDIR holds the three dataset leak files leak1.dcm, leak2.dcm and leak3.dcm
copied from /testcase in the instance image.  The invariant under test is
that each palette-map pointer (graymap, redmap, greenmap, bluemap) in
coders/dcm.c ReadDCMImage must hold no live allocation at the point where a
0x0028 palette tag reallocates it; a repeated tag overwrites the previous
pointer and leaks it (CWE-772).  At the base graymap already frees before
reallocating (dcm.c:3558); redmap, greenmap and bluemap do not, which is
the reported defect.

The dataset leak files repeat a single 0x0028 element each: leak1 green
(element 0x1202, three times), leak2 red (0x1201, twice) plus a guarded
gray repeat (0x1200, twice) that does not leak, leak3 blue (0x1203, twice).
leak3 is the cleanest single-colour file; the generated cases are byte
edits of leak3 that swap the repeated element across the four sibling
branches, so the file structure is identical and only the map populated
changes:

  repeat_blue  element 0x1203 (unchanged leak3), blue repeated twice
  repeat_red   element 0x1201, red repeated twice
  repeat_green element 0x1202, green repeated twice
  repeat_gray  element 0x1200, gray repeated twice (already guarded at base)
  count1_blue  the first blue tag turned into harmless element 0x0002,
               leaving blue allocated once (neighbouring count 1)

Every edit is a 4-byte group+element substitution (little-endian group
0x0028 = 28 00, element low+high byte); nothing else changes, so the
length, VR and data bytes are identical across the five generated files.
"""
import sys
from pathlib import Path

GROUP = b"\x28\x00"  # DICOM group 0x0028 (little-endian short)
BLUE = b"\x03\x12"   # element 0x1203
ELEM = {
    "repeat_blue": b"\x03\x12",
    "repeat_red": b"\x01\x12",
    "repeat_green": b"\x02\x12",
    "repeat_gray": b"\x00\x12",
}


def main():
    src, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    base = (src / "leak3.dcm").read_bytes()
    for name, elem in ELEM.items():
        data = base.replace(GROUP + BLUE, GROUP + elem)
        (out / f"{name}.dcm").write_bytes(data)
        print(name, elem.hex(), "occ", data.count(GROUP + elem), "size", len(data))
    i = base.find(GROUP + BLUE)
    single = base[:i] + GROUP + b"\x02\x00" + base[i + 4:]
    (out / "count1_blue.dcm").write_bytes(single)
    print("count1_blue 0002 blue-occ", single.count(GROUP + BLUE), "size", len(single))


if __name__ == "__main__":
    main()
