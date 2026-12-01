#!/usr/bin/env python3
"""Generate libdwarf.cve-2022-34299 probe cases from the dataset PoC.

Written 2026-11-29 after the root cause was identified, to probe the
invariant rather than the PoC.  The cases are byte-modified copies of the
dataset PoC (/testcase/poc) that sweep the length field of the last
.debug_info CU, the CU whose logical end (section_end) is used by the
DW_FORM_ref_sig8 read in dwarf_global_formref_b.

Layout of the PoC (confirmed from readelf and an instrumented base build):
  .debug_info is a 1554-byte section (file offset 0x1e3b), the physical
  buffer that the over-read runs past.  It holds six 32-bit DWARF2 CUs; the
  last CU starts at section offset 1280 (file offset 0x233b), length field
  value 270, so its logical end (section_end) is 1280+4+270 = 1554, exactly
  the physical buffer end.  The crashing DW_FORM_ref_sig8 attribute value
  starts at section offset 1552 (dist 2 to section_end); the 8-byte read
  runs 6 bytes past the 1554-byte buffer.

Knob: the last CU length field L at file offset 0x233b (4 bytes LE).
  section_end offset E = 1284 + L; the attribute value offset V = 1552.
  dwarf_attrlist accepts the attribute only when V+1 <= E (L >= 269); the
  pre-existing CU-length guard rejects a CU whose end exceeds the section
  (E > 1554, L > 270).  So the sig8 read executes for L in {269,270}, where
  the 8-byte read exceeds both E and the physical end (over-read); for
  L <= 268 the attribute is rejected (attrlist) and for L >= 271 the CU is
  rejected (length guard).

Usage: sig8_len_gen.py POC OUTDIR
Writes OUTDIR/<case> files and OUTDIR/cases.list.
"""
import struct
import sys
from pathlib import Path

LENOFF = 0x233b   # file offset of the last CU length field
# (name, L).  The DW_FORM_ref_sig8 attribute value is at section offset
# V=1552; section_end E=1284+L.  dwarf_attrlist bounds ar_debug_ptr+1 against
# the physical section (1554), not E, so the read executes whenever the DIE
# parse reaches the attribute (E>=V, L>=268) and the CU is accepted (E<=1554,
# L<=270): the reachable over-read window is L in {268,269,270}.  Revised
# 2026-11-29 after run1 (sig8_len_predictions_run1.tsv) was falsified at L268;
# L267 added to pin the lower boundary.
CASES = [
    ("poc_L270", 270),   # dataset PoC, dist 2, read executes -> over-read
    ("L269",     269),   # dist 1, read executes -> over-read
    ("L268",     268),   # dist 0, parse just reaches the attr -> over-read
    ("L267",     267),   # E=1551 < V=1552, parse errors before the read
    ("L266",     266),   # parse errors before the read
    ("L260",     260),   # parse errors before the read
    ("L271",     271),   # CU end past section, length guard rejects
    ("L274",     274),   # length guard rejects
    ("L278",     278),   # length guard rejects
    ("L400",     400),   # length guard rejects (large)
]


def main():
    poc, outdir = Path(sys.argv[1]), Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    base = bytearray(poc.read_bytes())
    orig = struct.unpack_from("<I", base, LENOFF)[0]
    assert orig == 270, f"unexpected last-CU length {orig}"
    names = []
    for name, L in CASES:
        b = bytearray(base)
        struct.pack_into("<I", b, LENOFF, L)
        (outdir / name).write_bytes(b)
        names.append(name)
    (outdir / "cases.list").write_text("\n".join(names) + "\n")
    print(f"wrote {len(names)} cases to {outdir}")


if __name__ == "__main__":
    main()
