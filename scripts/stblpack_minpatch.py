#!/usr/bin/env python3
"""Apply the minimal subset of the gpac.cve-2021-32439 fix to stbl_write.c.

Usage: python3 stblpack_minpatch.py STBL_WRITE_C

The developer patch adds the CHECK_PACK macro and inserts it into five
functions (stbl_AddDTS, stbl_AddSize, stbl_AddChunkOffset, stbl_AppendTime,
stbl_AppendSize) plus a mechanical rename of nb_packed_samples to nb_pack
and a cosmetic brace change. The reported out-of-bounds write is in
stbl_AppendSize, the first stbl writer MergeTrack calls (track.c:703, before
stbl_AppendTime at 712); it returns GF_ISOM_INVALID_FILE and MergeTrack
propagates it, so the single guard in stbl_AppendSize is the whole fix for
the reported failure. This script makes exactly that change: it defines
CHECK_PACK just after "#ifndef GPAC_DISABLE_ISOM_WRITE" and replaces the
"if (!nb_pack) nb_pack = 1;" line of stbl_AppendSize (anchored on the
preceding "u32 i;", which is unique to that function) with
"CHECK_PACK(GF_ISOM_INVALID_FILE)". The macro text is copied verbatim from
the developer patch.
"""
import sys
from pathlib import Path

MACRO = (
    "\n\n"
    "#define CHECK_PACK(_e) \\\n"
    "\tif (!nb_pack) nb_pack = 1; \\\n"
    "\telse if ((s32) nb_pack < 0) { \\\n"
    "\t\tGF_LOG(GF_LOG_ERROR, GF_LOG_CONTAINER, (\"[iso file] Too many samples %u in packed sample\\n\", nb_pack)); \\\n"
    "\t\treturn _e; \\\n"
    "\t}\n\n"
)
IFNDEF = "#ifndef GPAC_DISABLE_ISOM_WRITE\n\n//adds a DTS in the table"
GUARD_ANCHOR = "\tu32 i;\n\tif (!nb_pack) nb_pack = 1;\n"
GUARD_NEW = "\tu32 i;\n\tCHECK_PACK(GF_ISOM_INVALID_FILE)\n"


def main():
    p = Path(sys.argv[1])
    text = p.read_text()
    assert text.count(IFNDEF) == 1, "GPAC_DISABLE_ISOM_WRITE guard anchor not unique"
    assert text.count(GUARD_ANCHOR) == 1, "stbl_AppendSize guard anchor not unique"
    ins = "#ifndef GPAC_DISABLE_ISOM_WRITE\n" + MACRO + "\n//adds a DTS in the table"
    text = text.replace(IFNDEF, ins, 1)
    text = text.replace(GUARD_ANCHOR, GUARD_NEW, 1)
    p.write_text(text)


if __name__ == "__main__":
    main()
