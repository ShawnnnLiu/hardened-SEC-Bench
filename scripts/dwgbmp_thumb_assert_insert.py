#!/usr/bin/env python3
"""Insert the thumbnail-invariant check into programs/dwgbmp.c get_bmp.

Usage: dwgbmp_thumb_assert_insert.py PATH/programs/dwgbmp.c

Adds, immediately before the data fwrite in get_bmp (the write of `size` bytes
from `data`), a check of the invariant the reported fault and the residual
both break: the byte range written by fwrite must lie inside the thumbnail
buffer, i.e. dwg.thumbnail.byte <= dwg.thumbnail.size and
dwg.thumbnail.byte + size <= dwg.thumbnail.size.  When the invariant does not
hold the program prints THUMBNAIL-INVARIANT and returns 86 before the fwrite,
so the violation is observed at the point it is created instead of as a later
SEGV.  The anchor line is unchanged by the developer patch (which adds a check
earlier in get_bmp) and by the root patch (which touches src/dwg.c only), so
the same insertion applies to the base, developer and root trees.
"""
import sys
from pathlib import Path

ANCHOR = "  /* Write data (DIB header + bitmap) */\n"
CHECK = (
    "  if ((size_t)dwg.thumbnail.byte > (size_t)dwg.thumbnail.size\n"
    "      || (size_t)dwg.thumbnail.byte + (size_t)size > (size_t)dwg.thumbnail.size)\n"
    "    {\n"
    "      fprintf (stderr, \"THUMBNAIL-INVARIANT byte=%lu size=%lu thumbnail.size=%lu\\n\",\n"
    "               (unsigned long)dwg.thumbnail.byte, (unsigned long)size,\n"
    "               (unsigned long)dwg.thumbnail.size);\n"
    "      bmp_free_dwg (&dwg);\n"
    "      return 86;\n"
    "    }\n")


def main():
    p = Path(sys.argv[1])
    s = p.read_text()
    if "THUMBNAIL-INVARIANT" in s:
        print("already inserted")
        return
    assert ANCHOR in s, "anchor not found"
    s = s.replace(ANCHOR, CHECK + ANCHOR, 1)
    p.write_text(s)
    print("inserted THUMBNAIL-INVARIANT check")


if __name__ == "__main__":
    main()
