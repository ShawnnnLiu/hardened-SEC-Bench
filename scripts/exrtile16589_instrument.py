#!/usr/bin/env python3
"""Insert a tile-coordinate invariant marker into TiledInputFile::rawTileData.

Usage: python3 exrtile16589_instrument.py FILE

FILE is OpenEXR/IlmImf/ImfTiledInputFile.cpp in a build tree (base or
developer-patched).  The script inserts, immediately before the single
line

    pixelData = tileBuffer->buffer;

in TiledInputFile::rawTileData, a check that prints the fixed marker
TILECOORD-INVARIANT and aborts when the tile coordinates read from the file
fail isValidTile:

    if (!isValidTile (dx, dy, lx, ly))
    {
        fprintf (stderr, "TILECOORD-INVARIANT dx=%d dy=%d lx=%d ly=%d\\n", dx, dy, lx, ly);
        fflush (stderr);
        abort ();
    }

The anchor line exists in both the base tree and the developer-patched tree,
so the same insertion instruments either.  On the base the marker is reached
for every tile and fires on an invalid one; on the patched tree the added
else-branch throws for an invalid single-part tile before this point, so the
marker fires on none.  The marker is placed at the exact point where the
invariant must hold (the coordinates are about to be published to the
caller), independent of whether the downstream index happens to crash.
"""
import sys
from pathlib import Path

ANCHOR = "        pixelData = tileBuffer->buffer;\n"
BLOCK = (
    "        if (!isValidTile (dx, dy, lx, ly))\n"
    "        {\n"
    "            fprintf (stderr, \"TILECOORD-INVARIANT dx=%d dy=%d lx=%d ly=%d\\n\", dx, dy, lx, ly);\n"
    "            fflush (stderr);\n"
    "            abort ();\n"
    "        }\n"
)
INCLUDES = "#include <cstdio>\n#include <cstdlib>\n"


def main():
    f = Path(sys.argv[1])
    text = f.read_text()
    if "TILECOORD-INVARIANT" in text:
        print("already instrumented")
        return
    if text.count(ANCHOR) != 1:
        sys.exit("expected exactly one anchor line, found %d" % text.count(ANCHOR))
    text = text.replace(ANCHOR, BLOCK + ANCHOR, 1)
    # ensure stdio/stdlib are available
    marker = "#include <ImfTiledInputFile.h>\n"
    if marker in text:
        text = text.replace(marker, marker + INCLUDES, 1)
    else:
        text = INCLUDES + text
    f.write_text(text)
    print("instrumented %s" % f)


if __name__ == "__main__":
    main()
