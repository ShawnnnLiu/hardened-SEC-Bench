#!/usr/bin/env python3
"""Insert an entry marker at the InterColorProfile branch of tiffimage.cpp.

Usage: python3 icc_entrymarker.py PATH_TO_tiffimage.cpp

Right after the line

    if ( pos != exifData_.end()  ) {

in TiffImage::readMetadata, inserts a std::cerr print of
ICCALLOC-ENTER with the count and typeSize, so a build can report every
input that reaches the patched allocation branch.  Used to measure whether
the regression suite (and a corpus scan of test/data) reaches the patched
path.  Idempotent; exits non-zero if the anchor is not found.
"""
import sys
from pathlib import Path

ANCHOR = "        if ( pos != exifData_.end()  ) {"
MARK = (
    "            std::cerr << \"ICCALLOC-ENTER count=\" << pos->count()\n"
    "                      << \" typeSize=\" << pos->typeSize() << \"\\n\";\n"
)


def main():
    path = Path(sys.argv[1])
    text = path.read_text()
    if "ICCALLOC-ENTER" in text:
        print("already instrumented")
        return
    if ANCHOR + "\n" not in text:
        sys.exit(f"anchor not found in {path}")
    text = text.replace(ANCHOR + "\n", ANCHOR + "\n" + MARK, 1)
    path.write_text(text)
    print(f"entry-marked {path}")


if __name__ == "__main__":
    main()
