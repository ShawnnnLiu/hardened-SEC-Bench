#!/usr/bin/env python3
"""Insert an invariant check before the InterColorProfile copy in tiffimage.cpp.

Usage: python3 icc_instrument.py PATH_TO_tiffimage.cpp

Right before the line

    pos->copy(iccProfile_.pData_,bo);

in TiffImage::readMetadata, inserts a check that the destination buffer is
large enough for what the copy writes:

    if (iccProfile_.size_ < pos->count()*pos->typeSize()) {
        std::cerr << "ICCALLOC-INVARIANT size=" << iccProfile_.size_
                  << " need=" << (pos->count()*pos->typeSize()) << "\n";
        std::abort();
    }

The check does not read the allocation expression, so the same insertion
applies verbatim to the base tree (alloc(count)) and to the developer tree
(alloc(count*typeSize)): on the base it fires whenever count*typeSize
exceeds the allocated count bytes; on the developer tree the buffer is
sized to count*typeSize, so it never fires.  <cstdlib> is added for
std::abort; <iostream> is already included by tiffimage.cpp for std::cerr.
The script is idempotent and exits non-zero if the anchor is not found.
"""
import sys
from pathlib import Path

ANCHOR = "            pos->copy(iccProfile_.pData_,bo);"
CHECK = (
    "            if (iccProfile_.size_ < pos->count()*pos->typeSize()) {\n"
    "                std::cerr << \"ICCALLOC-INVARIANT size=\" << iccProfile_.size_\n"
    "                          << \" need=\" << (pos->count()*pos->typeSize()) << \"\\n\";\n"
    "                std::abort();\n"
    "            }\n"
)


def main():
    path = Path(sys.argv[1])
    text = path.read_text()
    if "ICCALLOC-INVARIANT" in text:
        print("already instrumented")
        return
    if ANCHOR + "\n" not in text:
        sys.exit(f"anchor not found in {path}")
    if "#include <cstdlib>" not in text:
        text = text.replace("#include ", "#include <cstdlib>\n#include ", 1)
    text = text.replace(ANCHOR + "\n", CHECK + ANCHOR + "\n", 1)
    path.write_text(text)
    print(f"instrumented {path}")


if __name__ == "__main__":
    main()
