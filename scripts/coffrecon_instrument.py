#!/usr/bin/env python3
"""Instrument MultiPartInputFile::Data::chunkOffsetReconstruction for the
openexr.cve-2020-16587 root-cause analysis.

Usage: python3 coffrecon_instrument.py SRCFILE

SRCFILE is OpenEXR/IlmImf/ImfMultiPartInputFile.cpp in the checked-out tree
(either the base tree or the developer-patched tree; the inserted anchors are
identical in both, so the same script instruments either). The script edits the
file in place and is idempotent-safe only on a fresh copy.

Two changes are made, neither touching the guard line that the patch changes:
  1. Two includes (<cstdio>, <cstdlib>) are added after the first #include.
  2. A block is inserted immediately before the indexing statement
     `Header& header = parts[partNumber]->header;` (the point where the
     invariant 0 <= partNumber < parts.size() must hold). The block prints
     `PARTNUM-READ chunk=.. off=.. partNumber=.. size=..` for every chunk (off
     is the stream position after the 4-byte partNumber field, so the field
     starts at off-4 on a multipart file), and when partNumber is out of range
     it prints the fixed marker `PARTNUM-INVARIANT partNumber=.. size=..` and
     exits 123 via std::_Exit before the out-of-bounds read can occur.

The marker fires on exactly the chunks whose partNumber violates the invariant
at the indexing point: on the base tree the off-by-one guard lets
partNumber == parts.size() reach the index, so the marker fires there; on the
patched tree the guard throws first, so the block is never reached.
"""
import sys

INC_OLD = '#include "ImfMultiPartInputFile.h"'
INC_NEW = INC_OLD + "\n#include <cstdio>\n#include <cstdlib>"

ANCHOR = "            Header& header = parts[partNumber]->header;"
BLOCK = (
    "            {\n"
    "                long long _pnoff = (long long)is.tellg();\n"
    "                std::fprintf(stderr, \"PARTNUM-READ chunk=%d off=%lld partNumber=%d size=%d\\n\", (int)i, _pnoff, partNumber, (int)parts.size());\n"
    "                std::fflush(stderr);\n"
    "                if(partNumber<0 || partNumber>=static_cast<int>(parts.size())){\n"
    "                    std::fprintf(stderr, \"PARTNUM-INVARIANT partNumber=%d size=%d\\n\", partNumber, (int)parts.size());\n"
    "                    std::fflush(stderr);\n"
    "                    std::_Exit(123);\n"
    "                }\n"
    "            }\n"
) + ANCHOR


def main():
    path = sys.argv[1]
    text = open(path).read()
    if INC_OLD not in text:
        sys.exit("include anchor not found")
    if ANCHOR not in text:
        sys.exit("index anchor not found")
    if "PARTNUM-READ" in text:
        sys.exit("already instrumented")
    text = text.replace(INC_OLD, INC_NEW, 1)
    text = text.replace(ANCHOR, BLOCK, 1)
    open(path, "w").write(text)
    print("instrumented", path)


if __name__ == "__main__":
    main()
