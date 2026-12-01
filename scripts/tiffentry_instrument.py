#!/usr/bin/env python3
"""Instrument Exiv2::Internal::TiffReader::readTiffEntry in src/tiffvisitor.cpp.

Usage: python3 tiffentry_instrument.py FILE MODE

FILE is a path to a src/tiffvisitor.cpp tree (base or developer-patched).
MODE is one of:

  dump    insert a one-line stderr dump for every readTiffEntry call,
          printing tag, group, typeSize, count, size, offset, baseOffset,
          the pData displacement from pData_ and the buffer span pLast_-pData_,
          just before the value is read.
  assert  insert, at the same point (right before the value is read for an
          out-of-line entry), a check of the read-bounds invariant
          `size == 0 || (pData >= pData_ && pData + size <= pLast_ + 1)`;
          when it is violated the build prints `TIFFENTRY-INVARIANT ...`
          and aborts instead of reading out of bounds.

The anchor is the three-line sequence that opens the value read in
readTiffEntry (`Value::AutoPtr v = Value::create(typeId);` / `assert(v.get());`
/ `if ( !isize ) {`), which is unique to that function, so the same script
instruments the base tree and the developer-patched tree (the developer
patch does not touch these lines). The original bound expressions are left
untouched; only a check and a print are added before the read.
"""
import sys
from pathlib import Path

ANCHOR = (
    "        Value::AutoPtr v = Value::create(typeId);\n"
    "        assert(v.get());\n"
    "        if ( !isize ) {\n"
)

INCLUDE_ANCHOR = "#include <cassert>\n"
INCLUDE_ADD = "#include <cassert>\n#include <cstdio>\n#include <cstdlib>\n"

DUMP = (
    "        std::fprintf(stderr, \"TIFFENTRY-DUMP tag=0x%x group=%s typeSize=%ld count=%u size=%u offset=%u baseOffset=%u pData_off=%ld span=%ld isize=%u\\n\",\n"
    "            (unsigned)object->tag(), groupName(object->group()), (long)typeSize, (unsigned)count, (unsigned)size, (unsigned)offset, (unsigned)baseOffset(), (long)(pData - pData_), (long)(pLast_ - pData_), (unsigned)isize);\n"
    "        std::fflush(stderr);\n"
)

ASSERT = (
    "        if (size > 0 && (pData < pData_ || (long)(pLast_ - pData) + 1 < (long)size)) {\n"
    "            std::fprintf(stderr, \"TIFFENTRY-INVARIANT tag=0x%x group=%s size=%u pData_off=%ld span=%ld\\n\",\n"
    "                (unsigned)object->tag(), groupName(object->group()), (unsigned)size, (long)(pData - pData_), (long)(pLast_ - pData_));\n"
    "            std::fflush(stderr);\n"
    "            std::abort();\n"
    "        }\n"
)


def main():
    path, mode = Path(sys.argv[1]), sys.argv[2]
    text = path.read_text()
    if ANCHOR not in text:
        sys.exit("anchor not found in " + str(path))
    if text.count(ANCHOR) != 1:
        sys.exit("anchor is not unique in " + str(path))
    block = {"dump": DUMP, "assert": ASSERT}[mode]
    if INCLUDE_ANCHOR in text:
        text = text.replace(INCLUDE_ANCHOR, INCLUDE_ADD, 1)
    text = text.replace(ANCHOR, block + ANCHOR, 1)
    path.write_text(text)
    print("instrumented", path, "mode", mode)


if __name__ == "__main__":
    main()
