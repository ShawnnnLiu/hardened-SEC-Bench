#!/usr/bin/env python3
"""Instrument TiffImage::readMetadata (src/tiffimage.cpp) for the
exiv2.cve-2018-17230 invariant.

Usage: python3 iccprof_instrument.py SRC/tiffimage.cpp

In the InterColorProfile block of readMetadata the script inserts, without
touching the `iccProfile_.alloc(...)` expression itself, so that the same
script instruments the base tree (alloc(count)) and the developer-patched
tree (alloc(count*typeSize)):

  * an entry marker `ICCALLOC-ENTER` printed when the block is entered
    (right after `if ( pos != exifData_.end()  ) {`), used to count which
    inputs reach the patched path;
  * the invariant check, placed between the alloc and the
    `pos->copy(iccProfile_.pData_,bo);` call, where the destination buffer
    must already be at least pos->size() bytes: it prints
    `ICCALLOC-INVARIANT` and aborts when iccProfile_.size_ < pos->size().

It also adds <cstdio> and <cstdlib> includes.  The transform is idempotent
and anchored on text common to both trees, so it applies to either build.
"""
import sys
from pathlib import Path

ENTER = ('            std::fprintf(stderr, "ICCALLOC-ENTER count=%ld typeSize=%ld '
         'size=%ld\\n", (long)pos->count(), (long)pos->typeSize(), (long)pos->size()); '
         'std::fflush(stderr);\n')
CHECK = ('            if (iccProfile_.size_ < pos->size()) { '
         'std::fprintf(stderr, "ICCALLOC-INVARIANT alloc=%ld need=%ld\\n", '
         '(long)iccProfile_.size_, (long)pos->size()); std::fflush(stderr); std::abort(); }\n')
IF_LINE = "        if ( pos != exifData_.end()  ) {\n"
COPY_LINE = "            pos->copy(iccProfile_.pData_,bo);\n"


def main():
    path = Path(sys.argv[1])
    text = path.read_text()
    if "ICCALLOC-INVARIANT" in text:
        print("already instrumented")
        return
    if "#include <cstdio>" not in text:
        text = text.replace("\n", "\n#include <cstdio>\n#include <cstdlib>\n", 1)
    lines = text.splitlines(keepends=True)
    out = []
    inserted_enter = inserted_check = False
    for line in lines:
        out.append(line)
        # Only the readMetadata block has the exact COPY_LINE; add the entry
        # marker at the first matching `if (pos != end)` that directly
        # precedes an alloc/copy (we add before the copy for the check).
        if line == IF_LINE and not inserted_enter:
            out.append(ENTER)
            inserted_enter = True
        if line == COPY_LINE and not inserted_check:
            out.insert(len(out) - 1, CHECK)
            inserted_check = True
    if not inserted_check:
        sys.exit("could not find the pos->copy line to instrument")
    path.write_text("".join(out))
    print(f"instrumented {path}: ENTER={inserted_enter} CHECK={inserted_check}")


if __name__ == "__main__":
    main()
