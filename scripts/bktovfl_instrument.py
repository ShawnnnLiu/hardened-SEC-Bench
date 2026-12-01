#!/usr/bin/env python3
"""Insert the ALLOC-INVARIANT marker into Exiv2::Image::printIFDStructure
(src/image.cpp) for exiv2.cve-2017-14857, leaving every original expression
(including the allocate line) untouched, so the same script instruments the
base tree and the developer-patched tree.

Usage: python3 bktovfl_instrument.py path/to/src/image.cpp

The marker is placed immediately before the out-of-line value read

    io.read(buf.pData_,count*size);// read

inside the `if ( bOffsetIsPointer )` block, after io.seek positions the
stream at the entry's offset. It computes the number of bytes fread will
actually copy into the buffer, write = min(count*size (uint32), bytes left
in the file from the current position), and compares it with the buffer size
`allocate` (the long long used to size DataBuf buf). When write exceeds the
buffer, the invariant "the out-of-line read must not write past the entry
buffer" is broken; the marker prints ALLOC-INVARIANT and aborts before the
overflowing read, so the breach is observed as a fixed marker rather than a
sanitizer report or a later crash.
"""
import sys
from pathlib import Path

READ_LINE = "                    io.read(buf.pData_,count*size);// read"

MARKER = """                    { long long __avail = (long long) io.size() - (long long) io.tell();
                      long long __req = (long long) (count*size);
                      long long __toread = __req < __avail ? __req : __avail;
                      if ( __toread > (long long) allocate ) {
                          std::fprintf(stderr, "ALLOC-INVARIANT count=%u size=%u req=%lld buf=%lld\\n", (unsigned)count, (unsigned)size, __req, (long long) allocate);
                          std::fflush(stderr); std::abort();
                      } }
"""


def main():
    path = Path(sys.argv[1])
    text = path.read_text()
    if "ALLOC-INVARIANT" in text:
        print("already instrumented")
        return
    lines = text.splitlines(keepends=True)
    out = []
    # ensure cstdio/cstdlib for fprintf/abort
    inserted_inc = False
    hit = 0
    for ln in lines:
        if not inserted_inc and ln.startswith('#include "image.hpp"'):
            out.append("#include <cstdio>\n#include <cstdlib>\n")
            inserted_inc = True
        if ln.rstrip("\n") == READ_LINE.rstrip("\n"):
            out.append(MARKER)
            hit += 1
        out.append(ln)
    if hit != 1:
        sys.exit(f"expected exactly one io.read line, matched {hit}")
    if not inserted_inc:
        sys.exit("include anchor not found")
    path.write_text("".join(out))
    print(f"instrumented {path}: 1 marker inserted")


if __name__ == "__main__":
    main()
