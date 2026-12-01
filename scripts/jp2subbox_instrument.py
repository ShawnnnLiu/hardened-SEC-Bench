#!/usr/bin/env python3
"""Instrument Exiv2::Jp2Image::printStructure for exiv2.cve-2020-18899.

Usage: python3 jp2subbox_instrument.py MODE FILE
  MODE = assert : insert a marker check right before the DataBuf line that
         prints `SUBBOXLEN-INVARIANT` and aborts when subBox.length is less
         than sizeof(box) (the subtraction would underflow).  The anchor is
         the `DataBuf data(subBox.length-sizeof(box));` line, which is
         identical on the base, developer-patched and root-patched trees,
         so the same instrumentation applies to all three.
  MODE = entry  : insert a marker print `JP2SUBBOX-ENTER len=<n>` right
         before the same DataBuf line (no abort), to record whether a
         regression input reaches the patched allocation point.

Both modes preserve the original guard and DataBuf line verbatim.  The file
is edited in place.
"""
import sys

ANCHOR = "                            DataBuf data(subBox.length-sizeof(box));"
ASSERT = ('                            if (subBox.length < sizeof(box)) { '
          'std::fprintf(stderr, "SUBBOXLEN-INVARIANT subBox.length=%u sizeof_box=%zu\\n", '
          '(unsigned)subBox.length, sizeof(box)); std::fflush(stderr); std::abort(); }\n')
ENTRY = ('                            std::fprintf(stderr, "JP2SUBBOX-ENTER len=%u\\n", '
         '(unsigned)subBox.length); std::fflush(stderr);\n')
INCLUDES = "#include <cstdio>\n#include <cstdlib>\n"


def main():
    mode, path = sys.argv[1], sys.argv[2]
    s = open(path).read()
    if ANCHOR not in s:
        sys.exit("anchor DataBuf line not found in %s" % path)
    if s.count(ANCHOR) != 1:
        sys.exit("anchor is not unique in %s" % path)
    ins = ASSERT if mode == "assert" else ENTRY
    s = s.replace(ANCHOR, ins + ANCHOR, 1)
    # make sure stdio/stdlib are available
    if "#include <cstdio>" not in s:
        s = INCLUDES + s
    open(path, "w").write(s)
    print("instrumented %s mode=%s" % (path, mode))


if __name__ == "__main__":
    main()
