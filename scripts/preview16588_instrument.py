#!/usr/bin/env python3
"""Instrument generatePreview (makePreview.cpp) with an invariant marker.

Usage: preview16588_instrument.py PATH_TO_makePreview.cpp

Inserts, immediately before the `float m = Math<float>::pow` line (the point
just after fx and fy are computed), a check that the scale factors fx and fy
are finite.  When either is non-finite it prints a line containing the fixed
marker PREVIEW-SCALE-INVARIANT and aborts, so the breach is observed at the
point the invariant must hold instead of later as a wild-pointer read.

The anchor line (`float m = Math<float>::pow ...`) is identical in the base
tree (guards `> 0`) and in the developer-patched tree (guards `> 1`), and the
check references the real fx and fy variables, so the same script instruments
both trees and reflects whichever guard each tree uses.  The finiteness test
uses (f * 0.0f == 0.0f): a finite f gives 0, +/-inf gives nan (nan != 0) and
nan gives nan, so both non-finite classes are caught without extra headers.
"""
import sys
from pathlib import Path

CHECK = """    if (!(fx * 0.0f == 0.0f) || !(fy * 0.0f == 0.0f))
    {
        fprintf (stderr, "PREVIEW-SCALE-INVARIANT fx=%g fy=%g previewWidth=%d previewHeight=%d\\n",
                 (double) fx, (double) fy, previewWidth, previewHeight);
        fflush (stderr);
        abort ();
    }
"""
ANCHOR = "    float m  = Math<float>::pow"
INCLUDES = "#include <cstdio>\n#include <cstdlib>\n"


def main():
    path = Path(sys.argv[1])
    text = path.read_text()
    if "PREVIEW-SCALE-INVARIANT" in text:
        print("already instrumented")
        return
    lines = text.splitlines(keepends=True)
    # add includes after the first #include line
    for i, ln in enumerate(lines):
        if ln.startswith("#include"):
            lines.insert(i + 1, INCLUDES)
            break
    text = "".join(lines)
    if ANCHOR not in text:
        sys.exit("anchor line not found")
    text = text.replace(ANCHOR, CHECK + ANCHOR, 1)
    path.write_text(text)
    print("instrumented", path)


if __name__ == "__main__":
    main()
