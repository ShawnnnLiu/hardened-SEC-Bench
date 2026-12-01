#!/usr/bin/env python3
"""Insert the DEPTH-INVARIANT assertion into src/singledocparser.cpp in place.

Usage: python3 ymldepth_instrument.py SINGLEDOCPARSER_CPP MODE

MODE is "before" (instrument the base tree) or "after" (instrument the
developer-patched tree). The assertion tracks the live recursion depth of
SingleDocParser::HandleNode with a file-scope counter and, the moment the
depth reaches 2000 (the developer DepthGuard bound), prints

    DEPTH-INVARIANT depth=<n>

to stderr and aborts, so the invariant "HandleNode recursion depth stays
below 2000" fails with a fixed marker instead of a later stack overflow or a
silent parse. The invariant is a property of nesting depth only, so the
marker fires on deeply nested input and never on shallow wide input.

In "before" mode the block is inserted at the first statement of HandleNode.
In "after" mode it is inserted immediately after the developer DepthGuard
object, which on the patched build throws at depth 2000 before the marker can
run, so the marker never fires. The script is idempotent-safe: it aborts if
the marker is already present.
"""
import sys
from pathlib import Path

BLOCK = """  // ymldepth DEPTH-INVARIANT assertion (instrumentation only)
  static int ymldepth_d = 0;
  struct YmldepthMark_ { ~YmldepthMark_() { --ymldepth_d; } } ymldepth_mark_;
  if (++ymldepth_d >= 2000) {
    std::fprintf(stderr, "DEPTH-INVARIANT depth=%d\\n", ymldepth_d);
    std::fflush(stderr);
    std::abort();
  }
"""

HANDLE = "void SingleDocParser::HandleNode(EventHandler& eventHandler) {"
GUARD = "DepthGuard<2000> depthguard("


def main():
    path = Path(sys.argv[1])
    mode = sys.argv[2]
    text = path.read_text()
    if "DEPTH-INVARIANT" in text:
        sys.exit("already instrumented")
    lines = text.splitlines(keepends=True)
    out = []
    inserted = False
    include_added = False
    for line in lines:
        out.append(line)
        if not include_added and line.startswith('#include "token.h"'):
            out.append("#include <cstdio>\n#include <cstdlib>\n")
            include_added = True
        if mode == "before" and not inserted and line.rstrip("\n") == HANDLE:
            out.append(BLOCK)
            inserted = True
        if mode == "after" and not inserted and GUARD in line:
            out.append(BLOCK)
            inserted = True
    if not (include_added and inserted):
        sys.exit(f"insertion failed: include_added={include_added} inserted={inserted}")
    path.write_text("".join(out))
    print(f"instrumented {path} mode={mode}")


if __name__ == "__main__":
    main()
