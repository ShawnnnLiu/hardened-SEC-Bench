#!/usr/bin/env python3
"""Insert the WABTRCI-INVARIANT assertion into binary-reader-interp.cc in place.

Usage: python3 -I wabtrci_make_invariant.py FILE

The file is wabt's src/interp/binary-reader-interp.cc. Right before the vector
read in each of the two return-call reader callbacks the script inserts a check
that stops the program with the fixed marker WABTRCI-INVARIANT when the index
the callback is about to use is out of range:

  OnReturnCallExpr:         before `FuncType& func_type = func_types_[func_index];`
  OnReturnCallIndirectExpr: before `FuncType& func_type = module_.func_types[sig_index];`

The insertion is textual rather than a unified diff, because the developer
patch edits the same two callbacks a few lines above the anchor, so a single
diff would not apply to both the base tree and the developer-patched tree. The
anchor lines themselves are untouched by the developer patch, so the same
insertion applies to either tree. The marker fires on exactly the inputs whose
index is out of range at the moment of the read: on the base build that is the
out-of-bounds read, and on the developer-patched or gold build the earlier
validator / bounds check returns before this point, so it never fires.

`#include <cstdio>` and `#include <cstdlib>` are added after the first include.
The script is idempotent and exits non-zero if either anchor is not found
exactly once.
"""
import sys
from pathlib import Path

INCLUDE_ANCHOR = '#include "src/interp/binary-reader-interp.h"\n'
INCLUDES = '#include <cstdio>\n#include <cstdlib>\n'

DIRECT_ANCHOR = "  FuncType& func_type = func_types_[func_index];\n"
DIRECT_CHECK = (
    "  if (func_index >= func_types_.size()) {\n"
    '    fprintf(stderr, "WABTRCI-INVARIANT direct func_index=%u size=%zu\\n",\n'
    "            func_index, func_types_.size());\n"
    "    fflush(stderr);\n"
    "    abort();\n"
    "  }\n"
)

INDIRECT_FUNC = "Result BinaryReaderInterp::OnReturnCallIndirectExpr("
INDIRECT_ANCHOR = "  FuncType& func_type = module_.func_types[sig_index];\n"
INDIRECT_CHECK = (
    "  if (sig_index >= module_.func_types.size()) {\n"
    '    fprintf(stderr, "WABTRCI-INVARIANT indirect sig_index=%u size=%zu\\n",\n'
    "            sig_index, module_.func_types.size());\n"
    "    fflush(stderr);\n"
    "    abort();\n"
    "  }\n"
)


def main():
    path = Path(sys.argv[1])
    text = path.read_text()
    if "WABTRCI-INVARIANT" in text:
        print("already instrumented")
        return
    if text.count(INCLUDE_ANCHOR) != 1:
        sys.exit("include anchor not found exactly once")
    text = text.replace(INCLUDE_ANCHOR, INCLUDE_ANCHOR + INCLUDES, 1)

    # OnReturnCallExpr: its anchor line is unique in the file.
    if text.count(DIRECT_ANCHOR) != 1:
        sys.exit("direct anchor not found exactly once")
    text = text.replace(DIRECT_ANCHOR, DIRECT_CHECK + DIRECT_ANCHOR, 1)

    # OnReturnCallIndirectExpr: the anchor line occurs in several callbacks, so
    # anchor inside this specific function by splitting on its signature.
    head, sep, tail = text.partition(INDIRECT_FUNC)
    if not sep:
        sys.exit("OnReturnCallIndirectExpr not found")
    if INDIRECT_ANCHOR not in tail:
        sys.exit("indirect anchor not found in OnReturnCallIndirectExpr")
    tail = tail.replace(INDIRECT_ANCHOR, INDIRECT_CHECK + INDIRECT_ANCHOR, 1)
    text = head + sep + tail

    path.write_text(text)
    print("instrumented", path)


if __name__ == "__main__":
    main()
