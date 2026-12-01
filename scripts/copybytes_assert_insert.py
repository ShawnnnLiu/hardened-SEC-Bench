#!/usr/bin/env python3
"""Insert a COPYBYTES-INVARIANT check into src/decode_r2007.c for
libredwg.cve-2022-33034.

Usage (inside the container):  copybytes_assert_insert.py [SRCFILE]
  SRCFILE defaults to /src/libredwg/src/decode_r2007.c; it is edited in place.

The reported failure is a write past the destination buffer in copy_bytes /
copy_compressed_bytes inside decompress_r2007, reachable from read_file_header
because the dst_size passed there is sizeof (r2007_file_header) + 1, one byte
larger than the real file_header stack buffer. The invariant I1 that breaks is
that every copy writes within [dst_start, dst_start + true_size), the real size
of the destination buffer.

This instrumentation captures the TRUE destination end from the caller (so it
is independent of the +1 that the developer patch removes): read_file_header
records file_header + sizeof (r2007_file_header) in a file-scope pointer just
before its decompress_r2007 call, decompress_r2007 copies it into a local at
entry and clears the global (so other callers, which do not set it, are not
checked), and before each copy the loop prints COPYBYTES-INVARIANT and exits 86
when dst + length would pass that true end. The anchor lines are unchanged by
the developer patch and the root patch, so the same insertion builds on the
base, developer and root trees. The exit code 86 and the marker string are
fixed.
"""
import sys
from pathlib import Path

SRC = Path(sys.argv[1] if len(sys.argv) > 1 else "/src/libredwg/src/decode_r2007.c")
text = SRC.read_text()

GLOBAL = (
    "#include <stdio.h>\n"
    "#include <stdlib.h>\n"
    "static BITCODE_RC *g_copybytes_true_end = NULL;\n\n"
    "static int\n"
    "decompress_r2007 (BITCODE_RC *restrict dst, const unsigned dst_size,\n"
)
ANCHOR_DEF = (
    "static int\n"
    "decompress_r2007 (BITCODE_RC *restrict dst, const unsigned dst_size,\n"
)

CAPTURE_AT = "  BITCODE_RC *src_end = src + src_size;\n  unsigned char opcode;\n"
CAPTURE_NEW = (CAPTURE_AT
    + "  BITCODE_RC *copybytes_true_end = g_copybytes_true_end;\n"
    + "  g_copybytes_true_end = NULL;\n")

CHECK = (
    "{ if (copybytes_true_end && dst + length > copybytes_true_end) {\n"
    "    fprintf (stderr, \"COPYBYTES-INVARIANT dst+%u end=%p true_end=%p\\n\",\n"
    "             (unsigned)length, (void *)(dst + length), (void *)copybytes_true_end);\n"
    "    fflush (stderr); exit (86); } }\n"
)
CC_ANCHOR = "      copy_compressed_bytes (dst, src, length);\n"
CB_ANCHOR = "          copy_bytes (dst, length, offset);\n"

SET_ANCHOR = "  if (compr_len > 0)\n"
SET_NEW = ("  g_copybytes_true_end = (BITCODE_RC *)file_header + sizeof (r2007_file_header);\n"
           + "  if (compr_len > 0)\n")


def once(hay, needle, repl):
    n = hay.count(needle)
    if n != 1:
        sys.exit(f"anchor not unique ({n}): {needle!r}")
    return hay.replace(needle, repl, 1)


text = once(text, ANCHOR_DEF, GLOBAL)
text = once(text, CAPTURE_AT, CAPTURE_NEW)
text = once(text, CC_ANCHOR, CHECK + CC_ANCHOR)
text = once(text, CB_ANCHOR, CHECK + CB_ANCHOR)
text = once(text, SET_ANCHOR, SET_NEW)

SRC.write_text(text)
print(f"instrumented {SRC}")
