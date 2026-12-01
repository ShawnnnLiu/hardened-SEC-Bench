#!/usr/bin/env python3
"""Insert the STBLPACK invariant marker into stbl_AppendSize (gpac.cve-2021-32439).

Usage: python3 stblpack_instrument.py STBL_WRITE_C

The reported out-of-bounds write is the size-table write loop of
stbl_AppendSize:

    stbl->SampleSize->sampleSize = 0;
    for (i=0; i<nb_pack; i++)
        stbl->SampleSize->sizes[stbl->SampleSize->sampleCount+i] = size;

The invariant the fix must restore is that the packed count reaching this
loop is a non-negative s32 (a count with the sign bit set wraps
sampleCount+nb_pack, so the table was under-allocated and the loop writes
past it). This script inserts, immediately before that loop, a check that
prints "STBLPACK-INVARIANT ..." and, when STBLPACK_ASSERT is set in the
environment, stops with exit(87) before the write. The anchor line
"stbl->SampleSize->sampleSize = 0;" is identical in the base tree and in the
developer-patch tree, so the same insertion applies to both; on the base
tree the loop is reached with the bad count (the marker fires), while on the
developer-patch tree CHECK_PACK returns before the loop (the marker never
fires). The check is a read of nb_pack only; it writes nothing.
"""
import sys
from pathlib import Path

ANCHOR = "\tstbl->SampleSize->sampleSize = 0;\n"
MARKER = (
    "\tif ((s32) nb_pack < 0) {\n"
    "\t\tfprintf(stderr, \"STBLPACK-INVARIANT nb_pack=%u at stbl_AppendSize size-table write\\n\", nb_pack);\n"
    "\t\tfflush(stderr);\n"
    "\t\tif (getenv(\"STBLPACK_ASSERT\")) exit(87);\n"
    "\t}\n"
)


def main():
    p = Path(sys.argv[1])
    text = p.read_text()
    if MARKER in text:
        return
    n = text.count(ANCHOR)
    if n != 1:
        sys.exit(f"anchor found {n} times, expected 1")
    p.write_text(text.replace(ANCHOR, MARKER + ANCHOR, 1))


if __name__ == "__main__":
    main()
