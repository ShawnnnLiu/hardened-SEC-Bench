#!/usr/bin/env python3
"""Insert the CHANGEPL-INVARIANT check into gf_media_change_pl, in place.

Usage: python3 svcpl_instrument.py SRC/media_tools/isom_tools.c

The invariant of gpac.cve-2023-46928 is that gf_media_change_pl() never
dereferences a NULL avcc.  The check is inserted immediately before the
first line that dereferences avcc ("if (level) avcc->AVCLevelIndication =
level;", which occurs once in the file), so on a tree where avcc can still
be NULL at that point the process prints the marker to stderr and exits 86
the moment the invariant breaks, instead of a later SEGV at that line or the
next.  On the developer-patched tree the added guard
"if (!avcc) return GF_NON_COMPLIANT_BITSTREAM;" returns before this point,
so the check never fires.  The edit is a whole-line insertion, so it applies
to the base tree and to the developer-patched tree alike, without
line-number fuzz; the variant runner captures the resulting `git diff` as
the variant's diff artifact.
"""
import sys
from pathlib import Path

ANCHOR = "\tif (level) avcc->AVCLevelIndication = level;"
CHECK = ('\tif (!avcc) { fprintf(stderr, "\\nCHANGEPL-INVARIANT avcc=NULL\\n"); '
         'fflush(stderr); exit(86); }')


def main():
    path = Path(sys.argv[1])
    lines = path.read_text().splitlines()
    hits = [i for i, l in enumerate(lines) if l == ANCHOR]
    if len(hits) != 1:
        sys.exit(f"expected exactly one anchor line, found {len(hits)}")
    i = hits[0]
    if lines[i - 1].strip().startswith('if (!avcc) { fprintf'):
        sys.exit("already instrumented")
    lines.insert(i, CHECK)
    path.write_text("\n".join(lines) + "\n")
    print(f"instrumented gf_media_change_pl at line {i + 1}")


if __name__ == "__main__":
    main()
