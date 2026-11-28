#!/usr/bin/env python3
"""Insert the AVCVUI-INVARIANT check into gf_avc_change_vui, in place.

Usage: python3 avcvui_instrument.py SRC/media_tools/av_parsers.c

The invariant of gpac.cve-2023-46929 is that gf_avc_change_vui() is never
reached with a NULL avcc.  The check is inserted immediately before the only
line that dereferences avcc (the SPS enumeration loop,
"gf_list_enum(avcc->sequenceParameterSets, &i)", which occurs once in the
file), so on a tree where avcc can still be NULL at that point the process
prints the marker to stderr and exits 86, the moment the invariant breaks,
instead of a later SEGV.  On the developer-patched tree the added guard
"if (!avcc) return GF_NON_COMPLIANT_BITSTREAM;" returns before this point, so
the check never fires.  The edit is a whole-line insertion, so it applies to
the base tree and to the developer-patched tree alike, without line-number
fuzz; the variant runner captures the resulting `git diff` as the variant's
diff artifact.
"""
import sys
from pathlib import Path

ANCHOR = "\twhile ((slc = (GF_AVCConfigSlot *)gf_list_enum(avcc->sequenceParameterSets, &i))) {"
CHECK = ('\tif (!avcc) { fprintf(stderr, "\\nAVCVUI-INVARIANT avcc=NULL\\n"); '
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
    print(f"instrumented gf_avc_change_vui at line {i + 1}")


if __name__ == "__main__":
    main()
