#!/usr/bin/env python3
"""Insert an entry log and an invariant assertion into gf_isom_use_compact_size.

Usage: python3 cstz_instrument.py ISOM_WRITE_C

Edits the file in place.  Two insertions, both anchored on lines identical in
the base and patched trees so the same script instruments either tree:

1. After the comment line "//at write time if all samples are of same size",
   an unconditional entry log
       COMPACT-ENTRY size=<sampleSize> count=<sampleCount>
   printed on every call that reaches the compact-table branch region, so the
   values that reach the branch are read from the log for each input.

2. Immediately before the memset line
       memset(stsz->sizes, stsz->sampleSize, sizeof(u32));
   an assertion that prints STSZ-INVARIANT and _exit(86)s when the branch is
   entered with sample_count==0 (the allocation is smaller than the memset).
   On the base tree the branch is entered for a count==0 file, so the marker
   fires; on the patched tree the guard keeps the branch from being entered
   with count==0, so the marker never fires.  exit(86) (stdlib.h, already
   included by isom_write.c) stops the process at the marker.
"""
import sys
from pathlib import Path

ENTRY = ('\tfprintf(stderr, "COMPACT-ENTRY size=%u count=%u\\n", '
         'stsz->sampleSize, stsz->sampleCount); fflush(stderr);\n')
ASSERT = ('\t\tif (!stsz->sampleCount) { fprintf(stderr, '
          '"STSZ-INVARIANT size=%u count=%u\\n", stsz->sampleSize, '
          'stsz->sampleCount); fflush(stderr); exit(86); }\n')

ENTRY_ANCHOR = "\t//at write time if all samples are of same size\n"
MEMSET_ANCHOR = "\t\tmemset(stsz->sizes, stsz->sampleSize, sizeof(u32));\n"


def main():
    p = Path(sys.argv[1])
    lines = p.read_text().splitlines(keepends=True)
    out = []
    did_entry = did_assert = 0
    for ln in lines:
        out.append(ln)
        if ln == ENTRY_ANCHOR:
            out.append(ENTRY)
            did_entry += 1
        if ln == MEMSET_ANCHOR:
            out.insert(len(out) - 1, ASSERT)
            did_assert += 1
    assert did_entry == 1, f"entry anchor matched {did_entry} times"
    assert did_assert == 1, f"memset anchor matched {did_assert} times"
    p.write_text("".join(out))
    print("instrumented: 1 entry log, 1 assertion")


if __name__ == "__main__":
    main()
