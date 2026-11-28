#!/usr/bin/env python3
"""Instrument output_BLOCK_HEADER of examples/dwg2svg2.c with the invariant
check for libredwg.cve-2020-6615.

Usage: python3 blkhdr_instrument.py PATH_TO_dwg2svg2.c

The invariant I1 is: at the dynget(_hdr, "BLOCK_HEADER", "name", &name) call
the pointer _hdr is non-NULL (a valid BLOCK_HEADER). This inserts, on the
line just before that dynget call, a check that prints the fixed marker
BLKHDR-INVARIANT and exits 86 when _hdr is NULL, before the append. The
dynget(_hdr, ...) line is present unchanged in both the base tree and the
developer-patched tree, so the same instrumentation applies to both. On the
patched tree the fix's own `if (!_hdr) log_error(...)` precedes this line
and exits first, so the marker never prints after the fix. The script is
idempotent and changes nothing else.
"""
import sys
from pathlib import Path

TARGET = 'dynget (_hdr, "BLOCK_HEADER", "name", &name);'
CHECK = ('  if (!_hdr) { fprintf (stderr, "BLKHDR-INVARIANT _hdr NULL before '
         'dynget in output_BLOCK_HEADER\\n"); fflush (stderr); exit (86); }\n')


def main():
    path = Path(sys.argv[1])
    lines = path.read_text().splitlines(keepends=True)
    if any("BLKHDR-INVARIANT" in l for l in lines):
        print("already instrumented")
        return
    out = []
    done = False
    for l in lines:
        if TARGET in l and not done:
            out.append(CHECK)
            done = True
        out.append(l)
    if not done:
        print("ERROR: dynget(_hdr,...) line not found", file=sys.stderr)
        sys.exit(1)
    path.write_text("".join(out))
    print("instrumented 1 site")


if __name__ == "__main__":
    main()
