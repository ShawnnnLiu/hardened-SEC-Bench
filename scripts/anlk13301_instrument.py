#!/usr/bin/env python3
"""Instrument MagickCore/annotate.c with the ANLK-INVARIANT marker.

Usage: python3 -I anlk13301_instrument.py PATH_TO_annotate.c

Inserts, immediately after the line `text=annotate->text;` (the point where
AnnotateImage's local `text` takes ownership of the string detached from the
cloned DrawInfo), a marker:

    (void) fprintf(stderr,"ANLK-INVARIANT text-owned-must-be-freed\\n");

The invariant is: once `text` holds the detached clone, it must be freed
(DestroyString) before every return of AnnotateImage; the base commit frees
it on no return path, so the buffer is unreferenced at program exit and
LeakSanitizer reports a leak.

The marker is a REACHABILITY marker at the invariant-establishment point,
not a discriminating check at the return.  A check placed just before the
return cannot work here: at -O1 `text` is dead after its last use (the
textlist split loop), so the compiler does not preserve its value to the
return and a `text != NULL` test there reads a stale/NULL value even on the
base, while the heap buffer still leaks because it has lost its only owning
pointer (textlist holds interior pointers into it, not ownership).  So the
marker fires at the point where `text` is provably live, which is reached
on exactly the inputs that make AnnotateImage clone a non-empty text (empty
or NULL text returns at annotate.c:264/266 before this line).

Because the leak's fix is a downstream DestroyString at the return, the
marked branch is still reached after the fix: the marker fires identically
on the base and on the patched tree (reachability), and LeakSanitizer
provides the base-leak vs after-clean discrimination, as for
imagemagick.cve-2019-13309.  The script edits in place and is idempotent.
"""
import sys
from pathlib import Path

MARK = 'ANLK-INVARIANT'
INSERT = '  (void) fprintf(stderr,"ANLK-INVARIANT text-owned-must-be-freed\\n");\n'


def main():
    path = Path(sys.argv[1])
    src = path.read_text()
    if MARK in src:
        print('already instrumented')
        return
    lines = src.splitlines(keepends=True)
    out = []
    inserted = 0
    for ln in lines:
        out.append(ln)
        if inserted == 0 and ln.strip().startswith('text=annotate->text'):
            out.append(INSERT)
            inserted += 1
    if inserted != 1:
        sys.exit(f'anchor not found exactly once (found {inserted})')
    path.write_text(''.join(out))
    print(f'instrumented {path} (1 marker)')


if __name__ == '__main__':
    main()
