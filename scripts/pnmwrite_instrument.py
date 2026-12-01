#!/usr/bin/env python3
"""Insert an invariant guard before each strncpy in coders/pnm.c WritePNMImage.

Usage: python3 pnmwrite_instrument.py PATH_TO_pnm.c

For imagemagick.cve-2019-13305.  The reported failure is a stack buffer
overflow: the ASCII PGM (case '2') and PPM (case '3') write loops of
WritePNMImage call `strncpy((char *) q,buffer,extent)` while `q` may be
within `extent` bytes of the end of the 2048-byte `pixels` buffer.  Two
writes can then run off the end: the strncpy itself when
`(q-pixels)+extent > sizeof(pixels)`, and the flush block's trailing
`*q++='\n'` when the strncpy fills the buffer exactly, so the overflow
threshold at the copy is `(q-pixels)+extent >= sizeof(pixels)` (the
reported PoC is the exact-fill case, a 1-byte write past the buffer at
the newline).  The invariant that must hold at each strncpy is therefore
`(q-pixels)+extent < sizeof(pixels)`.  This script inserts, immediately
before every
`(void) strncpy((char *) q,buffer,extent);` line, a guard that prints a
fixed marker PNMWRITE-INVARIANT and exits the moment the invariant is
about to be broken, instead of overflowing.  The strncpy line text is the
same on the base, the developer-patched and the gold-patched trees, so the
same instrumentation applies to each; where a patch has moved the strncpy
below a correct bounds check the guard never fires.

Topic prefix pnmwrite_ is unique to imagemagick.cve-2019-13305.
"""
import sys

# Guard the strncpy (case '2' PGM and case '3' PPM) copies: overflow when
# (q-pixels)+extent >= sizeof(pixels).
TARGET = "(void) strncpy((char *) q,buffer,extent);"
GUARD = ('if (((size_t) (q-pixels))+extent >= sizeof(pixels)) '
         '{ (void) fprintf(stderr,"PNMWRITE-INVARIANT line=%d\\n",__LINE__); '
         '(void) fflush(stderr); exit(123); }')
# Guard each trailing newline write `*q++='\n';`: overflow when q is already
# at or past the buffer end.  This is the case '1' PBM overflow site (the
# PBM loop uses *q++ not strncpy) and also the exact-fill newline of the
# other loops.
NL = "*q++='\\n';"
NLGUARD = ('if (((size_t) (q-pixels)) >= sizeof(pixels)) '
           '{ (void) fprintf(stderr,"PNMWRITE-INVARIANT line=%d\\n",__LINE__); '
           '(void) fflush(stderr); exit(123); }')


def main():
    path = sys.argv[1]
    lines = open(path).read().split("\n")
    out = []
    ns = nn = 0
    for ln in lines:
        if "PNMWRITE-INVARIANT" in ln:
            out.append(ln)
            continue
        indent = ln[:len(ln) - len(ln.lstrip())]
        if TARGET in ln:
            out.append(indent + GUARD)
            ns += 1
        elif ln.strip() == NL:
            out.append(indent + NLGUARD)
            nn += 1
        out.append(ln)
    open(path, "w").write("\n".join(out))
    sys.stderr.write("pnmwrite_instrument: inserted %d strncpy guard(s), %d newline guard(s)\n" % (ns, nn))
    if ns != 2:
        sys.stderr.write("pnmwrite_instrument: WARNING expected 2 strncpy sites\n")


if __name__ == "__main__":
    main()
