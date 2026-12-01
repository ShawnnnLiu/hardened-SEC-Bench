#!/usr/bin/env python3
"""pnmp1_instrument.py SRC

Insert an invariant guard before every `*q++=` write inside the P1 writer
(case '1') of WritePNMImage in coders/pnm.c, in place. The guard prints
PBMWRITE-INVARIANT and exits with code 123 the moment the write index q-pixels
would reach sizeof(pixels), i.e. just before the out-of-bounds write, so the
invariant break is observed as a fixed marker instead of a sanitizer crash.
Unique to imagemagick.cve-2019-13304. Run with -I inside the container on
the tree under test (base, developer-patched or root-patched); the three
loops differ, so the guard is inserted structurally rather than as a diff.
"""
import re
import sys

GUARD = ('            if ((ssize_t) (q-pixels) >= (ssize_t) sizeof(pixels)) '
         '{ (void) fprintf(stderr,"PBMWRITE-INVARIANT q=%ld size=%lu\\n",'
         '(long) (q-pixels),(unsigned long) sizeof(pixels)); '
         '(void) fflush(stderr); exit(123); }\n')


def main():
    path = sys.argv[1]
    lines = open(path).read().splitlines(keepends=True)
    out = []
    in_case1 = False
    depth_seen = False
    for ln in lines:
        if re.match(r"\s*case '1':", ln):
            in_case1 = True
        elif in_case1 and re.match(r"\s*case '2':", ln):
            in_case1 = False
        if in_case1 and re.search(r"\*q\+\+=", ln):
            out.append(GUARD)
        out.append(ln)
    open(path, "w").write("".join(out))
    n = sum(1 for l in out if "PBMWRITE-INVARIANT" in l)
    print(f"inserted {n} guards into {path}")


if __name__ == "__main__":
    main()
