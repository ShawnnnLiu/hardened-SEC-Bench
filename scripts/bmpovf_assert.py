#!/usr/bin/env python3
"""Instrument convertbmp.c with the allocation invariant of bmptoimage.

The reported failure breaks the invariant that the 32-bit pData allocation
(stride * biHeight) equals the true 64-bit byte count of the pixel rows,
because stride = ((biWidth * biBitCount + 31U) / 32U) * 4U and
stride * biHeight are OPJ_UINT32 and can wrap.

This inserts, immediately before the shared
`pData = (OPJ_UINT8 *) calloc(1, stride * Info_h.biHeight ...` statement, a
check that recomputes the stride and the product in 64-bit and aborts with
the marker BMPALLOC-INVARIANT when the 32-bit stride differs from the true
stride or the true product exceeds OPJ_UINT32, for non-degenerate
dimensions. The insertion point is the calloc statement, which the
developer patch does not change, so the same instrumenter applies to the
base tree and to the developer-patched tree. Zero dimensions are excluded
(they do not wrap; they are a precondition the developer guard rejects, not
the overflow invariant).

Usage: python3 scripts/bmpovf_assert.py PATH_TO_convertbmp.c
"""
import sys

MARK = "pData = (OPJ_UINT8 *) calloc(1, stride * Info_h.biHeight"

BLOCK = """\t{
\t\tunsigned long long _bits = (Info_h.biBitCount == 4 && Info_h.biCompression == 2) ? 8ULL : (unsigned long long)Info_h.biBitCount;
\t\tunsigned long long _s64 = ((((unsigned long long)Info_h.biWidth * _bits) + 31ULL) / 32ULL) * 4ULL;
\t\tunsigned long long _t64 = _s64 * (unsigned long long)Info_h.biHeight;
\t\tif (Info_h.biWidth != 0 && Info_h.biHeight != 0 && (_s64 != (unsigned long long)stride || _t64 > 0xFFFFFFFFULL)) {
\t\t\tfprintf(stderr, "BMPALLOC-INVARIANT width=%u height=%u stride=%u s64=%llu t64=%llu\\n", Info_h.biWidth, Info_h.biHeight, stride, _s64, _t64);
\t\t\tfflush(stderr);
\t\t\tabort();
\t\t}
\t}
"""


def main():
    path = sys.argv[1]
    lines = open(path).read().splitlines(keepends=True)
    out = []
    done = False
    for ln in lines:
        if (not done) and MARK in ln:
            out.append(BLOCK)
            done = True
        out.append(ln)
    if not done:
        sys.exit("marker calloc statement not found")
    open(path, "w").write("".join(out))
    print("instrumented", path)


if __name__ == "__main__":
    main()
