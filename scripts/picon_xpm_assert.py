#!/usr/bin/env python3
"""Insert the PICON-INVARIANT bound check into coders/xpm.c WritePICONImage.

The reported over-read is the pixel pointer p walking the picon one-row buffer
while advanced by GetPixelChannels(image) instead of GetPixelChannels(picon).
This inserts a check at the top of the inner x-loop that fires when the pixel p
points at (reading GetPixelChannels(picon) quanta there) has left the logical
row span picon->columns*GetPixelChannels(picon); it prints PICON-INVARIANT and
returns before the out-of-span read.

The inserted lines sit on lines the developer patch does not touch (the patch
only changes the "p+=GetPixelChannels(...)" line), so the same edit applies to
the base tree and to the developer-patched tree.  Run with -I.

Usage: picon_xpm_assert.py coders/xpm.c
"""
import sys

PATH = sys.argv[1]
s = open(PATH).read()

anchor1 = '    (void) WriteBlobString(image,"\\"");\n    for (x=0; x < (ssize_t) picon->columns; x++)\n    {\n'
decl = ('    (void) WriteBlobString(image,"\\"");\n'
        '    {\n'
        '    const Quantum *p0 = p;\n'
        '    size_t rowspan = (size_t) picon->columns*GetPixelChannels(picon);\n'
        '    for (x=0; x < (ssize_t) picon->columns; x++)\n'
        '    {\n'
        '      if ((size_t) (p-p0)+GetPixelChannels(picon) > rowspan)\n'
        '        {\n'
        '          (void) fprintf(stderr,"PICON-INVARIANT xpm.c WritePICONImage '
        'pixel out of picon row span\\n");\n'
        '          picon=DestroyImage(picon);\n'
        '          return(MagickFalse);\n'
        '        }\n')

if s.count(anchor1) != 1:
    sys.exit("anchor1 not found uniquely: %d" % s.count(anchor1))
s = s.replace(anchor1, decl, 1)

# close the extra brace block.  The PICON inner x-loop close is made unique by
# the FormatLocaleString with picon->rows-1 that follows it (the identical
# p+=GetPixelChannels(image)/} pattern also occurs in WriteXPMImage, so a bare
# stride anchor is ambiguous).  The stride word is image on the base tree and
# picon on the developer-patched tree.
tail = ('    }\n'
        '    (void) FormatLocaleString(buffer,MagickPathExtent,"\\"%s\\n",\n'
        '      y == (ssize_t) (picon->rows-1) ? "" : ",");\n')
for word in ("image", "picon"):
    close = "      p+=GetPixelChannels(%s);\n" % word + tail
    if s.count(close) == 1:
        s = s.replace(close, "      p+=GetPixelChannels(%s);\n    }\n" % word + tail, 1)
        break
else:
    sys.exit("stride/close anchor not found")

open(PATH, "w").write(s)
print("assertion inserted")
