#!/usr/bin/env python3
"""Instrument keyTXTChunk with the PNGKEY-INVARIANT marker.

Usage: python3 pngkey_instrument.py SRCFILE

Edits SRCFILE (src/pngchunk.cpp) in place: inserts a bounds-checked read
macro and replaces the loop condition read `key[keysize] != 0` with a
guarded read. Before every dereference of key[keysize] the guard checks the
correct invariant keysize + (stripHeader?8:0) < data.size_; when it is
violated the program prints PNGKEY-INVARIANT and aborts, instead of reading
out of bounds (base) or after the fix has already thrown (patched).

The original loop bound expression is left untouched, so the same script
instruments the base tree (the buggy for-loop, bound keysize >= data.size_)
and the developer-patched tree (the while-loop, bound keysize+offset >=
data.size_): on the base the guard fires exactly when the scan is about to
over-read, on the patched tree the loop's own corrected bound throws first
and the guard never fires. The string `key[keysize] != 0` occurs once (the
loop condition) in both trees.
"""
import sys

MACRO = (
    "#include <cstdlib>\n"
    "#define PNGKEY_READ(k,i,off,sz) ( (((long)(i)+(long)(off)) >= (long)(sz)) ? "
    "(std::fprintf(stderr,\"PNGKEY-INVARIANT\\n\"), std::fflush(stderr), std::abort(), (Exiv2::byte)0) : (k)[i] )\n"
)

path = sys.argv[1]
text = open(path).read()
old = "key[keysize] != 0"
new = "PNGKEY_READ(key,keysize,(stripHeader?8:0),data.size_) != 0"
n = text.count(old)
if n != 1:
    sys.stderr.write("expected exactly one occurrence of %r, found %d\n" % (old, n))
    sys.exit(1)
text = text.replace(old, new)
# Insert the macro just before the namespace opening.
marker = "namespace Exiv2 {"
idx = text.index(marker)
text = text[:idx] + MACRO + "\n" + text[idx:]
open(path, "w").write(text)
print("instrumented %s (1 read guarded)" % path)
