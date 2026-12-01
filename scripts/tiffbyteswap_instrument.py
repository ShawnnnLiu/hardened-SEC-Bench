#!/usr/bin/env python3
"""Instrument Image::byteSwap2 and Image::byteSwap4 in src/image.cpp so that,
before each read of the display buffer, they check that the read stays inside
the DataBuf and, on violation, print the marker TIFFBUF-INVARIANT and abort
instead of reading out of bounds.

The invariant checked is exactly the one the reported failure breaks: a read of
`width` bytes at `offset` of a DataBuf `buf` must have offset + width <= buf.size_.
byteSwap2 reads 2 bytes, byteSwap4 reads 4. The functions are identical on the
base and after the examiner-identified upstream fix (that fix changes only
printIFDStructure), so this one script instruments both trees.

Usage: tiffbyteswap_instrument.py FILE   (edits FILE in place)
"""
import sys

CHECK2 = (
    '''    uint16_t Image::byteSwap2(DataBuf& buf,size_t offset,bool bSwap)
    {
        if (offset + 2 > (size_t) buf.size_) { std::cerr << "TIFFBUF-INVARIANT byteSwap2 offset=" << offset << " size=" << buf.size_ << std::endl; std::cerr.flush(); std::abort(); }
        uint16_t v;''')
CHECK4 = (
    '''    uint32_t Image::byteSwap4(DataBuf& buf,size_t offset,bool bSwap)
    {
        if (offset + 4 > (size_t) buf.size_) { std::cerr << "TIFFBUF-INVARIANT byteSwap4 offset=" << offset << " size=" << buf.size_ << std::endl; std::cerr.flush(); std::abort(); }
        uint32_t v;''')

ORIG2 = '''    uint16_t Image::byteSwap2(DataBuf& buf,size_t offset,bool bSwap)
    {
        uint16_t v;'''
ORIG4 = '''    uint32_t Image::byteSwap4(DataBuf& buf,size_t offset,bool bSwap)
    {
        uint32_t v;'''


def main():
    path = sys.argv[1]
    s = open(path).read()
    for orig, chk in ((ORIG2, CHECK2), (ORIG4, CHECK4)):
        assert s.count(orig) == 1, (orig, s.count(orig))
        s = s.replace(orig, chk)
    if "#include <cstdlib>" not in s:
        s = s.replace("#include <iostream>", "#include <iostream>\n#include <cstdlib>", 1)
    open(path, "w").write(s)
    print("instrumented", path)


if __name__ == "__main__":
    main()
