#!/usr/bin/env python3
"""Generate partNumber-sweep cases for openexr.cve-2020-16587 from a seed EXR.

Usage: python3 coffrecon_make_cases.py SEED OFFSET OUTDIR

SEED is a multipart EXR whose chunk-offset table is reconstructed (the dataset
PoC, or a crafted multipart file). OFFSET is the byte offset of the 4-byte
little-endian signed partNumber field that
MultiPartInputFile::Data::chunkOffsetReconstruction reads for the first chunk
(taken from the instrumented PARTNUM-READ off= value minus 4). OUTDIR receives
one file per probed partNumber plus a MANIFEST line `name partNumber` per case.

The sweep probes the invariant 0 <= partNumber < parts.size() at the index
`parts[partNumber]`: values below 0, the valid in-range value, the boundary
value equal to parts.size() (the off-by-one the base guard misses), and values
above parts.size() (which the base guard already rejects). The parts.size() of
the seed is passed implicitly through the chosen value list by the caller; this
script only writes the bytes, it does not know parts.size().
"""
import os
import struct
import sys

VALUES = [-2, -1, 0, 1, 2, 10, 65536]


def main():
    seed, offset, outdir = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    data = bytearray(open(seed, "rb").read())
    os.makedirs(outdir, exist_ok=True)
    man = []
    for v in VALUES:
        b = bytearray(data)
        b[offset:offset + 4] = struct.pack("<i", v)
        name = "case_pn%d" % v if v >= 0 else "case_pnm%d" % (-v)
        open(os.path.join(outdir, name), "wb").write(b)
        man.append("%s %d" % (name, v))
    open(os.path.join(outdir, "MANIFEST"), "w").write("\n".join(man) + "\n")
    print("wrote %d cases to %s (offset %d)" % (len(VALUES), outdir, offset))


if __name__ == "__main__":
    main()
