#!/usr/bin/env python3
"""Assemble complete, valid MAT v5 files, each holding one top-level compressed
real double N-dimensional array, to observe whether the SEC-bench gold patch
(matvar->rank > 6, no do_clean condition) rejects valid high-rank variables
that the base and the developer patch read.

Each array has dims [1,1,...,1,2] (rank N, numel 2) and a full real-data
subelement, so the array is well formed and matdump -d reads it on the base.
A well-formed rank-N dims subelement has byte count 4*N; for N>=4 that exceeds
the stack-buffer threshold in InflateRankDims, so dims is a heap buffer
(do_clean=1) and the read is in bounds for any N.

Usage: varinfo5_make_valid.py OUTDIR HEADER128
HEADER128 is a file holding a valid 128-byte MAT5 header (copied from the PoC).
Not a driver against the library API: these are input files for matdump.
"""
import os, sys, struct, zlib

MAT_T_INT8=1; MAT_T_INT32=5; MAT_T_UINT32=6; MAT_T_DOUBLE=9
MAT_T_MATRIX=14; MAT_T_COMPRESSED=15
MAT_C_DOUBLE=6

def u32(x): return struct.pack('<I', x & 0xffffffff)

def sub(typ, data):
    pad = (-len(data)) % 8
    return u32(typ) + u32(len(data)) + data + b'\x00'*pad

def build_valid(rank, name=b'a'):
    dims = [1]*(rank-1) + [2]            # rank dims, numel 2
    numel = 1
    for d in dims:
        numel *= d
    af = sub(MAT_T_UINT32, u32(MAT_C_DOUBLE) + u32(0))
    dim_sub = sub(MAT_T_INT32, b''.join(u32(d) for d in dims))
    name_sub = sub(MAT_T_INT8, name)
    data = sub(MAT_T_DOUBLE, b''.join(struct.pack('<d', float(i+1)) for i in range(numel)))
    body = af + dim_sub + name_sub + data
    return u32(MAT_T_MATRIX) + u32(len(body)) + body

def wrap(header, uncompressed):
    z = zlib.compress(uncompressed, 6)
    return header + u32(MAT_T_COMPRESSED) + u32(len(z)) + z

def main():
    outdir, hdrfile = sys.argv[1], sys.argv[2]
    header = open(hdrfile,'rb').read()[:128]
    assert len(header)==128
    os.makedirs(outdir, exist_ok=True)
    for rank in (6, 7, 10, 13):
        data = wrap(header, build_valid(rank))
        name = "valid_rank%d.mat" % rank
        with open(os.path.join(outdir, name), 'wb') as f:
            f.write(data)
        print("%-18s rank=%-3d bytes=%d" % (name, rank, len(data)))

if __name__=='__main__':
    main()
