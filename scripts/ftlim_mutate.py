#!/usr/bin/env python3
"""Generate neighbouring faad2 SBR inputs by mutating the PoC bytes.

Usage: python3 ftlim_mutate.py POC OUTDIR N SEED

Writes N mutated copies of POC into OUTDIR (ftlim_mut_<i>) plus the
unmodified PoC as ftlim_c_poc and a set of truncations ftlim_trunc_<len>.
Each mutation flips a small number of bytes in the ADTS/SBR payload
region so the decoder still reaches the SBR path.  The caller runs the
probe build on each to record the (ml1,ml2,M,kx) the input produces and
bins them; this script only produces the files deterministically.
"""
import os
import sys
import random


def main():
    poc, outdir, n, seed = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
    data = bytearray(open(poc, "rb").read())
    os.makedirs(outdir, exist_ok=True)
    # unmodified poc
    open(os.path.join(outdir, "ftlim_c_poc"), "wb").write(data)
    # truncations at several lengths
    for frac in (0.1, 0.25, 0.5, 0.75, 0.9):
        ln = max(16, int(len(data) * frac))
        open(os.path.join(outdir, f"ftlim_trunc_{ln}"), "wb").write(data[:ln])
    rng = random.Random(seed)
    # Mutate bytes across the file (skip the first 8 bytes to keep ADTS sync).
    for i in range(n):
        m = bytearray(data)
        k = rng.choice([1, 1, 2, 3, 4])
        for _ in range(k):
            pos = rng.randrange(8, len(m))
            m[pos] = rng.randrange(0, 256)
        open(os.path.join(outdir, f"ftlim_mut_{i:04d}"), "wb").write(m)
    print(f"wrote {n} mutations + poc + 5 truncations to {outdir}")


if __name__ == "__main__":
    main()
