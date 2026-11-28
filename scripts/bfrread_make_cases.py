#!/usr/bin/env python3
"""Generate DWG input cases for libredwg.cve-2020-6614 from the dataset PoC.

The CVE is a heap-buffer-over-read in read_R2004_section_info of src/decode.c:
the loop reads 32 + 64 = 96 bytes per section_info entry with
`bfr_read (info, &ptr, 32 + 64)` but the pre-read guard checks only
`ptr + 64 >= decomp_end`, so a last entry whose remaining span is 65..95
bytes over-reads the decompressed section-map buffer by 1..31 bytes.

The generated cases are DWG files fed to `programs/dwgread`; no C driver is
written (the faulty read is reached only through the decoder). They probe
the invariant rather than the single PoC:

  poc          the dataset PoC (/testcase/id_000328), referenced in-place
               by the runner, not emitted here.
  trunc_NNNNNN the PoC truncated to NNNNNN bytes, at a deterministic grid of
               lengths; truncation changes the R2004 section-map stream and
               so the distance of ptr from decomp_end at the last entry.
  flip_SSSS    the PoC with 1..4 bytes overwritten at seeded random offsets
               (seed fixed below); a broad falsification search for any input
               that reaches the reported faulty state after the patch, or
               reaches the sibling inner-loop read `bfr_read (&page,&ptr,16)`.

Usage: bfrread_make_cases.py <poc-file> <out-dir>
Writes the mutants into <out-dir> and a manifest bfrread_manifest.tsv
(name <TAB> kind <TAB> detail) next to this script is NOT written; the
manifest is printed to stdout so the caller can save it where it wants.
"""
import os
import random
import sys


N_TRUNC = 48
N_FLIP = 200
SEED = 20200614  # cve-2020-6614


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    poc = open(sys.argv[1], "rb").read()
    out = sys.argv[2]
    os.makedirs(out, exist_ok=True)
    n = len(poc)
    manifest = []

    # Truncation sweep: a linear grid of lengths over the whole file, plus a
    # dense grid over the first 8 KiB where the R2004 page/section maps sit.
    lengths = set()
    for k in range(1, N_TRUNC + 1):
        lengths.add(max(1, (n * k) // (N_TRUNC + 1)))
    for off in range(256, 8192 + 1, 256):
        lengths.add(off)
    for L in sorted(lengths):
        name = "trunc_%06d" % L
        with open(os.path.join(out, name), "wb") as f:
            f.write(poc[:L])
        manifest.append((name, "trunc", "length=%d of %d" % (L, n)))

    # Seeded byte-flip sweep.
    rng = random.Random(SEED)
    for s in range(N_FLIP):
        b = bytearray(poc)
        k = rng.randint(1, 4)
        offs = []
        for _ in range(k):
            o = rng.randrange(n)
            b[o] = rng.randrange(256)
            offs.append(o)
        name = "flip_%04d" % s
        with open(os.path.join(out, name), "wb") as f:
            f.write(bytes(b))
        manifest.append((name, "flip", "offs=%s" % ",".join(str(o) for o in offs)))

    for name, kind, detail in manifest:
        print("%s\t%s\t%s" % (name, kind, detail))


if __name__ == "__main__":
    main()
