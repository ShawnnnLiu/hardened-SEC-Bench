#!/usr/bin/env python3
"""Generate DWG input cases for libredwg.cve-2020-6609 from the CVE PoC.

The CVE is a heap-buffer-over-read in read_pages_map of src/decode_r2007.c:
the pages-map loop is guarded only by `while (ptr < ptr_end)` but each
iteration reads 16 bytes, `page->size = bfr_read_uint64 (ptr)` (8 bytes) and
`page->id = bfr_read_int64 (ptr)` (8 bytes, line 1007), so when the
decompressed pages-map buffer size (size_uncomp = ptr_end - data) is not a
multiple of 16 the final partial iteration reads 1..15 bytes past the buffer.
The dataset reports the read of size 8 at line 1007 on a 220-byte buffer
(220 mod 16 = 12), a 4-byte over-read.

The CVE PoC is poc1.dwg (AC1021, R2007); the SEC-bench image ships poc7.dwg
(AC1015, the output_BLOCK_HEADER SEGV of CVE-2020-6615) as `secb repro`, a
different bug, so poc1.dwg is used here.

The generated cases are DWG files fed to examples/dwg2svg2; no C driver is
written (the faulty read is reached only through the decoder). They probe
the invariant rather than the single PoC:

  poc          the CVE PoC (/testcase/poc1.dwg), referenced in-place by the
               runner, not emitted here.
  trunc_NNNNNN the PoC truncated to NNNNNN bytes, at a deterministic grid of
               lengths; truncation changes the r2007 system-page streams and
               so the decompressed pages-map size and ptr_end.
  flip_SSSS    the PoC with 1..4 bytes overwritten at seeded random offsets
               (seed fixed below); a broad search for any input that reaches
               read_pages_map with a different size_uncomp mod 16.
  hdr_NNNNNN   a single byte near the r2007 file header (offsets 0x80..0x300,
               which hold the RS-encoded file header with the pages-map
               size_uncomp field) set to 0xFF, to vary size_uncomp.

Usage: pagesmap6609_make_cases.py <poc-file> <out-dir>
Writes the mutants into <out-dir> and prints a manifest to stdout.
"""
import os
import random
import sys


N_TRUNC = 48
N_FLIP = 200
SEED = 20200609  # cve-2020-6609


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    poc = open(sys.argv[1], "rb").read()
    out = sys.argv[2]
    os.makedirs(out, exist_ok=True)
    n = len(poc)
    manifest = []

    # Truncation sweep: a linear grid over the whole file plus a dense grid
    # over the first 8 KiB where the r2007 header and system-page maps sit.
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

    # Header byte sweep: single byte set to 0xFF over the file-header region.
    for off in range(0x80, 0x300 + 1, 4):
        if off >= n:
            break
        b = bytearray(poc)
        b[off] = 0xFF
        name = "hdr_%06d" % off
        with open(os.path.join(out, name), "wb") as f:
            f.write(bytes(b))
        manifest.append((name, "hdr", "offset=0x%x->0xFF" % off))

    # Seeded byte-flip sweep over the whole file.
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
