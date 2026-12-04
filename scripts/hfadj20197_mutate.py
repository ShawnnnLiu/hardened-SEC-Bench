#!/usr/bin/env python3
"""Generate a deterministic case corpus for faad2 CVE-2018-20197 from the PoC.

Usage: python3 hfadj20197_mutate.py POCFILE OUTDIR

CVE-2018-20197 is the limiter-band boundary (ml1/ml2 = f_table_lim[...])
exceeding MAX_M in the third (compiled floating-point) calculate_gain of
libfaad/sbr_hfadj.c, so the `for (m = ml1; m < ml2; m++)` gain-limiter loop
writes Q_M_lim[m] and G_lim[m] (both real_t [MAX_M], MAX_M=49) out of bounds;
the reported witness is the `G_max > G` branch write (sbr_hfadj.c:1311 on the
2.8.8 release build). The faulty boundary is derived from the SBR frequency
tables decoded from the input, so crafting arbitrary SBR headers by hand is
impractical. The corpus probes the neighbourhood of the PoC: the PoC itself,
single-byte flips at fixed offsets across the ADTS/SBR-bearing region, and
truncations. Each mutant is a real AAC file fed to the faad frontend (the PoC
path), not an API driver.

The classification of each case (whether its SBR tables drive a limiter
boundary past MAX_M) is decided by the pinned oracle (the print-instrumented
base build), not by this generator; this generator only produces inputs.
Offsets and masks are fixed, so the corpus is reproducible.
"""
import sys
from pathlib import Path

FLIP_OFFSETS = [7, 9, 11, 13, 15, 17, 19, 23, 27, 31, 39, 47, 63, 95, 127, 255]
TRUNC_LENGTHS = [16, 64, 256, 1024]


def main():
    poc, outdir = Path(sys.argv[1]), Path(sys.argv[2])
    data = poc.read_bytes()
    outdir.mkdir(parents=True, exist_ok=True)
    names = []

    (outdir / "n_poc").write_bytes(data)
    names.append("n_poc")

    for off in FLIP_OFFSETS:
        if off >= len(data):
            continue
        b = bytearray(data)
        b[off] ^= 0xFF
        name = f"flip_{off:04d}"
        (outdir / name).write_bytes(bytes(b))
        names.append(name)

    for n in TRUNC_LENGTHS:
        if n >= len(data):
            continue
        name = f"trunc_{n:04d}"
        (outdir / name).write_bytes(data[:n])
        names.append(name)

    (outdir / "CASES").write_text("\n".join(names) + "\n")
    print(f"{len(names)} cases written to {outdir} (source {len(data)} bytes)")


if __name__ == "__main__":
    main()
