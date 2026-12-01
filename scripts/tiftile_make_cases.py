#!/usr/bin/env python3
"""Generate the probe cases for imagemagick.cve-2022-1115 (topic prefix tiftile_).

Usage: python3 scripts/tiftile_make_cases.py POC OUTDIR BENIGN_RGB BENIGN16

POC is the dataset PoC TIFF (a crafted tiled TIFF, width 73, height 2,
SamplesPerPixel 18, TileLength 2, no BitsPerSample so bits_per_sample
defaults to 1, duplicate SampleFormat). The cases probe the invariant of
the reported heap-buffer-overflow in ReadTIFFImage's ReadTileMethod: the
tile_pixels buffer must be large enough for every ImportQuantumPixels read,
whose per-row size is image->columns*(GetQuantumExtent/columns + pad),
while the buffer is sized only from the native TIFFTileRowSize/TIFFTileSize.

The cases are byte edits of the PoC IFD (TileLength, ImageWidth,
SamplesPerPixel) plus two benign tiled TIFFs written by ImageMagick as
negative controls (BENIGN_RGB and BENIGN16 are passed in, already built).
Each case keeps the PoC's other tags, so bits_per_sample stays 1 and the
quantum import path stays ImportRGBAQuantum at depth 16.

The oracle for each case is computed in scripts/tiftile_oracle.py from the
sizes the instrumented build prints (TILEINFO), not hand-typed here.
"""
import struct
import sys
from pathlib import Path


def tags(buf):
    bo = "<" if buf[:2] == b"II" else ">"
    off = struct.unpack(bo + "I", buf[4:8])[0]
    n = struct.unpack(bo + "H", buf[off:off + 2])[0]
    ent = {}
    for i in range(n):
        e = off + 2 + i * 12
        tag = struct.unpack(bo + "H", buf[e:e + 2])[0]
        ent[tag] = e
    return bo, ent


def set_short(buf, ent, bo, tag, val):
    struct.pack_into(bo + "H", buf, ent[tag] + 8, val)


def set_long(buf, ent, bo, tag, val):
    struct.pack_into(bo + "I", buf, ent[tag] + 8, val)


def main():
    poc, outdir, benign_rgb, benign16 = sys.argv[1:5]
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    base = bytearray(Path(poc).read_bytes())
    bo, ent = tags(base)

    def emit(name, muts):
        b = bytearray(base)
        for fn, tag, val in muts:
            fn(b, ent, bo, tag, val)
        (outdir / name).write_bytes(bytes(b))
        print("wrote", name)

    S, L = set_short, set_long          # TileLength 323, ImageWidth 256, SPP 277
    emit("c00_poc.tif", [])
    emit("c01_tilelen1.tif", [(S, 323, 1)])
    emit("c02_tilelen3.tif", [(S, 323, 3)])
    emit("c03_tilelen4.tif", [(S, 323, 4)])
    emit("c04_tilelen1_w300.tif", [(S, 323, 1), (L, 256, 300)])
    emit("c05_w300_tilelen2.tif", [(L, 256, 300)])
    emit("c06_tilelen1_spp40.tif", [(S, 323, 1), (S, 277, 40)])
    emit("c07_spp4.tif", [(S, 277, 4)])
    for name, src in (("c08_benign_tiled.tif", benign_rgb),
                      ("c09_benign_tiled16.tif", benign16)):
        (outdir / name).write_bytes(Path(src).read_bytes())
        print("copied", name)


if __name__ == "__main__":
    main()
