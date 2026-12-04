#!/usr/bin/env python3
"""Generate small WAV files with chosen channel counts for
libsndfile.cve-2018-19432 (run with python3 -I).

Usage: python3 -I dilv19432_gen_wavs.py OUTDIR

Writes OUTDIR/ch<NN>_<fmt>.wav for a fixed sweep of channel counts in two
formats: int (16-bit PCM, WAVE_FORMAT_PCM, the sndfile-deinterleave int
path) and flt (32-bit IEEE float, WAVE_FORMAT_IEEE_FLOAT, the double path).
Each file has NFRAMES frames of ascending sample values, so the deinterleave
program has real data to copy. These probe the channel-count invariant of
sndfile-deinterleave.c, not the PoC byte sequence.
"""
import struct
import sys
from pathlib import Path

NFRAMES = 8
SR = 8000
CHANNELS = [1, 2, 3, 15, 16, 17, 18, 32, 64, 255]


def wav(path, channels, fmt):
    if fmt == "int":
        audio_format, bits = 1, 16
        sample = lambda i: struct.pack("<h", (i * 7) % 2000 - 1000)
    else:
        audio_format, bits = 3, 32
        sample = lambda i: struct.pack("<f", ((i * 7) % 2000 - 1000) / 1000.0)
    block_align = channels * (bits // 8)
    byte_rate = SR * block_align
    data = b"".join(sample(f * channels + c)
                     for f in range(NFRAMES) for c in range(channels))
    fmt_chunk = struct.pack("<HHIIHH", audio_format, channels, SR,
                            byte_rate, block_align, bits)
    chunks = b"fmt " + struct.pack("<I", len(fmt_chunk)) + fmt_chunk
    chunks += b"data" + struct.pack("<I", len(data)) + data
    riff = b"RIFF" + struct.pack("<I", 4 + len(chunks)) + b"WAVE" + chunks
    Path(path).write_bytes(riff)


def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for ch in CHANNELS:
        for fmt in ("int", "flt"):
            wav(out / f"ch{ch:03d}_{fmt}.wav", ch, fmt)
    print("wrote", len(CHANNELS) * 2, "files to", out)


if __name__ == "__main__":
    main()
