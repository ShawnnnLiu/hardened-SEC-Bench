#!/usr/bin/env python3
"""Generate thumbnail-overflow probe inputs for libredwg.cve-2020-21834.

Usage: dwgbmp_thumb_cases.py list
       dwgbmp_thumb_cases.py gen POC OUTDIR

The CVE is a SEGV read in fwrite in get_bmp (programs/dwgbmp.c:164): get_bmp
writes `size` bytes from `data = dwg.thumbnail.chain + dwg.thumbnail.byte`,
where `size` and the parse cursor `byte` both come from dwg_bmp (src/dwg.c)
without a bound tying `byte + size` to the buffer `dwg.thumbnail.size`.

dwg_bmp is called once during decode and again from get_bmp, and at the base
commit it casts `&dwg->thumbnail` to a Bit_Chain and never resets the cursor,
so the get_bmp call parses the preview directory from the position the decode
call left (byte 103 in the dataset PoC) and reads attacker bytes as the
directory.  For the dataset PoC that garbage parse yields byte=2546934584 and
size=3789677025, so `data` is a wild pointer and fwrite faults on its first
byte, independent of `size`.

The dataset PoC (sha256 202816dd..., 519722 bytes) has its preview section at
file offset 2196 (thumbnail.size=29315).  The garbage parse reads its first
`code==2` BMP size field at buffer offset 1184 = file offset 3380, and its
valid first parse reads the real BMP size field at buffer offset 19 = file
offset 2215.  Each case rewrites one 4-byte little-endian RL field of a copy
of the PoC; `g_*` cases rewrite the garbage size field (file 3380, read by the
base and developer builds), `v_*` cases rewrite the valid size field (file
2215, read by the root build after the cursor reset).  No case changes `byte`.
"""
import shutil
import sys
from pathlib import Path

PREVIEW = 2196
THUMB_SIZE = 29315
OFF_GARBAGE_SIZE = 3380   # PREVIEW + 1184
OFF_VALID_SIZE = 2215     # PREVIEW + 19

# name -> list of (file_offset, value) 4-byte LE RL writes; [] = unchanged PoC
CASES = {
    "poc": [],
    "g_size0": [(OFF_GARBAGE_SIZE, 0)],
    "g_size1": [(OFF_GARBAGE_SIZE, 1)],
    "g_size100": [(OFF_GARBAGE_SIZE, 100)],
    "g_size_tn_minus1": [(OFF_GARBAGE_SIZE, THUMB_SIZE - 1)],
    "g_size_tn": [(OFF_GARBAGE_SIZE, THUMB_SIZE)],
    "g_size_tn_plus1": [(OFF_GARBAGE_SIZE, THUMB_SIZE + 1)],
    "g_size_64k": [(OFF_GARBAGE_SIZE, 65535)],
    "g_size_max": [(OFF_GARBAGE_SIZE, 0xFFFFFFFF)],
    "v_size_huge": [(OFF_VALID_SIZE, 0x40000000)],
}


def gen(poc, outdir):
    base = Path(poc).read_bytes()
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    for name, edits in CASES.items():
        b = bytearray(base)
        for off, val in edits:
            b[off:off + 4] = int(val).to_bytes(4, "little")
        (outdir / f"{name}.dwg").write_bytes(b)
    print(f"wrote {len(CASES)} cases to {outdir}")


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "list":
        for name in CASES:
            print(name)
    elif len(sys.argv) == 4 and sys.argv[1] == "gen":
        gen(sys.argv[2], sys.argv[3])
    else:
        print(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    main()
