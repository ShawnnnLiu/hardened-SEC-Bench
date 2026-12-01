#!/usr/bin/env python3
"""Generate probe cases for libredwg.cve-2020-6612.

Each case is a copy of the dataset PoC with one byte changed, fed to the
shipped examples/dwg2svg2. The cases probe the invariant that the r2007
literal copy stays inside the source buffer (src + length <= src_end), rather
than only the PoC byte:

  poc           the dataset PoC, unchanged.
  p1sweep_nNNN  one byte of r2007 data page 1 (file offset 444480, 768 bytes,
                allocation gap block_count*251 - size_comp = 21) set to 0xFF.
  p3sweep_nNNN  one byte of r2007 data page 3 (file offset 328608, 19904 bytes,
                the page whose literal over-reads in the PoC, gap 177) set to
                0xFF.

Usage:
  cmprbytes6612_cases.py list
  cmprbytes6612_cases.py gen <poc> <outdir>
Positions are listed by `list` and by `gen` on stderr.
"""
import sys, pathlib

PAGE1_OFF, PAGE1_LEN = 444480, 768
PAGE3_OFF, PAGE3_LEN = 328608, 19904
N = 16


def cases():
    c = [("poc", None, None)]
    for i in range(N):
        c.append((f"p1sweep_n{i:03d}", PAGE1_OFF + i * (PAGE1_LEN // N), 0xFF))
    for i in range(N):
        c.append((f"p3sweep_n{i:03d}", PAGE3_OFF + i * (PAGE3_LEN // N), 0xFF))
    return c


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "list":
        for name, pos, val in cases():
            print(name, "" if pos is None else f"pos={pos} val={val}")
        return
    if len(sys.argv) == 4 and sys.argv[1] == "gen":
        poc = pathlib.Path(sys.argv[2]).read_bytes()
        out = pathlib.Path(sys.argv[3]); out.mkdir(parents=True, exist_ok=True)
        for name, pos, val in cases():
            d = bytearray(poc)
            if pos is not None:
                d[pos] = val
            (out / name).write_bytes(d)
            sys.stderr.write(f"{name} {'poc' if pos is None else f'pos={pos} val={val}'}\n")
        print(f"wrote {len(cases())} cases to {out}")
        return
    sys.exit(__doc__)


if __name__ == "__main__":
    main()
