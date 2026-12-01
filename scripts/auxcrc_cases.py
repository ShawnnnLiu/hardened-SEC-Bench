#!/usr/bin/env python3
"""Generate the case files for libredwg.cve-2023-36273 (auxheader CRC).

Usage: auxcrc_cases.py OUTDIR POC0 ENTITIES2D [EXTRA_STOCK ...]
       auxcrc_cases.py list

The reported failure is a heap-buffer-overflow read in bit_calc_CRC reached
from decode_preR13_auxheader on the fuzzed R11 drawing poc0.bit_calc_CRC,
which is test/test-data/r11/entities-2d.dwg with one byte changed: the low
byte of the RS field auxheader_size at file offset 5264 (0x1490) is 0xAA
(170) instead of 0x8A (138).  The AUXHEADER section begins at
auxheader_address = pos = 5246 (0x147E); the CRC is computed over the range
[auxheader_address + 16, auxheader_address + 16 + auxheader_size - 2), so
auxheader_size is the length knob.  auxheader_address is left unchanged so
the else branch (auxheader_address == pos) that calls bit_calc_CRC is
reached.

Two kinds of case, each driving the shipped program dwg2dxf (no API driver):

  poc              a copy of poc0.bit_calc_CRC.
  stock_*          valid pre-R13 drawings of the repository that exercise
                   decode_preR13_auxheader normally.
  sz_*_n<v>        entities-2d.dwg with auxheader_size set to <v> (2-byte
                   little-endian at offset 5264).  The group prefix records
                   the expected class under the identified root cause, which
                   is also written in scripts/auxcrc_predict.py.

The exact crash and rejection windows depend on dat->size (the chain buffer
the sanitizer bounds); they are pinned by the AUXPROBE line of the
instrumented build (logs/libredwg.cve-2023-36273/mechanism_probe.log) and
used by auxcrc_predict.py.
"""
import shutil
import sys
from pathlib import Path

SIZE_OFFSET = 5264
ADDR_OFFSET = 5394

# (name, auxheader_size value)
SWEEP = [
    ("sz_safe_n0", 0),
    ("sz_safe_n1", 1),
    ("sz_safe_n2", 2),
    ("sz_safe_n100", 100),
    ("sz_safe_n138", 138),
    ("sz_safe_n150", 150),
    ("sz_safe_n155", 155),
    ("sz_rej_n156", 156),
    ("sz_rej_n157", 157),
    ("sz_crash_n158", 158),
    ("sz_crash_n160", 160),
    ("sz_crash_n170", 170),
    ("sz_crash_n171", 171),
    ("sz_bigrej_n172", 172),
    ("sz_bigrej_n200", 200),
    ("sz_bigrej_n255", 255),
    ("sz_bigrej_n1000", 1000),
    ("sz_bigrej_n65535", 65535),
]


def names(stock):
    out = ["poc"] + [f"stock_{s}" for s in stock] + [n for n, _ in SWEEP] \
        + ["addr_overflow"]
    return out


def main():
    if sys.argv[1:] == ["list"]:
        for n in names(["entities2d", "entities3d", "aceb10",
                        "r10entities", "r10tmpline", "r9entities"]):
            print(n)
        return
    outdir = Path(sys.argv[1])
    poc0 = Path(sys.argv[2])
    ent2d = Path(sys.argv[3])
    stock = sys.argv[4:]  # pairs tag=path
    outdir.mkdir(parents=True, exist_ok=True)
    shutil.copy(poc0, outdir / "poc.dwg")
    for item in stock:
        tag, path = item.split("=", 1)
        shutil.copy(path, outdir / f"stock_{tag}.dwg")
    base = ent2d.read_bytes()
    for name, val in SWEEP:
        b = bytearray(base)
        b[SIZE_OFFSET] = val & 0xFF
        b[SIZE_OFFSET + 1] = (val >> 8) & 0xFF
        (outdir / f"{name}.dwg").write_bytes(bytes(b))
    # auxheader_address set to 0xFFFFFFF0 (near UINT32_MAX), auxheader_size
    # left valid (138): the 32-bit bound check wraps and passes, but
    # auxheader_address != pos sends control to the WARN branch, not the
    # bit_calc_CRC else branch, so no CRC read happens.  The developer's new
    # lower bound auxheader_address > UINT32_MAX - 16 rejects it on the
    # patched build.  This probes the overflow the developer guard targets.
    b = bytearray(base)
    for i, byte in enumerate((0xF0, 0xFF, 0xFF, 0xFF)):
        b[ADDR_OFFSET + i] = byte
    (outdir / "addr_overflow.dwg").write_bytes(bytes(b))
    print(f"wrote {len(list(outdir.glob('*.dwg')))} cases to {outdir}")


if __name__ == "__main__":
    main()
