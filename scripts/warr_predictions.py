#!/usr/bin/env python3
"""Derive per-case predictions for libmodbus.cve-2022-0367 from a model of
modbus_reply()'s bounds check, and print scripts/warr_predictions.tsv.

Usage: python3 warr_predictions.py CASES_DIR > warr_predictions.tsv

For each <case>.bin in CASES_DIR (listed in manifest.tsv) the frame is parsed
and the model computes, for the server mapping start_registers = 0x160,
nb_registers = 32, the predicted result class under:

  ours:before         the base check tests `mapping_address < 0` twice, so it
                      never rejects mapping_address_write < 0; a WARR request
                      reaches the write loop iff
                        mapping_address >= 0 and
                        mapping_address + nb <= nb_registers and
                        mapping_address_write + nb_write <= nb_registers.
                      Reaching the loop with mapping_address_write < 0 writes
                      tab_registers out of bounds -> ASAN; otherwise OK.
  ours:after          the fixed check also rejects mapping_address_write < 0,
                      so no request writes out of bounds -> OK for every case.
  ours:assert_before  the WARR-INVARIANT check at the loop entry fires (INV)
                      on exactly the cases ours:before marks ASAN, else OK.
  ours:assert_after   the fixed check rejects them before the loop -> OK.
  dev:before/after    the developer model is the same root cause (the missing
                      mapping_address_write < 0 check), so it equals ours.

Sibling function codes (WRITE_MULTIPLE_REGISTERS, MASK_WRITE_REGISTER) have
their own correct lower-bound checks and never enter the WARR branch, so they
are OK on every build.

The invariant columns (ours:assert_before, ours:assert_after) and the
ours:after / dev:after columns are source-derived predictions written before
scripts/warr_run_variant.sh was run on any variant (the pre-registered
version is logs/libmodbus.cve-2022-0367/predictions_v1.tsv, 2026-11-29
12:56:08Z, which predicted ASAN for all six negative-write cases on before).

The ours:before and dev:before columns are a consistency check, not a pure
source prediction: whether the uninstrumented base build produces a sanitizer
report for a negative write address depends on where tab_registers sits in
the heap.  The first before-run (2026-11-29 12:56:52Z,
logs/libmodbus.cve-2022-0367/variants/before.cases.log) showed that a single
out-of-bounds register write at mapping_address_write = -96 (case wneg_a0100)
lands in an adjacent live heap allocation and is not witnessed by
AddressSanitizer (the server replies normally), while writes that reach the
left redzone (small negatives) or an unmapped page (far negatives) or that
sweep across the redzone are witnessed.  The ASAN-reach rule below encodes
that observation (REDZONE_REG, FAR_REG), pinned to this image's layout; the
WARR-INVARIANT assertion (ours:assert_before) is the layout-independent
oracle and fires on all six negative-write cases.
"""
import struct
import sys
from pathlib import Path

START = 0x160
NBREG = 32
FC_WARR = 0x17
FC_WMR = 0x10
FC_MASK = 0x16
COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]
REDZONE_REG = 8    # ASAN left-redzone reach in registers (~16 bytes)
FAR_REG = 200      # a write this far below tab_registers hits an unmapped page


def parse(frame):
    # MBAP: tid(2) proto(2) len(2) unit(1); PDU starts at offset 7
    fc = frame[7]
    d = {"fc": fc}
    if fc == FC_WARR:
        read_addr, read_nb, write_addr, write_nb = struct.unpack(">HHHH", frame[8:16])
        d.update(ma=read_addr - START, nb=read_nb,
                 ma_write=write_addr - START, nb_write=write_nb)
    elif fc == FC_WMR:
        addr, nb = struct.unpack(">HH", frame[8:12])
        d.update(ma=addr - START, nb=nb)
    elif fc == FC_MASK:
        (addr,) = struct.unpack(">H", frame[8:10])
        d.update(ma=addr - START)
    return d


def classify(d):
    """Return (before, after, assert_before, assert_after)."""
    fc = d["fc"]
    if fc != FC_WARR:
        # sibling branches with correct lower-bound checks
        return ("OK", "OK", "OK", "OK")
    ma, nb, maw, nbw = d["ma"], d["nb"], d["ma_write"], d["nb_write"]
    read_ok = ma >= 0 and ma + nb <= NBREG
    write_upper_ok = maw + nbw <= NBREG
    # the base check misses maw < 0, so a negative write address reaches the
    # loop whenever the read range and the write upper bound are in range
    reaches_loop_base = read_ok and write_upper_ok
    if reaches_loop_base and maw < 0:
        # the invariant is violated; the assertion fires regardless of layout
        assert_before = "INV"
        lo = maw                       # first out-of-bounds index written
        hits_redzone = any(-REDZONE_REG <= i < 0 for i in range(maw, maw + nbw))
        unmapped = lo <= -FAR_REG
        before = "ASAN" if (hits_redzone or unmapped) else "OK"  # OK == silent write
    else:
        before = "OK"
        assert_before = "OK"
    # the fixed check rejects maw < 0 too; nothing reaches the loop out of range
    after = "OK"
    assert_after = "OK"
    return (before, after, assert_before, assert_after)


def main():
    cases_dir = Path(sys.argv[1])
    rows = []
    for line in (cases_dir / "manifest.tsv").read_text().splitlines():
        if line.startswith("case\t") or not line.strip():
            continue
        name, fname = line.split("\t")[:2]
        d = parse((cases_dir / fname).read_bytes())
        b, a, ab, aa = classify(d)
        rows.append((name, b, a, ab, aa, b, a))  # dev == ours for before/after
    print("case\t" + "\t".join(COLS))
    for r in rows:
        print("\t".join(r))


if __name__ == "__main__":
    main()
