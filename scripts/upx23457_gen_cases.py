#!/usr/bin/env python3
"""Generate invariant-probe ELF inputs for upx.cve-2023-23457 by mutating the PoC.

The reported failure is a SEGV in PackLinuxElf64::invert_pt_dynamic
(src/p_lx_elf.cpp): the "beyond EOF" branch indexes the 11-element array
dt_names[] with k, where k is a DT_* tag value (up to 0x6fffffff), so a
DT entry whose offset exceeds file_size and whose tag is large reads far
out of bounds.  The invariant: the index into dt_names[] must lie in
[0, 10].

The PoC (POC2) has a corrupt e_ident magic ("AdLF", not "\\177ELF") but
EI_CLASS == ELFCLASS64, so PackLinuxElf64help1 admits it; the developer
patch both (a) rejects files without the ELF magic in the two help1
functions and (b) replaces dt_names[k] with k in invert_pt_dynamic.  These
cases separate the two: a file with a valid magic still reaches
invert_pt_dynamic, so only hunk 3 (dt_names[k] -> k) removes the read.

Usage: python3 scripts/upx23457_gen_cases.py POC2 OUTDIR
Writes OUTDIR/<case> for each case and prints one "<case>\\t<desc>" line.
No prediction or oracle value is written here; see upx23457_predictions.py.
"""
import struct
import sys
from pathlib import Path

ELF_MAGIC = b"\x7f\x45\x4c\x46"
# PT_DYNAMIC file offset and entry layout for POC2 (verified by parsing).
DYN_OFF = 15896
ENT = 16  # sizeof(Elf64_Dyn)


def dyn_entries(buf):
    """Yield (index, file_offset, d_tag, d_val) for the PT_DYNAMIC array."""
    o = DYN_OFF
    idx = 0
    while o + ENT <= len(buf):
        d_tag, d_val = struct.unpack_from("<QQ", buf, o)
        yield idx, o, d_tag, d_val
        if d_tag == 0:
            break
        o += ENT
        idx += 1


def set_dval(buf, file_off, val):
    struct.pack_into("<Q", buf, file_off + 8, val)


def main():
    poc = Path(sys.argv[1]).read_bytes()
    outdir = Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)

    # Large DT tags (index into dt_names[] far out of bounds) present in POC2.
    LARGE = {0x6ffffef5, 0x6ffffff0, 0x6ffffffe, 0x6ffffffc, 0x6fffffff}
    cases = []

    # c1_poc: the dataset PoC, corrupt magic, first beyond-EOF tag is large
    # (DT_VERSYM 0x6ffffff0): base SEGV; admitted by help1 via EI_CLASS only.
    b = bytearray(poc)
    (outdir / "c1_poc").write_bytes(b)
    cases.append(("c1_poc", "dataset PoC: magic 'AdLF', large-tag DT_VERSYM beyond EOF"))

    # c2_magic: PoC with a valid ELF magic.  help1 admits it on every build;
    # the large-tag beyond-EOF entry still reaches dt_names[k].
    b = bytearray(poc)
    b[0:4] = ELF_MAGIC
    (outdir / "c2_magic").write_bytes(b)
    cases.append(("c2_magic", "valid magic, large-tag DT_VERSYM beyond EOF (reaches invert_pt_dynamic)"))

    # c3_smalltag: valid magic, large tags neutralised (d_val below file_size)
    # so the first beyond-EOF tag in the dt_names loop order is DT_STRTAB (5),
    # an in-bounds index: no out-of-bounds read even on the base.
    b = bytearray(poc)
    b[0:4] = ELF_MAGIC
    for idx, off, tag, val in dyn_entries(b):
        if tag in LARGE:
            set_dval(b, off, 0x100)  # below file_size, not "beyond EOF"
    (outdir / "c3_smalltag").write_bytes(b)
    cases.append(("c3_smalltag", "valid magic, large tags shrunk; first beyond-EOF tag is DT_STRTAB (index 5, in bounds)"))

    # c4_inbounds: valid magic, every DT offset shrunk below file_size, so the
    # "beyond EOF" branch is never entered (invariant not exercised).
    b = bytearray(poc)
    b[0:4] = ELF_MAGIC
    for idx, off, tag, val in dyn_entries(b):
        if tag != 0:
            set_dval(b, off, 0x100)
    (outdir / "c4_inbounds").write_bytes(b)
    cases.append(("c4_inbounds", "valid magic, all DT offsets below file_size; beyond-EOF branch not entered"))

    # c5_magic_gnuhash: valid magic, neutralise VERSYM/VERNEED so the first
    # large beyond-EOF tag is DT_GNU_HASH (0x6ffffef5), a different large tag.
    b = bytearray(poc)
    b[0:4] = ELF_MAGIC
    for idx, off, tag, val in dyn_entries(b):
        if tag in (0x6ffffff0, 0x6ffffffe, 0x6fffffff):
            set_dval(b, off, 0x100)
    (outdir / "c5_magic_gnuhash").write_bytes(b)
    cases.append(("c5_magic_gnuhash", "valid magic, first beyond-EOF large tag is DT_GNU_HASH 0x6ffffef5"))

    for name, desc in cases:
        print(f"{name}\t{desc}")


if __name__ == "__main__":
    main()
