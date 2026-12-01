#!/usr/bin/env python3
"""Generate ELF input cases that probe the invert_pt_dynamic x_sym invariant
for upx.cve-2020-27787, by editing the dynamic section of the dataset PoC.

The invariant: in PackLinuxElf{32,64}::invert_pt_dynamic, the read
get_te{32,64}(&dynp0[-1+ x_sym].d_val) in the DT_HASH and DT_GNU_HASH
branches is only valid when x_sym (the 1-based index of the DT_SYMTAB entry)
is nonzero; x_sym==0 (DT_SYMTAB absent) makes it read dynp0[-1], one Elf_Dyn
before the dynamic array.

Usage: python3 -I elfinv_make_cases.py <poc_in> <out_dir>

Each case is a copy of the PoC with specified 64-bit dynamic entries edited.
The dynamic section offset and layout are parsed from the PoC's own ELF
program headers (PT_DYNAMIC); the bytes edited are the same bytes that
invert_pt_dynamic reads (the after-patch rejection message quotes v_gsh,
which equals the PoC's DT_GNU_HASH value).
"""
import struct
import sys
from pathlib import Path

DT_NULL = 0
DT_HASH = 4
DT_SYMTAB = 6
DT_GNU_HASH = 0x6ffffef5
DT_UNUSED_GNU = 0x6ffffef6  # ignored: not < DT_NUM, not a hash tag

def parse_dyn(data):
    # ELF64 header
    assert data[:4] == b"\x7fELF", "not ELF"
    assert data[4] == 2, "not ELF64"
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize = struct.unpack_from("<H", data, 0x36)[0]
    e_phnum = struct.unpack_from("<H", data, 0x38)[0]
    dyn_off = dyn_filesz = None
    for i in range(e_phnum):
        base = e_phoff + i * e_phentsize
        p_type = struct.unpack_from("<I", data, base)[0]
        if p_type == 2:  # PT_DYNAMIC
            dyn_off = struct.unpack_from("<Q", data, base + 8)[0]   # p_offset
            dyn_filesz = struct.unpack_from("<Q", data, base + 32)[0]  # p_filesz
            break
    assert dyn_off is not None, "no PT_DYNAMIC"
    entries = []
    n = dyn_filesz // 16
    for k in range(n):
        off = dyn_off + k * 16
        tag, val = struct.unpack_from("<QQ", data, off)
        entries.append((off, tag, val))
        if tag == DT_NULL:
            break
    return dyn_off, entries

def find_entry_by_tag(entries, tag):
    for idx, (off, t, v) in enumerate(entries, start=1):
        if t == tag:
            return idx, off, v
    return None

def find_entry_by_index(entries, ndx):
    off, t, v = entries[ndx - 1]
    return off, t, v

def set_tag(data, off, newtag):
    b = bytearray(data)
    struct.pack_into("<Q", b, off, newtag)
    return bytes(b)

def main():
    poc_in, out_dir = sys.argv[1], sys.argv[2]
    data = Path(poc_in).read_bytes()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    dyn_off, entries = parse_dyn(data)
    print(f"PT_DYNAMIC at file offset {dyn_off:#x}, {len(entries)} entries (to first DT_NULL)")
    for idx, (off, t, v) in enumerate(entries, start=1):
        print(f"  #{idx:2d} off={off:#x} tag={t:#x} val={v:#x}")

    # Locate the crafted/corrupted SYMTAB slot and the GNU_HASH entry.
    gnu = find_entry_by_tag(entries, DT_GNU_HASH)
    assert gnu, "PoC has no DT_GNU_HASH"
    gnu_idx, gnu_off, gnu_val = gnu
    # The slot that normally holds DT_SYMTAB in this PoC carries tag 0x86.
    # Find the entry with tag 0x86 (the attacker's altered DT_SYMTAB slot).
    sym_slot = find_entry_by_tag(entries, 0x86)
    print(f"DT_GNU_HASH at entry #{gnu_idx} off={gnu_off:#x} val={gnu_val:#x}")
    print(f"altered DT_SYMTAB slot (tag 0x86): {sym_slot}")

    cases = {}
    # c_poc: unmodified dataset PoC (64-bit GNU_HASH branch, x_sym==0)
    cases["c_poc"] = data
    # c_hash64: GNU_HASH -> DT_HASH, SYMTAB still absent (64-bit SysV-hash branch)
    cases["c_hash64"] = set_tag(data, gnu_off, DT_HASH)
    # c_nohash: GNU_HASH -> an ignored tag, no hash table at all (no hash branch)
    cases["c_nohash"] = set_tag(data, gnu_off, DT_UNUSED_GNU)
    # c_symok: restore the altered slot to DT_SYMTAB so x_sym != 0 (invariant holds)
    if sym_slot:
        _, sym_off, _ = sym_slot
        cases["c_symok"] = set_tag(data, sym_off, DT_SYMTAB)

    for name, blob in cases.items():
        p = out / name
        p.write_bytes(blob)
        print(f"wrote {p} ({len(blob)} bytes)")

if __name__ == "__main__":
    main()
