#!/usr/bin/env python3
"""Instrument src/p_lx_elf.cpp for upx.cve-2017-15056.

Usage: python3 elfhdr_instrument.py PATH_TO_p_lx_elf.cpp

Inserts, right before each
    bool const is_shlib = !!elf_find_ptype(ElfNN_Phdr::PT_DYNAMIC, phdri, c_phnum);
in PackLinuxElf{32,64}::unpack, a bounds check of the exact read that
elf_find_ptype performs: the program-header table [phdri, phdri +
c_phnum*sizeof(Phdr)) must lie within the file image that help1 read into
file_image.  When it does not, the program prints ELFHDR-INVARIANT and
aborts, so the invariant breach is reported at the read site rather than as
a later wild access.  A single ELFHDR-ENTRY line is printed at each unpack
entry so a run can show whether the test corpus reaches the patched path.

The same textual transform applies to the base tree and to the
developer-patched tree.  On the patched tree the patch's throwCantUnpack
guards run before this block, so for a rejected input the block is never
reached and the marker never fires.  The check uses only the file image base
and allocated size, so it does not restate the patch condition.
"""
import sys
from pathlib import Path

ENTRY64 = '    fprintf(stderr, "ELFHDR-ENTRY unpack64\\n"); fflush(stderr);\n'
ENTRY32 = '    fprintf(stderr, "ELFHDR-ENTRY unpack32\\n"); fflush(stderr);\n'


def block(bits, phdr):
    return (
        "    { // ELFHDR instrumentation: phdri scan must lie within file_image\n"
        "        unsigned long long const _ib  = (unsigned long long)(size_t)file_image.getVoidPtr();\n"
        "        unsigned long long const _isz = (unsigned long long)file_image.getSize();\n"
        "        unsigned long long const _p   = (unsigned long long)(size_t)phdri;\n"
        f"        unsigned long long const _end = _p + (unsigned long long)c_phnum * sizeof({phdr});\n"
        "        if (_ib==0 || _p < _ib || _end > _ib + _isz) {\n"
        f'            fprintf(stderr, "ELFHDR-INVARIANT unpack{bits} e_phoff=0x%llx c_phnum=%u base=0x%llx isz=%llu p=0x%llx\\n",\n'
        "                (unsigned long long)e_phoff, (unsigned)c_phnum, _ib, _isz, _p);\n"
        "            fflush(stderr); abort();\n"
        "        }\n"
        "    }\n"
    )


def main():
    path = Path(sys.argv[1])
    text = path.read_text()
    if "ELFHDR-INVARIANT" in text:
        print("already instrumented")
        return
    # entry markers
    text = text.replace(
        "void PackLinuxElf64::unpack(OutputFile *fo)\n{\n",
        "void PackLinuxElf64::unpack(OutputFile *fo)\n{\n" + ENTRY64, 1)
    text = text.replace(
        "void PackLinuxElf32::unpack(OutputFile *fo)\n{\n",
        "void PackLinuxElf32::unpack(OutputFile *fo)\n{\n" + ENTRY32, 1)
    # invariant blocks before each elf_find_ptype(PT_DYNAMIC, phdri, c_phnum)
    anchor64 = "    bool const is_shlib = !!elf_find_ptype(Elf64_Phdr::PT_DYNAMIC, phdri, c_phnum);\n"
    anchor32 = "    bool const is_shlib = !!elf_find_ptype(Elf32_Phdr::PT_DYNAMIC, phdri, c_phnum);\n"
    assert text.count(anchor64) == 1, "64-bit anchor not unique"
    assert text.count(anchor32) == 1, "32-bit anchor not unique"
    text = text.replace(anchor64, block("64", "Elf64_Phdr") + anchor64, 1)
    text = text.replace(anchor32, block("32", "Elf32_Phdr") + anchor32, 1)
    # ensure <cstdio>/<cstdlib> are available
    if "#include <cstdio>" not in text and "#include <stdio.h>" not in text:
        text = "#include <cstdio>\n#include <cstdlib>\n" + text
    path.write_text(text)
    print(f"instrumented {path}")


if __name__ == "__main__":
    main()
