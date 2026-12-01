#!/usr/bin/env python3
"""Instrument src/p_lx_elf.cpp for the upx.cve-2020-27787 invariant.

The same textual transform applies to the base tree and to the
developer-patched tree, because both contain the read tokens
`get_te32(&dynp0[-1+ x_sym].d_val)` and `get_te64(&dynp0[-1+ x_sym].d_val)`.

Each such read is wrapped so that, if it is actually evaluated with
x_sym==0, the program prints ELFINV-INVARIANT and aborts.
- Base: the read is unconditional, so the check fires whenever a DT_HASH or
  DT_GNU_HASH branch reaches the read with x_sym==0 (the out-of-bounds read).
- Patched: the read sits in the `!x_sym ? 0 : <read>` else branch, so the
  wrapped read is never evaluated with x_sym==0 and the marker never fires.
The x_sym && x_str block (guarded by x_sym!=0) is wrapped too but can never
fire there.  An ELFINV-ENTRY marker at each invert_pt_dynamic entry lets a
run count how many inputs reach the patched function.

Usage: python3 -I elfinv_instrument.py <path to p_lx_elf.cpp>  (edits in place)
"""
import sys
from pathlib import Path

HEADER = r"""
#include <stdio.h>
#include <stdlib.h>
#define ELFINV_RD32(xs, p) ( (0u==(unsigned)(xs)) ? (::fprintf(stderr,"\nELFINV-INVARIANT xsym=0 site=%d\n",__LINE__), ::fflush(stderr), ::abort(), (unsigned)0) : get_te32(p) )
#define ELFINV_RD64(xs, p) ( (0u==(unsigned)(xs)) ? (::fprintf(stderr,"\nELFINV-INVARIANT xsym=0 site=%d\n",__LINE__), ::fflush(stderr), ::abort(), (upx_uint64_t)0) : get_te64(p) )
"""
ANCHOR = "\nvoid\nPackLinuxElf32::invert_pt_dynamic(Elf32_Dyn const *dynp)\n"

RD32 = "get_te32(&dynp0[-1+ x_sym].d_val)"
RD64 = "get_te64(&dynp0[-1+ x_sym].d_val)"
ENTRY32 = "PackLinuxElf32::invert_pt_dynamic(Elf32_Dyn const *dynp)\n{\n"
ENTRY64 = "PackLinuxElf64::invert_pt_dynamic(Elf64_Dyn const *dynp)\n{\n"
MARK32 = '    ::fprintf(stderr,"ELFINV-ENTRY32\\n"); ::fflush(stderr);\n'
MARK64 = '    ::fprintf(stderr,"ELFINV-ENTRY64\\n"); ::fflush(stderr);\n'

def main():
    path = Path(sys.argv[1])
    text = path.read_text()
    n32 = text.count(RD32)
    n64 = text.count(RD64)
    text = text.replace(RD32, "ELFINV_RD32(x_sym, &dynp0[-1+ x_sym].d_val)")
    text = text.replace(RD64, "ELFINV_RD64(x_sym, &dynp0[-1+ x_sym].d_val)")
    e32 = text.count(ENTRY32)
    e64 = text.count(ENTRY64)
    text = text.replace(ENTRY32, ENTRY32 + MARK32)
    text = text.replace(ENTRY64, ENTRY64 + MARK64)
    # Insert the macro/include header just before the 32-bit function, out of
    # the top-of-file license comment and before every use site.
    assert text.count(ANCHOR) == 1, "anchor not found exactly once"
    text = text.replace(ANCHOR, "\n" + HEADER + ANCHOR[1:], 1)
    path.write_text(text)
    print(f"instrumented {path}: RD32 x{n32}, RD64 x{n64}, entry32 x{e32}, entry64 x{e64}")

if __name__ == "__main__":
    main()
