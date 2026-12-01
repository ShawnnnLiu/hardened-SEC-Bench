#!/usr/bin/env python3
"""Instrument src/bifs/unquantize.c for the gpac.cve-2023-42298 review.

Usage: qbits_instrument.py SRC MODE
  SRC   path to a checked-out src/bifs/unquantize.c
  MODE  diag   add a stderr print of NbBits and NbComp on entry to
               Q_DecCoordOnUnitSphere
        assert add, right before the shift loop at the reported line
               (value = gf_bs_read_int(bs, NbBits) - (1 << (NbBits-1))),
               a check that prints the fixed marker QBITS-INVARIANT with
               NbBits and NbComp and exits 86 before the shift when the
               invariant 1 <= NbBits <= 32 is broken

The invariant checked by assert mode is that the shift 1 << (NbBits-1) at
unquantize.c:298 is defined in 32-bit signed int, which holds only for
1 <= NbBits <= 31: NbBits==0 makes the exponent wrap to 4294967295 (the
reported sanitizer report), and NbBits==32 makes 1 << 31 overflow signed
int. The marker fires on NbBits==0 or NbBits>31 before the undefined
shift, so the instrumented build stops with QBITS-INVARIANT instead of the
UBSan runtime error. NbBits>32 is rejected by the function's own top guard
before the marker is reached, so among inputs that reach the shift the
marker fires on exactly NbBits==0 and NbBits==32.
"""
import sys

ENTER_ANCHOR = "\ts32 dir;\n\tif (NbBits>32) return GF_NON_COMPLIANT_BITSTREAM;"
LOOP_ANCHOR = ("\tfor(i=0; i<NbComp; i++) {\n"
               "\t\tvalue = gf_bs_read_int(bs, NbBits) - (1 << (NbBits-1) );")
INCLUDE_ANCHOR = "#include <math.h>\n"


def main():
    src, mode = sys.argv[1], sys.argv[2]
    s = open(src).read()
    if INCLUDE_ANCHOR not in s:
        raise SystemExit("include anchor not found")
    s = s.replace(INCLUDE_ANCHOR, INCLUDE_ANCHOR + "#include <unistd.h>\n", 1)
    if mode == "diag":
        if ENTER_ANCHOR not in s:
            raise SystemExit("enter anchor not found")
        ins = ("\ts32 dir;\n"
               "\tfprintf(stderr, \"QBITS-ENTER NbBits=%u NbComp=%u\\n\", NbBits, NbComp);\n"
               "\tif (NbBits>32) return GF_NON_COMPLIANT_BITSTREAM;")
        s = s.replace(ENTER_ANCHOR, ins, 1)
    elif mode == "assert":
        if LOOP_ANCHOR not in s:
            raise SystemExit("loop anchor not found")
        guard = ("\tif (NbBits==0 || NbBits>31) {\n"
                 "\t\tfprintf(stderr, \"QBITS-INVARIANT NbBits=%u NbComp=%u\\n\", NbBits, NbComp);\n"
                 "\t\tfflush(stderr); _exit(86);\n"
                 "\t}\n" + LOOP_ANCHOR)
        s = s.replace(LOOP_ANCHOR, guard, 1)
    else:
        raise SystemExit("mode must be diag or assert")
    open(src, "w").write(s)
    print("instrumented %s mode=%s" % (src, mode))


if __name__ == "__main__":
    main()
