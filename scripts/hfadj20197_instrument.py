#!/usr/bin/env python3
"""Instrument the compiled calculate_gain of faad2 sbr_hfadj.c (CVE-2018-20197).

Usage: python3 hfadj20197_instrument.py MODE INFILE OUTFILE

MODE is `print` or `assert`.

The faad2 sbr_hfadj.c holds three #ifdef-alternative definitions of
calculate_gain (FIXED_POINT, LOG2_TEST, and the default floating-point one).
Only the last definition is compiled in the default x86_64 build. This script
inserts one instrumentation statement immediately before the first
`for (m = ml1; m < ml2; m++)` loop of that last definition. ml1 and ml2 are
assigned once per limiter band k at the top of the loop and are not modified
before the reported `G_max > G` write loop, so the statement sees the same
effective loop bound ml2 that the crash site uses: raw on the base tree,
clamped on a tree that carries the developer or gold patch (whose clamp is
written above the first loop).

`print`  inserts an fprintf of ml1, ml2 and MAX_M (the limiter-band oracle:
         what the input's SBR frequency tables drive the boundary to).
`assert` inserts a check that prints HFADJGMAX-INVARIANT and abort()s when
         ml2 > MAX_M, the invariant the fix establishes.

A `#include <stdio.h>` and `#include <stdlib.h>` are added after the first
#include so fprintf and abort are declared. Nothing else is changed.
"""
import sys

MARK_PRINT = ('            fprintf(stderr, "HFADJ20197-ML ml1=%d ml2=%d MAX_M=%d\\n", '
              '(int)ml1, (int)ml2, (int)MAX_M); fflush(stderr);\n')
MARK_ASSERT = ('            if (ml2 > MAX_M) { fprintf(stderr, '
               '"HFADJGMAX-INVARIANT ml1=%d ml2=%d MAX_M=%d\\n", (int)ml1, (int)ml2, '
               '(int)MAX_M); fflush(stderr); abort(); }\n')
LOOP = "            for (m = ml1; m < ml2; m++)\n"


def main():
    mode, infile, outfile = sys.argv[1], sys.argv[2], sys.argv[3]
    ins = MARK_PRINT if mode == "print" else MARK_ASSERT
    lines = open(infile).read().splitlines(keepends=True)

    # add includes after the first #include
    out, done_inc = [], False
    for ln in lines:
        out.append(ln)
        if not done_inc and ln.startswith("#include"):
            out.append("#include <stdio.h>\n")
            out.append("#include <stdlib.h>\n")
            done_inc = True
    lines = out

    # find the last `static void calculate_gain` definition line
    defs = [i for i, ln in enumerate(lines) if ln.startswith("static void calculate_gain")]
    if not defs:
        sys.exit("no calculate_gain definition found")
    start = defs[-1]

    # insert before the first ml1/ml2 loop after that definition
    for i in range(start, len(lines)):
        if lines[i] == LOOP:
            lines.insert(i, ins)
            break
    else:
        sys.exit("no `for (m = ml1; m < ml2; m++)` loop after the last calculate_gain")

    open(outfile, "w").write("".join(lines))
    print(f"{mode}: inserted at the last calculate_gain, before its first ml1/ml2 loop")


if __name__ == "__main__":
    main()
