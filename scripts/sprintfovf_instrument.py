#!/usr/bin/env python3
"""Insert the SPRINTF-INVARIANT marker into a copy of sprintf.c.

Usage: python3 sprintfovf_instrument.py < sprintf.c > sprintf.instrumented.c

Reads a sprintf.c on stdin (either the base file or the developer-patched
file) and writes an instrumented copy that, right before the two field-size
arithmetic operations the reported failure overflows, prints
`SPRINTF-INVARIANT` to stderr and aborts when the operation would signed-
overflow mrb_int:

  - the `bsiz*=2;` doubling in the CHECK macro (fires when bsiz > MRB_INT_MAX/2);
  - the `10 * n` multiply in the GETNUM macro (fires when n > MRB_INT_MAX/10).

Both operations live in macro definitions, so one insertion each instruments
every expansion site (the width FILL, the %s width, the precision CHECK, and
the width and precision GETNUM). It also adds `#include <stdlib.h>` for abort.
The marker condition is the same arithmetic guard the developer patch adds, so
on the base build it fires on exactly the inputs whose operation overflows, and
on the developer-patched build it never fires (the patch's own guard raises
ArgumentError before the instrumented point is reached). The script asserts it
made exactly one CHECK insertion and one GETNUM insertion.
"""
import sys

CHECK = ('    if (bsiz > MRB_INT_MAX/2) { '
         'fprintf(stderr, "SPRINTF-INVARIANT CHECK bsiz=%lld\\n", (long long)bsiz); '
         'fflush(stderr); abort(); }\\\n')
GETNUM = ('    if (n > MRB_INT_MAX/10) { '
          'fprintf(stderr, "SPRINTF-INVARIANT GETNUM n=%lld\\n", (long long)n); '
          'fflush(stderr); abort(); }\\\n')


def main():
    lines = sys.stdin.readlines()
    out = []
    nchk = nget = ninc = 0
    for line in lines:
        s = line.strip()
        # GETNUM multiply: base "mrb_int next_n = 10 * n + ..." or dev "n = 10 * n + ..."
        if "10 * n + (*p - '0');" in line and nget == 0:
            out.append(GETNUM)
            nget += 1
        # CHECK doubling
        if s == "bsiz*=2;\\" and nchk == 0:
            out.append(CHECK)
            nchk += 1
        out.append(line)
        if s == "#include <stdio.h>" and ninc == 0:
            out.append("#include <stdlib.h>\n")
            ninc += 1
    assert nchk == 1, f"expected 1 CHECK insertion, made {nchk}"
    assert nget == 1, f"expected 1 GETNUM insertion, made {nget}"
    assert ninc == 1, f"expected 1 include insertion, made {ninc}"
    sys.stdout.write("".join(out))


if __name__ == "__main__":
    main()
