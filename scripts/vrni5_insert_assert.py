#!/usr/bin/env python3
"""Insert an invariant check at the Mat_VarReadNextInfo5 name allocation.

Usage: python3 vrni5_insert_assert.py MAT5_C MODE

MODE is "abort" or "marker".  The script finds the uncompressed
MAT_T_MATRIX name allocation `matvar->name = (char*)malloc(len_pad + 1);`
that is immediately followed by `readresult = fread(matvar->name, 1,
len_pad` (the PoC site, line 4979 on the base tree, line 5004 after the
developer patch) and inserts, right before it, a check of the invariant
len_pad >= len (the allocation malloc(len_pad + 1) must be at least as
large as the index len written by name[len] = '\\0').

abort:  when len_pad < len, print "NAMEPAD-INVARIANT len=.. len_pad=.." and
        abort(), so the run stops at the moment the invariant breaks.
marker: print "VRNI5-REACH len=.. len_pad=.." on every reach (non-abort)
        and "NAMEPAD-INVARIANT" when len_pad < len, so a whole test suite can
        be run to count reaches and any invariant break without aborting.

The insertion changes nothing else, and the target line is present on both
the base and the developer-patched tree, so the same instrumentation
applies to both.
"""
import sys
from pathlib import Path

ABORT = ('if ( len_pad < len ) { fprintf(stderr, "NAMEPAD-INVARIANT len=%u '
         'len_pad=%u\\n", (unsigned)len, (unsigned)len_pad); fflush(stderr); '
         'abort(); }')
MARKER = ('fprintf(stderr, "VRNI5-REACH len=%u len_pad=%u\\n", (unsigned)len, '
          '(unsigned)len_pad); if ( len_pad < len ) fprintf(stderr, '
          '"NAMEPAD-INVARIANT len=%u len_pad=%u\\n", (unsigned)len, '
          '(unsigned)len_pad); fflush(stderr);')
TARGET = "matvar->name = (char*)malloc(len_pad + 1);"
NEXT = "readresult = fread(matvar->name, 1, len_pad"


def main():
    path, mode = Path(sys.argv[1]), sys.argv[2]
    check = ABORT if mode == "abort" else MARKER
    lines = path.read_text().split("\n")
    out, done = [], False
    for i, l in enumerate(lines):
        is_target = (l.strip() == TARGET and not done
                     and any(NEXT in lines[j] for j in range(i + 1, min(i + 4, len(lines)))))
        if is_target:
            indent = l[:len(l) - len(l.lstrip())]
            out.append(indent + check)
            done = True
        out.append(l)
    if not done:
        sys.exit("target allocation line not found")
    path.write_text("\n".join(out))
    print(f"inserted {mode} check before the name allocation")


if __name__ == "__main__":
    main()
