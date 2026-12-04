#!/usr/bin/env python3
"""Instrument faad2 libfaad/sbr_hfadj.c for CVE-2018-20194 (faad2.cve-2018-20194).

Inserts, before every limiter-band accumulate comment in calculate_gain, a
trace of the effective (l, k, ml1, ml2) and a SBRLIM-INVARIANT marker plus
abort() when ml1 > MAX_M or ml2 > MAX_M.  The insertion point is after the
developer clamp (when present), so the trace reads the values actually used
to index the MAX_M-sized gain arrays.

The same insertion applies to the base tree and to the developer-patched
tree: it anchors on the comment line that exists in both.  Only the third
calculate_gain instance is compiled in the shipped floating-point build, but
the marker is inserted in all three identical sites harmlessly.

Usage: sbrlim20194_instrument.py PATH_TO_sbr_hfadj.c
Operates in place.  Run inside the container against /src/faad2/libfaad/sbr_hfadj.c.
"""
import sys

ANCHOR = "/* calculate the accumulated E_orig and E_curr over the limiter band */"
BLOCK = (
    '            fprintf(stderr, "SBRLIM-TRACE l=%d k=%d ml1=%d ml2=%d MAXM=%d\\n",'
    ' (int)l, (int)k, (int)ml1, (int)ml2, (int)MAX_M);\n'
    '            if (ml1 > MAX_M || ml2 > MAX_M) {\n'
    '                fprintf(stderr, "SBRLIM-INVARIANT l=%d k=%d ml1=%d ml2=%d\\n",'
    ' (int)l, (int)k, (int)ml1, (int)ml2);\n'
    '                fflush(stderr);\n'
    '                abort();\n'
    '            }\n'
)


def main():
    path = sys.argv[1]
    lines = open(path).read().splitlines(keepends=True)
    out = []
    # add includes after the first #include
    inc_done = False
    anchors = 0
    for ln in lines:
        if not inc_done and ln.startswith("#include"):
            out.append(ln)
            out.append("#include <stdio.h>\n")
            out.append("#include <stdlib.h>\n")
            inc_done = True
            continue
        if ANCHOR in ln:
            out.append(BLOCK)
            anchors += 1
        out.append(ln)
    open(path, "w").write("".join(out))
    sys.stderr.write("instrumented %d anchor sites\n" % anchors)


if __name__ == "__main__":
    main()
