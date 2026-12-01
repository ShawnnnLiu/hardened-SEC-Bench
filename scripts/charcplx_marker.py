#!/usr/bin/env python3
"""Insert a non-aborting entry marker before the char-data allocation in Read5
(src/mat5.c) for matio.cve-2019-9032, to count from a log how often the
regression suite reaches the patched char reader and with which isComplex flag.
Usage: charcplx_marker.py FILE
"""
import sys
TARGET = "            matvar->data = calloc(matvar->nbytes+1,1);\n"
MARK = ('            fprintf(stderr, "CHARREAD-ENTRY isComplex=%d\\n", '
        'matvar->isComplex ? 1 : 0); fflush(stderr);\n')
lines = open(sys.argv[1]).readlines()
hits = [i for i, l in enumerate(lines) if l == TARGET]
assert len(hits) == 1, hits
lines[hits[0]:hits[0]] = [MARK]
open(sys.argv[1], "w").writelines(lines)
print("inserted entry marker before line", hits[0] + 1)
