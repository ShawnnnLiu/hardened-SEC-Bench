#!/usr/bin/env python3
"""Insert the complex-char invariant marker into src/mat5.c for
matio.cve-2019-9032.

The marker is placed immediately before the char-data allocation in Read5
(`matvar->data = calloc(matvar->nbytes+1,1);`), the exact point where a plain
buffer would be stored for an array whose isComplex flag is set.  When
matvar->isComplex is true at that point the invariant (a complex array never
holds a plain data buffer) is already broken, so the marker prints
CHARCPLX-INVARIANT and aborts.

On the base tree the marker fires for every complex char that reaches the char
reader.  On the developer-patched tree the inserted `if ( matvar->isComplex )
break;` precedes this line, so the marker is unreachable for complex char and
never fires.

Usage: charcplx_insert_assert.py FILE
"""
import sys

TARGET = "            matvar->data = calloc(matvar->nbytes+1,1);\n"
MARKER = (
    "            if ( matvar->isComplex ) {\n"
    "                fprintf(stderr, \"CHARCPLX-INVARIANT\\n\");\n"
    "                fflush(stderr);\n"
    "                abort();\n"
    "            }\n"
)


def main():
    path = sys.argv[1]
    lines = open(path).readlines()
    hits = [i for i, l in enumerate(lines) if l == TARGET]
    if len(hits) != 1:
        sys.exit("expected exactly one target line, found %d" % len(hits))
    i = hits[0]
    lines[i:i] = [MARKER]
    open(path, "w").writelines(lines)
    print("inserted marker before line %d" % (i + 1))


if __name__ == "__main__":
    main()
