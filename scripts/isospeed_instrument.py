#!/usr/bin/env python3
"""Instrument Exiv2::isoSpeed's SensitivityType loop with an invariant marker.

Usage: python3 isospeed_instrument.py SRC_EASYACCESS_CPP

Rewrites, in place, the one line

    while (strcmp(sensKeys->keys[idx++], md_st->key().c_str()) != 0 && idx < <BOUND>) {}

into an equivalent explicit loop that, before every read of
sensKeys->keys[idx], aborts with the marker ISOSPEED-INVARIANT when
idx >= sensKeys->count (the index is then out of the valid key range).
<BOUND> is preserved verbatim, so the same script instruments the base
tree (bound cnt) and the developer-patched tree (bound sensKeys->count):
on the base the marker fires when idx runs past count, after the patch the
loop's own bound stops it first and the marker never fires. It also adds
<cstdio>/<cstdlib> includes. The loop body semantics (read keys[idx],
idx++, stop on a match, else continue while within bound) are unchanged.
"""
import re
import sys
from pathlib import Path

WHILE = re.compile(
    r'^(\s*)while \(strcmp\(sensKeys->keys\[idx\+\+\], md_st->key\(\)\.c_str\(\)\) != 0 && idx < (.+?)\) \{\}\s*$')

REPLACEMENT = (
    '{marker_indent}while (true) {{\n'
    '{marker_indent}    if (idx >= sensKeys->count) {{ '
    'std::fprintf(stderr, "ISOSPEED-INVARIANT idx=%d count=%d\\n", idx, sensKeys->count); '
    'std::fflush(stderr); std::abort(); }}\n'
    '{marker_indent}    if (strcmp(sensKeys->keys[idx++], md_st->key().c_str()) == 0) break;\n'
    '{marker_indent}    if (!(idx < {bound})) break;\n'
    '{marker_indent}}}\n')


def main():
    path = Path(sys.argv[1])
    lines = path.read_text().splitlines(keepends=True)
    out = []
    added_inc = False
    hits = 0
    for line in lines:
        if not added_inc and line.startswith('#include "easyaccess.hpp"'):
            out.append(line)
            out.append('#include <cstdio>\n')
            out.append('#include <cstdlib>\n')
            added_inc = True
            continue
        m = WHILE.match(line)
        if m:
            indent, bound = m.group(1), m.group(2)
            out.append(REPLACEMENT.format(marker_indent=indent, bound=bound))
            hits += 1
            continue
        out.append(line)
    if hits != 1:
        sys.exit(f"expected 1 while match, found {hits}")
    if not added_inc:
        sys.exit("include anchor not found")
    path.write_text("".join(out))
    print(f"instrumented {path} (bound preserved, 1 loop)")


if __name__ == "__main__":
    main()
