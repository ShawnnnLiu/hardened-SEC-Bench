#!/usr/bin/env python3
"""Insert the NULL-argument invariant check of libredwg.cve-2020-21817.

Usage: nulltext21817_assert_insert.py ESCAPE_C

Edits programs/escape.c in place. It inserts, immediately before the line
that dereferences src in htmlescape (the `strlen (src)` at base line 29,
the CVE line), a check of invariant I1 (the string pointer passed to the
escape function is non-NULL where the function dereferences it): if src is
NULL it prints the fixed marker `HTMLESCAPE-NULL-INVARIANT` and returns NULL
before the dereference.

The anchor `strlen (src)` is present in both the base tree and the
developer-patch tree (the patch only moves the declarations and adds its own
`if (!src) return NULL;` before this line), so the same insertion builds on
both; on the developer-patch tree the patch's own check runs first, so the
marker is never reached with a NULL src. The script is idempotent and exits
non-zero if the anchor is not found exactly once.
"""
import re
import sys
from pathlib import Path

MARKER = ('  if (!src) { fprintf (stderr, '
          '"HTMLESCAPE-NULL-INVARIANT src is NULL in htmlescape\\n"); '
          'return NULL; }\n')


def main():
    p = Path(sys.argv[1])
    lines = p.read_text().splitlines(keepends=True)
    if any("HTMLESCAPE-NULL-INVARIANT" in l for l in lines):
        print("already instrumented")
        return
    idx = [i for i, l in enumerate(lines) if re.search(r"strlen\s*\(\s*src\s*\)", l)]
    if len(idx) != 1:
        sys.exit(f"expected exactly one 'strlen (src)' line, found {len(idx)}")
    i = idx[0]
    lines.insert(i, MARKER)
    p.write_text("".join(lines))
    print(f"inserted invariant check before line {i + 1}")


if __name__ == "__main__":
    main()
