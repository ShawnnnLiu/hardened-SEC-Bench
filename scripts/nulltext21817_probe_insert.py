#!/usr/bin/env python3
"""Insert dispatch logging for libredwg.cve-2020-21817.

Usage: nulltext21817_probe_insert.py DWG2SVG_C

Edits programs/dwg2SVG.c in place. Each of the two escape calls in
output_TEXT and the two in output_BLOCK_HEADER is the single statement of an
if/else branch, so it is wrapped in a brace block that first prints one
stderr line `PROBE <caller> <branch> ptr=<null|set>` recording the caller
(output_TEXT or output_BLOCK_HEADER), the version branch (wide for
htmlwescape when version >= R_2007, narrow for htmlescape otherwise) and
whether the string pointer handed to the escape function is NULL. This maps
every reachable escape call and its NULL-ness over the corpus without
driving the library API directly; the brace block keeps each branch one
statement, so it changes no control flow. The script is idempotent and exits
non-zero if an anchor is not found exactly once.
"""
import sys
from pathlib import Path

PROBES = {
    "escaped = htmlwescape ((BITCODE_TU)text->text_value);":
        'fprintf (stderr, "PROBE output_TEXT wide ptr=%s\\n", text->text_value ? "set" : "null");',
    "escaped = htmlescape (text->text_value, (int)dwg->header.codepage);":
        'fprintf (stderr, "PROBE output_TEXT narrow ptr=%s\\n", text->text_value ? "set" : "null");',
    "escaped = htmlwescape ((BITCODE_TU)hdr->name);":
        'fprintf (stderr, "PROBE output_BLOCK_HEADER wide ptr=%s\\n", hdr->name ? "set" : "null");',
    "escaped = htmlescape (hdr->name, dwg->header.codepage);":
        'fprintf (stderr, "PROBE output_BLOCK_HEADER narrow ptr=%s\\n", hdr->name ? "set" : "null");',
}


def main():
    p = Path(sys.argv[1])
    lines = p.read_text().splitlines(keepends=True)
    if any("PROBE output_TEXT" in l for l in lines):
        print("already instrumented")
        return
    out = []
    hit = {k: 0 for k in PROBES}
    for l in lines:
        s = l.strip()
        if s in PROBES:
            indent = l[:len(l) - len(l.lstrip())]
            out.append(f"{indent}{{ {PROBES[s]} {s} }}\n")
            hit[s] += 1
        else:
            out.append(l)
    missing = [k for k, v in hit.items() if v != 1]
    if missing:
        sys.exit(f"anchors not found exactly once: {missing}")
    p.write_text("".join(out))
    print("inserted 4 probe brace-blocks")


if __name__ == "__main__":
    main()
