#!/usr/bin/env python3
"""Add coverage markers to mpgviddmx_process on a patched reframe_mpgvid.c.

Usage: python3 mpgvid_uaf_entrymark.py FILE

Inserts, once per process, `MPGVID-ENTRY` at the first entry of
mpgviddmx_process (a static guard, so one line per process that enters the
function), and `MPGVID-ALIAS-M2V` / `MPGVID-ALIAS-M4V` inside each patched
`if (data == ctx->hdr_store)` memmove branch (the first site is the is_mpg12
M2V path, the second the M4V VOL path; taken only when the
GF_EOS header accumulation runs with `data` aliasing `ctx->hdr_store`).
The markers go to stderr. They let a test run report whether the suite
reaches mpgviddmx_process at all and whether any test reaches the patched
branch. The file is rewritten in place; it requires the patched tree (the
`if (data == ctx->hdr_store) {` lines must be present).
"""
import sys
from pathlib import Path

ENTRY = "GF_Err mpgviddmx_process(GF_Filter *filter)"
BRANCH = "if (data == ctx->hdr_store) {"


def main():
    p = Path(sys.argv[1])
    lines = p.read_text().splitlines(keepends=True)
    if any("MPGVID-ENTRY" in l for l in lines):
        print("already marked")
        return
    out = []
    entry_done = False
    branches = 0
    i = 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        if (not entry_done) and ENTRY in line and line.rstrip().endswith(")"):
            # next line should be the opening brace
            if i + 1 < len(lines) and lines[i + 1].strip() == "{":
                out.append(lines[i + 1])
                out.append('\t{ static int _mpgvid_e = 0; if (!_mpgvid_e) { _mpgvid_e = 1; '
                           'fprintf(stderr, "MPGVID-ENTRY\\n"); fflush(stderr); } }\n')
                entry_done = True
                i += 2
                continue
        if BRANCH in line:
            indent = line[:len(line) - len(line.lstrip("\t"))]
            label = "MPGVID-ALIAS-M2V" if branches == 0 else "MPGVID-ALIAS-M4V"
            out.append(indent + '\tfprintf(stderr, "%s\\n"); fflush(stderr);\n' % label)
            branches += 1
        i += 1
    if not entry_done or branches != 2:
        sys.exit("entry marker %s, branch markers %d (expected entry + 2)" % (entry_done, branches))
    p.write_text("".join(out))
    print("marked: entry + %d patched branches" % branches)


if __name__ == "__main__":
    main()
