#!/usr/bin/env python3
"""Derive the minimal fix for libiec61850.cve-2023-27772 from the base example.

Usage: python3 ctlnull_make_min.py CLIENT_EXAMPLE_CONTROL_C

The developer patch (= gold) rewrites the whole example main() (106 insertions,
77 deletions): it hoists the MmsValue* declarations, wraps each of the five
control blocks in `if (control) { ... } else { printf("... not found ...") }`,
and reindents every wrapped line.  The reindentation is cosmetic (C ignores it).
This transform keeps only the load-bearing part of that change: it hoists the
two declarations so a block scope is legal, and wraps each block that uses a
ControlObjectClient_create result in `if (control)` without reindenting the
body.  The result is the minimal patch that resolves the PoC and keeps the
valid control round-trip; `git diff` on the transformed file is saved as
patches/libiec61850.cve-2023-27772.min.diff.
"""
import re
import sys
from pathlib import Path

# create statement (end line) -> object reference printed in the else branch
BLOCKS = [
    ('= ControlObjectClient_create("simpleIOGenericIO/GGIO1.SPCSO1", con);', "simpleIOGenericIO/GGIO1.SPCSO1"),
    ('control = ControlObjectClient_create("simpleIOGenericIO/GGIO1.SPCSO2", con);', "simpleIOGenericIO/GGIO1.SPCSO2"),
    ('control = ControlObjectClient_create("simpleIOGenericIO/GGIO1.SPCSO3", con);', "simpleIOGenericIO/GGIO1.SPCSO3"),
    ('control = ControlObjectClient_create("simpleIOGenericIO/GGIO1.SPCSO4", con);', "simpleIOGenericIO/GGIO1.SPCSO4"),
    ('control = ControlObjectClient_create("simpleIOGenericIO/GGIO1.SPCSO9", con);', "simpleIOGenericIO/GGIO1.SPCSO9"),
]
CLOSE_BEFORE = [
    'control = ControlObjectClient_create("simpleIOGenericIO/GGIO1.SPCSO2", con);',
    'control = ControlObjectClient_create("simpleIOGenericIO/GGIO1.SPCSO3", con);',
    'control = ControlObjectClient_create("simpleIOGenericIO/GGIO1.SPCSO4", con);',
    'control = ControlObjectClient_create("simpleIOGenericIO/GGIO1.SPCSO9", con);',
    "IedConnection_close(con);",
]


def main():
    path = Path(sys.argv[1])
    lines = path.read_text().splitlines()
    out = []
    bi = 0  # index of the next block to open
    open_ref = None  # reference of the block currently open (awaiting its close)
    hoisted = False
    for line in lines:
        s = line.strip()
        # close the currently open block just before the next block's marker
        if open_ref is not None and bi - 1 < len(CLOSE_BEFORE) and s == CLOSE_BEFORE[bi - 1]:
            out.append('        } else { printf("Control object %s not found in server\\n"); }' % open_ref)
            out.append("")
            open_ref = None
        # hoist the declarations right after the outer connection check only
        if not hoisted and s == "if (error == IED_ERROR_OK) {":
            out.append(line)
            out.append("        MmsValue* ctlVal = NULL;")
            out.append("        MmsValue* stVal = NULL;")
            hoisted = True
            continue
        # drop the now-redundant inner declarations' type in block 1
        if s == "MmsValue* ctlVal = MmsValue_newBoolean(true);":
            out.append(line.replace("MmsValue* ctlVal", "ctlVal"))
            continue
        if s.startswith("MmsValue* stVal = IedConnection_readObject"):
            out.append(line.replace("MmsValue* stVal", "stVal"))
            continue
        out.append(line)
        # open a block right after its create statement
        if bi < len(BLOCKS) and s == BLOCKS[bi][0]:
            out.append("        if (control) {")
            open_ref = BLOCKS[bi][1]
            bi += 1
    path.write_text("\n".join(out) + "\n")
    print(f"transformed {path}")


if __name__ == "__main__":
    main()
