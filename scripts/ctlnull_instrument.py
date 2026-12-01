#!/usr/bin/env python3
"""Instrument ControlObjectClient entry points with a NULL-self invariant check.

Usage: python3 ctlnull_instrument.py CLIENT_CONTROL_C

For libiec61850.cve-2023-27772.  The reported failure is a NULL dereference
of the ControlObjectClient `self` argument inside ControlObjectClient_setOrigin
(src/iec61850/client/client_control.c), reached when the example control
client passes the NULL result of ControlObjectClient_create (object absent on
the server) to the library without a check.  This inserts, at the top of each
library function that dereferences `self` without an existing NULL guard, a
check that prints `CTLNULL-INVARIANT <fn>` and returns safely instead of
crashing, so one run reaches every sibling control block rather than aborting
at the first.  ControlObjectClient_destroy already guards NULL and is left
alone.  The developer patch changes only the example file, so the same
instrumentation applies unchanged to the base and the developer tree.
"""
import re
import sys
from pathlib import Path

# function name -> safe return expression ("" for void)
TARGETS = {
    "ControlObjectClient_setOrigin": "",
    "ControlObjectClient_setCommandTerminationHandler": "",
    "ControlObjectClient_operate": "false",
    "ControlObjectClient_select": "false",
    "ControlObjectClient_selectWithValue": "false",
}


def main():
    path = Path(sys.argv[1])
    lines = path.read_text().splitlines()
    out = []
    i = 0
    while i < len(lines):
        out.append(lines[i])
        m = re.match(r"^(ControlObjectClient_[A-Za-z]+)\(ControlObjectClient self", lines[i])
        if m and m.group(1) in TARGETS:
            # find the opening brace line (next line that is exactly "{")
            j = i + 1
            while j < len(lines) and lines[j].strip() != "{":
                out.append(lines[j])
                j += 1
            if j < len(lines):
                out.append(lines[j])  # the "{"
                ret = TARGETS[m.group(1)]
                stmt = f'    if (self == NULL) {{ fprintf(stderr, "CTLNULL-INVARIANT {m.group(1)}\\n"); return{(" " + ret) if ret else ""}; }}'
                out.append(stmt)
                i = j + 1
                continue
        i += 1
    path.write_text("\n".join(out) + "\n")
    print(f"instrumented {path}")


if __name__ == "__main__":
    main()
