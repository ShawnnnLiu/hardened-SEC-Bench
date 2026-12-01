#!/usr/bin/env python3
"""Insert a WARR-INVARIANT assertion into src/modbus.c of libmodbus.

Usage: python3 warr_instrument.py PATH_TO_modbus.c

The check is inserted in the MODBUS_FC_WRITE_AND_READ_REGISTERS success
branch, right before the unique write-loop line
`for (i = mapping_address_write, j = 10;`, i.e. at the point the write loop
is about to run.  It prints WARR-INVARIANT
and calls abort() when, at that point, the write or read range is out of
range for tab_registers (mapping_address_write < 0, the write range past the
end, mapping_address < 0, or the read range past the end).  The anchor line
is identical on the base tree and on the developer-patched tree (the patch
changes only the address check above), so the same instrumentation applies
to both.  modbus.c already includes stdio.h and stdlib.h.

Exit status 0 on insertion, 2 if the anchor is not found or already present.
"""
import sys
from pathlib import Path

ANCHOR = "for (i = mapping_address_write, j = 10;"
CHECK = """            if (mapping_address_write < 0 ||
                (mapping_address_write + nb_write) > mb_mapping->nb_registers ||
                mapping_address < 0 ||
                (mapping_address + nb) > mb_mapping->nb_registers) {
                fprintf(stderr, "WARR-INVARIANT ma_write=%d nb_write=%d ma=%d nb=%d nb_registers=%d\\n",
                        mapping_address_write, nb_write, mapping_address, nb,
                        mb_mapping->nb_registers);
                fflush(stderr);
                abort();
            }
"""


def main():
    path = Path(sys.argv[1])
    text = path.read_text()
    if "WARR-INVARIANT" in text:
        print("already instrumented")
        sys.exit(2)
    if text.count(ANCHOR) != 1:
        print(f"anchor found {text.count(ANCHOR)} times, expected 1")
        sys.exit(2)
    lines = text.splitlines(keepends=True)
    out = []
    for line in lines:
        if ANCHOR in line:
            out.append(CHECK)
        out.append(line)
    path.write_text("".join(out))
    # The message avoids the literal marker token so it is not miscounted as a
    # case by the cases-table and prediction parsers.
    print("inserted invariant abort before the write loop")


if __name__ == "__main__":
    main()
