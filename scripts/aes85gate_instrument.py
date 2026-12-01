#!/usr/bin/env python3
"""Instrument libqpdf/Pl_ASCII85Decoder.cc with a gate-invariant check.

Usage: python3 -I aes85gate_instrument.py PATH_TO_Pl_ASCII85Decoder.cc

The invariant: on each accumulation into the 5-byte inbuf, this->pos must be
in [0,5). The check prints GATE-INVARIANT and calls _exit(86) the moment the
write at `this->inbuf[this->pos++] = buf[i];` is reached with pos >= 5, i.e.
the buffered-byte gate was not reset before a re-entrant flush/finish. The
edit is in write(), which the developer patch does not touch, so the same
instrumentation applies to the base tree and to the patched tree.
"""
import sys
from pathlib import Path

p = Path(sys.argv[1])
s = p.read_text()

inc = "#include <string.h>\n"
add_inc = inc + "#include <cstdio>\n#include <unistd.h>\n"
assert s.count(inc) == 1, "include anchor not unique"
s = s.replace(inc, add_inc, 1)

target = "\t\t    this->inbuf[this->pos++] = buf[i];\n"
check = ("\t\t    if (this->pos >= 5) {\n"
         "\t\t\tfprintf(stderr, \"GATE-INVARIANT pos=%zu\\n\", this->pos);\n"
         "\t\t\tfflush(stderr);\n"
         "\t\t\t_exit(86);\n"
         "\t\t    }\n")
assert s.count(target) == 1, "write anchor not unique"
s = s.replace(target, check + target, 1)

p.write_text(s)
print("instrumented", p)
