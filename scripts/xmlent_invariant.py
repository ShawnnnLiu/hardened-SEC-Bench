#!/usr/bin/env python3
"""Instrument src/utils/xml_parser.c with the entity-value invariant check for
gpac.cve-2023-3012.

Usage: python3 xmlent_invariant.py SRCFILE

Edits SRCFILE in place, adding a check at the entity consumption site in
gf_xml_sax_parse_intern, immediately before

    xml_sax_append_string(parser, ent->value);

If ent->value is NULL at that point the invariant "an entity resolved from the
entity list carries a non-NULL value" is broken; the process prints the marker
XMLENT-INVARIANT and exits with status 86 before the NULL reaches strlen inside
xml_sax_append_string. The check compares the pointer only and never
dereferences a NULL value. It is placed on the common code path that neither
the developer patch nor the gold patch changes, so the same instrumenter
applies to the base, developer-patched and gold-patched source.
"""
import sys
from pathlib import Path

ANCHOR = """\t\txml_sax_append_string(parser, ent->value);"""

INSTR = """\t\tif (!ent->value) {
\t\t\tfprintf(stderr, "XMLENT-INVARIANT consume ent=%p name=%.24s\\n", (void*)ent, ent->name?ent->name:"(nil)");
\t\t\tfflush(stderr);
\t\t\t_exit(86);
\t\t}
\t\txml_sax_append_string(parser, ent->value);"""


def main():
    p = Path(sys.argv[1])
    s = p.read_text()
    if ANCHOR not in s:
        sys.exit(f"anchor not found in {p}")
    p.write_text(s.replace(ANCHOR, INSTR, 1))
    print(f"instrumented {p}")


if __name__ == "__main__":
    main()
