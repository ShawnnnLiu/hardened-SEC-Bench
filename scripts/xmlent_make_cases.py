#!/usr/bin/env python3
"""Generate the XML entity test inputs for gpac.cve-2023-3012.

Usage: python3 xmlent_make_cases.py OUTDIR

Writes one file per case into OUTDIR and prints `<name> <oracle>` lines,
where <oracle> is `malformed` (the file is not well-formed XML and a correct
parser must reject it) or `valid` (a correct parser accepts it). The cases
probe the invariant that an XML entity left in the parser entity list must
carry a non-NULL value; the faulty state of the CVE is an entity whose value
quote is opened but never closed, so the value stays NULL.

The reader is MP4Box -bin FILE, which parses FILE as XML via gf_xml_dom_parse,
the same path as the dataset PoC. The SAX parser reads the file in 4096-byte
chunks (XML_INPUT_SIZE), so a value quote opened just before a chunk boundary
leaves a NULL-value entity in the list that the next chunk can reference.
"""
import sys
from pathlib import Path

CHUNK = 4096


def cases():
    out = {}
    # valid: entity defined with a terminated value and referenced
    out["v_entity"] = ('<!DOCTYPE x [\n<!ENTITY ee "hello">\n]>\n<a>&ee;</a>\n', "valid")
    # valid: empty but terminated value (xml_sax_parse_entity forces non-NULL)
    out["v_empty"] = ('<!DOCTYPE x [\n<!ENTITY ee "">\n]>\n<a>&ee;</a>\n', "valid")
    # valid: no entity at all
    out["v_noentity"] = ('<a>plain text no entity</a>\n', "valid")
    # valid: two terminated entities, both referenced (neighbouring count)
    out["v_two"] = ('<!DOCTYPE x [\n<!ENTITY ee "AB">\n<!ENTITY ff "CD">\n]>\n'
                    '<a>&ee;&ff;</a>\n', "valid")
    # malformed: value quote opened, never closed (double-quote separator branch)
    out["unterm_dq"] = ('<!DOCTYPE x [\n<!ENTITY ee "noclose\n<a>&ee;</a>\n', "malformed")
    # malformed: same with the apostrophe separator branch (sibling of the quote branch)
    out["unterm_sq"] = ("<!DOCTYPE x [\n<!ENTITY ee 'noclose\n<a>&ee;</a>\n", "malformed")
    # malformed: value quote opened at a 4096-byte chunk boundary, reference in next chunk
    pre = '<!DOCTYPE x [\n<!ENTITY ee "'
    out["unterm_xbuf"] = (pre + "a" * (CHUNK - len(pre)) + "&ee;\n", "malformed")
    # valid: a well-formed entity whose value legitimately spans the 4096-byte
    # chunk boundary (opening quote in chunk 1, closing quote in chunk 2); a
    # correct parser accepts it, so this case detects a fix that over-rejects
    # valid chunk-spanning entity values
    out["valid_xbuf"] = (pre + "a" * (CHUNK + 4) + '">\n]>\n<a>&ee;</a>\n', "valid")
    # valid: a value that continues just past one boundary (minimal crossing)
    out["span_cross_a"] = (pre + "b" * (CHUNK + 1) + '">\n]>\n<a>&ee;</a>\n', "valid")
    # valid: a value that continues well past one boundary, still under the
    # parser's line_size cap of 2*XML_INPUT_SIZE (so it is not rejected by that
    # unrelated limit; see the note)
    out["span_cross_b"] = (pre + "c" * (CHUNK + 1500) + '">\n]>\n<a>&ee;</a>\n', "valid")
    return out


def main():
    outdir = Path(sys.argv[1])
    outdir.mkdir(parents=True, exist_ok=True)
    for name, (data, oracle) in cases().items():
        (outdir / f"{name}.xml").write_text(data)
        print(f"{name} {oracle}")


if __name__ == "__main__":
    main()
