#!/usr/bin/env python3
"""Generate probe DWG files for libredwg.cve-2022-45332 from the PoC.

Usage: python3 r11sechdr_make_cases.py POC OUTDIR

The reported failure is a NULL dereference in decode_preR13_section
(src/decode_r11.c): a pre-R13 table section is decoded because the file's
numheader_vars selects it, while its *_CONTROL object was never created
because dwg_add_Document creates UCS/VPORT/APPID controls only for
version >= R_10 and DIMSTYLE/VX only for >= R_11.  The deref
ctrl->tio.object->tio.X_CONTROL then reads through a NULL ctrl.

Two file-controlled values steer which table first hits a NULL control:
  - the 6-byte version magic at offset 0 (AC1002 = R_2_5 in the PoC),
    which gates control creation in dwg_add_Document;
  - numheader_vars, a little-endian RS at file offset 0x11, which gates
    which table sections decode_preR13 decodes (>158 adds UCS/VPORT/APPID,
    >160 adds DIMSTYLE/VX).

The cases are single-field edits of the PoC that move the first missing
control across sibling branches (UCS inline vs the PREP_TABLE macro used by
VPORT/APPID/DIMSTYLE) and across the version and count thresholds.  No C
driver is written; every case is a DWG file fed to the decoder.
"""
import sys
from pathlib import Path

NHV_OFF = 0x11  # numheader_vars, little-endian RS


def set_rs(b, off, val):
    b[off] = val & 0xFF
    b[off + 1] = (val >> 8) & 0xFF


def main():
    poc = Path(sys.argv[1]).read_bytes()
    outdir = Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    cases = {}

    # the PoC unchanged (AC1002 = R_2_5, numheader_vars 21642): UCS crash
    cases["poc"] = bytearray(poc)

    # version magic edits (offset 0..5); numheader_vars stays 21642 (>160)
    for name, magic in [
        ("ver_ac1004", b"AC1004"),  # R_9   (< R_10): UCS control missing
        ("ver_ac1006", b"AC1006"),  # R_10  : UCS/VPORT/APPID present, DIMSTYLE missing
        ("ver_ac1009", b"AC1009"),  # R_11  : all preR13 controls present
        ("ver_ac1012", b"AC1012"),  # R_13  : not preR13, decode_preR13 not called
    ]:
        b = bytearray(poc)
        b[0:6] = magic
        cases[name] = b

    # numheader_vars edits (AC1002 unchanged)
    for name, v in [
        ("nhv_0", 0),      # num_sections stays 5: no extra tables
        ("nhv_158", 158),  # not > 158: no extra tables
        ("nhv_159", 159),  # > 158, <= 160: UCS/VPORT/APPID decoded, DIMSTYLE not
        ("nhv_161", 161),  # > 160: all extra tables decoded
    ]:
        b = bytearray(poc)
        set_rs(b, NHV_OFF, v)
        cases[name] = b

    for name, b in sorted(cases.items()):
        (outdir / f"{name}.dwg").write_bytes(bytes(b))
    print(f"wrote {len(cases)} cases to {outdir}")


if __name__ == "__main__":
    main()
