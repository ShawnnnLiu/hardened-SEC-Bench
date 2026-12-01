#!/usr/bin/env python3
"""Generate gpac.cve-2023-46928 probe inputs by box surgery on poc3gpac.

Usage: python3 svcpl_make_cases.py POC OUTDIR

POC is /testcase/poc3gpac (sha256 7bd649196cc2, 14718 bytes).  The PoC is an
ISOBMFF file whose single video track has one avc1 sample entry (box type at
byte 14270) that carries an AVC configuration box renamed from "avcC" to
"atcC" (byte 14356), so gf_isom_avc_config_get returns NULL for it.

The reported failure is in gf_media_change_pl (src/media_tools/isom_tools.c):
its switch handles only the four AVC subtypes (avc1, avc2, avc3, avc4) and
returns GF_OK for every other subtype, then dereferences the AVC
configuration without checking it for NULL.  The inputs probe the invariant
that gf_media_change_pl never dereferences a NULL avcc:

  valid_avc1   restore the configuration box 4CC atcC -> avcC
               (configuration present, subtype avc1)
  absent_avc1  the PoC unchanged (configuration absent, subtype avc1)
  absent_avc2  retype the sample entry 4CC avc1 -> avc2 (absent, AVC sibling)
  absent_avc3  retype the sample entry 4CC avc1 -> avc3 (absent, AVC sibling)
  absent_avc4  retype the sample entry 4CC avc1 -> avc4 (absent, AVC sibling)
  absent_hvc1  retype the sample entry 4CC avc1 -> hvc1 (absent, a subtype
               the switch routes to the default return GF_OK, a control)

Each input is written to OUTDIR/<name>.mp4, and OUTDIR/expected.tsv labels
each valid (a well-formed AVC track that must import and remux without a
crash) or corrupt (an AVC-subtype track with no configuration box, which the
patched build must reject without a crash).  The subtype 4CC is at byte
14270 and the configuration box 4CC at byte 14356; the script asserts the
expected bytes before editing, so it fails loudly if the PoC changes.
"""
import hashlib
import sys
from pathlib import Path

SUBTYPE_OFF = 14270
CONFIG_OFF = 14356

INPUTS = [
    ("valid_avc1", "valid", "config", b"avcC"),
    ("absent_avc1", "corrupt", "subtype", b"avc1"),
    ("absent_avc2", "corrupt", "subtype", b"avc2"),
    ("absent_avc3", "corrupt", "subtype", b"avc3"),
    ("absent_avc4", "corrupt", "subtype", b"avc4"),
    ("absent_hvc1", "corrupt", "subtype", b"hvc1"),
]


def main():
    poc = Path(sys.argv[1]).read_bytes()
    outdir = Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    assert poc[SUBTYPE_OFF:SUBTYPE_OFF + 4] == b"avc1", "subtype anchor moved"
    assert poc[CONFIG_OFF:CONFIG_OFF + 4] == b"atcC", "config anchor moved"
    lines = ["name\tkind"]
    for name, kind, field, val in INPUTS:
        d = bytearray(poc)
        off = CONFIG_OFF if field == "config" else SUBTYPE_OFF
        d[off:off + 4] = val
        (outdir / f"{name}.mp4").write_bytes(d)
        lines.append(f"{name}\t{kind}")
    text = "\n".join(lines) + "\n"
    (outdir / "expected.tsv").write_text(text)
    print(f"oracle sha256 {hashlib.sha256(text.encode()).hexdigest()}")
    print(f"wrote {len(INPUTS)} inputs to {outdir}")


if __name__ == "__main__":
    main()
