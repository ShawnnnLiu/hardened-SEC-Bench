#!/usr/bin/env python3
"""Generate the gpac.cve-2023-46929 probe inputs from the dataset PoC.

Usage: python3 avcvui_make_cases.py POC OUTDIR

POC is /testcase/poc2gpac, a 14718-byte ISOBMFF whose single video track has
an avc1 sample entry (box type at offset 14270) whose AVC configuration box
has been renamed from "avcC" to "XvcC" (offset 14356), so the track declares
an AVC subtype but carries no AVC configuration.  gf_isom_avc_config_get()
returns NULL for it and gf_avc_change_vui() dereferences the NULL config.

The generator writes, by box surgery on the PoC bytes, one file per probe of
the invariant "a change-VUI routine is never called with a NULL codec
configuration":

  valid_avc.mp4      config box restored to avcC (config present, subtype avc1)
  absent_avc1.mp4    the PoC unchanged (config absent, subtype avc1)
  absent_avc2.mp4    subtype retyped to avc2 (config absent)
  absent_avc3.mp4    subtype retyped to avc3 (config absent)
  absent_avc4.mp4    subtype retyped to avc4 (config absent)
  absent_hevc.mp4    subtype retyped to hvc1 (config absent; HEVC sibling)
  absent_vvc.mp4     subtype retyped to vvc1 (config absent; VVC sibling)
  absent_svc.mp4     subtype retyped to svc1 (config absent; not a color subtype)

It also writes expected.tsv, the oracle: one row "<name>\t<kind>" where kind
is "valid" (a well-formed AVC track that must import and remux without error)
or "corrupt" (a sample entry with a declared codec subtype but no codec
configuration, which must be rejected or copied without a crash, never
dereferenced).  The oracle rests on the ISOBMFF rule that a sample entry of a
known codec subtype carries the matching decoder configuration box; a
configuration-absent entry is non-compliant and must not crash the tool.
"""
import hashlib
import sys
from pathlib import Path

SUBTYPE_OFF = 14270  # avc1 sample-entry box type
CONFIG_OFF = 14356   # XvcC (renamed avcC) config box type

# name -> (subtype 4cc or None to keep, restore_config)
FILES = {
    "valid_avc":   (None,  True),
    "absent_avc1": (None,  False),
    "absent_avc2": (b"avc2", False),
    "absent_avc3": (b"avc3", False),
    "absent_avc4": (b"avc4", False),
    "absent_hevc": (b"hvc1", False),
    "absent_vvc":  (b"vvc1", False),
    "absent_svc":  (b"svc1", False),
}


def main():
    poc, outdir = Path(sys.argv[1]), Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    base = bytearray(poc.read_bytes())
    assert base[SUBTYPE_OFF:SUBTYPE_OFF + 4] == b"avc1", base[SUBTYPE_OFF:SUBTYPE_OFF + 4]
    assert base[CONFIG_OFF:CONFIG_OFF + 4] == b"XvcC", base[CONFIG_OFF:CONFIG_OFF + 4]
    rows = []
    for name, (subtype, restore) in FILES.items():
        b = bytearray(base)
        if subtype is not None:
            b[SUBTYPE_OFF:SUBTYPE_OFF + 4] = subtype
        if restore:
            b[CONFIG_OFF:CONFIG_OFF + 4] = b"avcC"
        path = outdir / f"{name}.mp4"
        path.write_bytes(b)
        kind = "valid" if restore else "corrupt"
        rows.append(f"{name}\t{kind}")
    exp = outdir / "expected.tsv"
    exp.write_text("name\tkind\n" + "\n".join(rows) + "\n")
    # oracle digest on stdout (kept in the case log), the listing on stderr
    print("oracle:", hashlib.sha256(exp.read_bytes()).hexdigest())
    for r in rows:
        print(r, file=sys.stderr)


if __name__ == "__main__":
    main()
