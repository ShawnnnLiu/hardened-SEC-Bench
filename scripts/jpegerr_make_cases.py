#!/usr/bin/env python3
"""Generate JPEG inputs that probe the error-manager profile invariant of
coders/jpeg.c for imagemagick.cve-2019-17541 (topic prefix jpegerr_).

Usage: python3 jpegerr_make_cases.py OUTDIR

The reported failure is a heap-use-after-free: ReadICCProfile stores the
partially read profile in error_manager->profile, and on a truncated read
it frees the profile and returns FALSE without first clearing
error_manager->profile, so the JPEG error handler (reached because the
marker processor returned FALSE) destroys the dangling pointer a second
time.  The invariant: error_manager->profile must be NULL (or point to a
live StringInfo) whenever the JPEG error handler can run; it must never
dangle after the profile is freed.

The sibling marker processors ReadComment, ReadIPTCProfile and ReadProfile
already clear error_manager->profile before their truncated-read free, so a
truncated COM/APP13/APPn marker must not crash on the base.  A truncated
APP2 ICC_PROFILE marker is the only one that crashes on the base.

Each case is a .jpg built from a byte template (no external image), written
to OUTDIR.  A manifest line per case records the family and the marker it
carries.  Expected result classes are in jpegerr_predictions.py.
"""
import sys
from pathlib import Path

SOI = b"\xff\xd8"
EOI = b"\xff\xd9"
# minimal JFIF APP0 so the stream starts like an ordinary JFIF file
APP0 = b"\xff\xe0" + (16).to_bytes(2, "big") + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"


def marker(code, declared_len, payload, written=None):
    """A marker: 0xFF code, a 2-byte declared length, then payload.
    If written is given and < len(payload) the payload is truncated on disk,
    so the reader reaches EOF before declared_len bytes (a truncated read)."""
    body = payload if written is None else payload[:written]
    return b"\xff" + bytes([code]) + declared_len.to_bytes(2, "big") + body


def build(markers, trailing_eoi=False, pad_to=140):
    out = SOI + APP0
    for m in markers:
        out += m
    if trailing_eoi:
        out += EOI
    # ReadJPEGImage rejects a blob smaller than 107 bytes before decoding,
    # so pad early-return cases past that with trailing fill bytes (0x00 is
    # skipped by libjpeg's marker scan).  Truncated-read cases are already
    # larger than 107 bytes and are not padded here.
    if pad_to and len(out) < pad_to:
        out += b"\x00" * (pad_to - len(out))
    return out


def cases():
    c = {}

    # --- icc family: the reported path, ReadICCProfile (APP2 ICC_PROFILE) ---
    icc_hdr = b"ICC_PROFILE\x00" + b"\x01\x01"  # 12-byte magic + id + markers
    # icc_trunc: declares a huge profile, file ends after 120 real bytes -> EOF
    c["icc_trunc"] = build([marker(0xE2, 0xFFFF, icc_hdr + b"\x11" * 200, written=len(icc_hdr) + 120)])
    # icc_trunc_small: a smaller declared profile, still truncated
    c["icc_trunc_small"] = build([marker(0xE2, 0x0200, icc_hdr + b"\x22" * 200, written=len(icc_hdr) + 120)])
    # icc_complete: declared length matches the bytes actually written (full read, TRUE)
    full = icc_hdr + b"\x33" * 120
    c["icc_complete"] = build([marker(0xE2, len(full) + 2, full)], trailing_eoi=True)
    # icc_notag: APP2 whose first 12 bytes are not ICC_PROFILE -> early return TRUE
    c["icc_notag"] = build([marker(0xE2, 0x0100, b"NOT_A_PROFILE\x00" + b"\x44" * 200, written=120)], trailing_eoi=True)
    # icc_tiny: APP2 with declared length <= 14 -> early return TRUE
    c["icc_tiny"] = build([marker(0xE2, 0x0010, icc_hdr, written=14)], trailing_eoi=True)

    # --- com family: sibling function ReadComment (COM), correct pattern ---
    c["com_trunc"] = build([marker(0xFE, 0xFFFF, b"X" * 200, written=120)])

    # --- iptc family: sibling function ReadIPTCProfile (APP13), correct pattern ---
    # header must start with "Photoshop " (10 bytes) then 4 version bytes
    iptc_hdr = b"Photoshop 3.0\x008BIM"
    c["iptc_trunc"] = build([marker(0xED, 0xFFFF, iptc_hdr + b"\x55" * 200, written=len(iptc_hdr) + 120)])

    # --- app family: sibling function ReadProfile generic (APP3), correct pattern ---
    c["app_trunc"] = build([marker(0xE3, 0xFFFF, b"\x66" * 200, written=120)])

    return c


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    outdir = Path(sys.argv[1])
    outdir.mkdir(parents=True, exist_ok=True)
    manifest = outdir / "MANIFEST"
    lines = []
    for name, data in sorted(cases().items()):
        p = outdir / f"{name}.jpg"
        p.write_bytes(data)
        fam = name.split("_")[0]
        lines.append(f"{name}\t{fam}\t{len(data)} bytes")
    manifest.write_text("\n".join(lines) + "\n")
    print(f"wrote {len(lines)} cases to {outdir}")
    print(manifest.read_text())


if __name__ == "__main__":
    main()
