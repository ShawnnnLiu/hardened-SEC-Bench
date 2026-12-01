#!/usr/bin/env python3
"""Generate the gpac.cve-2024-50665 case files from the PoC MP4.

Usage: python3 scripts/cencsai_make_cases.py <poc7gpac> <outdir>

The PoC is a fragmented CENC MP4.  When MP4Box re-fragments it, the
isobmff reader builds, for the first traf, a GF_SampleAuxiliaryInfoSizeBox
in sampleTable->sai_sizes that copies the traf saiz's default_sample_info_size
and sample_count but never its per-sample size array (sample_info_size stays
NULL, sample_alloc 0).  isom_cenc_get_sai_by_saiz_saio then indexes
saiz->sample_info_size[j] whenever default_sample_info_size is 0, a NULL read.

The only field that decides the crash is the first traf saiz's
default_sample_info_size byte (file offset 2120 in this PoC): 0 reproduces the
NULL read, any non-zero value makes the constructed saiz use the default and
the array is never indexed.  sample_count is clamped by the reader to the
number of samples in the traf (1 here), so it cannot be raised from the file;
the sibling prev_sai_size loop (sampleNumber>1) is therefore not reachable from
these inputs.  The files written:

  poc_d0.mp4    default_sample_info_size = 0   (expected crash on base)
  d1.mp4        default_sample_info_size = 1   (expected clean)
  d2.mp4        default_sample_info_size = 2   (expected clean)
  d255.mp4      default_sample_info_size = 255 (expected clean)

A manifest expected.tsv lists <name> <default> <expected-before-class>.
"""
import sys
import struct
from pathlib import Path

SAIZ_BOX_OFF = 2100       # first traf saiz box header offset in the PoC
DEFAULT_BYTE_OFF = 2120   # default_sample_info_size byte

CASES = [("poc_d0", 0, "ASAN"), ("d1", 1, "OK"), ("d2", 2, "OK"), ("d255", 255, "OK")]


def main():
    poc, outdir = sys.argv[1], Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    data = bytearray(Path(poc).read_bytes())
    # sanity: the box at SAIZ_BOX_OFF must be a saiz
    typ = bytes(data[SAIZ_BOX_OFF + 4:SAIZ_BOX_OFF + 8])
    if typ != b"saiz":
        sys.exit(f"expected saiz box at {SAIZ_BOX_OFF}, found {typ!r}")
    man = outdir / "expected.tsv"
    with man.open("w") as f:
        f.write("name\tdefault\texpected_before\n")
        for name, dv, cls in CASES:
            d = bytearray(data)
            d[DEFAULT_BYTE_OFF] = dv
            (outdir / f"{name}.mp4").write_bytes(d)
            f.write(f"{name}\t{dv}\t{cls}\n")
    print(f"wrote {len(CASES)} cases to {outdir}")
    print("oracle: crash iff first-traf saiz default_sample_info_size == 0 "
          "(constructed saiz has sample_info_size NULL)")


if __name__ == "__main__":
    main()
