#!/usr/bin/env python3
"""Generate branch-1 trackRef probe files for gpac.cve-2021-32440.

The dataset PoC (poc_segv_media_odf_c_135) is an MP4 whose object-descriptor
track (track ID 7, hdlr odsm) carries a single 33-byte OD sample holding an
OD_UPDATE command with two ISOM object descriptors:

  OD 10: ES_ID_Ref with trackRef = 0x8001 (32769)   <- the crasher
  OD 20: ES_ID_Ref with trackRef = 2                 (valid, control)

The mpod track-reference box of track 7 lists trackIDs = [5, 1, 8], so
trackIDCount = 3 and the only in-range 1-based references are 1, 2 and 3.
Media_RewriteODFrame indexes mpod->trackIDs[trackRef - 1]; the base build
reads out of bounds when trackRef is 0 (index -1) or greater than
trackIDCount (index >= 3).

This script writes one copy of the PoC per probed OD-10 trackRef value,
changing only the two big-endian bytes at file offset 51497..51498 (OD 10's
ES_ID_Ref trackRef) and leaving OD 20 at the valid value 2. The files probe
the invariant 1 <= trackRef <= trackIDCount on the reported branch:
neighbouring values around 0 and around the count boundary 3.

Usage: python3 scripts/odfref_make_cases.py SRC_POC OUTDIR
"""
import struct
import sys
from pathlib import Path

# file offset of OD 10's ES_ID_Ref 16-bit trackRef in the dataset PoC
TR_OFF = 51497
TRACKID_COUNT = 3

# name -> OD-10 trackRef value (OD 20 kept at 2)
CASES = {
    "tr0": 0,              # index -1, below range
    "tr1": 1,              # valid (trackIDs[0] = 5)
    "tr2": 2,              # valid (trackIDs[1] = 1)
    "tr3": 3,              # valid, boundary == count (trackIDs[2] = 8)
    "tr4": 4,              # index 3, one past the end
    "tr5": 5,              # index 4, two past the end
    "trOrig": 32769,       # the dataset PoC value, far out of range
    "trMax": 65535,        # maximum 16-bit value
}


def main():
    src, outdir = sys.argv[1], Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    data = bytearray(Path(src).read_bytes())
    # sanity: the original two bytes are 0x80 0x01
    orig = struct.unpack(">H", bytes(data[TR_OFF:TR_OFF + 2]))[0]
    assert orig == 32769, f"unexpected trackRef at {TR_OFF}: {orig}"
    for name, tr in CASES.items():
        buf = bytearray(data)
        buf[TR_OFF:TR_OFF + 2] = struct.pack(">H", tr)
        p = outdir / f"{name}.mp4"
        p.write_bytes(buf)
        inrange = 1 <= tr <= TRACKID_COUNT
        print(f"{name}\ttrackRef={tr}\tin_range={int(inrange)}\t{p}")


if __name__ == "__main__":
    main()
