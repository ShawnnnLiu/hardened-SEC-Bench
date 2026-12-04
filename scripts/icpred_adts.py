#!/usr/bin/env python3
"""Parse an ADTS AAC stream and report per-frame structure for faad2.cve-2018-20195.

Usage:
  python3 -I scripts/icpred_adts.py FILE                 # list frames + leading element ids
  python3 -I scripts/icpred_adts.py FILE --cut N OUT     # write first N frames to OUT

Reads FILE as untrusted data. For each ADTS frame it prints the byte
offset, frame length, profile (object type), sampling-frequency index,
channel configuration, and the sequence of syntax-element ids
(id_syn_ele, 3 bits each) that begin the raw_data_block. The element-id
names follow libfaad: 0 SCE, 1 CPE, 2 CCE, 3 LFE, 4 DSE, 5 PCE, 6 FIL,
7 END. Only the leading run before the first non-decoding element is read,
which is enough to see the SCE/CPE inconsistency the CVE concerns.
"""
import sys

ELEM = {0: "SCE", 1: "CPE", 2: "CCE", 3: "LFE", 4: "DSE", 5: "PCE", 6: "FIL", 7: "END"}


class Bits:
    def __init__(self, data, start_byte):
        self.data = data
        self.pos = start_byte * 8

    def read(self, n):
        v = 0
        for _ in range(n):
            byte = self.data[self.pos >> 3]
            bit = (byte >> (7 - (self.pos & 7))) & 1
            v = (v << 1) | bit
            self.pos += 1
        return v


def frames(data):
    off = 0
    out = []
    n = len(data)
    while off + 7 <= n:
        if data[off] != 0xFF or (data[off + 1] & 0xF0) != 0xF0:
            break
        protection_absent = data[off + 1] & 1
        profile = (data[off + 2] >> 6) & 0x3
        sf_index = (data[off + 2] >> 2) & 0xF
        chan = ((data[off + 2] & 0x1) << 2) | ((data[off + 3] >> 6) & 0x3)
        frame_len = ((data[off + 3] & 0x3) << 11) | (data[off + 4] << 3) | ((data[off + 5] >> 5) & 0x7)
        if frame_len < 7 or off + frame_len > n:
            out.append((off, frame_len, profile, sf_index, chan, protection_absent, ["<truncated>"]))
            break
        hdr = 7 if protection_absent else 9
        b = Bits(data, off + hdr)
        ids = []
        try:
            for _ in range(8):
                eid = b.read(3)
                ids.append(ELEM.get(eid, str(eid)))
                if eid == 7:  # END
                    break
                # we do not decode the element body; stop after reading the id
                # of the first element, which is what matters for the CVE, but
                # keep reading ids only when they are back-to-back is unsafe, so
                # report just the first id per frame plus END detection.
                break
        except IndexError:
            ids.append("<eof>")
        out.append((off, frame_len, profile, sf_index, chan, protection_absent, ids))
        off += frame_len
    return out


def main():
    data = open(sys.argv[1], "rb").read()
    fr = frames(data)
    if len(sys.argv) >= 4 and sys.argv[2] == "--cut":
        n = int(sys.argv[3])
        out = sys.argv[4]
        end = fr[n][0] if n < len(fr) else len(data)
        open(out, "wb").write(data[:end])
        print(f"wrote {end} bytes ({n} frames) to {out}")
        return
    print(f"file {sys.argv[1]}: {len(data)} bytes, {len(fr)} ADTS frames")
    print("idx  offset  len  profile(objtype)  sf_idx  chan_cfg  first_elem_id")
    objtype = {0: "Main", 1: "LC", 2: "SSR", 3: "LTP"}
    for i, (off, flen, prof, sf, chan, pa, ids) in enumerate(fr):
        print(f"{i:3d}  {off:6d}  {flen:4d}  {prof}({objtype.get(prof, '?')})          "
              f"{sf:4d}    {chan:4d}      {','.join(ids)}")


if __name__ == "__main__":
    main()
