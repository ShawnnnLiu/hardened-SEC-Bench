#!/usr/bin/env python3
"""Generate ADTS truncated-frame probe files for gpac.cve-2023-0866.

Each case is the PoC with two edits: the declared frame_size of the
trailing ADTS frame at file offset 1771 is set to F, and the file is
truncated to L bytes.  Bytes [0, 1780) (every byte up to and including the
trailing frame header) are left as in the PoC, so the demuxer walk reaches
offset 1771 exactly as it does for the PoC and that frame is the one that
reaches, at end of stream, the packet copy memcpy(output, sync + offset,
size) in adts_dmx_process (calibrated geometry at the PoC: sync_pos=6,
offset=9, leftover buffer remain=1065).

The crash path needs a trailing frame whose declared frame_size is much
larger than the bytes that remain: such a frame makes the next-frame sync
check at line 770 fall through (frame_size + sync_pos + 1 >= remain), the
demuxer waits for more data on the input packet and then, on the end-of-
stream flush (pck == NULL), copies size = frame_size - hdr_size bytes from
the short buffer, reading past both the valid data (remain) and the heap
allocation (AddressSanitizer heap-buffer-overflow READ).  A trailing frame
whose frame_size fits the remaining bytes copies in bounds.

Oracle (derived from the mechanism, confirmed on the base and assertion
builds before the matrix was run on the patched builds): a case with a
large trailing frame_size (F in {6143, 8191}) over-reads on the base build
and the assertion build marks it; a case whose trailing frame_size fits the
truncated length (F == L - 1771) copies in bounds and is OK on every build.
The developer, minimized and gold patches add the bound
sync_pos + offset + size > remain and break, so every case is OK on them.

Usage: python3 scripts/adts_trunc_cases.py <poc> <outdir>
Writes <outdir>/<name>.adts for each case and <outdir>/expected.tsv.
"""
import sys
from pathlib import Path

P = 1771          # file offset of the trailing frame sync
HDR = 9           # calibrated hdr_size for that frame (protection_absent=0)

# name, L (truncate-to length), F (frame_size to encode at offset 1771), base class
CASES = [
    ("poc",         2830, 6143, "ASAN"),   # original PoC geometry
    ("over_max",    2830, 8191, "ASAN"),   # 13-bit maximum frame_size
    ("trunc_2200",  2200, 6143, "ASAN"),   # shorter file, large frame
    ("trunc_1900",  1900, 6143, "ASAN"),   # shorter still
    ("trunc_1850",  1850, 6143, "ASAN"),   # trailing header near the end
    ("fit_exact",   2830, 1059, "OK"),     # F == L-1771, frame ends exactly at L
    ("trunc_fit",   2000,  229, "OK"),     # F == L-1771 at L=2000
]


def set_frame_size(buf, p, f):
    buf[p + 3] = (buf[p + 3] & ~0x03) | ((f >> 11) & 0x03)
    buf[p + 4] = (f >> 3) & 0xFF
    buf[p + 5] = (buf[p + 5] & ~0xE0) | ((f & 0x07) << 5)


def get_frame_size(buf, p):
    return ((buf[p + 3] & 0x3) << 11) | (buf[p + 4] << 3) | ((buf[p + 5] >> 5) & 0x7)


def main():
    poc = Path(sys.argv[1]).read_bytes()
    outdir = Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    rows = ["name\tL\tF\tbase\tpatch"]
    for name, L, F, base in CASES:
        buf = bytearray(poc)
        set_frame_size(buf, P, F)
        assert get_frame_size(buf, P) == F, (name, F, get_frame_size(buf, P))
        (outdir / f"{name}.adts").write_bytes(bytes(buf[:L]))
        rows.append(f"{name}\t{L}\t{F}\t{base}\tOK")
    (outdir / "expected.tsv").write_text("\n".join(rows) + "\n")
    poc_case = (outdir / "poc.adts").read_bytes()
    print("\n".join(rows))
    print(f"# poc.adts identical to input PoC: {poc_case == poc}")


if __name__ == "__main__":
    main()
