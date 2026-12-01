#!/usr/bin/env python3
"""Generate TIFF/EXIF cases that probe the readTiffEntry read-bounds invariant.

Usage: python3 tiffentry_make_cases.py POC OUTDIR

POC is the dataset PoC (/testcase/02-Invalid-mem-def), a JPEG whose Nikon3
makernote entry with tag 0x86 (at file offset 906, 12-byte IFD entry:
tag[0:2] type[2:4] count[4:8] value/offset[8:12], little-endian) is the
crashing entry: type RATIONAL (5), count 1, offset 0xFFFFFF30, with the
makernote baseOffset 722 over a buffer of size_ 21012 (span pLast_-pData_
21011).

Each case rewrites that one entry's type, count and offset; every other
byte of the PoC is left unchanged, so the only variable is the entry whose
pData the patch bounds. OUTDIR gets one file per case plus cases.tsv.

The read-bounds invariant at the value read of readTiffEntry: for an
out-of-line entry (size = typeSize*count > 4) the data pointer
pData = pData_ + baseOffset() + offset must satisfy
pData_ <= pData and pData + size <= pLast_ + 1. The base computes pData
then only clamps size with `size > (uint32_t)(pLast_ - pData)`, which wraps
to a large value when pData is past pLast_, so a pData far past the buffer
is read. baseOffset()+offset is formed in uint32, so an offset near 2^32
wraps below size_ and escapes the earlier `baseOffset()+offset >= size_`
check: that is the crash window (offset in [2^32-721, 2^32-1] here).
"""
import struct
import sys
from pathlib import Path

ENTRY = 906  # file offset of the tag-0x86 Nikon3 entry

# name: (type, count, offset)
# type: TIFF type code (3=SHORT, 4=LONG, 5=RATIONAL, 1=BYTE); typeSize 2,4,8,1
# baseOffset = 722, size_ = 21012, span = 21011
CASES = {
    # in-bounds and normally-clamped (size>4 path, no out-of-bounds read)
    "inbounds_mid":     (5, 1, 278),          # pData_off 1000, 8 bytes fit
    "inbounds_lastfit": (5, 1, 20282),        # pData_off 21004, pData+8 == pLast_+1
    "clamp_justover":   (5, 1, 20283),        # pData_off 21005, size clamped to 0
    "clamp_far":        (5, 1, 30000),        # baseOffset+offset >= size_, size 0
    "below_window":     (5, 1, 4294966573),   # wraps to 0xFFFFFFFF >= size_, clamped
    "wrap_zero":        (5, 1, 4294966574),   # wraps to 0, caught by <= 0 check
    # crash window: baseOffset+offset wraps below size_, pData far past pLast_
    "wrap_crash_low":   (5, 1, 4294966575),   # wrap value 1
    "wrap_crash_poc":   (5, 1, 4294967088),   # the PoC value 0xFFFFFF30, wrap value 514
    "wrap_crash_max":   (5, 1, 4294967295),   # 0xFFFFFFFF, wrap value 721
    "wrap_crash_byte":  (1, 8, 4294967088),   # type-independent: BYTE size 8
    "wrap_crash_big":   (1, 5000, 4294967088),# larger size, still read out of bounds
    # sibling branch: size <= 4 reads the inline value, offset is unused
    "inline_short":     (3, 1, 4294967088),   # typeSize 2, size 2 <= 4
    "inline_long4":     (4, 1, 4294967088),   # typeSize 4, size 4, not > 4
    # overflow and count-guard probes (the two gold-only hunks' conditions)
    "overflow_probe":   (5, 268435455, 4294967088),  # count 0x0FFFFFFF, size 0x7FFFFFF8, no uint32 overflow; size clamped
    "count_guard":      (5, 268435456, 4294967088),  # count 0x10000000, entry skipped by the existing guard
}


def main():
    poc, outdir = Path(sys.argv[1]), Path(sys.argv[2])
    data = bytearray(poc.read_bytes())
    # sanity check the anchor entry is where expected
    tag, typ, cnt, off = struct.unpack_from("<HHII", data, ENTRY)
    if not (tag == 0x86 and off == 0xFFFFFF30):
        sys.exit(f"anchor entry mismatch at {ENTRY}: tag={tag:#x} off={off:#x}")
    outdir.mkdir(parents=True, exist_ok=True)
    rows = []
    for name, (t, c, o) in CASES.items():
        b = bytearray(data)
        struct.pack_into("<HHII", b, ENTRY, 0x86, t, c, o)
        (outdir / name).write_bytes(b)
        rows.append(f"{name}\ttype={t}\tcount={c}\toffset={o}")
    (outdir / "cases.tsv").write_text("\n".join(rows) + "\n")
    print(f"wrote {len(CASES)} cases to {outdir}")


if __name__ == "__main__":
    main()
