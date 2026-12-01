#!/usr/bin/env python3
"""Read or set a big-endian bit field inside an MP4's BIFS access unit.

Usage:
  qbits_bitedit.py read  MP4 AU BITOFF WIDTH
  qbits_bitedit.py write MP4 AU BITOFF WIDTH VALUE OUT

MP4     input .mp4 file
AU      the raw BIFS access unit bytes (as dumped by the instrumented
        gf_bifs_decode_command_list), used to locate the AU inside MP4
BITOFF  bit offset of the field within the AU, MSB-first (gf_bs order)
WIDTH   field width in bits
VALUE   new unsigned value (write mode)
OUT     output .mp4 path (write mode)

The AU is found verbatim inside the MP4 mdat; the field is edited in
place so the file length is unchanged. The tool only rewrites the one
field; the trailing quantized bits keep their bytes, which is enough to
drive the decoder to the shift under test.
"""
import sys


def bits_of(data):
    for byte in data:
        for k in range(7, -1, -1):
            yield (byte >> k) & 1


def read_field(au, bitoff, width):
    bits = list(bits_of(au))
    v = 0
    for i in range(bitoff, bitoff + width):
        v = (v << 1) | bits[i]
    return v


def write_field(au, bitoff, width, value):
    au = bytearray(au)
    for i in range(width):
        bitpos = bitoff + i
        bitval = (value >> (width - 1 - i)) & 1
        byte_i = bitpos // 8
        bit_k = 7 - (bitpos % 8)
        if bitval:
            au[byte_i] |= (1 << bit_k)
        else:
            au[byte_i] &= ~(1 << bit_k)
    return bytes(au)


def main():
    mode = sys.argv[1]
    mp4 = open(sys.argv[2], "rb").read()
    au = open(sys.argv[3], "rb").read()
    bitoff = int(sys.argv[4])
    width = int(sys.argv[5])
    off = mp4.find(au)
    if off < 0:
        raise SystemExit("AU not found verbatim in MP4")
    if mp4.find(au, off + 1) >= 0:
        raise SystemExit("AU found more than once in MP4")
    if mode == "read":
        print("au_file_offset=%d field_value=%d" % (off, read_field(au, bitoff, width)))
    elif mode == "write":
        value = int(sys.argv[6])
        out = sys.argv[7]
        new_au = write_field(au, bitoff, width, value)
        new_mp4 = mp4[:off] + new_au + mp4[off + len(au):]
        open(out, "wb").write(new_mp4)
        print("wrote %s set field=%d (check read=%d)"
              % (out, value, read_field(new_au, bitoff, width)))
    else:
        raise SystemExit("mode must be read or write")


if __name__ == "__main__":
    main()
