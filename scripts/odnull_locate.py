#!/usr/bin/env python3
"""Locate the first sample byte range of a track in an ISOBMF file.

Usage: python3 -I odnull_locate.py FILE TRACK_ID

Prints "offset size" of the first sample of the track whose tkhd track_id
matches TRACK_ID, read from stco/co64 (chunk offset) and stsz (sample size),
assuming the first sample is at the start of the first chunk. Used only to
place a byte mutation inside the OD sample of a generated OD-track file for
gpac.cve-2023-2840; it parses the few boxes it needs and ignores the rest.
"""
import struct
import sys


def boxes(buf, start, end):
    pos = start
    while pos + 8 <= end:
        size = struct.unpack(">I", buf[pos:pos + 4])[0]
        typ = buf[pos + 4:pos + 8]
        hdr = 8
        if size == 1:
            size = struct.unpack(">Q", buf[pos + 8:pos + 16])[0]
            hdr = 16
        elif size == 0:
            size = end - pos
        yield typ, pos, hdr, size
        if size < 8:
            break
        pos += size


def find(buf, start, end, path):
    want = path[0]
    for typ, pos, hdr, size in boxes(buf, start, end):
        if typ == want:
            if len(path) == 1:
                return pos, hdr, size
            # recurse into container payload
            inner = pos + hdr
            # moov/trak/mdia/minf/stbl are plain containers; tkhd/stco/stsz are leaves
            r = find(buf, inner, pos + size, path[1:])
            if r:
                return r
    return None


def main():
    path = sys.argv[1]
    track_id = int(sys.argv[2])
    buf = open(path, "rb").read()
    end = len(buf)
    # iterate traks under moov
    moov = find(buf, 0, end, [b"moov"])
    mpos, mhdr, msize = moov
    for typ, pos, hdr, size in boxes(buf, mpos + mhdr, mpos + msize):
        if typ != b"trak":
            continue
        tkhd = find(buf, pos + hdr, pos + size, [b"tkhd"])
        tp, th, ts = tkhd
        ver = buf[tp + th]
        tid = struct.unpack(">I", buf[tp + th + (20 if ver == 1 else 12):tp + th + (24 if ver == 1 else 16)])[0]
        if tid != track_id:
            continue
        stbl = find(buf, pos + hdr, pos + size, [b"mdia", b"minf", b"stbl"])
        sp, sh, ssz = stbl
        stsz = find(buf, sp + sh, sp + ssz, [b"stsz"])
        zp, zh, zs = stsz
        const = struct.unpack(">I", buf[zp + zh + 4:zp + zh + 8])[0]
        count = struct.unpack(">I", buf[zp + zh + 8:zp + zh + 12])[0]
        if const:
            first = const
        else:
            first = struct.unpack(">I", buf[zp + zh + 12:zp + zh + 16])[0]
        stco = find(buf, sp + sh, sp + ssz, [b"stco"])
        if stco:
            cp, ch, cs = stco
            off = struct.unpack(">I", buf[cp + ch + 8:cp + ch + 12])[0]
        else:
            cp, ch, cs = find(buf, sp + sh, sp + ssz, [b"co64"])
            off = struct.unpack(">Q", buf[cp + ch + 8:cp + ch + 16])[0]
        print(off, first, count)
        return
    sys.exit("track not found")


if __name__ == "__main__":
    main()
