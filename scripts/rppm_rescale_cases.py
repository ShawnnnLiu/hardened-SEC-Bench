#!/usr/bin/env python3
"""Generate PPM/PGM probe files for libjpeg-turbo.cve-2020-13790.

Usage: python3 rppm_rescale_cases.py OUTDIR

Each file probes the rescale-array invariant of rdppm.c start_input_ppm:
the rescale array must hold an entry for every index a row reader can use.
The raw 8-bit readers (get_rgb_row for P6, get_scaled_gray_row for P5)
index rescale[UCH(byte)] with byte in [0,255] whenever maxval != 255, so
rescale must have at least 256 entries; the base allocates maxval+1.
The ASCII readers (P2/P3) clamp the index through read_pbm_integer and the
word readers (maxval>255) clamp through a `temp > maxval` check, so those
paths are already safe and are probed as controls.

Every file carries exactly image_width*image_height*components sample
bytes, so a well-formed file does not hit JERR_INPUT_EOF.  A case name
encodes the format and whether a sample exceeds maxval (over) or not (ok).
The manifest OUTDIR/MANIFEST lists each case with maxval, the peak sample
and the reader it reaches.
"""
import sys
from pathlib import Path


def header(fmt, w, h, maxval):
    return f"P{fmt}\n{w} {h}\n{maxval}\n".encode()


def write(outdir, name, data, meta):
    (outdir / f"{name}.ppm").write_bytes(data)
    return f"{name}\t{meta}\n"


def main():
    outdir = Path(sys.argv[1])
    outdir.mkdir(parents=True, exist_ok=True)
    man = []

    # Raw 8-bit color (P6) -> get_rgb_row.  components = 3.
    # small: w*h tiny, the over-read stays inside the rescale pool block
    # (no redzone), so a plain build completes with garbage; the assertion
    # build still flags the invariant.
    for name, w, h, maxval, peak in [
        ("p6_ok_small", 4, 2, 1, 1),        # all samples <= maxval
        ("p6_ok_mid", 4, 2, 128, 128),      # all samples == maxval
        ("p6_over1_small", 4, 2, 1, 255),   # sample 255 >> maxval 1
        ("p6_over_by1_small", 4, 2, 254, 255),  # sample maxval+1
        ("p6_over_mid_small", 4, 2, 128, 200),  # sample > maxval 128
        ("p6_maxval255", 4, 2, 255, 255),   # maxval 255: raw path, no rescale
    ]:
        px = bytes([min(peak, maxval)] * (w * h * 3 - 1) + [peak])
        man.append(write(outdir, name, header(6, w, h, maxval) + px,
                         f"P6 raw get_rgb_row maxval={maxval} peak={peak} "
                         f"{'over' if peak > maxval else 'ok'}"))

    # Raw 8-bit color (P6), large width like the reproducer, so the rescale
    # array lands near the end of its pool block and the over-read reaches a
    # redzone on a plain base build (ASan), while supplying enough data to
    # finish after the fix.
    for name, w, h, maxval, peak in [
        ("p6_over_large", 5272, 1, 2, 246),   # reproducer geometry, h=1
        ("p6_ok_large", 5272, 1, 2, 2),       # same geometry, all <= maxval
    ]:
        row = bytearray([min(peak, maxval)] * (w * 3))
        row[-1] = peak
        man.append(write(outdir, name, header(6, w, h, maxval) + bytes(row) * h,
                         f"P6 raw get_rgb_row maxval={maxval} peak={peak} w={w} "
                         f"{'over' if peak > maxval else 'ok'}"))

    # Raw 8-bit gray (P5) -> get_scaled_gray_row.  components = 1.
    for name, w, h, maxval, peak in [
        ("p5_ok_small", 4, 2, 1, 1),
        ("p5_over1_small", 4, 2, 1, 255),
        ("p5_over_by1_small", 4, 2, 254, 255),
        ("p5_over_large", 15000, 1, 2, 246),
        ("p5_ok_large", 15000, 1, 2, 2),
    ]:
        px = bytearray([min(peak, maxval)] * (w * h))
        px[-1] = peak
        man.append(write(outdir, name, header(5, w, h, maxval) + bytes(px),
                         f"P5 raw get_scaled_gray_row maxval={maxval} peak={peak} w={w} "
                         f"{'over' if peak > maxval else 'ok'}"))

    # ASCII color (P3) -> get_text_rgb_row; index clamped by read_pbm_integer.
    def ascii_body(samples):
        return (" ".join(str(s) for s in samples) + "\n").encode()

    for name, w, h, maxval, peak in [
        ("p3_ok", 2, 1, 1, 1),
        ("p3_over", 2, 1, 1, 255),     # sample > maxval -> JERR_PPM_OUTOFRANGE
    ]:
        samples = [min(peak, maxval)] * (w * h * 3 - 1) + [peak]
        man.append(write(outdir, name, header(3, w, h, maxval) + ascii_body(samples),
                         f"P3 text get_text_rgb_row maxval={maxval} peak={peak} "
                         f"{'over (range error expected)' if peak > maxval else 'ok'}"))

    # ASCII gray (P2) -> get_text_gray_row.
    for name, w, h, maxval, peak in [
        ("p2_ok", 2, 1, 1, 1),
        ("p2_over", 2, 1, 1, 255),
    ]:
        samples = [min(peak, maxval)] * (w * h - 1) + [peak]
        man.append(write(outdir, name, header(2, w, h, maxval) + ascii_body(samples),
                         f"P2 text get_text_gray_row maxval={maxval} peak={peak} "
                         f"{'over (range error expected)' if peak > maxval else 'ok'}"))

    # Word (16-bit) color (P6 maxval>255) -> get_word_rgb_row; `temp > maxval`
    # check.  Samples are big-endian 16-bit.
    def word_body(samples):
        b = bytearray()
        for s in samples:
            b += bytes([(s >> 8) & 0xff, s & 0xff])
        return bytes(b)

    for name, fmt, comp, w, h, maxval, peak in [
        ("p6w_ok", 6, 3, 2, 1, 1000, 1000),
        ("p6w_over", 6, 3, 2, 1, 1000, 5000),   # sample > maxval -> range error
        ("p5w_ok", 5, 1, 2, 1, 1000, 1000),
        ("p5w_over", 5, 1, 2, 1, 1000, 5000),
    ]:
        n = w * h * comp
        samples = [min(peak, maxval)] * (n - 1) + [peak]
        man.append(write(outdir, name, header(fmt, w, h, maxval) + word_body(samples),
                         f"P{fmt} word maxval={maxval} peak={peak} "
                         f"{'over (range error expected)' if peak > maxval else 'ok'}"))

    (outdir / "MANIFEST").write_text("".join(man))
    print(f"wrote {len(man)} cases to {outdir}")


if __name__ == "__main__":
    main()
