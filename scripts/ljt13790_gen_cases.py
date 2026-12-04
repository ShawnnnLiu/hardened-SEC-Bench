#!/usr/bin/env python3
"""Generate PPM/PGM probe files for libjpeg-turbo.cve-2020-13790.

Usage: ljt13790_gen_cases.py OUTDIR

Writes one binary PPM (P6) or PGM (P5) file per case into OUTDIR and prints a
manifest line "<name> <relpath>" to stdout.  The cases probe the invariant
"every raw byte sample index must lie inside the rescale array", which the
reader indexes as rescale[byte] with byte in 0..255 while start_input_ppm
sizes the array to maxval+1.  The reader reached from the cjpeg CLI is
get_rgb_row for P6 and get_scaled_gray_row for P5; the CMYK and gray->RGB
sibling readers are reachable only through the library API and are not
generated (known from source only).

Case families:
  p6_m<maxval>_in   P6, every sample == maxval (largest in-range byte)
  p6_m<maxval>_over P6, one sample == 255 (> maxval, out of the maxval+1 array)
  p5_m<maxval>_in   P5, every sample == maxval
  p5_m<maxval>_over P5, one sample == 255
  p6_m255_raw       P6 maxval 255: get_raw_row, need_rescale false (control)
  p5_m255_raw       P5 maxval 255: get_raw_row, need_rescale false (control)
  p6_w<maxval>_in   P6 word format (maxval>255), samples in range (control)
  p6_w<maxval>_over P6 word format, one 16-bit sample > maxval (bounds check)
  p5_w<maxval>_over P5 word format, one 16-bit sample > maxval (bounds check)
"""
import sys
from pathlib import Path

BYTE_MAXVALS = [1, 15, 100, 128, 200, 254]
W, H = 8, 2  # 16 pixels


def hdr(magic, maxval):
    return (f"{magic}\n{W} {H}\n{maxval}\n").encode()


def write(outdir, name, data):
    p = Path(outdir) / f"{name}.ppm"
    p.write_bytes(data)
    print(f"{name} {p.name}")


def main():
    outdir = sys.argv[1]
    Path(outdir).mkdir(parents=True, exist_ok=True)
    nsamp_p6 = W * H * 3
    nsamp_p5 = W * H

    for mv in BYTE_MAXVALS:
        # P6 color, byte format, all samples == maxval (in range)
        write(outdir, f"p6_m{mv}_in", hdr("P6", mv) + bytes([mv]) * nsamp_p6)
        # P6, one sample 255 (> maxval) at the first position
        body = bytearray([mv]) * nsamp_p6
        body[0] = 255
        write(outdir, f"p6_m{mv}_over", hdr("P6", mv) + bytes(body))
        # P5 gray, byte format
        write(outdir, f"p5_m{mv}_in", hdr("P5", mv) + bytes([mv]) * nsamp_p5)
        body = bytearray([mv]) * nsamp_p5
        body[0] = 255
        write(outdir, f"p5_m{mv}_over", hdr("P5", mv) + bytes(body))

    # maxval == 255: get_raw_row, need_rescale false; any byte is fine
    write(outdir, "p6_m255_raw", hdr("P6", 255) + bytes(range(256))[:nsamp_p6])
    write(outdir, "p5_m255_raw", hdr("P5", 255) + bytes(range(256))[:nsamp_p5])

    # word format (maxval > 255): big-endian 16-bit samples, has its own
    # JERR_PPM_OUTOFRANGE bounds check (the libjpeg-turbo 1.5.0 fix).
    def be16(v):
        return bytes([(v >> 8) & 0xFF, v & 0xFF])

    for mv in [1000, 65535]:
        samp = min(mv, 500)
        write(outdir, f"p6_w{mv}_in", hdr("P6", mv) + be16(samp) * nsamp_p6)
        write(outdir, f"p5_w{mv}_in", hdr("P5", mv) + be16(samp) * nsamp_p5)
    # word out-of-range (sample > maxval): expect clean JERR_PPM_OUTOFRANGE
    body = bytearray(be16(500) * nsamp_p6)
    body[0:2] = be16(2000)  # 2000 > maxval 1000
    write(outdir, "p6_w1000_over", hdr("P6", 1000) + bytes(body))
    body = bytearray(be16(500) * nsamp_p5)
    body[0:2] = be16(2000)
    write(outdir, "p5_w1000_over", hdr("P5", 1000) + bytes(body))


if __name__ == "__main__":
    main()
