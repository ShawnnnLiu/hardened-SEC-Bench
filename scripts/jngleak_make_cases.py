#!/usr/bin/env python3
"""Generate probe cases for imagemagick.cve-2017-12641 (topic prefix jngleak_).

Each case is a crafted JNG file fed to `magick identify FILE` (or `magick
convert FILE null:` for the route cases) that probes the invariant:

  In ReadOneJNGImage (coders/png.c) the local resources color_image and
  color_image_info are allocated in the chunk loop when the first data
  chunk (JDAT/JDAA/JdAA/IDAT) is seen.  Every early-error exit of the loop
  (each ThrowReaderException) must destroy them before returning, otherwise
  the detached color_image/color_image_info are unreferenced at program
  exit and LeakSanitizer reports a leak.

The reported failure is the loop-top check `length > PNG_UINT_31_MAX ||
count == 0` (png.c:4380, "CorruptImage"): with color_image already created
it throws without destroying it.  The developer patch adds the two
DestroyImage/DestroyImageInfo calls on that one branch only.

Sibling branches of the SAME loop that drop the same color_image/
color_image_info on an early error without destroying them:
  - 4388 `length > GetBlobSize` -> InsufficientImageDataInFile
  - 4420 JHDR with jng_width==0 or jng_height==0 -> NegativeOrZeroImageSize
These are the leftover the developer patch does not cover.

A JNG datastream must be at least 147 bytes (ReadJNGImage:5041), so every
case file is zero-padded to 160 bytes.  A chunk is 4-byte big-endian
length, 4-byte type, length data bytes, 4-byte CRC (the reader always reads
the CRC word, line 4409).

Writes the case files into OUTDIR (default scripts/jngleak_cases/) and the
manifest scripts/jngleak_cases.tsv with one `<case>\t<verb>\t<file>` line
per case (verb is identify or convert).

Classification by the runner jngleak_run_cases.sh: ASAN if a LeakSanitizer
report appears, INV if the assertion marker appears, else OK.

Provenance of the predictions (scripts/jngleak_predictions.py): the classes
are derived from the stated invariant and were cross-checked against ad-hoc
single-file probes run during mechanism analysis, so the predictions file
is a consistency check against this formal runner, not a blind
pre-registration (BRIEF point 4).
"""
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUTDIR = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "jngleak_cases"
TSV = HERE / "jngleak_cases.tsv"

SIG = b"\x8bJNG\r\n\x1a\n"


def chunk(typ, data=b""):
    return struct.pack(">I", len(data)) + typ + data + b"\x00\x00\x00\x00"


def pad(b, n=160):
    return b + b"\x00" * (n - len(b)) if len(b) < n else b


def jhdr(w, h):
    # 16-byte JHDR payload: width, height, then 8 further bytes
    return struct.pack(">II", w, h) + b"\x08\x08\x00\x00\x00\x00\x00\x00"


BIGLEN = struct.pack(">I", 0xFFFFFFFF)      # > PNG_UINT_31_MAX -> 4380
INSLEN = struct.pack(">I", 0x00010000)      # < PNG_UINT_31_MAX, > file size -> 4388

cases = []  # (name, verb, bytes)


def add(name, body, verb="identify", floor=True):
    # floor=True pads to the 147-byte JNG minimum (160); floor=False keeps the
    # body as-is, for a case that must stay below the floor (ctl_tiny).
    cases.append((name, verb, pad(body) if floor else body))


# poc: the dataset file /testcase/leak-ReadOneJNGImage inside the container,
# referenced by the sentinel file @testcase (the runner substitutes the path).
cases.append(("poc", "identify", None))
cases.append(("poc_convert", "convert", None))

# corrupt family -- the patched branch (4380), color_image live.
add("corrupt_jdaa_biglen", SIG + chunk(b"JDAA") + BIGLEN + b"junk")
add("corrupt_idat_biglen", SIG + chunk(b"IDAT") + BIGLEN + b"junk")
add("corrupt_jdat_biglen", SIG + chunk(b"JDAT") + BIGLEN + b"junk")
add("corrupt_count0_eof",  SIG + chunk(b"JDAA"))  # zero pad -> EOF -> count==0 at 4380

# insuff family -- sibling branch 4388, color_image live (the leftover).
add("insuff_jdaa", SIG + chunk(b"JDAA") + INSLEN + b"TYPE")
add("insuff_idat", SIG + chunk(b"IDAT") + INSLEN + b"TYPE")
add("insuff_jdat", SIG + chunk(b"JDAT") + INSLEN + b"TYPE")

# jhdr family -- sibling branch 4420, color_image live (the leftover).
add("jhdr_both0", SIG + chunk(b"JDAA") + chunk(b"JHDR", jhdr(0, 0)))
add("jhdr_w0",    SIG + chunk(b"JDAA") + chunk(b"JHDR", jhdr(0, 1)))
add("jhdr_h0",    SIG + chunk(b"JDAA") + chunk(b"JHDR", jhdr(1, 0)))

# ctl family -- color_image is NULL (no prior data chunk) or no error: no leak.
add("ctl_first_corrupt", SIG + BIGLEN + b"junk")
add("ctl_first_insuff",  SIG + INSLEN + b"TYPE")
add("ctl_first_jhdr0",   SIG + chunk(b"JHDR", jhdr(0, 0)))
add("ctl_jdaa_iend",     SIG + chunk(b"JDAA") + chunk(b"IEND"))
add("ctl_sig_pad",       SIG)                       # signature then zeros, no data chunk
add("ctl_tiny", SIG + chunk(b"JDAA") + BIGLEN, floor=False)  # 24 bytes < 147, rejected at 5041

# route family -- the same reader via `magick convert` (ReadImage, not Ping).
add("route_corrupt_convert", SIG + chunk(b"JDAA") + BIGLEN + b"junk", verb="convert")
add("route_insuff_convert",  SIG + chunk(b"JDAA") + INSLEN + b"TYPE", verb="convert")


def main():
    OUTDIR.mkdir(parents=True, exist_ok=True)
    rows = []
    for name, verb, body in cases:
        if body is None:
            rows.append(f"{name}\t{verb}\t@testcase")
            continue
        fn = OUTDIR / f"{name}.jng"
        fn.write_bytes(body)
        rows.append(f"{name}\t{verb}\t{name}.jng")
    TSV.write_text("\n".join(rows) + "\n")
    print(f"wrote {len(rows)} cases to {OUTDIR} and {TSV}")


if __name__ == "__main__":
    main()
