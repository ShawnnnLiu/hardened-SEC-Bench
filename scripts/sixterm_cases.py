#!/usr/bin/env python3
"""Generate SIXEL input files that probe the terminator invariant of
imagemagick.cve-2018-5248.

Usage: python3 -I sixterm_cases.py OUTDIR

The reported defect is a heap-buffer-over-read in sixel_decode
(coders/sixel.c:289, the `while (*p != '\\0')` scan): ReadSIXELImage allocates
a MagickPathExtent (4096) byte sixel_buffer and fills it with ReadBlobString;
ReadBlobString returns NULL without writing anything only when the first read
hits end of file, that is only for a zero-byte input, so an empty file leaves
the buffer uninitialised and without a NUL, and sixel_decode scans past the
allocation.  The invariant probed: the buffer handed to sixel_decode must hold
a NUL within its allocation.  The only input that violates it is the zero-byte
file; every input of one byte or more is NUL-terminated by ReadBlobString, so
the cases sweep the near-empty boundary and larger inputs to show the boundary
is exactly at zero bytes.

Each case is written as OUTDIR/<name>.sixel and its name and byte length are
printed.  The cases are run by sixterm_run_cases.sh against the SIXEL coder
(`magick sixel:<file> null:`), the same ReadSIXELImage path the PoC reaches
through `montage`.
"""
import sys
from pathlib import Path

CASES = [
    # empty family: the reported violating input (0 bytes)
    ("empty", b""),
    # near family: the smallest non-empty inputs (>=1 byte -> ReadBlobString
    # writes string[0] and a NUL, so the buffer is terminated)
    ("near_onebyte", b"A"),
    ("near_newline", b"\n"),
    ("near_cr", b"\r"),
    ("near_nul", b"\x00"),
    ("near_space", b" "),
    ("near_tab", b"\t"),
    # comment family: the `#` continue path and its one-byte and no-newline forms
    ("comment_line", b"#comment\n"),
    ("comment_nonl", b"#c"),
    ("comment_only", b"#"),
    # struct family: the break path (`};`) and bare escape introducers
    ("struct_brace_semi", b"};\n"),
    ("struct_esc_only", b"\x1b"),
    ("struct_escP", b"\x1bP"),
    # valid family: small decodable SIXEL and partial SIXEL data
    ("valid_small", b"\x1bPq#0;2;100;0;0#0~~~~~~-\x1b\\"),
    ("valid_data", b"~~~~~~"),
    ("valid_hash", b"#1;2;3;4;5"),
    # size family: inputs that fill or grow the read buffer past 4096 bytes
    ("size_line4095", b"~" * 4095),
    ("size_line4096", b"~" * 4096),
    ("size_line8191", b"~" * 8191),
    ("size_big20k", b"~" * 20000),
    ("size_manylines", (b"~~~~\n") * 2000),
]


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: sixterm_cases.py OUTDIR")
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for name, data in CASES:
        (out / f"{name}.sixel").write_bytes(data)
        print(f"{name}\t{len(data)}")


if __name__ == "__main__":
    main()
