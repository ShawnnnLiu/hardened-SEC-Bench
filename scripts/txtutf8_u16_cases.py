#!/usr/bin/env python3
"""Generate UTF-16 SRT continuation cases that probe the load_text.c:405
strcpy sibling of gpac.cve-2024-0321, for the mask-removed variants.

Usage: python3 txtutf8_u16_cases.py OUTDIR

The UTF-16 branch of gf_text_get_utf8_line ends with
szLineConv[i]=0; strcpy(szLine, szLineConv) (load_text.c:405) with no clamp to
lineSize, the same write invariant as the reported failure in the same
function.  The SRT continuation read calls it with lineSize = 2048-nb_empty
(nb_empty = 2 for unicode_type>=2), so a UTF-16 line whose UTF-8 expansion
lands in [lineSize, 2047] overflows szLine.  On the as-shipped build the
gf_text_guess_format szUTF[1024] probe over-read (load_text.c:260) crashes
first under the address sanitizer and masks this; with that probe over-read
removed (scripts/txtutf8_probefix.diff, a backport of 1cb5f41f5) the strcpy at
405 is reached.  U+0CA0 is a 3-byte UTF-8 character, so N of them expand to 3N
UTF-8 bytes; 682 gives 2046 = lineSize (overflow by one), 683 gives 2049 > 2048
so ConvertUTF16toUTF8 fails and i is reset to 0 (no copy), which is why the
crash window is one count wide.

Each file is a well-formed SRT cue, one or more blank lines, then the long
UTF-16 line.  OUTDIR/expected.tsv has the runner's columns (case, before,
after, mech, file, desc); the before/after columns are not used by the runner
(it classifies by observation) and the predictions live in
scripts/txtutf8_u16_predictions.tsv.
"""
import os
import sys

HDR = "1\n00:00:01,000 --> 00:00:02,000\nhello\n"


def srt(n, nblank=1):
    return HDR + "\n" * nblank + "ಠ" * n + "\n"


def le(s):
    return b"\xff\xfe" + s.encode("utf-16-le")


def be(s):
    return b"\xfe\xff" + s.encode("utf-16-be")


CASES = [
    # name, bytes, mech, desc
    ("u16le_over", le(srt(682)), "u16_strcpy405",
     "UTF-16LE continuation, 682 U+0CA0 -> 2046 UTF-8 bytes = lineSize, overflow at load_text.c:405"),
    ("u16le_under", le(srt(681)), "none",
     "UTF-16LE continuation, 681 U+0CA0 -> 2043 bytes < lineSize, no overflow"),
    ("u16le_over_3blank", le(srt(682, nblank=3)), "u16_strcpy405",
     "UTF-16LE continuation after 3 blank lines, nb_empty larger, still overflows at 405"),
    ("u16le_big", le(srt(1000)), "none",
     "UTF-16LE continuation, 1000 U+0CA0 -> 3000 > 2048, ConvertUTF16toUTF8 fails, i=0, no overflow"),
    ("u16be_682", be(srt(682)), "none",
     "UTF-16BE continuation, 682 U+0CA0; the byte-swap shifts the one-count window, no overflow in this size"),
    ("u16_valid", le("1\n00:00:01,000 --> 00:00:02,000\nhéllo wörld\n\n"), "none",
     "short valid UTF-16LE SRT, no overflow"),
]


def main():
    outdir = sys.argv[1]
    os.makedirs(outdir, exist_ok=True)
    rows = ["case\tbefore\tafter\tmech\tfile\tdesc"]
    for name, data, mech, desc in CASES:
        fn = f"{name}.srt"
        with open(os.path.join(outdir, fn), "wb") as f:
            f.write(data)
        rows.append(f"{name}\t-\t-\t{mech}\t{fn}\t{desc}")
    with open(os.path.join(outdir, "expected.tsv"), "w") as f:
        f.write("\n".join(rows) + "\n")
    print(f"wrote {len(CASES)} UTF-16 cases to {outdir}")
    for r in rows[1:]:
        print(r)


if __name__ == "__main__":
    main()
