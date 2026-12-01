#!/usr/bin/env python3
"""Generate probe cases for imagemagick.cve-2019-13301 (topic prefix anlk13301_).

The reported failure is a memory leak (CWE-401) in AnnotateImage
(MagickCore/annotate.c).  AnnotateImage clones draw_info into a local
DrawInfo, detaches its text string into the local `text`
(`text=annotate->text; annotate->text=(char *) NULL;`), and must free that
string with DestroyString before every return of the function.  At the base
commit no return path frees it, so every call that reaches the clone leaks
the text string; LeakSanitizer reports it at program exit.

Invariant probed: AnnotateImage reached with a non-empty draw_info->text
leaks `text` on the base; a call with empty/NULL text returns at
annotate.c:264/266 before `text` is set and does not leak; a command that
reaches no AnnotateImage call does not leak.

The developer patch (upstream f595a19 + 7c2c5ba5b8) adds
`text=DestroyString(text)` on all three post-clone returns (and error-path
DestroyDrawInfo cleanup); the SEC-bench gold patch adds it only on the
success return.  Over CLI-reachable inputs only the success return is hit,
so both patches make every case below clean; the two error returns are not
CLI-reachable and are known from the source only (see the note).

Each case is a `magick` argv written as tab-separated tokens
(`<case>\t<arg1>\t<arg2>...`) so a token may contain spaces or quotes.
Families cover the CLI callers of AnnotateImage (operation.c -annotate,
fx.c caption:, montage.c montage labels and -preview via MontageImageList,
draw.c -draw text) and neighbouring safe inputs.  Images are small solid
canvases so cases are fast and low-memory; the leak is independent of image
size and of the line count of the text.
"""
from pathlib import Path

OUT = Path(__file__).resolve().parent / "anlk13301_cases.tsv"
CAN = ["-size", "60x40", "xc:white"]
O = ["/tmp/o.miff"]

cases = []

# Family annotate: the -annotate operator (operation.c:1792 -> AnnotateImage).
# Non-empty text leaks; empty text returns before the clone (safe); a
# multi-line text (number_lines>1) still leaks the single `text` buffer.
cases += [
    ("annotate_word",  CAN + ["-annotate", "0", "Hello"] + O),
    ("annotate_char",  CAN + ["-annotate", "0", "A"] + O),
    ("annotate_multi", CAN + ["-annotate", "0", "line1\\nline2\\nline3"] + O),
    ("annotate_empty", CAN + ["-annotate", "0", ""] + O),
]

# Family caption: the caption: coder (fx.c:4097 CaptionImage -> AnnotateImage).
cases += [
    ("caption_word",  ["-size", "80x40", "-background", "white", "-fill", "black", "caption:Hello"] + O),
    ("caption_phrase",["-size", "120x40", "-background", "white", "-fill", "black", "caption:Hello there world"] + O),
    ("caption_empty", ["-size", "80x40", "-background", "white", "-fill", "black", "caption:"] + O),
]

# Family montage: the montage sub-command draws a per-tile label through
# montage.c:842 AnnotateImage.  With a label it leaks; with no label the
# AnnotateImage call gets an empty text and returns before the clone.
cases += [
    ("montage_label",   ["montage", "-label", "Lab", "xc:red", "xc:green"] + O),
    ("montage_label1",  ["montage", "-label", "L", "xc:red"] + O),
    ("montage_nolabel", ["montage", "+label", "xc:red", "xc:green"] + O),
]

# Family preview: the reported path.  -preview builds a montage of preview
# tiles and labels each tile (PreviewImage -> MontageImageList ->
# AnnotateImage), the PoC family.  Several preview types, plus the exact PoC.
cases += [
    ("preview_spiff", ["magick:logo", "-preview", "Spiff"] + O),
    ("preview_blur",  ["magick:logo", "-preview", "Blur"] + O),
    ("preview_solar", ["magick:logo", "-preview", "Solarize"] + O),
    ("preview_gamma", ["magick:logo", "-preview", "Gamma"] + O),
    ("preview_poc",   ["-black-point-compensation", "-weight", "63",
                       "(", "magick:logo", "-normalize", "-resize", "892%-38-49", ")",
                       "(", "magick:wizard", "-preview", "Spiff", "-solarize", "35%", "-cycle", "813", ")",
                       "(", "magick:granite", "-preview", "Blur", "-colors", "109", ")",
                       "-crop", "333x497", "-print"] + O),
]

# Family draw: -draw "text ..." reaches draw.c:5515 AnnotateImage with a
# cloned DrawInfo.  Recorded for the observed result.
cases += [
    ("draw_text", CAN + ["-draw", "text 2,20 'Hi'"] + O),
]

# Family ctl: controls that reach no AnnotateImage call -> never leak,
# on every build (negative controls around the invariant).
cases += [
    ("ctl_resize", ["magick:logo", "-resize", "50%"] + O),
    ("ctl_negate", CAN + ["-negate"] + O),
    ("ctl_border", CAN + ["-bordercolor", "black", "-border", "2"] + O),
    ("ctl_blur",   ["magick:logo", "-blur", "0x1"] + O),
]

lines = []
for n, argv in cases:
    lines.append(n + "\t" + "\t".join(argv))
OUT.write_text("\n".join(lines) + "\n")
print(f"wrote {OUT} ({len(cases)} cases)")
