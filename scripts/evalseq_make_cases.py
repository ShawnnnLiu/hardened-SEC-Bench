#!/usr/bin/env python3
"""Generate probe cases for imagemagick.cve-2019-13299 (topic prefix evalseq_).

Each case is a `magick` command that probes the invariant of EvaluateImages
(MagickCore/statistic.c):

  When combining a list of images, each pixel channel must be read from the
  image the pixel pointer `p` belongs to (`next`), using that image's
  channel map; i.e. GetPixelChannel(next,channel,p).  The base code reads
  with the output image's channel map, GetPixelChannel(image,channel,p),
  against `next`'s pixel buffer.

Two call sites violate the invariant:
  - Median branch (statistic.c:587): the loop runs i < GetPixelChannels(image)
    (the output clone, which is sRGB/3 channels when any input is colour),
    so for a narrower input `next` (a grayscale image with 2 channels that
    aliases R/G/B to offset 0) the read GetPixelChannel(image,Blue,p) uses
    the output offset 2, past next's 2-channel pixel: a heap-buffer-over-read
    (the reported CVE, CWE-125).
  - Non-median branch (statistic.c:691): the loop runs i < GetPixelChannels(next),
    so the index stays in bounds; the read still uses the output offset for
    the channel, so it reads the wrong slot of next's pixel (a wrong value,
    no over-read) whenever next carries a distinguishing extra channel such
    as alpha.

The reported PoC is `-evaluate-sequence Median` over a grayscale and an
sRGB image.  The developer patch fixes both branches (image -> next); the
SEC-bench gold patch and the minimal patch fix only the Median branch, so
they leave the non-median wrong value on the sibling branch of the same
function.

Classification by the runner (scripts/evalseq_run_cases.sh):
  ASAN  if an AddressSanitizer report appears,
  INV   if the marker appears (assertion variants),
  OK    if the output file equals the oracle (the developer-patched build),
  WRONG otherwise.

Writes scripts/evalseq_cases.tsv: `<case>\t<magick-args>\t<outpath>` per line.
Images are small synthetic canvases so the cases are fast; the exact
netscape PoC and its non-median sibling are included as med_poc / mean_poc.
"""
from pathlib import Path

OUT = Path(__file__).resolve().parent / "evalseq_cases.tsv"

# building blocks (each a parenthesised single image)
G  = '( -size 16x16 xc:gray50 -colorspace Gray )'                 # gray, 1-2 ch, no distinguishing extra channel
GA = '( -size 16x16 xc:gray50 -colorspace Gray -alpha on -channel A -evaluate set 40% +channel )'  # gray+alpha
C  = '( -size 16x16 xc:red )'                                     # sRGB, 3 ch
# the exact PoC images
PM = '( magick:netscape -monochrome )'
PS = '( magick:netscape +repage )'

cases = []
def add(name, body):
    out = f'/tmp/eo_{name}.miff'
    cases.append((name, f'-seed 0 {body} {out}', out))

# Median branch (op Median): over-read when a gray input is mixed with colour.
add('med_poc',     f'{PM} {PS} -geometry 433%-80-57 -adjoin -evaluate-sequence Median')
add('med_ga_c',    f'{GA} {C} -evaluate-sequence Median')
add('med_c_ga',    f'{C} {GA} -evaluate-sequence Median')
add('med_g_c',     f'{G} {C} -evaluate-sequence Median')
add('med_ga_c_ga', f'{GA} {C} {GA} -evaluate-sequence Median')
add('med_ga_ga',   f'{GA} {GA} -evaluate-sequence Median')   # no mismatch
add('med_c_c',     f'{C} {C} -evaluate-sequence Median')     # no mismatch

# Non-median branch (other ops): wrong value when gray+colour with a
# distinguishing extra channel (alpha); never an over-read.
add('mean_poc',      f'{PM} {PS} -geometry 433%-80-57 -adjoin -evaluate-sequence Mean')
add('mean_ga_c',     f'{GA} {C} -evaluate-sequence Mean')
add('add_ga_c',      f'{GA} {C} -evaluate-sequence Add')
add('max_ga_c',      f'{GA} {C} -evaluate-sequence Max')
add('min_ga_c',      f'{GA} {C} -evaluate-sequence Min')
add('multiply_ga_c', f'{GA} {C} -evaluate-sequence Multiply')
add('mean_ga_c_ga',  f'{GA} {C} {GA} -evaluate-sequence Mean')
add('mean_g_c',      f'{G} {C} -evaluate-sequence Mean')     # gray no alpha: misread reads same value
add('mean_ga_ga',    f'{GA} {GA} -evaluate-sequence Mean')   # no mismatch
add('mean_c_c',      f'{C} {C} -evaluate-sequence Mean')     # no mismatch

# Controls: do not reach the two-image EvaluateImages read.
add('single_mean',     f'{C} -evaluate-sequence Mean')       # one image
add('plain_evaluate',  f'{C} -evaluate Multiply 0.5')        # EvaluateImage (single), not EvaluateImages

OUT.write_text("".join(f"{n}\t{a}\t{o}\n" for n, a, o in cases))
print(f"wrote {len(cases)} cases to {OUT}")
