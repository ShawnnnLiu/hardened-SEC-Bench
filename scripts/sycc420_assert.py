#!/usr/bin/env python3
"""Instrument sycc420_to_rgb in src/bin/common/color.c in place, for
openjpeg.cve-2021-3575.

Two changes, applied by text match so the same instrumenter works on the base
tree and on the developer-patched tree (the developer patch changes the loop
bounds and adds an offx block in the last-row branch but does not change the
chroma-read statements nor the `loopmaxh = maxh - offy;` line):

1. After `loopmaxh = maxh - offy;` declare the one-past-the-end pointers of the
   cb and cr (chroma) buffers and print a SYCC420-ENTER line with the geometry
   the decoder computed, so reachability and geometry are read from a log.
2. Before every chroma-reading sycc_to_rgb call (those that pass *cb and *cr),
   insert a guard that prints SYCCCHROMA-INVARIANT and aborts if cb or cr is at or
   past its buffer end.  This is the exact invariant the over-read breaks: a
   chroma sample is read only while cb < cb_end and cr < cr_end.

Usage: python3 sycc420_assert.py PATH_TO_color.c
Edits the file in place; prints the number of guards inserted.
"""
import sys
from pathlib import Path

ANCHOR = "    loopmaxh = maxh - offy;\n"
SETUP = (
    ANCHOR
    + "    const int *sycc_cb_end = cb + (size_t)img->comps[1].w * (size_t)img->comps[1].h;\n"
    + "    const int *sycc_cr_end = cr + (size_t)img->comps[2].w * (size_t)img->comps[2].h;\n"
    + "    fprintf(stderr, \"SYCC420-ENTER maxw=%zu maxh=%zu offx=%zu offy=%zu loopmaxw=%zu loopmaxh=%zu cbw=%u cbh=%u\\n\","
    + " maxw, maxh, offx, offy, loopmaxw, loopmaxh, img->comps[1].w, img->comps[1].h);\n"
)

GUARD = ("if (cb >= sycc_cb_end || cr >= sycc_cr_end) { "
         "fprintf(stderr, \"SYCCCHROMA-INVARIANT read_chroma\\n\"); "
         "fflush(stderr); abort(); } ")

READS = [
    "sycc_to_rgb(offset, upb, *y, *cb, *cr, r, g, b);",
    "sycc_to_rgb(offset, upb, *ny, *cb, *cr, nr, ng, nb);",
]


FUNC_START = "static void sycc420_to_rgb(opj_image_t *img)"
FUNC_END = "}/* sycc420_to_rgb() */"


def main():
    path = Path(sys.argv[1])
    text = path.read_text()
    # Restrict all edits to the body of sycc420_to_rgb so the sibling functions
    # sycc422_to_rgb and sycc444_to_rgb, which share the chroma-read statement
    # text but not the declared end pointers, are left untouched.
    s = text.index(FUNC_START)
    e = text.index(FUNC_END, s) + len(FUNC_END)
    head, body, tail = text[:s], text[s:e], text[e:]
    if ANCHOR not in body:
        sys.exit("anchor line 'loopmaxh = maxh - offy;' not found in sycc420_to_rgb")
    body = body.replace(ANCHOR, SETUP, 1)
    n = 0
    for r in READS:
        n += body.count(r)
        body = body.replace(r, GUARD + r)
    path.write_text(head + body + tail)
    print(f"instrumented {path} (sycc420_to_rgb only): setup inserted, {n} chroma-read guards")


if __name__ == "__main__":
    main()
