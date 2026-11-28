#!/usr/bin/env python3
"""Instrument src/filters/isoffin_read_ch.c for gpac.cve-2023-48013.

Usage: isordf_instrument.py <path-to-isoffin_read_ch.c> [--mode assert|probe|trace]

The double free of CVE-2023-48013 happens when a sample fetch in the ISOBMFF
reader reallocates, through Media_GetSample's gf_realloc() branch, a buffer
that is owned by the live output filter packet ch->pck, instead of growing it
through the registered isor_sample_alloc() callback. The gf_realloc() branch is
taken when ch->static_sample->alloc_size is non-zero at the fetch; for
gf_isom_get_sample_ex() a non-zero dataLength is also promoted to alloc_size at
entry (isom_read.c:1958), while gf_isom_get_sample_for_movie_time() does not
promote before the fetch.

This script inserts a check before every gf_isom_get_sample_ex,
gf_isom_get_sample_for_movie_time and gf_isom_get_sample_info_ex call in the
file. Each site is labelled by its line number in the base checkout
(isor_reader_get_sample holds sites 356, 363, 388, 398, 419, 440, 487, 489;
init_reader holds 111, 120, 122, 126, 128, 147). The faulty pre-state is: a
live ch->pck, ch->static_sample->data equal to the packet data pointer, and the
size field that triggers gf_realloc (for an _ex call alloc_size or dataLength,
for a movie-time call alloc_size; an _info_ex call reads no data and never
reallocs, so it is logged but never faulty).

Modes:
- assert (default): a firing faulty check prints `ISORDF-INVARIANT site=<n>`
  and _exit(97)s before the fetch, stopping the process at the faulty state.
- probe: same firing check, but continues instead of exiting.
- trace: an unconditional per-pass line `ISORDF-SITE site=<n> kind=<k> pck=<0|1>
  dataeq=<0|1> alloc=<u> len=<u> faulty=<0|1>`, so one run enumerates every
  site a case reaches and whether the faulty pre-state holds there.

The call lines are matched by their text, so the same transform applies to the
base, gold and developer trees. Run once on a clean checkout.
"""
import re
import sys

CALL = re.compile(r"gf_isom_get_(sample_ex|sample_for_movie_time|sample_info_ex)\(")
KIND = {"sample_ex": "ex", "sample_for_movie_time": "mt", "sample_info_ex": "info"}


def cond_for(kind):
    if kind == "ex":
        return "(ch->static_sample->alloc_size || ch->static_sample->dataLength)"
    if kind == "mt":
        return "ch->static_sample->alloc_size"
    return "0"  # info_ex reads no data


def indent_of(line):
    return re.match(r"[ \t]*", line).group(0)


def block(site, kind, mode, ind):
    cond = cond_for(kind)
    if mode == "trace":
        tmpl = (
            '{ind}{{ u32 __isz=0; u8 *__pd = ch->pck ? (u8*)gf_filter_pck_get_data(ch->pck, &__isz) : NULL;\n'
            '{ind}  int __de = (__pd && ch->static_sample && (u8*)ch->static_sample->data == __pd) ? 1 : 0;\n'
            '{ind}  int __fa = (ch->pck && ch->static_sample && __de && (@COND@)) ? 1 : 0;\n'
            '{ind}  fprintf(stderr, "ISORDF-SITE site=@SITE@ kind=@KIND@ pck=%d dataeq=%d alloc=%u len=%u faulty=%d\\n", ch->pck?1:0, __de, (unsigned)(ch->static_sample?ch->static_sample->alloc_size:0), (unsigned)(ch->static_sample?ch->static_sample->dataLength:0), __fa);\n'
            '{ind}  fflush(stderr); }}\n'
        )
        return (tmpl.replace("{ind}", ind).replace("@COND@", cond)
                .replace("@SITE@", str(site)).replace("@KIND@", kind))
    act = "_exit(97);" if mode == "assert" else "/* probe: continue */"
    if kind == "info":
        return ""  # an info_ex call can never take the gf_realloc branch
    tmpl = (
        '{ind}{{ u32 __isz=0; u8 *__pd = ch->pck ? (u8*)gf_filter_pck_get_data(ch->pck, &__isz) : NULL;\n'
        '{ind}  if (ch->pck && ch->static_sample && __pd && (u8*)ch->static_sample->data == __pd && @COND@) {{\n'
        '{ind}    fprintf(stderr, "ISORDF-INVARIANT site=@SITE@ kind=@KIND@ alloc=%u len=%u\\n", (unsigned)ch->static_sample->alloc_size, (unsigned)ch->static_sample->dataLength);\n'
        '{ind}    fflush(stderr); @ACT@ }} }}\n'
    )
    return (tmpl.replace("{ind}", ind).replace("@COND@", cond)
            .replace("@SITE@", str(site)).replace("@KIND@", kind).replace("@ACT@", act))


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    mode = "assert"
    for a in sys.argv[1:]:
        if a.startswith("--mode"):
            mode = a.split("=", 1)[1] if "=" in a else "assert"
    if not args:
        print(__doc__)
        sys.exit(2)
    path = args[0]
    lines = open(path).read().splitlines(keepends=True)
    out = []
    sites = []
    for n, ln in enumerate(lines, 1):
        m = CALL.search(ln)
        if m and "(ch->owner->mov" in ln:
            kind = KIND[m.group(1)]
            b = block(n, kind, mode, indent_of(ln))
            if b:
                out.append(b)
                sites.append((n, kind))
        out.append(ln)
    text = "".join(out)
    if "#include <unistd.h>" not in text:
        text = "#include <stdio.h>\n#include <unistd.h>\n" + text
    open(path, "w").write(text)
    sys.stderr.write("instrumented sites: %s; mode=%s\n" % (sites, mode))


if __name__ == "__main__":
    main()
