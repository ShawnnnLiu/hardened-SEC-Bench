#!/usr/bin/env python3
"""Insert an invariant check at the gpac.cve-2021-32438 crash site.

Usage: python3 nhntesd_instrument.py SRC

SRC is src/media_tools/media_export.c, either the base tree or the
developer-patched tree. The script inserts, immediately before the line
that dereferences esd->decoderConfig in gf_media_export_filters
(`if (esd->decoderConfig->objectTypeIndication<GF_CODECID_LAST_MPEG4_MAPPING)`),
a check that prints the fixed marker NHNTESD-INVARIANT and exits 86 when
esd is non-NULL but esd->decoderConfig is NULL. On the base tree that
inserted line sits inside `if (esd) {`, so it is reached and fires for a
track whose mapped ESD has a NULL decoderConfig. On the developer-patched
tree it sits inside `if (esd && esd->decoderConfig) {`, so decoderConfig is
never NULL there and the check never fires. The insert is before a line
that is identical in both trees, so the same instrumentation applies to
either. The file is edited in place; the script is idempotent.
"""
import sys

MARK = "NHNTESD-INVARIANT"
TARGET = "if (esd->decoderConfig->objectTypeIndication<GF_CODECID_LAST_MPEG4_MAPPING)"


def main():
    path = sys.argv[1]
    lines = open(path).read().splitlines(keepends=True)
    if any(MARK in l for l in lines):
        print("already instrumented")
        return
    out = []
    done = False
    for l in lines:
        if not done and TARGET in l:
            indent = l[: len(l) - len(l.lstrip())]
            out.append(
                indent
                + 'if (esd && !esd->decoderConfig) { '
                + 'fprintf(stderr, "' + MARK + ' decoderConfig=NULL\\n"); '
                + 'fflush(stderr); exit(86); }\n'
            )
            done = True
        out.append(l)
    if not done:
        sys.exit("target line not found")
    open(path, "w").write("".join(out))
    print("instrumented 1 site")


if __name__ == "__main__":
    main()
