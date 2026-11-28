#!/usr/bin/env python3
"""Instrument gf_avc_change_vui to log every entry, in place.

Usage: python3 avcvui_entrylog.py SRC/media_tools/av_parsers.c

Unlike avcvui_instrument.py (which fires only on a NULL avcc at the
dereference, the AVCVUI-INVARIANT marker), this inserts a log line at the
very top of gf_avc_change_vui, before the developer NULL guard, so it prints
AVCVUI-ENTRY avcc=NULL or AVCVUI-ENTRY avcc=nonnull on every call.  Running
the GPAC test suite on an instrumented build then shows from the results,
not from reasoning, which tests reach gf_avc_change_vui and whether any call
arrives with a NULL configuration (the patched guard's path).  The anchor is
the "orig = NULL;" that immediately follows the unique gf_avc_change_vui
signature line, so the whole-line insert applies to the base and the
developer-patched tree alike.
"""
import sys
from pathlib import Path

SIG = "GF_Err gf_avc_change_vui(GF_AVCConfig *avcc, GF_VUIInfo *vui_info)"
LOG = ('\tfprintf(stderr, "\\nAVCVUI-ENTRY avcc=%s\\n", avcc ? "nonnull" : "NULL"); '
       'fflush(stderr);')


def main():
    path = Path(sys.argv[1])
    lines = path.read_text().splitlines()
    sig = [i for i, l in enumerate(lines) if l.strip() == SIG]
    if len(sig) != 1:
        sys.exit(f"expected one gf_avc_change_vui signature, found {len(sig)}")
    # first "orig = NULL;" after the signature
    anchor = next(i for i in range(sig[0], len(lines)) if lines[i].strip() == "orig = NULL;")
    if lines[anchor + 1].strip().startswith('fprintf(stderr, "\\nAVCVUI-ENTRY'):
        sys.exit("already instrumented")
    lines.insert(anchor + 1, LOG)
    path.write_text("\n".join(lines) + "\n")
    print(f"entry log inserted after line {anchor + 1}")


if __name__ == "__main__":
    main()
