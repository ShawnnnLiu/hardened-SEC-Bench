#!/usr/bin/env python3
"""Insert an invariant check and a value probe into decode_preR13_auxheader.

Usage: auxcrc_assert_insert.py SRC_DECODE_C

Edits src/decode.c in place (inside a container tree) so that, immediately
before the bit_calc_CRC call in decode_preR13_auxheader, the program prints

    AUXPROBE addr=<u> size=<u> pos=<lu> datsize=<lu> rs=<lu> re=<lu>

and, when the CRC read range [rs, re) = [auxheader_address + 16,
auxheader_address + 16 + auxheader_size - 2) would reach at or past
dat->size (the chain buffer the sanitizer bounds), prints

    AUXCRC-INVARIANT read [rs,re) reaches datsize <lu>

and calls exit(86) before the out-of-bounds read happens.

This is invariant I1 of the review: at the bit_calc_CRC call the read range
must lie inside the chain buffer, auxheader_address + 16 + auxheader_size -
2 <= dat->size with auxheader_size >= 2.  The anchor line (the bit_calc_CRC
call in the else branch) is not touched by the developer patch (which only
changes the if-condition above it), so the same insertion builds on the
base and on the patched tree.  The marker must fire on exactly the cases
that over-read on the uninstrumented build of the same tree and on no other
case.
"""
import sys
from pathlib import Path

ANCHOR = "      crcc = bit_calc_CRC (0xC0C1,"
BLOCK = """      {
        unsigned long _auxcrc_rs = (unsigned long)_obj->auxheader_address + 16UL;
        unsigned long _auxcrc_re = _auxcrc_rs
            + ((unsigned long)_obj->auxheader_size >= 2UL
                   ? (unsigned long)_obj->auxheader_size - 2UL
                   : 0UL);
        fprintf (stderr,
                 "AUXPROBE addr=%u size=%u pos=%lu datsize=%lu rs=%lu re=%lu\\n",
                 (unsigned)_obj->auxheader_address,
                 (unsigned)_obj->auxheader_size, pos,
                 (unsigned long)dat->size, _auxcrc_rs, _auxcrc_re);
        if ((unsigned long)_obj->auxheader_size >= 2UL
            && _auxcrc_re > (unsigned long)dat->size)
          {
            fprintf (stderr,
                     "AUXCRC-INVARIANT read [%lu,%lu) reaches datsize %lu\\n",
                     _auxcrc_rs, _auxcrc_re, (unsigned long)dat->size);
            exit (86);
          }
      }
"""


def main():
    p = Path(sys.argv[1])
    text = p.read_text()
    if "AUXCRC-INVARIANT" in text:
        print("already instrumented")
        return
    if text.count(ANCHOR) != 1:
        sys.exit(f"anchor found {text.count(ANCHOR)} times, expected 1")
    text = text.replace(ANCHOR, BLOCK + ANCHOR, 1)
    if "#include <stdlib.h>" not in text:
        text = "#include <stdlib.h>\n" + text
    p.write_text(text)
    print("instrumented decode_preR13_auxheader")


if __name__ == "__main__":
    main()
