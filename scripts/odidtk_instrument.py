#!/usr/bin/env python3
"""Instrument src/isomedia/media_odf.c for gpac.cve-2023-46930 (in place).

Usage: python3 scripts/odidtk_instrument.py MODE FILE

MODE is "assert" or "entrylog". FILE is the media_odf.c of a base or
developer-patch tree; the anchor lines exist in both, so the same edit
applies to either.

assert   inserts, at the two dereference sites of gf_isom_find_od_id_for_track,
         a check that prints "ODIDTK-INVARIANT site=<520|522> track=<i>" and
         exits 86 when the field about to be dereferenced is NULL, so the
         program stops at the point where the invariant must hold instead of
         crashing. On the developer-patch tree the guard skips every such
         track before these checks, so neither fires.
entrylog inserts, right after the loop opens, a NULL-safe line
         "ODIDTK-ENTRY track=<i> Media=.. handler=.. info=.. stbl=.. stsz=..
         htype=0x.." for every enumerated track, without exiting.
"""
import sys

ANCHOR_520 = "if (od_tk->Media->handler->handlerType != GF_ISOM_MEDIA_OD) continue;"
ANCHOR_522 = "for (j=0; j<od_tk->Media->information->sampleTable->SampleSize->sampleCount; j++) {"
ANCHOR_WHILE = "while ( (od_tk = (GF_TrackBox*)gf_list_enum(file->moov->trackList, &i))) {"

ASSERT_520 = ('\t\tif (!od_tk || !od_tk->Media || !od_tk->Media->handler) '
              '{ fprintf(stderr, "\\nODIDTK-INVARIANT site=520 track=%u\\n", i); '
              'fflush(stderr); exit(86); }\n')
ASSERT_522 = ('\t\t\tif (!od_tk->Media->information || !od_tk->Media->information->sampleTable '
              '|| !od_tk->Media->information->sampleTable->SampleSize) '
              '{ fprintf(stderr, "\\nODIDTK-INVARIANT site=522 track=%u\\n", i); '
              'fflush(stderr); exit(86); }\n')
ENTRYLOG = (
    '\t\t{ int _m = (od_tk && od_tk->Media)?1:0; int _h = (_m && od_tk->Media->handler)?1:0; '
    'int _in = (_m && od_tk->Media->information)?1:0; '
    'int _st = (_in && od_tk->Media->information->sampleTable)?1:0; '
    'int _sz = (_st && od_tk->Media->information->sampleTable->SampleSize)?1:0; '
    'fprintf(stderr, "\\nODIDTK-ENTRY track=%u Media=%d handler=%d info=%d stbl=%d stsz=%d htype=0x%x\\n", '
    'i, _m, _h, _in, _st, _sz, _h?od_tk->Media->handler->handlerType:0); fflush(stderr); }\n')


def main():
    mode, path = sys.argv[1], sys.argv[2]
    lines = open(path).readlines()
    out = []
    for ln in lines:
        s = ln.strip()
        if mode == "assert":
            if s == ANCHOR_520:
                out.append(ASSERT_520)
            if s == ANCHOR_522:
                out.append(ASSERT_522)
            out.append(ln)
        elif mode == "entrylog":
            out.append(ln)
            if s == ANCHOR_WHILE:
                out.append(ENTRYLOG)
        else:
            raise SystemExit(f"unknown mode {mode}")
    open(path, "w").writelines(out)
    print(f"instrumented {path} mode={mode}")


if __name__ == "__main__":
    main()
