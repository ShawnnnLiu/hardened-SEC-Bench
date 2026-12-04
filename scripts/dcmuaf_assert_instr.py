#!/usr/bin/env python3
"""Instrument coders/dcm.c RelinquishDCMMemory with the double-free marker.

Usage: python3 dcmuaf_assert_instr.py PATH_TO_dcm.c

Adds, at the head of RelinquishDCMMemory (a line the developer patch does
not touch, so the same instrumentation applies to the base and to the
patched tree), a check that prints DCMFREE-INVARIANT and exits cleanly the
second time the function is entered with the same non-NULL stream_info
pointer, that is, the moment a second RelinquishDCMMemory would free the
already-freed allocation set.  The marker fires before the faulty read, so
the instrumented run stops with the marker instead of a sanitizer report.
"""
import sys
from pathlib import Path

MARK = r"""{
  {
    static void *dcmuaf_last_stream_info = (void *) 0;
    if ((stream_info != (DCMStreamInfo *) 0) &&
        ((void *) stream_info == dcmuaf_last_stream_info))
      {
        (void) fprintf(stderr,
          "DCMFREE-INVARIANT second relinquish of stream_info=%p\n",
          (void *) stream_info);
        (void) fflush(stderr);
        _exit(0);
      }
    dcmuaf_last_stream_info = (void *) stream_info;
  }
"""

ANCHOR = """static inline void RelinquishDCMMemory(DCMInfo *info,DCMMap *map,
  DCMStreamInfo *stream_info,LinkedListInfo *stack,unsigned char *data)
{
"""


def main():
    p = Path(sys.argv[1])
    s = p.read_text()
    if "DCMFREE-INVARIANT" in s:
        sys.exit("already instrumented")
    if s.count(ANCHOR) != 1:
        sys.exit(f"anchor found {s.count(ANCHOR)} times, expected 1")
    s = s.replace(ANCHOR, ANCHOR[:-2] + MARK, 1)
    p.write_text(s)
    print("instrumented", p)


if __name__ == "__main__":
    main()
