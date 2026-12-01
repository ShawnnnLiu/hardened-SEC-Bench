#!/usr/bin/env python3
"""Insert a HEVC-INVARIANT marker into gp_rtp_builder_do_hevc.

Usage: python3 hevchint_instrument.py SRC MODE

SRC is src/ietf/rtp_pck_mpeg4.c inside a build container.  MODE is:
  before  insert the marker right after the do_hevc guard `if (!nalu) return
          GF_OK;` on the base source, so it fires the moment a NAL unit of
          size < 2 reaches the payload-header construction;
  after   insert the marker right after the developer fix line
          `if (nalu_size<2) return GF_NON_COMPLIANT_BITSTREAM;` in do_hevc,
          where it is unreachable for nalu_size < 2 because the fix returns
          first.
The marker prints `HEVC-INVARIANT nalu_size=<n>` to stderr and calls
exit(86).  stdlib.h is included for exit().
"""
import sys

MARK = ('\tif (nalu_size<2) { fprintf(stderr, "HEVC-INVARIANT nalu_size=%u\\n",'
        ' (unsigned)nalu_size); fflush(stderr); exit(86); }\n')


def main():
    src, mode = sys.argv[1], sys.argv[2]
    lines = open(src).read().splitlines(keepends=True)
    if not any("#include <stdlib.h>" in l for l in lines):
        for i, l in enumerate(lines):
            if l.startswith("#include <gpac/constants.h>"):
                lines.insert(i + 1, "#include <stdlib.h>\n")
                break
    # find the three "if (!nalu) return GF_OK;" lines; the 2nd is do_hevc
    guards = [i for i, l in enumerate(lines) if "if (!nalu) return GF_OK;" in l]
    assert len(guards) == 3, guards
    hevc = guards[1]
    if mode == "before":
        lines.insert(hevc + 1, MARK)
    elif mode == "after":
        # the fix line sits just below the guard in do_hevc
        for j in range(hevc, hevc + 4):
            if "nalu_size<2) return GF_NON_COMPLIANT" in lines[j]:
                lines.insert(j + 1, MARK)
                break
        else:
            sys.exit("fix line not found in do_hevc")
    else:
        sys.exit("mode must be before or after")
    open(src, "w").write("".join(lines))
    print(f"instrumented {src} mode={mode}")


if __name__ == "__main__":
    main()
