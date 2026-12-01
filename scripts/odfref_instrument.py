#!/usr/bin/env python3
"""Instrument Media_RewriteODFrame of src/isomedia/media_odf.c in place.

Inserts an invariant check immediately before every access of the form
    gf_isom_get_track_from_id(mdia->mediaTrack->moov, mpod->trackIDs[<IDX> - 1])
in Media_RewriteODFrame (three sites, one per OD-command branch). The check
reads the 1-based reference <IDX> that is about to index mpod->trackIDs and,
if mpod->trackIDs is non-NULL and <IDX> is out of the range [1, trackIDCount],
prints a fixed marker line

    ODFREF-INVARIANT branch<N> idx=<IDX> count=<trackIDCount>

to stderr and, when the environment variable ODFREF_ASSERT is set, stops the
process with _exit(86) before the dereference. The check is a pure read of
the index value; it changes nothing else.

Placed before the access, the check fires on the base build exactly when an
out-of-range reference reaches the dereference (the fault), and on the
developer-patched build it sits after the patch's own skip guard, so it is
reached only with in-range references and fires on nothing. The same script
instruments either build; run it after the developer patch for the
assert_dev variant and on the base tree for assert_before.

Usage: python3 scripts/odfref_instrument.py PATH/TO/media_odf.c
"""
import re
import sys
from pathlib import Path

ACCESS = re.compile(
    r"gf_isom_get_track_from_id\(mdia->mediaTrack->moov, mpod->trackIDs\[(.+?) - 1\]\)")


def main():
    path = Path(sys.argv[1])
    lines = path.read_text().splitlines(keepends=True)
    out = []
    branch = 0
    # ensure the headers for fprintf/_exit/getenv are available
    inserted_hdr = False
    for line in lines:
        if not inserted_hdr and line.startswith("#include"):
            out.append(line)
            out.append("#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\n")
            inserted_hdr = True
            continue
        m = ACCESS.search(line)
        if m and "ODFREF-INVARIANT" not in line:
            branch += 1
            idx = m.group(1)
            indent = re.match(r"\s*", line).group(0)
            check = (
                f"{indent}{{ u32 _odfref_idx = (u32)({idx}); "
                f"if (mpod->trackIDs && (_odfref_idx < 1 || _odfref_idx > mpod->trackIDCount)) "
                f'{{ fprintf(stderr, "\\nODFREF-INVARIANT branch{branch} idx=%u count=%u\\n", '
                f"_odfref_idx, mpod->trackIDCount); fflush(stderr); "
                f'if (getenv("ODFREF_ASSERT")) _exit(86); }} }}\n')
            out.append(check)
        out.append(line)
    if branch != 3:
        sys.exit(f"expected 3 access sites, instrumented {branch}")
    path.write_text("".join(out))
    print(f"instrumented {branch} sites in {path}")


if __name__ == "__main__":
    main()
