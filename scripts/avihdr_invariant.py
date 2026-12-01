#!/usr/bin/env python3
"""Instrument avi_parse_input_file (src/media_tools/avilib.c) with an
AVIHDR-INVARIANT marker at the three read sites the CVE-2023-4758 developer
patch bounds, for gpac.cve-2023-4758.

Usage, inside a SEC-bench gpac container: python3 avihdr_invariant.py SRC
where SRC is the path to avilib.c (default /src/gpac/src/media_tools/avilib.c).

At each site a check is inserted immediately before the over-reading read
(the point ASAN flags on the base build). If the pending read would run
past hdrl_len the process prints AVIHDR-INVARIANT <site> and _exit(91),
preempting the heap-buffer-overflow. The checks are placed after the
developer patch's ERR_EXIT would fire, so on the base build they are
reached for the over-reading inputs and on the developer-patch build the
patch's ERR_EXIT bails out first and the marker is never reached. The
anchor lines are unchanged by the developer patch, so the same
instrumentation applies to the base and to the patched tree. The check
compares computed lengths only; it does not perform the over-reading read.
"""
import sys
from pathlib import Path

MARK = '{{ if ({cond}) {{ fprintf(stderr, "AVIHDR-INVARIANT {site}\\n"); fflush(stderr); _exit(91); }} }}'

SITES = [
    # (anchor line found verbatim, inserted check placed just before it)
    ("if (AVI->bitmap_info_header != NULL)",
     "(u64)i + (u64)str2ulong((unsigned char *)&bih.bi_size) > (u64)hdrl_len",
     "strf"),
    ("for (j=0; j<AVI->video_superindex->nEntriesInUse; ++j) {",
     "(u64)(hdrl_len - i) < 32 + (u64)AVI->video_superindex->nEntriesInUse*16",
     "indxV"),
    ("for (j=0; j<AVI->track[AVI->aptr].audio_superindex->nEntriesInUse; ++j) {",
     "(u64)(hdrl_len - i) < 32 + (u64)AVI->track[AVI->aptr].audio_superindex->nEntriesInUse*16",
     "indxA"),
]


def main():
    src = Path(sys.argv[1] if len(sys.argv) > 1 else "/src/gpac/src/media_tools/avilib.c")
    text = src.read_text()
    if "unistd.h" not in text:
        text = "#include <unistd.h>\n" + text
    if "AVIHDR-INVARIANT" in text:
        print("already instrumented")
        return
    lines = text.splitlines(keepends=True)
    out = []
    done = {s[2]: 0 for s in SITES}
    for line in lines:
        stripped = line.strip()
        for anchor, cond, site in SITES:
            if stripped == anchor and done[site] == 0:
                indent = line[:len(line) - len(line.lstrip())]
                out.append(indent + MARK.format(cond=cond, site=site) + "\n")
                done[site] += 1
                break
        out.append(line)
    missing = [s for s, n in done.items() if n == 0]
    if missing:
        sys.exit(f"anchors not found for sites: {missing}")
    src.write_text("".join(out))
    print("instrumented sites:", ", ".join(done))


if __name__ == "__main__":
    main()
