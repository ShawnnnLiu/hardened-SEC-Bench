#!/usr/bin/env python3
"""Add, on top of the developer patch, the upstream hdrl-read bounds that
avi_parse_input_file still lacks for gpac.cve-2023-4758, to build the
root-cause patch. Run inside a container whose tree already has the
developer patch applied.

Usage: python3 avihdr_root.py SRC
where SRC defaults to /src/gpac/src/media_tools/avilib.c.

Three checks are inserted, each immediately before a read that over-reads a
short hdrl on the developer build (the flagged memory-safety leftover). They
are copied verbatim from upstream master, which added them in separate later
commits (915f9da fixes #3120, 6ea320dc "prevent heap overflow"):
  vids strh: guard the fixed-offset reads and the 60-byte alAVISTREAMHEADER copy
  auds strh: the same guard on the audio branch
  strf bih:  guard the first 40-byte alBITMAPINFOHEADER copy
Only hdrl reads inside avi_parse_input_file are touched; no other function
is changed.
"""
import sys
from pathlib import Path

INSERTS = [
    ("memcpy(AVI->compressor,hdrl_data+i+4,4);",
     "if ( (i+32+4>hdrl_len) || (i+sizeof(alAVISTREAMHEADER))>hdrl_len ) ERR_EXIT(AVI_ERR_READ)"),
    ("AVI->track[AVI->aptr].audio_bytes = str2ulong(hdrl_data+i+32)*avi_sampsize(AVI, 0);",
     "if ( (i+44+4>hdrl_len) || (i+sizeof(alAVISTREAMHEADER))>hdrl_len ) ERR_EXIT(AVI_ERR_READ)"),
    ("memcpy(&bih, hdrl_data + i, sizeof(alBITMAPINFOHEADER));",
     "if (i+sizeof(alBITMAPINFOHEADER)>hdrl_len) ERR_EXIT(AVI_ERR_READ)"),
]


def main():
    src = Path(sys.argv[1] if len(sys.argv) > 1 else "/src/gpac/src/media_tools/avilib.c")
    lines = src.read_text().splitlines(keepends=True)
    out, done = [], {a: 0 for a, _ in INSERTS}
    for line in lines:
        s = line.strip()
        for anchor, check in INSERTS:
            if s == anchor and done[anchor] == 0:
                indent = line[:len(line) - len(line.lstrip())]
                out.append(indent + check + "\n")
                done[anchor] += 1
                break
        out.append(line)
    missing = [a for a, n in done.items() if n == 0]
    if missing:
        sys.exit("anchors not found: " + "; ".join(missing))
    src.write_text("".join(out))
    print("inserted", len(INSERTS), "hdrl-read bounds")


if __name__ == "__main__":
    main()
