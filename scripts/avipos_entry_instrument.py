#!/usr/bin/env python3
"""Insert a once-per-process entry marker at the top of AVI_read_frame and
AVI_read_audio in src/media_tools/avilib.c, to prove from a log which inputs
reach the patched functions.  AVIRF-ENTER (video), AVIRA-ENTER (audio)."""
import sys
from pathlib import Path
p = Path(sys.argv[1]); s = p.read_text()
inc = "#include <gpac/internal/avilib.h>"
if "AVIPOS_ENTRY_INCLUDES" not in s:
    s = s.replace(inc, inc + "\n/* AVIPOS_ENTRY_INCLUDES */\n#include <stdio.h>\n", 1)
rf = "int AVI_read_frame(avi_t *AVI, u8 *vidbuf, int *keyframe)\n{\n"
assert s.count(rf) == 1
s = s.replace(rf, rf + "\t{ static int _e=0; if(!_e){_e=1; fprintf(stderr,\"AVIRF-ENTER\\n\"); fflush(stderr);} }\n", 1)
ra = "int AVI_read_audio(avi_t *AVI, u8 *audbuf, int bytes, int *continuous)\n{\n"
assert s.count(ra) == 1
s = s.replace(ra, ra + "\t{ static int _e=0; if(!_e){_e=1; fprintf(stderr,\"AVIRA-ENTER\\n\"); fflush(stderr);} }\n", 1)
p.write_text(s); print("entry-instrumented", p)
