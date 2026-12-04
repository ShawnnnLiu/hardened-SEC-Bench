#!/usr/bin/env python3
"""Insert invariant markers into src/media_tools/avilib.c for gpac.cve-2023-4682.

Usage: avipos_instrument.py <path to avilib.c>  (edits in place)

Two markers, placed at anchors that exist in both the base and the
developer-patched source so the same instrumentation builds on either:

AVIVIDPOS-INVARIANT  AVI_read_frame buffered path: capture video_pos just
  before the fseek; if a buffered avi_read returns short while video_pos has
  not advanced past that captured value, the read index has desynced from the
  caller's cur_frame (the buffer index) -> abort.  The base increments
  video_pos only after a successful read, so the error return fires the marker;
  the patch increments before the read, so it does not.

AVIAUDPOS-INVARIANT  AVI_read_audio loop: capture audio_posb just before the
  fseek; if avi_read returns short while audio_posb has not advanced, the read
  offset has desynced -> abort.  Same base/patch distinction.
"""
import sys, re
from pathlib import Path

p = Path(sys.argv[1])
s = p.read_text()

# includes for fprintf/abort
inc_anchor = "#include <gpac/internal/avilib.h>"
if "AVIPOS_INSTR_INCLUDES" not in s:
    s = s.replace(inc_anchor,
        inc_anchor + "\n/* AVIPOS_INSTR_INCLUDES */\n#include <stdio.h>\n#include <stdlib.h>\n", 1)

# ---- video: AVI_read_frame ----
vid_fseek = "\tgf_fseek(AVI->fdes, AVI->video_index[AVI->video_pos].pos, SEEK_SET);"
assert s.count(vid_fseek) == 1, "video fseek anchor not unique"
s = s.replace(vid_fseek,
    "\tint _avipos_vp0 = AVI->video_pos; /* AVIPOS */\n" + vid_fseek, 1)

vid_err = ("\tif (avi_read(AVI->fdes,vidbuf,n) != (u32) n)\n\t{\n"
           "\t\tAVI_errno = AVI_ERR_READ;")
assert s.count(vid_err) == 1, "video error anchor not unique"
s = s.replace(vid_err,
    "\tif (avi_read(AVI->fdes,vidbuf,n) != (u32) n)\n\t{\n"
    "\t\tif (vidbuf && AVI->video_pos == _avipos_vp0) { fprintf(stderr, \"AVIVIDPOS-INVARIANT video_pos=%d not advanced on short read n=%d\\n\", AVI->video_pos, n); fflush(stderr); abort(); }\n"
    "\t\tAVI_errno = AVI_ERR_READ;", 1)

# ---- audio: AVI_read_audio ----
aud_fseek = "\t\tgf_fseek(AVI->fdes, pos, SEEK_SET);"
assert s.count(aud_fseek) == 1, "audio fseek anchor not unique"
s = s.replace(aud_fseek,
    "\t\ts64 _avipos_apb0 = AVI->track[AVI->aptr].audio_posb; /* AVIPOS */\n" + aud_fseek, 1)

aud_err = ("\t\t\tGF_LOG(GF_LOG_ERROR, GF_LOG_CONTAINER, (\"[avilib] XXX pos = %\"LLD\", ret = %\"LLD\", todo = %ld\\n\", pos, ret, todo));")
assert s.count(aud_err) == 1, "audio error anchor not unique"
s = s.replace(aud_err,
    aud_err + "\n\t\t\tif (AVI->track[AVI->aptr].audio_posb == _avipos_apb0) { fprintf(stderr, \"AVIAUDPOS-INVARIANT audio_posb=%d not advanced on short read todo=%ld\\n\", AVI->track[AVI->aptr].audio_posb, todo); fflush(stderr); abort(); }", 1)

p.write_text(s)
print("instrumented", p)
