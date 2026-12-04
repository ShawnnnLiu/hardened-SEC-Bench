#!/usr/bin/env python3
"""Emit scripts/avipos_predictions.tsv for gpac.cve-2023-4682.

Models
  ours: the read-index-desync invariant.  A buffered AVI_read_frame call must
    advance AVI->video_pos, and each AVI_read_audio read must advance
    audio_posb, before the read is attempted, so that a short read keeps the
    read index equal to the caller's buffer index (cur_frame / aud_frame).
    The base advances only after a successful read, so a frame whose declared
    len runs past EOF makes the next frame read a mismatched length into the
    wrong-sized packet buffer (heap-buffer-overflow).
  dev: the developer's written explanation, commit b1042c3ee "fixed #2574" and
    issue #2574 "heap-buffer-overflow in function avi_read media_tools/
    avilib.c:67", which describe the video avi_read overflow only and do not
    mention the audio path.

Variants
  before / after        plain base and developer-patched builds (consistency
                        checks: these builds existed before this file; see
                        logs/gpac.cve-2023-4682/predictions.log).
  assert_before / assert_after
                        the same builds instrumented by
                        scripts/avipos_instrument.py (markers AVIVIDPOS-
                        INVARIANT, AVIAUDPOS-INVARIANT).  These predictions are
                        pre-registered: written before the instrumented build
                        is produced or run.

Classes: OK (ran, no sanitizer report, no marker), ASAN, INV (a marker fired),
WRONG (other non-clean outcome).  "-" means no prediction.
"""
import sys

CASES = ["poc", "v_fixlen", "v_altframe", "a_bigonly", "ctrl_v", "ctrl_a"]

# ours
ours = {
    "before":        {"poc":"ASAN","v_fixlen":"OK","v_altframe":"ASAN","a_bigonly":"ASAN","ctrl_v":"OK","ctrl_a":"OK"},
    "after":         {"poc":"OK","v_fixlen":"OK","v_altframe":"OK","a_bigonly":"OK","ctrl_v":"OK","ctrl_a":"OK"},
    "assert_before": {"poc":"INV","v_fixlen":"OK","v_altframe":"INV","a_bigonly":"INV","ctrl_v":"OK","ctrl_a":"OK"},
    "assert_after":  {"poc":"OK","v_fixlen":"OK","v_altframe":"OK","a_bigonly":"OK","ctrl_v":"OK","ctrl_a":"OK"},
}
# dev model: video avi_read only; silent on the audio path (a_bigonly).
dev = {
    "before":        {"poc":"ASAN","v_fixlen":"OK","v_altframe":"ASAN","a_bigonly":"OK","ctrl_v":"OK","ctrl_a":"OK"},
    "after":         {"poc":"OK","v_fixlen":"OK","v_altframe":"OK","a_bigonly":"OK","ctrl_v":"OK","ctrl_a":"OK"},
    "assert_before": {"poc":"INV","v_fixlen":"OK","v_altframe":"INV","a_bigonly":"OK","ctrl_v":"OK","ctrl_a":"OK"},
    "assert_after":  {"poc":"OK","v_fixlen":"OK","v_altframe":"OK","a_bigonly":"OK","ctrl_v":"OK","ctrl_a":"OK"},
}

cols = [("ours", v) for v in ["before","after","assert_before","assert_after"]] + \
       [("dev",  v) for v in ["before","after","assert_before","assert_after"]]
hdr = ["case"] + [f"{m}:{v}" for (m, v) in cols]
print("\t".join(hdr))
tab = {"ours": ours, "dev": dev}
for c in CASES:
    row = [c] + [tab[m][v][c] for (m, v) in cols]
    print("\t".join(row))
