#!/usr/bin/env python3
"""Derive the predicted result class of the single probe input (the dataset
PoC, an SCE frame followed by a CPE frame reusing element slot 0) under two
models, and print scripts/elemid20362_predictions.tsv.

Timeline: the variant builds were run before this file was written, so the
columns are a consistency check of the stated root cause against the logs,
not a pre-registered prediction (BRIEF point 4).

Root-cause model ("ours"): the reported NULL dereference needs an element
slot whose element_alloced flag was set by a first-frame SCE (which, under
Parametric Stereo, allocates only fb_intermed[channel] while leaving
fb_intermed[channel+1] NULL) and then reused by a later CPE frame, so the
channel-pair filter bank reads the NULL second-channel buffer.  The invariant
is that the syntactic element type at a slot is constant across frames; the
developer check in decode_cpe rejects the stream (error 21) before
reconstruct_channel_pair runs.  Therefore:
  - a build with the decode_cpe element_id check present rejects the PoC
    (WRONG = the error-21 rejection, no sanitizer report);
  - a build without that check crashes (ASAN), regardless of the decode_sce_lfe
    check or the unrelated sbr_hfadj.c clamps, because the PoC's faulty frame
    is a CPE and reaches reconstruct_channel_pair through decode_cpe;
  - the instrumented base build fires the FBINTERMED-INVARIANT marker (INV);
  - the instrumented developer build rejects before the marker point (WRONG);
  - the root-cause build (root, developer element-id fix in the sentinel
    INVALID_ELEMENT_ID form that avoids the patch-introduced regression) and
    its instrumented variant (assert_root) reject the PoC exactly as the
    developer build does (WRONG), because the PoC is a genuine SCE-to-CPE type
    change that every form of the guard rejects; the root patch's advantage
    (accepting a valid stream whose element layout first grows after frame 0)
    is not witnessed on the PoC and could not be built here.

Developer model ("dev"): the commit message of pull request #33 and issue #26
state that a slot's element type must stay consistent between frames; the
developer predicts the base crash (ASAN) and that the added checks make the
decoder reject the inconsistent stream (WRONG) on the developer build.  The
developer model is only defined for the base and the full developer build.
"""
COLS = [
    "ours:before", "ours:after", "ours:gold", "ours:min",
    "ours:assert_before", "ours:assert_after",
    "ours:no_sbr", "ours:cpe_only", "ours:sce_only", "ours:no_cpe",
    "ours:root", "ours:assert_root",
    "dev:before", "dev:after",
]
PRED = {
    "ours:before": "ASAN",
    "ours:after": "WRONG",
    "ours:gold": "WRONG",
    "ours:min": "WRONG",
    "ours:assert_before": "INV",
    "ours:assert_after": "WRONG",
    "ours:no_sbr": "WRONG",
    "ours:cpe_only": "WRONG",
    "ours:sce_only": "ASAN",
    "ours:no_cpe": "ASAN",
    "ours:root": "WRONG",
    "ours:assert_root": "WRONG",
    "dev:before": "ASAN",
    "dev:after": "WRONG",
}
print("case\t" + "\t".join(COLS))
print("poc\t" + "\t".join(PRED[c] for c in COLS))
