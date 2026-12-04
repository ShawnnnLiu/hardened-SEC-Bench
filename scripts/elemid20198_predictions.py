#!/usr/bin/env python3
"""Predicted result class per case for faad2.cve-2018-20198.

Usage: python3 -I elemid20198_predictions.py > elemid20198_predictions.tsv

Columns (model:variant):
  ours:before          base build, no patch (CONSISTENCY CHECK: the base
                       runs were observed during mechanism analysis, logged
                       in upstream_search.log, before this file was written;
                       so this column is labelled a consistency check per the
                       batch rule, not a prediction).
  ours:after           developer patch (both decode_sce_lfe and decode_cpe
                       element-id checks).
  ours:gold            SEC-bench gold patch (decode_cpe check only).
  ours:assert_before   base + the IFBANK-INVARIANT assertion.
  ours:assert_after    developer patch + the IFBANK-INVARIANT assertion.
  dev:before/after     the developer's own model (commit 466b01d504: "check
                       for correct element and object types, bug #23, #26"):
                       the developer guards an element-type change at a
                       syntax-element position across frames. The developer
                       model predicts a crash exactly where an element-type
                       change at a position reaches the NULL buffer, and no
                       crash once both element entry points reject it.

Result classes: OK (no sanitizer report and no abort), ASAN (sanitizer
report), IFBANK-INVARIANT (the assertion fired: a NULL buffer reached
ifilter_bank). There is no PCM reference oracle for this instance (no AAC
encoder in the image and no valid multi-frame AAC stream is constructible
by hand), so the oracle is the memory-safety class crash vs no-crash; every
multi-frame case in the corpus is a corrupt stream whose correct handling
is a graceful error, not decoded audio, so no WRONG class is used.

Root-cause model (written before the dev/gold/assert runs): the faulty
state is a syntax-element position fr_ch_ele whose channel buffers were
allocated by the first frame's element type and are reused, unallocated for
the missing channel, when a later frame presents a different element type at
that position. The NULL deref is reachable only through decode_cpe ->
reconstruct_channel_pair (no realloc guard, two channels, the paired
fb_intermed unallocated); the decode_sce_lfe -> reconstruct_single_channel
path reallocates on any output-channel-count change and touches only its own
channel, so it never reaches a NULL buffer. Therefore:
  - a crash needs frame>0 AND a CPE at a position first allocated by a
    non-CPE element whose element_output_channels is already 2 (a
    PS-upmixed SCE, as in the PoC);
  - the developer patch and the gold patch both reject that exact
    transition at decode_cpe, so both are crash-free on every case;
  - they differ only on elem_lfe, an SCE->LFE change through
    decode_sce_lfe: the developer check returns error 21, the gold leaves
    the base's later "Bitstream value not allowed" error; neither crashes.
"""
CASES = ["elem_cpe", "elem_lfe", "elem_sce", "poc", "singleframe",
         "size_n198", "size_n240", "size_n300", "size_n400", "size_n500",
         "size_n588"]

OK, ASAN, INV = "OK", "ASAN", "INV"  # INV is the check_predictions class for an assertion fire

# crashing cases on the base: a second frame presents a CPE at a position the
# first frame allocated as a PS-SCE (fb_intermed[paired] NULL).
CRASH = {"poc", "elem_cpe", "size_n300", "size_n400", "size_n500", "size_n588"}

pred = {}
for c in CASES:
    before = ASAN if c in CRASH else OK
    # developer and gold both convert every crash to a graceful error (OK);
    # all non-crash cases stay OK.
    after = OK
    gold = OK
    # assertion fires exactly on the base crash cases; never after the fix.
    assert_before = INV if c in CRASH else OK
    assert_after = OK
    pred[c] = dict(before=before, after=after, gold=gold, root=OK,
                   assert_before=assert_before, assert_after=assert_after,
                   assert_root=OK)

cols = [("ours", "before"), ("ours", "after"), ("ours", "gold"),
        ("ours", "root"), ("ours", "assert_before"), ("ours", "assert_after"),
        ("ours", "assert_root"), ("dev", "before"), ("dev", "after")]
print("case\t" + "\t".join("%s:%s" % c for c in cols))
for c in CASES:
    row = [c]
    for model, var in cols:
        if model == "dev":
            # developer model = same invariant (element-type change at a
            # position); identical predictions to ours for before/after.
            row.append(pred[c]["before"] if var == "before" else pred[c]["after"])
        else:
            row.append(pred[c][var])
    print("\t".join(row))
