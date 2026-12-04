#!/usr/bin/env python3
"""Predicted result class per case for faad2.cve-2018-20358.

Usage: python3 -I ltpred20358_predictions.py > ltpred20358_predictions.tsv

Columns (model:variant):
  ours:before          base build, no patch.
  ours:after           developer patch (both decode_sce_lfe and decode_cpe
                       element-id checks, upstream 466b01d504).
  ours:gold            SEC-bench gold patch (decode_cpe check only).
  ours:assert_before   base + the LTPRED-INVARIANT assertion.
  ours:assert_after    developer patch + the LTPRED-INVARIANT assertion.
  dev:before/after     the developer's own model (commit 466b01d504,
                       "syntax.c: check for syntax element inconsistencies"):
                       a syntax element must not change type at a position
                       across frames, and both element entry points must
                       reject the change.

Timeline (honest, per the batch rule that a run which came first is a
consistency check, not a prediction): the oracle, an instrumented base build
(scripts/ltpred20358_observe.diff), was run first and established the OVER
set and the full mechanism (logs/faad2.cve-2018-20358/observe.log and
logs/faad2.cve-2018-20358/variants/observe_cases.log).  The judged variant
runs (before, after, gold, assert_before, assert_after) were then executed
during mechanism analysis, before this file was written.  So every column
here is a CONSISTENCY CHECK against the oracle-derived model, not a
pre-registered prediction; the model is nonetheless falsifiable (any crash
case not in CRASH, any crash after the fix, any marker fire off the CRASH
set would contradict it).

Result classes: OK (no sanitizer report, no abort), ASAN (sanitizer report),
INV (the LTPRED-INVARIANT assertion fired: a NULL lt_pred_stat reached the
read in lt_prediction).  There is no PCM reference oracle (no AAC encoder in
the image, no valid multi-frame AAC stream constructible by hand), so the
oracle is the memory-safety class crash vs no-crash; every multi-frame case
is a corrupt stream whose correct handling is a graceful error, so no WRONG
class is used.

Root-cause model: the faulty state is a syntax-element position fr_ch_ele
whose per-channel state (lt_pred_stat[]) was allocated by the first frame's
element type and reused, unallocated for the missing channel, when a later
frame presents a different element type at that position.  The reported NULL
read is reachable through decode_cpe -> reconstruct_channel_pair: the pair
skips allocate_channel_pair when element_alloced[fr_ch_ele] is already set by
a leading SCE, so lt_pred_stat[paired_channel] is NULL, and with the LTP
object type and ltp2->data_present, lt_prediction reads it (lt_predict.c:108).
The oracle run shows a crash needs: a CPE at a position first allocated by a
leading SCE (frame>0, element_alloced set), the LTP object type, and
ltp2->data_present.  The decode_sce_lfe -> reconstruct_single_channel path
reallocates on any output-channel-count change and reads only its own
channel's lt_pred_stat, allocated by allocate_single_channel, so it does not
reach a NULL (witness elem_lfe, an SCE->LFE change, no crash on any build).
Therefore the developer patch and the gold patch both reject the reported
decode_cpe transition, so both are crash-free on every case; they differ only
on elem_lfe (SCE->LFE through decode_sce_lfe): the developer's decode_sce_lfe
check returns error 21, the gold leaves the base's later "Bitstream value not
allowed" error; neither crashes.
"""
CASES = ["elem_cce", "elem_cpe", "elem_lfe", "elem_sce", "poc", "singleframe",
         "size_n198", "size_n397", "size_n629", "size_n868", "size_n1000",
         "size_n1124", "size_n4780"]

OK, ASAN, INV = "OK", "ASAN", "INV"

# crashing cases on the base: a CPE at a position allocated by a leading SCE
# reaches the NULL lt_pred_stat read (confirmed by the oracle observe build).
CRASH = {"poc", "elem_cpe", "size_n1000", "size_n1124", "size_n4780"}

pred = {}
for c in CASES:
    before = ASAN if c in CRASH else OK
    after = OK           # dev patch rejects the decode_cpe transition
    gold = OK            # gold (decode_cpe check) also rejects it
    assert_before = INV if c in CRASH else OK
    assert_after = OK
    pred[c] = dict(before=before, after=after, gold=gold,
                   assert_before=assert_before, assert_after=assert_after)

cols = [("ours", "before"), ("ours", "after"), ("ours", "gold"),
        ("ours", "assert_before"), ("ours", "assert_after"),
        ("dev", "before"), ("dev", "after")]
print("case\t" + "\t".join("%s:%s" % c for c in cols))
for c in CASES:
    row = [c]
    for model, var in cols:
        row.append(pred[c][var])
    print("\t".join(row))
