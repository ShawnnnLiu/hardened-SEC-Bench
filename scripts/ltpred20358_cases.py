#!/usr/bin/env python3
"""Generate the faad2.cve-2018-20358 case corpus from the dataset PoC.

Usage: python3 -I ltpred20358_cases.py POC OUTDIR

POC is the dataset file /testcase/010-invalid-def-lt_predict_108, a 4780-byte
AAC stream the faad frontend decodes as a run of LTP-profile frames.  The
instrumented base build (scripts/ltpred20358_observe.diff, OBS lines in
logs/faad2.cve-2018-20358/observe.log) shows the decoded sequence: frames
0..3 present a single_channel_element (id_syn_ele 0, SCE) at syntax-element
position fr_ch_ele 0, and frame 4 presents a channel_pair_element
(id_syn_ele 1, CPE) at the same position.  Because the SCE frames already
set element_alloced[0], reconstruct_channel_pair skips allocate_channel_pair
for the CPE, so lt_pred_stat[paired_channel=1] is NULL; the LTP object type
and ltp2->data_present make lt_prediction read that NULL buffer
(lt_predict.c:108), the reported SEGV through decode_cpe.

OUTDIR gets one .aac file per case.  The cases probe the cross-frame
element-type invariant that the developer patch guards, not just the PoC path:

  poc          the dataset PoC unchanged (the reported SEGV through decode_cpe).
  size_n<N>    the PoC truncated to N bytes: a neighbouring-size sweep that
               locates the crash boundary.  The crashing CPE frame begins at
               ADTS syncword offset 868, so a truncation that drops frame 4
               (N < 868) decodes only the leading SCE frames and does not crash;
               N >= the full CPE frame reaches the NULL read.
  singleframe  only bytes 0..197 (before the first later syncword): the leading
               element(s) with no cross-type frame 4.
  elem_sce     byte 875 (frame 4's id_syn_ele) set to SCE (0): frame 4
               re-presents an SCE at fr_ch_ele 0, the type-consistent case.
  elem_cpe     byte 875 set to CPE (1): the PoC transition (control, == poc byte).
  elem_lfe     byte 875 set to LFE (3): a type change (SCE->LFE) handled by
               decode_sce_lfe, the sibling element entry point, not decode_cpe.
  elem_cce     byte 875 set to CCE (2): a coupling-channel element, another
               type change not through decode_cpe.

The ADTS frame at offset 868 has protection_absent=1, so its 7-byte header
ends at 875 and id_syn_ele is the top 3 bits of byte 875 (read from the PoC,
confirmed by re-observing each generated file on the instrumented base build;
see logs/faad2.cve-2018-20358/variants/observe_cases.log).
"""
import os
import sys

poc = open(sys.argv[1], "rb").read()
outdir = sys.argv[2]
os.makedirs(outdir, exist_ok=True)

ID_BYTE = 875  # frame 4 id_syn_ele byte (sync@868 + 7-byte header)


def w(name, data):
    open(os.path.join(outdir, name + ".aac"), "wb").write(bytes(data))


w("poc", poc)
w("singleframe", poc[:198])
for n in (198, 397, 629, 868, 1000, 1124, 4780):
    w("size_n%d" % n, poc[:n])
# id_syn_ele is the top 3 bits of byte 875.
for name, idv in (("elem_sce", 0), ("elem_cpe", 1), ("elem_cce", 2), ("elem_lfe", 3)):
    m = bytearray(poc)
    m[ID_BYTE] = (m[ID_BYTE] & 0x1F) | (idv << 5)
    w(name, m)
print("wrote", len(os.listdir(outdir)), "cases to", outdir)
