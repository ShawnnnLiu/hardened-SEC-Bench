#!/usr/bin/env python3
"""Generate the faad2.cve-2018-20198 case corpus from the dataset PoC.

Usage: python3 -I elemid20198_cases.py POC OUTDIR

POC is the dataset file /testcase/002-null-point-filtbank_246 (an ADTS AAC
stream that is one 198-byte frame of SCE/LFE elements, padded, with two
later ADTS syncwords at offsets 258 and 385 that the frontend re-syncs to
as a second decoder call). OUTDIR gets one .aac file per case. The cases
probe the cross-frame element-type invariant that the developer patch
guards, not just the PoC path:

  poc          the dataset PoC unchanged (frame 0 SCE+LFE, frame 1 CPE at
               fr_ch_ele 0): the reported NULL deref through decode_cpe.
  size_n<N>    the PoC truncated to N bytes: a neighbouring-size sweep that
               locates the crash boundary (the second frame begins past
               offset 258, so N<=240 has no second frame).
  singleframe  only the first 198-byte ADTS frame (no second frame).
  elem_sce     byte 265 (frame 1's first id_syn_ele) set to SCE (0): frame 1
               re-presents an SCE at fr_ch_ele 0, the type-consistent case.
  elem_cpe     byte 265 set to CPE (1): the same transition as the PoC.
  elem_lfe     byte 265 set to LFE (3): a type change (SCE->LFE) that goes
               through decode_sce_lfe, the sibling of the reported function.

Every generated file's element/frame sequence is confirmed on the
instrumented base build (logs/.../variants/assert_before.raw and the OBS
run in upstream_search.log); the byte offsets above are read from the PoC.
"""
import os
import sys

poc = open(sys.argv[1], "rb").read()
outdir = sys.argv[2]
os.makedirs(outdir, exist_ok=True)


def w(name, data):
    open(os.path.join(outdir, name + ".aac"), "wb").write(bytes(data))


w("poc", poc)
w("singleframe", poc[:198])
for n in (198, 240, 300, 400, 500, 588):
    w("size_n%d" % n, poc[:n])
# frame 1 begins at ADTS syncword offset 258; protection_absent=1 so the
# 7-byte header ends at 265 and id_syn_ele is the top 3 bits of byte 265.
for name, idv in (("elem_sce", 0), ("elem_cpe", 1), ("elem_lfe", 3)):
    m = bytearray(poc)
    m[265] = (m[265] & 0x1F) | (idv << 5)
    w(name, m)
print("wrote", len(os.listdir(outdir)), "cases to", outdir)
