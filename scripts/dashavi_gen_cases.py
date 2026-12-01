#!/usr/bin/env python3
"""Generate neighbouring-input cases for gpac.cve-2023-4681 from the PoC files
and valid suite media, to probe each mechanism beyond the four PoC witnesses.

Usage: python3 -I dashavi_gen_cases.py POCDIR MEDIADIR OUTDIR

POCDIR holds crash000004/7/14/69; MEDIADIR is the external_media mirror;
OUTDIR receives the generated case files.  No exploitation is studied; the
cases only vary the condition that creates the faulty state.
"""
import shutil, struct, sys
from pathlib import Path

pocdir, media, out = (Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]))
out.mkdir(parents=True, exist_ok=True)

avi = (pocdir / "crash000004").read_bytes()      # AVI with a short idx1 chunk
ps  = (pocdir / "crash000069").read_bytes()       # MPEG-PS, video PES, no seq header

# ---- avilib: truncate the idx1 data at several points, plus an intact-index control ----
i = avi.find(b"idx1")
data0 = i + 8                                      # first byte of idx1 data
# truncations: 0, 16 and 32 idx data bytes present, declared size left huge -> short read
(out / "avi_idx_trunc0").write_bytes(avi[:data0 + 0])
(out / "avi_idx_trunc16").write_bytes(avi[:data0 + 16])
(out / "avi_idx_trunc32").write_bytes(avi[:data0 + 32])
# intact control: set the idx1 declared size to 32 bytes, which are present, so avi_read succeeds
avail = len(avi) - data0
sz = 32 if avail >= 32 else (avail // 16) * 16
intact = bytearray(avi)
intact[i + 4:i + 8] = struct.pack("<I", sz)
(out / "avi_idx_intact").write_bytes(bytes(intact))

# ---- mpeg2_ps: two perturbations that keep a video PES with no valid seq header, plus a valid control ----
# perturb bytes in the video payload (after the 12-byte lead-in), not the PES start code
pa = bytearray(ps); pa[0x40] = (pa[0x40] + 0x55) & 0xff; pa[0x41] = 0x00
(out / "ps_badseq_a").write_bytes(bytes(pa))
pb = bytearray(ps); pb[0x80] = (pb[0x80] ^ 0xff) & 0xff; pb[0x81] = 0xff
(out / "ps_badseq_b").write_bytes(bytes(pb))

# ---- valid controls copied from the suite media ----
shutil.copy(media / "noFragsDefault" / "counter-bifs-10sec-160x102-bipbop_420_avc.mp4",
            out / "dash_valid_mp4")
# a valid program stream control is chosen by the caller after a hang/crash smoke test
print("generated:", sorted(p.name for p in out.iterdir()))
