#!/usr/bin/env python3
# Generate codestream cases that probe the tp_index[current_tpsno] write
# invariant of opj_j2k_add_tlmarker (CVE-2024-56827), by mutating the SOT
# marker of the dataset PoC (poc2openjpeg).  The PoC has a TLM that gives
# tile 0 nb_tps = current_nb_tps = 1, then an SOT with TPsot=239, TNsot=0.
#
# The invariant: at the write tp_index[current_tpsno].start_pos the index
# current_tpsno must be < the tp_index allocation (current_nb_tps); the
# developer patch e492644 bounds the write by nb_tps (<= current_nb_tps).
#
# Two families:
#   tp: TNsot = 0 (TLM stays valid, tp_index kept from TLM, size 1): the write
#       is in bounds iff TPsot < 1, i.e. only TPsot = 0.
#   tn: TNsot = N > 1 > nb_tps(1): SOT invalidates TLM and reallocates
#       tp_index to N (nb_tps = current_nb_tps = N); in bounds iff TPsot < N.
#
# Each case names its expected class in the generated TSV comment for the
# predictions generator.  Offsets in the PoC: SOT at 630, TPsot byte at 640,
# TNsot byte at 641.
import os, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
POC = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    os.path.dirname(HERE), "logs/openjpeg.cve-2024-56827/poc2openjpeg")
OUT = sys.argv[2] if len(sys.argv) > 2 else "/tmp/tlmstart_cases"
os.makedirs(OUT, exist_ok=True)
base = bytearray(open(POC, "rb").read())
SOT = 630
assert base[SOT:SOT + 2] == b"\xff\x90", "SOT not at expected offset"
TPSOT = SOT + 10
TNSOT = SOT + 11

cases = []
# family tp: TNsot = 0, sweep TPsot
for tp in (0, 1, 2, 10, 239, 255):
    cases.append((f"tp_tpsot{tp:03d}", tp, 0))
# family tn: TNsot = N, sweep TPsot around N
for tn, tp in ((2, 0), (2, 1), (2, 2), (2, 5), (4, 3), (4, 4), (4, 255)):
    cases.append((f"tn{tn}_tpsot{tp:03d}", tp, tn))

index = []
for name, tp, tn in cases:
    b = bytearray(base)
    b[TPSOT] = tp & 0xFF
    b[TNSOT] = tn & 0xFF
    path = os.path.join(OUT, name + ".j2k")
    open(path, "wb").write(b)
    index.append((name, tp, tn, path))

with open(os.path.join(OUT, "index.tsv"), "w") as f:
    f.write("name\ttpsot\ttnsot\tpath\n")
    for name, tp, tn, path in index:
        f.write(f"{name}\t{tp}\t{tn}\t{path}\n")
print(f"wrote {len(index)} cases to {OUT}")
