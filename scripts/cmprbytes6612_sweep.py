#!/usr/bin/env python3
"""In-container byte sweep for libredwg.cve-2020-6612.

Runs the shipped examples/dwg2svg2 on copies of the dataset PoC with one byte
changed, over a file region, and reports which mutations produce an
AddressSanitizer report inside the r2007 decompression path
(copy_compressed_bytes / decompress_r2007). Used to find whether a memory-safety
over-read remains reachable on the developer-patched build.

Usage (inside a built container):
  cmprbytes6612_sweep.py <poc> <bin> <start> <len> <vals> [--only-decomp] [--max N]
    <vals>  comma-separated byte values to try at each position, or "FF"
Prints one line per mutation that yields a decompression-path sanitizer report:
  HIT pos=<file offset> val=<byte> frames=<fn>
and a final SUMMARY line.
"""
import subprocess, sys, os, re

poc, binp = sys.argv[1], sys.argv[2]
start, length = int(sys.argv[3]), int(sys.argv[4])
vals = [0xFF] if sys.argv[5] == "FF" else [int(x, 0) for x in sys.argv[5].split(",")]
only_decomp = "--only-decomp" in sys.argv
maxn = None
if "--max" in sys.argv:
    maxn = int(sys.argv[sys.argv.index("--max") + 1])

data = bytearray(open(poc, "rb").read())
env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=0:exitcode=99")
tmp = os.environ.get("SWEEP_TMP", "/tmp/cmprbytes6612_mut")
DECOMP = re.compile(r"copy_compressed_bytes|decompress_r2007")
hits = 0
runs = 0
for pos in range(start, start + length):
    orig = data[pos]
    for v in vals:
        if v == orig:
            continue
        data[pos] = v
        open(tmp, "wb").write(data)
        runs += 1
        r = subprocess.run([binp, tmp], capture_output=True, text=True, env=env,
                           errors="replace")
        out = r.stdout + r.stderr
        if "ERROR: AddressSanitizer" in out and "heap-buffer-overflow" in out:
            m = DECOMP.search(out)
            if m or not only_decomp:
                frames = ",".join(re.findall(r" in (\w+)", out)[:3])
                indecomp = bool(m)
                if indecomp or not only_decomp:
                    print(f"HIT pos={pos} val={v} decomp={int(indecomp)} frames={frames}",
                          flush=True)
                    hits += 1
                    if maxn and hits >= maxn:
                        data[pos] = orig
                        print(f"SUMMARY runs={runs} hits={hits} (stopped at max)")
                        sys.exit(0)
    data[pos] = orig
print(f"SUMMARY runs={runs} hits={hits}")
