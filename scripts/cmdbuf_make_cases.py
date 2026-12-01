"""Generate BIFS case files for gpac.cve-2023-41000 by mutating the PoC.

Usage: python3 scripts/cmdbuf_make_cases.py POC OUTDIR

The PoC is an ISOM file whose single mdat box holds one MPEG-4 BIFS access
unit (a command stream).  The top-level command is a SceneReplace (type 3)
whose scene contains Conditional nodes carrying SFCommandBuffer fields; the
reported use-after-free happens later, in gf_bifs_flush_command_list, when a
reparse of one of those command buffers (BM_ParseCommand) errors after a
CommandBufferItem was registered for a nested command buffer, so the item is
left pointing at the command that the errored parse freed.

The command-stream layout is a dense bitstream with no byte-aligned field
boundaries, so the cases are produced by perturbing one byte of the AU at a
time, which moves where and whether the reparse errors and how many command
buffers were registered when it does.  Each case keeps the file length and
every box size unchanged (an in-place byte change), so the ISOM reader
reaches the same BIFS AU; only the AU content differs.

For offset k in [0, WINDOW) the file "b%03d" sets AU byte k to (orig ^ 0xFF).
The oracle is derived from the mechanism, not from gpac: after the developer
patch no errored BM_ParseCommand can leave a registered CommandBufferItem, so
no input reaches the use-after-free; every case is OK on the patched build
and the invariant marker never fires there.  On the base build a case is ASAN
when its perturbation still registers a command buffer and then errors on a
later pass (the use-after-free), and the instrumented base fires
CMDBUF-INVARIANT on exactly the errored-with-leftover parses, a superset that
contains every ASAN case.
"""
import struct
import sys
from pathlib import Path

WINDOW = 80


def mdat_payload(data):
    i = data.find(b"mdat")
    size = struct.unpack(">I", data[i - 4:i])[0]
    start = i + 4
    end = i - 4 + size
    return start, end


def main():
    poc, outdir = sys.argv[1], Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    data = bytearray(Path(poc).read_bytes())
    start, end = mdat_payload(data)
    n = min(WINDOW, end - start)
    for k in range(n):
        m = bytearray(data)
        m[start + k] ^= 0xFF
        (outdir / f"b{k:03d}").write_bytes(m)
    print(f"wrote {n} cases to {outdir} (mdat payload {start}..{end})")


if __name__ == "__main__":
    main()
