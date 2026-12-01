#!/usr/bin/env python3
"""Generate RLA inputs that probe the scanlines-leak invariant of ReadRLAImage.

Usage: python3 rlascan_make_cases.py OUTDIR

Writes one .rla file per case into OUTDIR and a manifest.tsv with columns
  case<TAB>mode<TAB>argfile
where mode is the magick sub-command used by the runner (montage, convert,
identify-ping) and argfile is the generated file name.  The runner
scripts/rlascan_run_cases.sh reads the manifest and classifies each case as
OK or ASAN by the LeakSanitizer oracle.

Invariant probed: scanlines, allocated at coders/rla.c:271 with
AcquireQuantumMemory(image->rows, ...), must be relinquished on every exit
path after that allocation; the only post-allocation exit that fails to do
so at the base is the SeekBlob offset<0 ThrowReaderException in the read
loop (the reported CWE-772 leak, fixed by the developer patch).

RLA header layout read by ReadRLAImage (big-endian), bytes 0..739:
  8..15   active_window left,right,bottom,top (MSB shorts) -> columns/rows
  20..21  number_channels (MSB short; 0 is treated as 3, then += matte)
  22..23  number_matte_channels
  700..735 space[36]; ReadBlob of 36 here must return 36 (else an early
           ThrowReaderException *before* the scanlines allocation)
  736..739 next (MSB signed long)
Scanline offset table of image->rows MSB signed longs starts at byte 740.
A negative table entry makes SeekBlob return < 0 (the leak branch); a huge
positive entry does not, because lseek past EOF on a file is allowed.

The generated cases are synthetic, written to probe the invariant rather
than the PoC; the dataset PoC itself is run separately as poc_before/after.
"""
import struct
import sys
from pathlib import Path


def s16(v):
    return struct.pack(">h", v)


def s32(v):
    return struct.pack(">i", v)


def header(cols, rows, nchannels=0, nmatte=0):
    """Build the 740-byte RLA header for an active window of cols x rows."""
    h = bytearray(740)
    # active_window left,right,bottom,top at 8..15
    h[8:10] = s16(0)              # left
    h[10:12] = s16(cols - 1)     # right -> columns = right-left+1
    h[12:14] = s16(0)            # bottom
    h[14:16] = s16(rows - 1)     # top -> rows = top-bottom+1
    h[20:22] = s16(nchannels)    # number_channels
    h[22:24] = s16(nmatte)       # number_matte_channels
    # bytes 700..735 (space[36]) stay zero; the full 740 bytes make count==36
    return h


def leak_file(rows):
    """Valid header, rows scanline entries all negative -> SeekBlob<0 leak."""
    data = bytearray(header(1, rows, nchannels=0, nmatte=0))
    for _ in range(rows):
        data += s32(-1)          # scanlines[i] = -1 -> SeekBlob returns -1
    return bytes(data)


def clean_file():
    """Header + one scanline whose channel length is zero: normal exit."""
    rows = 1
    data = bytearray(header(1, rows, nchannels=1, nmatte=0))
    table_at = 740
    pixel_at = table_at + 4 * rows      # 744
    data += s32(pixel_at)               # scanlines[0] -> byte 744 (>=0)
    data += s16(0)                      # channel 0 length = 0 -> no decode
    return bytes(data)


def eof_file():
    """SeekBlob succeeds, then the channel read runs past EOF.

    Exercises the post-allocation ThrowFileException exit (non-returning),
    after which scanlines is still relinquished: no leak on either build."""
    rows = 1
    data = bytearray(header(1, rows, nchannels=1, nmatte=0))
    table_at = 740
    pixel_at = table_at + 4 * rows      # 744
    data += s32(pixel_at)               # scanlines[0] -> byte 744
    data += s16(64)                     # length = 64 but no run bytes follow
    return bytes(data)                  # reads past EOF -> EOFBlob set


def early_count_file():
    """Truncated before the space[36] read completes: ThrowReaderException
    at count!=36, *before* the scanlines allocation.  No leak."""
    data = bytearray(header(1, 1))
    return bytes(data[:710])            # ReadBlob(36) at 700 returns 10


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    manifest = []

    # leak family: the SeekBlob<0 branch at several row counts (sizes)
    for r in (1, 2, 5, 16, 64):
        name = f"seek_r{r}"
        (out / f"{name}.rla").write_bytes(leak_file(r))
        manifest.append((name, "montage", f"{name}.rla"))

    # the same leak file routed through the other command callers of the coder
    (out / "caller_r1.rla").write_bytes(leak_file(1))
    manifest.append(("caller_convert", "convert", "caller_r1.rla"))
    manifest.append(("caller_identify", "identify", "caller_r1.rla"))
    manifest.append(("caller_montage", "montage", "caller_r1.rla"))

    # ping early-return on a would-leak file: returns before the allocation
    manifest.append(("ping_leakfile", "identify-ping", "caller_r1.rla"))

    # sibling error exit before the allocation: count!=36
    (out / "early_count.rla").write_bytes(early_count_file())
    manifest.append(("early_count", "montage", "early_count.rla"))

    # post-allocation non-leaking exits
    (out / "clean.rla").write_bytes(clean_file())
    manifest.append(("clean_read", "montage", "clean.rla"))
    (out / "eof.rla").write_bytes(eof_file())
    manifest.append(("eof_throwfile", "montage", "eof.rla"))

    with (out / "manifest.tsv").open("w") as f:
        f.write("case\tmode\targfile\n")
        for row in manifest:
            f.write("\t".join(row) + "\n")
    print(f"wrote {len(manifest)} cases to {out}")


if __name__ == "__main__":
    main()
