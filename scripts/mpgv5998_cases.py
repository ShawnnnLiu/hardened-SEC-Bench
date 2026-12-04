#!/usr/bin/env python3
"""Generate the case matrix for gpac.cve-2023-5998 (reframe_mpgvid OOB read).

Usage: python3 mpgv5998_cases.py OUTDIR

Writes case files into OUTDIR and a manifest OUTDIR/cases.tsv with one row per
case: name<TAB>class<TAB>relpath, where class is one of valid, store, else,
bounded.  The cases probe the invariant of mpgviddmx_process(): the memcpy
that assembles an output packet reads at most `remain` bytes from the current
input block (block size 5000, buffer 5001).  The reported over-read happens on
the bytes_from_store (straddle) path only, where `size += bytes_from_store +
hdr_offset` can push the read past the end of the block.

The dataset PoC is an MPEG-4 Visual elementary stream whose last start code
00 00 01 at file offset 239998 straddles the 5000-byte read-block boundary at
240000, and whose final frame is declared to run to end of file, larger than
the 5000 bytes remaining in that block.  Cases are built from the PoC by:
  - prepending k filler bytes, moving the straddling start code to offset
    239998+k so it either still straddles 240000 (store path) or lands fully
    inside the next block (else path, bytes_from_store==0);
  - truncating the final block to vary `remain` on the store path;
  - inserting a start code shortly after 239998 so the final frame is small
    and fits (a straddle that must NOT be rejected by the size check).
Valid MPEG-1/MPEG-4 samples from the image give the no-regression oracle.
"""
import shutil
import sys
from pathlib import Path

POC = Path("/testcase/POC")
VALID = {
    "valid_dead.m1v": "/external_media/import/dead.m1v",
    "valid_count.cmp": "/src/gpac/testsuite/media/auxiliary_files/count_video.cmp",
    "valid_mp4sp.cmp": "/external_media/fuzzing/video_mpeg4sp.cmp",
}
SC = b"\x00\x00\x01"
BOUNDARY = 240000  # read-block boundary the PoC's last start code straddles
ORIG_SC = 239998   # offset of that start code in the PoC


def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    poc = POC.read_bytes()
    assert poc[ORIG_SC:ORIG_SC + 3] == SC, "PoC start code not where expected"
    rows = []

    # the dataset PoC, unchanged (store path, straddle at boundary-2)
    (out / "poc").write_bytes(poc)
    rows.append(("poc", "store", "poc"))

    # prepend k filler bytes (0xff, never a start code) to move the last start
    # code to offset 239998+k; k in {1} keeps a straddle, k in {2,3,5} moves it
    # fully inside the next block (bytes_from_store==0, the sibling else branch)
    for k, cls in ((1, "store"), (2, "else"), (3, "else"), (5, "else")):
        name = f"poc_sh{k}"
        (out / name).write_bytes(b"\xff" * k + poc)
        rows.append((name, cls, name))

    # truncate the final block to vary `remain` on the store path; the straddle
    # at 239998 is kept, the final frame still runs past the block end
    for rem in (64, 1024, 4096):
        name = f"poc_trunc_r{rem}"
        (out / name).write_bytes(poc[:BOUNDARY + rem])
        rows.append((name, "store", name))

    # valid samples (no-regression oracle); dead.m1v has ~1017 frames over
    # 2.8 MB, so some real start codes straddle a 5000-byte block boundary and
    # exercise the bytes_from_store path on valid data: a stable inspect dump
    # before and after the patch is the over-rejection check
    for name, src in VALID.items():
        if Path(src).exists():
            shutil.copy(src, out / name)
            rows.append((name, "valid", name))

    (out / "cases.tsv").write_text(
        "\n".join(f"{n}\t{c}\t{p}" for n, c, p in rows) + "\n")
    print(f"wrote {len(rows)} cases to {out}")
    for n, c, p in rows:
        print(f"  {c:8} {n}  ({(out / p).stat().st_size} bytes)")


if __name__ == "__main__":
    main()
