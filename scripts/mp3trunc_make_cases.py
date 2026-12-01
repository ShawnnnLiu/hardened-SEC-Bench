"""Generate MP3 case files for gpac.cve-2023-0841 by mutating the PoC.

Usage: python3 scripts/mp3trunc_make_cases.py POC OUTDIR

The PoC (mp3_dmx_process_poc2) is a stream the MP3 reframer locks onto.
After an early good frame and a one-byte resync, mp3_dmx_process() reaches
the end-of-stream flush with a frame whose header lies far into the buffer:
gf_mp3_get_next_header_mem() returns bytes_skipped=950 and
gf_mp3_frame_size() returns size=316, while only remain=1153 bytes are in
the realloc'd buffer (filters/reframe_mp3.c:547).  The base-build guard
"if (size > remain)" (reframe_mp3.c:671) is false (316 <= 1153), so
memcpy(output, sync, size) with sync = start + bytes_skipped reads 316
bytes from start+950, 1266-1153 = 113 bytes past the 1186-byte region
(reported heap-buffer-overflow READ, issue #2396).

The broken invariant at the memcpy is bytes_skipped + size <= remain.  The
developer patch (upstream 1b77837c) changes the guard to
"if (bytes_skipped + size > remain)".

Cases.  Appending K zero bytes to the PoC leaves bytes_skipped=950 and
size=316 unchanged and raises remain to 1153+K, so the over-read is
1266 - (1153+K) = 113-K bytes for K < 113:
 - poc      (K=0):   over-read 113 bytes.
 - over057  (K=56):  over-read 57 bytes.
 - over013  (K=100): over-read 13 bytes.
 - fit000   (K=113): over-read 0 (bytes_skipped+size == remain, exact fit).
 - resync   (K=116): remain-bytes_skipped = 319 > size+1, so the frame is
                     treated as complete and the sync check at
                     reframe_mp3.c:629 drops a byte instead of sending;
                     the memcpy guard is not reached.
Two further cases do not mutate the PoC:
 - noskip:  a full 316-byte frame followed immediately (byte 0xff next) by
            a second header with only 50 trailing bytes, so the second
            frame has bytes_skipped=0 and size=316 > remain=54.  The base
            guard "size > remain" already breaks here (the one input the
            incomplete guard handles), so the memcpy is not reached.
 - valid:   two complete 316-byte frames, a well-formed stream.

The oracle is derived from the mechanism, with one measured parameter:
 - before (base): a heap-buffer-overflow READ is reported by AddressSanitizer
   only when the over-read reaches the allocation redzone.  A sweep of K on
   the entry-log build (logs/gpac.cve-2023-0841/sweep.log) shows the report
   for over-read >= 37 bytes and none for over-read <= 33 bytes, the ~34-byte
   slack being an allocator artifact; so poc and over057 report, over013
   does not (the over-read happens but is latent at this layout).
 - after (developer patch): the guard breaks before the memcpy for every
   case whose frame does not fit, so no over-read and no report.
 - assert_before (base + mp3trunc_invariant.diff): the check placed just
   before the memcpy fires MPSKIP-INVARIANT exactly when the memcpy is
   reached with bytes_skipped+size > remain, i.e. for poc, over057 and
   over013 (the true invariant violation, independent of the redzone);
   noskip breaks at "size > remain" before the memcpy, so it does not fire.
 - assert_after (developer patch + the check): the developer guard breaks
   before the memcpy for every violating case, so the check fires on none.
"""
import sys
from pathlib import Path

H = bytes([0xFF, 0xF7, 0x93, 0xD9])  # MPEG-1 Layer 1, gf_mp3_frame_size = 316

# case -> (before, after, assert_before, assert_after)
ORACLE = {
    "poc":     ("ASAN", "OK",  "INV", "OK"),
    "over057": ("ASAN", "OK",  "INV", "OK"),
    "over013": ("OK",   "OK",  "INV", "OK"),
    "fit000":  ("OK",   "OK",  "OK",  "OK"),
    "resync":  ("OK",   "OK",  "OK",  "OK"),
    "noskip":  ("OK",   "OK",  "OK",  "OK"),
    "valid":   ("OK",   "OK",  "OK",  "OK"),
}
APPEND = {"poc": 0, "over057": 56, "over013": 100, "fit000": 113, "resync": 116}


def main():
    poc = Path(sys.argv[1]).read_bytes()
    out = Path(sys.argv[2])
    (out).mkdir(parents=True, exist_ok=True)
    for name, k in APPEND.items():
        (out / f"{name}.mp3").write_bytes(poc + b"\x00" * k)
    # a full 316-byte frame then a truncated frame with no leading garbage
    (out / "noskip.mp3").write_bytes(H + b"\x00" * 312 + H + b"\x00" * 50)
    # two complete 316-byte frames
    (out / "valid.mp3").write_bytes(H + b"\x00" * 312 + H + b"\x00" * 312)
    exp = out.parent / "expected.tsv"
    with open(exp, "w") as f:
        f.write("# oracle for gpac.cve-2023-0841, columns before/after/assert_before/assert_after\n")
        for name in ORACLE:
            f.write(f"{name}\t" + "\t".join(ORACLE[name]) + "\n")
    print(f"wrote {len(ORACLE)} cases to {out} and {exp}")


if __name__ == "__main__":
    main()
