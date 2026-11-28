"""Generate MPEG-PS case files for gpac.cve-2023-4721 by mutating the PoC.

Usage: python3 scripts/mpseq_make_cases.py POC OUTDIR

The PoC (crash000086) is an MPEG program stream whose first MPEG video
frame, as cut by mpeg2ps_stream_find_mpeg_video_frame(), is 5 bytes long:
a picture start code (00 00 01 00) at file offset S followed by a next
start code 5 bytes later.  get_info_from_frame() then calls
MPEG12_ParseSeqHdr(buffer, buflen=5), whose unsigned "buflen -= 6"
underflows (reported out-of-bounds read, issue #2580).

frame_len is the distance from the picture start code at S to the next
terminator start code (a 00 00 01 prefix whose code byte is in
{0x00 picture, 0xb3 sequence, 0xb7 sequence-end, 0xb8 GOP}; a non-terminator
start code such as a slice does not end the frame).  The structural minimum
is 4 (the scan for the terminator starts at S+4).

For each target length N this writes a file where the first video frame is
N bytes: every terminator start code in (S+4 .. S+N+3) is neutralised by
setting its third prefix byte to 0x02, then a picture start code
(00 00 01 00) is written at S+N.  The "seq*" cases additionally place a
sequence start code (00 00 01 b3) inside the frame near its end, to drive
the MPEG12_SEQUENCE_START_CODE branch, which reads up to pbuffer[6] after a
4-byte advance (about 10 bytes past the match offset).

The oracle is derived from the mechanism, not from gpac:
 - N < 6  -> underflow, out-of-bounds read: ASAN on the base build.
 - N >= 6 -> no underflow; OK (the frame has no valid sequence header, or
   the sequence branch's forward reads stay inside the 16384-byte
   pes_buffer at this interior layout, so AddressSanitizer does not fire).
Every case is expected OK after the developer patch (buflen<6 returns -1).
"""
import sys
from pathlib import Path

PREFIX = bytes([0x00, 0x00, 0x01])
TERMS = {0x00, 0xb3, 0xb7, 0xb8}


def find_frame_start(data):
    """First IS_MPEG_START (code 0x00/0xb3/0xb8) start code in the video ES."""
    for i in range(27, len(data) - 3):
        if data[i:i + 3] == PREFIX and data[i + 3] in (0x00, 0xb3, 0xb8):
            return i
    raise SystemExit("no video start code found")


def neutralise(buf, lo, hi):
    """Remove every 00 00 01 terminator prefix in [lo, hi)."""
    i = lo
    while i < hi - 2:
        if buf[i:i + 3] == PREFIX and buf[i + 3] in TERMS:
            buf[i + 2] = 0x02  # 00 00 02 is not a start code prefix
        i += 1


def make(data, s, n):
    """A frame of length N starting with a picture start code at S."""
    buf = bytearray(data)
    neutralise(buf, s + 4, s + n + 4)
    buf[s + n:s + n + 4] = bytes([0x00, 0x00, 0x01, 0x00])
    return bytes(buf)


def make_seq(data, s, n):
    """A frame of length N starting with a sequence start code (00 00 01 b3).

    The frame carries an interior picture start code at S+4 (the finder
    needs a picture to arm its terminator test) and a terminator at S+N, so
    MPEG12_ParseSeqHdr is entered with buffer[0..3] = 00 00 01 b3 and takes
    the MPEG12_SEQUENCE_START_CODE branch at ix=0, which reads pbuffer[0..6]
    after a 4-byte advance (bytes S+4 .. S+10).  For N in [8,10] those reads
    pass the end of the N-byte frame, but stay inside the 16384-byte
    pes_buffer at this interior layout, so AddressSanitizer does not fire.
    """
    buf = bytearray(data)
    neutralise(buf, s + 4, s + n + 4)
    buf[s + 3] = 0xb3                                   # sequence start at S
    buf[s + 4:s + 8] = bytes([0x00, 0x00, 0x01, 0x00])  # interior picture
    buf[s + n:s + n + 4] = bytes([0x00, 0x00, 0x01, 0x00])
    return bytes(buf)


def main():
    poc, outdir = Path(sys.argv[1]), Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    data = poc.read_bytes()
    s = find_frame_start(data)
    cases = []
    # length sweep around the buflen<6 boundary
    for n in (4, 5, 6, 7, 8, 10, 16, 24):
        cases.append((f"len{n:02d}", make(data, s, n), "ASAN" if n < 6 else "OK"))
    # sequence-branch probes: the frame starts with a sequence start code so
    # MPEG12_ParseSeqHdr takes the MPEG12_SEQUENCE_START_CODE branch; its
    # forward reads pass the N-byte frame but stay inside the pes_buffer, so
    # no sanitizer report is expected on any build (the forward over-read is
    # a residual, observable only at a pes_buffer-boundary layout).
    cases.append(("seq08", make_seq(data, s, 8), "OK"))
    cases.append(("seq10", make_seq(data, s, 10), "OK"))
    # the PoC itself as a case (buflen 5)
    cases.append(("poc", data, "ASAN"))
    lines = [f"# frame_start_offset={s}"]
    for name, blob, exp in cases:
        (outdir / f"{name}.mpg").write_bytes(blob)
        lines.append(f"{name}\t{exp}")
    (outdir / "expected.tsv").write_text("\n".join(lines) + "\n")
    print(f"frame start S={s}; wrote {len(cases)} cases to {outdir}")
    for name, _, exp in cases:
        print(f"  {name}: expected {exp}")


if __name__ == "__main__":
    main()
