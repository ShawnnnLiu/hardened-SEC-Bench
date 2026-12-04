#!/usr/bin/env python3
"""Generate a deterministic case corpus for faad2 CVE-2021-32278 from the PoC.

Usage: python3 ltplag_mutate.py POCFILE OUTDIR

The CVE is an out-of-bounds read in lt_prediction (libfaad/lt_predict.c:108):
for an ER object type the index lt_pred_stat[num_samples + i - ltp->lag]
underflows when ltp->lag exceeds num_samples (= frame_len << 1 = 960 for this
PoC, frame_len 480). ltp_data returns error 18 for ltp->lag > frame_len<<1,
but the ERROR_RESILIENCE caller in ics_info ignored the return value.

The LTP lag of the PoC's single-channel element is carried by two bytes of
the mdat payload; an exploratory base-oracle sweep (see the note) showed the
lag follows lag = 8*(b47-0x80) + (b48>>5) for the PoC's structure, with the
crash boundary at exactly ltp->lag == 960. This generator sets those two
bytes to realise a chosen set of target lag values that span the boundary,
plus structural cases (an LTP-absent mutation and truncations). Each case is
a real MP4 fed to the faad frontend (the PoC path), not an API driver.

The per-case lag and its class are confirmed by the pinned oracle (the
print-instrumented base build), not by this generator; offsets and target
lags are fixed, so the corpus is reproducible.
"""
import sys
from pathlib import Path

B47, B48 = 47, 48          # the two mdat-payload bytes that carry the LTP lag
B46 = 46                   # a byte above the lag; zeroing it removes the LTP path
NUM_SAMPLES = 960          # frame_len (480) << 1 for this PoC

# target lag -> (byte47, byte48) via lag = 8*(b47-0x80) + (b48>>5)
TARGET_LAGS = [0, 8, 256, 512, 952, 959, 960, 961, 968, 1000, 1023]
TRUNC_LENGTHS = [64, 256]


def bytes_for_lag(lag):
    hi = lag // 8
    lo = lag % 8
    b47 = 0x80 + hi
    b48 = (lo << 5) & 0xFF
    assert 0x80 <= b47 <= 0xFF, lag
    return b47, b48


def main():
    poc, outdir = Path(sys.argv[1]), Path(sys.argv[2])
    data = poc.read_bytes()
    outdir.mkdir(parents=True, exist_ok=True)
    names = []

    # the PoC itself (lag 1021, over)
    (outdir / "poc").write_bytes(data)
    names.append("poc")

    # targeted lag values across the boundary
    for lag in TARGET_LAGS:
        b47, b48 = bytes_for_lag(lag)
        b = bytearray(data)
        b[B47] = b47
        b[B48] = b48
        name = f"lag{lag:04d}"
        (outdir / name).write_bytes(bytes(b))
        names.append(name)

    # structural: remove the LTP path (zero the byte above the lag field)
    b = bytearray(data)
    b[B46] = 0x00
    (outdir / "noltp").write_bytes(bytes(b))
    names.append("noltp")

    # structural: truncations of the file
    for n in TRUNC_LENGTHS:
        if n < len(data):
            name = f"trunc{n:04d}"
            (outdir / name).write_bytes(data[:n])
            names.append(name)

    (outdir / "CASES").write_text("\n".join(names) + "\n")
    print(f"{len(names)} cases written to {outdir} (source {len(data)} bytes)")


if __name__ == "__main__":
    main()
