#!/usr/bin/env python3
"""Per-case predictions for libsndfile.cve-2018-19432 (python3 -I).

Usage: python3 -I dilv19432_predictions.py > dilv19432_predictions.tsv

Written 2026-12-02 before any generated case was run (the PoC before/after
runs and the source were known; no ch<NNN> WAV had yet been run through the
deinterleave program). Columns:
  ours:before, ours:after, ours:assert_before, ours:assert_after
  dev:before,  dev:after

Root-cause model (ours): the invariant is state.channels <= MAX_CHANNELS
(16). sndfile-deinterleave takes state.channels straight from the input
file header, bounded only below (< 2 rejected). For channels > 16 the
fixed arrays outfile[MAX_CHANNELS] and din[MAX_CHANNELS*BUFFER_LEN] are
indexed out of bounds; outfile[ch>=16] aliases the din buffer, which the
read then overwrites with sample data, so sf_write_int dereferences a wild
pointer (the reported SEGV).
  before:        channels <= 16 -> OK ; channels > 16 -> ASAN (wild-pointer
                 SEGV; a probabilistic consequence of the overrun).
  after:         every channel count -> OK (channels > 16 now hit the
                 patch's "too many channels" clean error; channels in 2..16
                 deinterleave; channel 1 hits the "one channel" error).
  assert_before: channels > 16 -> INV (the marker fires before the overrun);
                 channels <= 16 -> OK.
  assert_after:  every channel count -> OK (the patch exits before the
                 instrumented line is reached, so the marker never fires).

Developer model (dev): commit aaea680337 / issue #427 identify the same
fault -- too many channels overrun the fixed per-channel arrays -- and add
the same MAX_CHANNELS bound, so dev predicts exactly ours on before/after.
"""
CHANNELS = [1, 2, 3, 15, 16, 17, 18, 32, 64, 255]
MAX = 16


def row(ch):
    before = "ASAN" if ch > MAX else "OK"
    asrt_b = "INV" if ch > MAX else "OK"
    return [before, "OK", asrt_b, "OK", before, "OK"]


def main():
    print("case\tours:before\tours:after\tours:assert_before\tours:assert_after\tdev:before\tdev:after")
    for ch in CHANNELS:
        print(f"int_n{ch:03d}\t" + "\t".join(row(ch)))
    for ch in CHANNELS:
        print(f"flt_n{ch:03d}\t" + "\t".join(row(ch)))
    print("poc\t" + "\t".join(row(255)))


if __name__ == "__main__":
    main()
