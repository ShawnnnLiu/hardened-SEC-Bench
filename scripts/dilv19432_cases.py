#!/usr/bin/env python3
"""Emit the case manifest for libsndfile.cve-2018-19432 (python3 -I).

Usage: python3 -I dilv19432_cases.py

Prints one line per case: "<name><TAB><command...>", run inside the secb
container by dilv19432_run_cases.sh. Cases probe the channel-count
invariant of sndfile-deinterleave, not the PoC byte pattern:
  int_n<NNN> : deinterleave a 16-bit PCM WAV with NNN channels (int path)
  flt_n<NNN> : deinterleave a 32-bit float WAV with NNN channels (double path)
  poc        : the dataset PoC (/testcase/oob_sf_write_int:2257, 255 ch)
The boundary is MAX_CHANNELS = 16: <=16 is in bounds, >16 overruns the
fixed outfile[MAX_CHANNELS] / din[MAX_CHANNELS*BUFFER_LEN] arrays.
"""
CHANNELS = [1, 2, 3, 15, 16, 17, 18, 32, 64, 255]
DEINT = "/src/libsndfile/programs/sndfile-deinterleave"


def main():
    for ch in CHANNELS:
        print(f"int_n{ch:03d}\t{DEINT}\t/tmp/wavs/ch{ch:03d}_int.wav")
    for ch in CHANNELS:
        print(f"flt_n{ch:03d}\t{DEINT}\t/tmp/wavs/ch{ch:03d}_flt.wav")
    print(f"poc\t{DEINT}\t/testcase/oob_sf_write_int:2257")


if __name__ == "__main__":
    main()
