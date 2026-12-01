#!/usr/bin/env python3
"""Write predicted result classes for the imagemagick.cve-2018-5248 cases.

Usage: python3 -I sixterm_predictions.py > scripts/sixterm_predictions.tsv

Columns: ours:before, ours:after, ours:assert_before, ours:assert_after and
the developer model dev:before, dev:after.  Classes: OK, ASAN, INV.

Model (ours).  The invariant, read from coders/sixel.c at the base commit
c9d4c4ec: the buffer handed to sixel_decode must hold a NUL within its
allocation, because sixel_decode and get_params scan with `while (*p != 0)`
and never advance past a NUL.  ReadBlobString returns NULL without writing
only when the first byte read is end of file, that is only for a zero-byte
file, so the empty file is the unique input that leaves the buffer without a
NUL; every input of one byte or more is NUL-terminated by ReadBlobString and
so is in bounds on every build.  Prediction: `empty` is ASAN on the base and
OK after the patch (which writes sixel_buffer[length]=0 unconditionally and
enlarges the allocation so that write and the scan are in bounds); every other
case is OK on both builds.  The assertion marker fires on exactly the cases
whose buffer lacks a NUL within its allocation: `empty` on assert_before, none
on assert_after.

Model (dev).  The fix commit and issue #927 describe a heap over-read when
decoding, fixed by terminating the buffer; the developer model names the same
unterminated-buffer invariant, so dev matches ours on every case (0
contradictions expected).

Provenance (BRIEF point 4).  The classes are derived from the invariant in
the source at the base.  The `empty` row was cross-checked against the PoC
runs that ran first (poc_before.log ASAN, poc_after.log clean), so the `empty`
cell is a consistency check; the other 20 cases were predicted from the
invariant before any case was run, so they are a pre-registration.
"""

# every case defined in sixterm_cases.py
ALL = [
    "empty", "near_onebyte", "near_newline", "near_cr", "near_nul",
    "near_space", "near_tab", "comment_line", "comment_nonl", "comment_only",
    "struct_brace_semi", "struct_esc_only", "struct_escP", "valid_small",
    "valid_data", "valid_hash", "size_line4095", "size_line4096",
    "size_line8191", "size_big20k", "size_manylines",
]
COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]


def row(name):
    if name == "empty":
        return {
            "ours:before": "ASAN", "ours:after": "OK",
            "ours:assert_before": "INV", "ours:assert_after": "OK",
            "dev:before": "ASAN", "dev:after": "OK",
        }
    return {c: "OK" for c in COLS}


def main():
    print("case\t" + "\t".join(COLS))
    for name in ALL:
        r = row(name)
        print(name + "\t" + "\t".join(r[c] for c in COLS))


if __name__ == "__main__":
    main()
