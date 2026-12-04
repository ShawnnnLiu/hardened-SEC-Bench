#!/usr/bin/env python3
"""Write predictions for libjpeg-turbo.cve-2020-13790 before the runs.

Usage: ljt13790_predictions.py SMALL.tsv BIG.tsv

Two models predict the result class (OK, WRONG, ASAN, INV, or - for no
prediction) of each generated case on each build.

Timeline: the small-set before/after case logs
(logs/libjpeg-turbo.cve-2020-13790/variants/before.cases.log and after.cases.log)
were produced before this file, so the ours:before and ours:after columns of
the small set are a consistency check, not a prediction.  The assertion
columns (assert_before, assert_after), and every column of the big set
(before_big, after_big, assert_before_big, assert_after_big), were written
here before those variants were built or run.

ours (root cause): the byte-format PPM/PGM readers index rescale[byte] with
byte in 0..255, while start_input_ppm sizes rescale to maxval+1.  The memory
invariant "byte < allocated rescale length" is violated iff the raw byte sample
exceeds maxval and the format is byte format (maxval < 255).  The over-read is
caught by AddressSanitizer only when the rescale array lands near the end of a
jmemmgr pool block (large width), so small over-range files read inside the
pool and do not trip ASan although the invariant is violated; the assertion
build reports the invariant violation deterministically (INV).  The developer
patch sizes rescale to MAX(maxval,255)+1, so no byte index is ever out of the
array on the patched build.

dev (developer model): the commit message and ChangeLog say a binary PPM/PGM
value exceeding a maxval below 255 causes a buffer overrun in cjpeg, and the
fix removes it; word format (maxval > 255) already had a bounds check since
1.5.0.  This model predicts the same invariant violations as ours and is silent
(-) on the exact error class of the word out-of-range cases.
"""
import sys

BYTE_MAXVALS = [1, 15, 100, 128, 200, 254]


def small_rows():
    rows = []
    for mv in BYTE_MAXVALS:
        for fmt in ("p6", "p5"):
            # in-range: index == maxval < maxval+1, never out of bounds
            rows.append((f"{fmt}_m{mv}_in",
                         dict(before="OK", after="OK",
                              assert_before="OK", assert_after="OK")))
            # over-range byte 255 > maxval: invariant violated on base, but no
            # ASan trip on a small file (pool slack); assertion fires INV.
            rows.append((f"{fmt}_m{mv}_over",
                         dict(before="OK", after="OK",
                              assert_before="INV", assert_after="OK")))
    for fmt in ("p6", "p5"):
        rows.append((f"{fmt}_m255_raw",
                     dict(before="OK", after="OK",
                          assert_before="OK", assert_after="OK")))
    for mv in (1000, 65535):
        for fmt in ("p6", "p5"):
            rows.append((f"{fmt}_w{mv}_in",
                         dict(before="OK", after="OK",
                              assert_before="OK", assert_after="OK")))
    for fmt in ("p6", "p5"):
        rows.append((f"{fmt}_w1000_over",
                     dict(before="WRONG", after="WRONG",
                          assert_before="WRONG", assert_after="WRONG")))
    return rows


def big_rows():
    rows = []
    # poc: truncated reproducer; base over-reads (ASan) on the first row, the
    # patched build processes rows until data runs out (premature EOF, WRONG).
    rows.append(("poc", dict(before="ASAN", after="WRONG",
                             assert_before="INV", assert_after="WRONG")))
    for name in ("p6big_m1_over", "p6big_m2_over", "p6big_m100_over",
                 "p5big_m1_over", "p5big_m100_over"):
        rows.append((name, dict(before="ASAN", after="OK",
                                assert_before="INV", assert_after="OK")))
    for name in ("p6big_m100_in", "p5big_m100_in"):
        rows.append((name, dict(before="OK", after="OK",
                                assert_before="OK", assert_after="OK")))
    return rows


def write(path, rows, suffix):
    cols = ["before", "after", "assert_before", "assert_after"]
    header = ["case"]
    for model in ("dev", "ours"):
        for c in cols:
            header.append(f"{model}:{c}{suffix}")
    with open(path, "w") as f:
        f.write("\t".join(header) + "\n")
        for name, d in rows:
            # dev model equals ours here, except it is silent on the word
            # out-of-range error class.
            dev = dict(d)
            if name.endswith("_w1000_over"):
                dev = {k: "-" for k in d}
            line = [name]
            for model in (dev, d):
                for c in cols:
                    line.append(model[c])
            f.write("\t".join(line) + "\n")


def main():
    write(sys.argv[1], small_rows(), "")
    write(sys.argv[2], big_rows(), "_big")


if __name__ == "__main__":
    main()
