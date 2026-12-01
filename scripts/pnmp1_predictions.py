#!/usr/bin/env python3
"""pnmp1_predictions.py > scripts/pnmp1_predictions.tsv

Predicted result class per case for imagemagick.cve-2019-13304, under two
models, derived from the stated invariant (not from the dataset).

Invariant: in the P1 (ASCII PBM) writer loop of WritePNMImage every write
`*q++` must have q-pixels < sizeof(pixels) (2048); the buffer is reset at the
end of every row, so a single row drives the overflow. Base writes digit and
space (2 bytes) before the flush check `(q-pixels+1) >= sizeof`, so q-pixels
reaches 2048 when a row has >= 1024 columns. The developer patch moves the
space to after the flush block but keeps the +1 bound; after the first
intra-row flush the write parity shifts and q-pixels still reaches 2048, now
when a row has >= 2048 columns. The +2 root bound flushes one position
earlier and never lets q-pixels reach 2048.

ours: this review's model (base overflows at width>=1024, developer build at
width>=2048, gold and root never). dev: the developer's model taken from the
commit message (only the issue URL #1614) and the issue text, which names the
misplaced `*q++=' '` assignment as the whole cause, so the move is believed to
fix the overflow for every width (predicts the developer build OK everywhere).

Provenance (BRIEF point 4): the width threshold was first observed with an
ad-hoc width sweep during mechanism analysis, so the ours:before/after/gold/
root columns are a consistency check against the formal case runner; the
assert columns were written before the assertion builds were run.
"""
WIDTHS = [1, 500, 1023, 1024, 1500, 2046, 2047, 2048, 4096, 8192]
COLS = ["ours:before", "ours:after", "ours:gold", "ours:root",
        "ours:assert_before", "ours:assert_after", "ours:assert_root",
        "dev:before", "dev:after"]


def ours(width_overflow_before, width_overflow_after):
    # returns dict of column -> class for a width-driven P1 case
    return {
        "ours:before": "ASAN" if width_overflow_before else "OK",
        "ours:after": "ASAN" if width_overflow_after else "OK",
        "ours:gold": "OK",
        "ours:root": "OK",
        "ours:assert_before": "INV" if width_overflow_before else "OK",
        "ours:assert_after": "INV" if width_overflow_after else "OK",
        "ours:assert_root": "OK",
        "dev:before": "ASAN" if width_overflow_before else "OK",
        "dev:after": "OK",  # developer model: the move fixes every width
    }


def safe():
    return {c: "OK" for c in COLS}


def main():
    print("case\t" + "\t".join(COLS))
    for w in WIDTHS:
        p = ours(w >= 1024, w >= 2048)
        print(f"width_n{w}\t" + "\t".join(p[c] for c in COLS))
    # PoC image is ~1391 columns: overflows base, not the developer build
    p = ours(True, False)
    print("poc_n0\t" + "\t".join(p[c] for c in COLS))
    for name in ("siblingpgm_n20000", "siblingppm_n20000", "tall_n5000"):
        s = safe()
        print(f"{name}\t" + "\t".join(s[c] for c in COLS))


if __name__ == "__main__":
    main()
