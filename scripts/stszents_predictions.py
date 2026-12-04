"""Per-case predictions for faad2.cve-2021-32272 (stsz entry-count overflow).

Prints scripts/stszents_predictions.tsv: a header `case<TAB><model>:<variant>`
and one row per case of scripts/stszents_cases.py, giving the predicted
result class (OK, WRONG, ASAN, INV) under two models and four builds, for
scripts/check_predictions.py.

Known when written (2026-12-02), before the before/after/assert variant
builds ran: the dataset PoC crashes on the base build (logs/.../poc_before.log,
heap-buffer-overflow WRITE of size 4 at a 1-byte region in stszin) and does
not crash after the developer patch (logs/.../poc_after.log, parse:-1). An
exploratory probe of eight entry-count values ran on the base build before
these predictions were written (only the PoC value 0xFFFFFFFF reported a
sanitizer error; the rest rejected or parsed without a report), so the
`before` column is a consistency check, not a prediction; the `after`,
`assert_before` and `assert_after` columns are predictions written before
those builds ran.

Our model: stszin computes malloc(sizeof(uint32_t) * (ents + 1)); ents is
uint32_t, so ents + 1 wraps to 0 only at ents == 0xFFFFFFFF, giving malloc(0)
(a 1-byte region) and an out-of-bounds write at data[0]. Every other value
either mallocs a region of ents + 1 slots (so the loop writes, bounded by
index ents, stay in bounds) or fails the allocation of a multi-gigabyte region
and returns through the existing NULL check, so no other value overruns. The
developer patch rejects ents == 0xFFFFFFFF before the malloc.

Developer model (commit 1b71a6ba "fix heap-buffer-overflow in mp4read.c":
"an integer overflow: If mp4config.frame.ents would be read-in with a value
of (uint32t)(-1), it would overflow to 0 in the size calculation ... malloc()
would then successfully return a pointer to a memory region of size 0, which
will cause a segfault when written to"): identical to our model, so the
developer-model columns equal ours for the before and after builds.
"""
import hashlib
from pathlib import Path

ENTS = [0x00000000, 0x00000001, 0x00000002, 0x00000005, 0x00000100,
        0x00010000, 0x01000000, 0x10000000, 0x40000000, 0x80000000,
        0xC0000000, 0xFFFFFF00, 0xFFFFFFFE, 0xFFFFFFFF]

COLS = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
        "dev:before", "dev:after"]


def row(v):
    name = "e_%08x" % v
    if v == 0xFFFFFFFF:
        # before ASAN, after OK (rejected), assert_before INV, assert_after OK
        return [name, "ASAN", "OK", "INV", "OK", "ASAN", "OK"]
    return [name, "OK", "OK", "OK", "OK", "OK", "OK"]


def main():
    lines = ["case\t" + "\t".join(COLS)]
    for v in ENTS:
        lines.append("\t".join(row(v)))
    text = "\n".join(lines) + "\n"
    out = Path(__file__).resolve().parent / "stszents_predictions.tsv"
    out.write_text(text)
    print(text, end="")
    print(f"# wrote {out} sha256 {hashlib.sha256(text.encode()).hexdigest()}")


if __name__ == "__main__":
    main()
