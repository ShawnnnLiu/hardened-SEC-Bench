"""Write per-case predictions for gpac.cve-2023-4721.

Usage: python3 scripts/mpseq_predictions.py OUT.tsv

Two models predict the result class (OK, ASAN, INV) of each case on each
build:

 - ours: the invariant is that MPEG12_ParseSeqHdr must have buflen >= 6
   before the unsigned "buflen -= 6", else the subtraction underflows and
   the loop scans the whole 16384-byte pes_buffer (out-of-bounds read).
   So on the base build a case whose first video frame is shorter than 6
   bytes gives an AddressSanitizer report, and a frame of 6 or more bytes
   does not.  The developer guard returns -1 for buflen < 6, so every case
   is OK after the patch.  The assert build stops with MPSEQ-INVARIANT at
   the subtraction when buflen < 6, so it fires on the same frames on the
   base and never after the patch (the guard returns first).  ours also
   holds that the MPEG12_SEQUENCE_START_CODE branch reads about 10 bytes
   past the match offset, so the seq cases (buflen 8, 10) read past the
   frame; at this interior pes_buffer layout the read stays inside the
   allocation, so no sanitizer report is expected (a residual, not the
   reported failure).

 - dev: the developer fix and issue #2580 treat an input shorter than 6
   bytes as the defect; it predicts a crash for buflen < 6 on the base and
   none after, and no crash for buflen >= 6.  It does not model the
   sequence-branch forward read, which is not observable at the case
   layout, so the two models agree on every case here.

buflen per case is fixed by scripts/mpseq_make_cases.py and confirmed on
the entry-log build (logs/gpac.cve-2023-4721/entrylog.log): len<NN> has
buflen NN, seq08/seq10 have buflen 8/10, poc has buflen 5.
"""
import sys

# case -> buflen
BUFLEN = {
    "len04": 4, "len05": 5, "len06": 6, "len07": 7, "len08": 8,
    "len10": 10, "len16": 16, "len24": 24, "seq08": 8, "seq10": 10,
    "poc": 5,
}


def ours(case, build):
    n = BUFLEN[case]
    underflow = n < 6
    if build == "before":
        return "ASAN" if underflow else "OK"
    if build == "after":
        return "OK"
    if build == "assert_before":
        return "INV" if underflow else "OK"
    if build == "assert_after":
        return "OK"
    raise ValueError(build)


def dev(case, build):
    n = BUFLEN[case]
    underflow = n < 6
    if build == "before":
        return "ASAN" if underflow else "OK"
    if build == "after":
        return "OK"
    raise ValueError(build)


def main():
    out = sys.argv[1]
    cols = [
        ("ours", "before"), ("ours", "after"),
        ("ours", "assert_before"), ("ours", "assert_after"),
        ("dev", "before"), ("dev", "after"),
    ]
    rows = ["case\t" + "\t".join(f"{m}:{b}" for m, b in cols)]
    for case in BUFLEN:
        cells = [case]
        for m, b in cols:
            cells.append(ours(case, b) if m == "ours" else dev(case, b))
        rows.append("\t".join(cells))
    with open(out, "w") as f:
        f.write("\n".join(rows) + "\n")
    print(f"wrote {out} with {len(BUFLEN)} cases and {len(cols)} columns")


if __name__ == "__main__":
    main()
