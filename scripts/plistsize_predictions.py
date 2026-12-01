#!/usr/bin/env python3
"""Write the prediction table for libplist.cve-2017-5545.

Usage: python3 scripts/plistsize_predictions.py CASEDIR > scripts/plistsize_predictions.tsv

The predicted class of every case is derived from the source-level invariant
and compared with the already-run case logs, so the columns are a consistency
check, not a pre-registration (the case logs under logs/.../variants/ were
produced first; this generator was written afterwards).  The invariant and the
exact boundary were read from tools/plistutil.c before the cases were run: the
file is read into a buffer of filestats.st_size + 1 bytes and then
memcmp(plist_entire, "bplist00", 8) reads 8 bytes, so the read stays in bounds
iff st_size + 1 >= 8, that is st_size >= 7; for st_size <= 6 it over-reads.

Two models:
  ours  the buffer-size invariant above: ASAN on the base exactly when
        st_size <= 6 (buffer <= 7 < 8); the st_size < 8 guard and the marker
        both fire for st_size <= 7, but only st_size <= 6 reaches the actual
        over-read, so s7 (buffer 8) is OK on the base and fires no marker.
  dev   the developer's model from the fix ("Input file is too small to
        contain valid plist data", guard st_size < 8): a file smaller than the
        8-byte magic over-reads, so it predicts a crash on the base for every
        st_size < 8.  This over-predicts s7 (7 bytes, buffer 8, no over-read).

Valid cases (kind=valid) are real plists of 50 bytes or more; both models
predict OK on every build (they are far above the 8-byte boundary and the
guard never rejects them).
"""
import sys
from pathlib import Path


def ours(kind, size):
    # observed/base ASAN exactly when the buffer (size+1) is below 8 bytes
    over = (kind == "short" and size + 1 < 8)
    return {
        "ours:before": "ASAN" if over else "OK",
        "ours:after": "OK",
        "ours:assert_before": "INV" if over else "OK",
        "ours:assert_after": "OK",
        "ours:gold": "OK",
        "ours:min": "OK",
    }


def dev(kind, size):
    # developer model: a file smaller than the 8-byte magic over-reads
    toosmall = (kind == "short" and size < 8)
    return {
        "dev:before": "ASAN" if toosmall else "OK",
        "dev:after": "OK",
    }


def main():
    casedir = Path(sys.argv[1])
    cols = ["ours:before", "ours:after", "ours:assert_before", "ours:assert_after",
            "ours:gold", "ours:min", "dev:before", "dev:after"]
    print("case\t" + "\t".join(cols))
    for row in (casedir / "MANIFEST").read_text().splitlines():
        if not row.strip():
            continue
        name, kind, size, desc = row.split("\t", 3)
        size = int(size)
        cells = {}
        cells.update(ours(kind, size))
        cells.update(dev(kind, size))
        print(name + "\t" + "\t".join(cells[c] for c in cols))


if __name__ == "__main__":
    main()
